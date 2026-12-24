// tiny-ssh-honeypot logs SSH login attempts as JSON lines. Nobody gets in: behind some
// passwords is a fake computer that records what is typed and runs nothing.
// With -watch it also runs more traps and watches the home network it is on.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/pem"
	"errors"
	"flag"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	maxConns    = 256 // ponytail: global cap, so one noisy IP can fill it; per-IP caps if that happens
	connTimeout = 30 * time.Second
	maxField    = 256 // attacker-controlled strings are cut to this many bytes in the log
)

var errDenied = errors.New("denied")

// hostKey loads the key, creating it on first run so the fingerprint survives restarts.
func hostKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(priv, "")
		if err != nil {
			return nil, err
		}
		b = pem.EncodeToMemory(block)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

func cut(s string) string { return s[:min(len(s), maxField)] }

func newConfig(key ssh.Signer, l *slog.Logger, in *lure) *ssh.ServerConfig {
	attempt := func(c ssh.ConnMetadata, field, value string) (*ssh.Permissions, error) {
		l.Info("login", "remote", c.RemoteAddr().String(), "client", cut(string(c.ClientVersion())),
			"user", cut(c.User()), field, cut(value))
		return nil, errDenied
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
		MaxAuthTries:  6,
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			p, err := attempt(c, "password", string(pw))
			if in.tempt(c.RemoteAddr().String()) {
				return p, nil // into the fake computer in shell.go
			}
			return p, err
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			return attempt(c, "pubkey", ssh.FingerprintSHA256(k))
		},
	}
	cfg.AddHostKey(key)
	return cfg
}

// sshTrap runs one SSH connection.
func sshTrap(cfg *ssh.ServerConfig, in *lure) func(net.Conn, *visit) {
	return func(c net.Conn, v *visit) {
		conn, channels, requests, err := ssh.NewServerConn(c, cfg)
		if err != nil { // refused, as most are
			return
		}
		in.enter()
		defer in.leave()
		defer conn.Close()
		c.SetDeadline(time.Now().Add(insideTime))
		v.clue("software", string(conn.ClientVersion()))
		insideSSH(channels, requests, v)
	}
}

// serve logs and reports every connection, then lets handle talk to it for a while.
func serve(ln net.Listener, trap string, l *slog.Logger, al *alerter, handle func(net.Conn, *visit)) error {
	slots := make(chan struct{}, maxConns)
	for {
		slots <- struct{}{}
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil { // e.g. out of file descriptors: back off, don't die
			l.Error("accept", "err", err)
			<-slots
			time.Sleep(time.Second)
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer c.Close()
			ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			l.Info("connect", "remote", c.RemoteAddr().String(), "trap", trap, "mac", arpMAC(ip)) // addresses get reused, so note who had it now
			al.trap(ip, trap)
			c.SetDeadline(time.Now().Add(connTimeout))
			v := &visit{remote: c.RemoteAddr().String(), trap: trap, l: l}
			handle(c, v)
			if s := v.summary(); s != "" {
				al.add("clues", al.who(ip)+" gave this away in the fake "+trap+" login:\n"+s, 10*time.Minute)
			}
		}()
	}
}

//go:embed dashboard.html
var dashboardHTML []byte

// dashboard serves the page and the raw log. The log holds passwords, so with no
// dashboard password only loopback Host names are answered: that blocks DNS
// rebinding and accidental exposure. With one, any host works but must log in.
func dashboard(logPath, password string, st *state, phones *app) http.Handler {
	mux := http.NewServeMux()
	if st != nil {
		mux.HandleFunc("GET /network", st.serveNetwork)
		// Browsers attach the saved password to other sites' requests too, so refuse those.
		same := http.NewCrossOriginProtection()
		mux.Handle("POST /network", same.Handler(http.HandlerFunc(st.nameDevice)))
		mux.Handle("/app", same.Handler(phones))
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		w.Write(dashboardHTML)
	})
	mux.HandleFunc("GET /evidence", serveEvidence(logPath, st))
	mux.HandleFunc("GET /log", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeFile(w, r, logPath) // handles the page's Range requests
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if phones != nil && r.Method == "GET" && r.URL.Path == "/do" {
			phones.direct(w, r) // checks for itself that a paired phone wrote it
			return
		}
		if password != "" {
			_, got, _ := r.BasicAuth() // any username
			g, p := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(password))
			if subtle.ConstantTimeCompare(g[:], p[:]) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="honeypot dashboard"`)
				http.Error(w, "wrong password", http.StatusUnauthorized)
				return
			}
			mux.ServeHTTP(w, r)
			return
		}
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			http.Error(w, "set DASH_PASSWORD, or open the dashboard via localhost", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func main() {
	addr := flag.String("addr", ":2222", "listen address")
	keyPath := flag.String("key", "host_key", "host key file, created if missing")
	logPath := flag.String("log", "attempts.jsonl", "log file, appended to")
	httpAddr := flag.String("http", "127.0.0.1:8080", "dashboard address, empty to disable")
	watching := flag.Bool("watch", false, "also run the other traps and watch the home network")
	flag.Parse()

	key, err := hostKey(*keyPath)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	f, err := openLog(*logPath, maxLog)
	if err != nil {
		log.Fatal(err)
	}
	l := slog.New(slog.NewJSONHandler(f, nil))
	log.Printf("honeypot on %s, logging to %s", ln.Addr(), *logPath)
	al, in := newAlerter(l), &lure{}
	if u := os.Getenv("NTFY_URL"); u != "" {
		al.channel("ntfy", ntfy(u))
	}
	var st *state
	var phones *app
	if *watching {
		off := strings.FieldsFunc(os.Getenv("OFF"), func(r rune) bool { return r == ',' || r == ' ' })
		if st, err = loadState("network.json"); err != nil {
			log.Fatal(err)
		}
		if phones, err = loadApp("app.json", os.Getenv("APP_URL"), os.Getenv("NTFY_URL")); err != nil {
			log.Printf("phone app: %v", err)
		}
		if host, port, err := net.SplitHostPort(*httpAddr); err == nil && host != "127.0.0.1" && host != "localhost" && host != "::1" {
			phones.port = port
		}
		al.who = st.who
		if !slices.Contains(off, "identify") {
			al.touched = func(ip string) { st.culprit(al, ip) }
		}
		phones.st, phones.stats = st, st.snapshots(*logPath, off)
		al.channel("app", phones.alert)
		phones.mu.Lock()
		phones.start()
		phones.mu.Unlock()
		if !slices.Contains(off, "traps") {
			startTraps(l, al, in)
		}
		go st.watch(al, *logPath, off, os.Getenv("HEARTBEAT_URL"))
	}
	go al.run()
	if *httpAddr != "" {
		web, err := net.Listen("tcp", *httpAddr)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("dashboard on http://%s", web.Addr())
		go func() { log.Fatal(http.Serve(web, dashboard(*logPath, os.Getenv("DASH_PASSWORD"), st, phones))) }()
	}
	log.Fatal(serve(ln, "SSH", l, al, sshTrap(newConfig(key, l, in), in)))
}
