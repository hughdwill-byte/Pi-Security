package main

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultAppURL = "https://hughdwill-byte.github.io/Pi-Security/app/"
	publicServer  = "https://ntfy.sh"
	maxPhones     = 20
	updateEvery   = 10 * time.Minute
	dailyReplies  = 180 // ntfy.sh allows 250 messages a day, and alerts need some of them
)

// app is the link to the phone app. The page itself is public and holds nothing. The Pi
// and the paired phones talk through an ntfy server, encrypted with a key only they have.
// ntfy.sh doesn't let web pages send, so with it the phones send straight to the Pi instead,
// by opening a link to it at home.
type app struct {
	url, path string
	st        *state
	stats     func() map[string]any
	port      string // of the dashboard, empty if only this computer can open it

	mu     sync.Mutex
	stop   context.CancelFunc
	day    string // for dailyReplies
	sent   int
	last   time.Time
	done   int64 // when the newest message from a phone was written
	Server string
	Key    []byte // shared with paired phones, empty until the first one
	Vapid  []byte
	Phones []subscription
}

func loadApp(path, appURL, ntfyURL string) (*app, error) {
	a := &app{path: path, url: cmp.Or(appURL, defaultAppURL), Server: publicServer}
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, a)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if u, err := url.Parse(ntfyURL); err == nil && u.Host != "" {
		a.Server = u.Scheme + "://" + u.Host // people with their own ntfy server use it for this too
	}
	return a, err
}

// save must be called with a.mu held.
func (a *app) save() error {
	b, err := json.Marshal(a)
	if err == nil {
		err = os.WriteFile(a.path+".new", b, 0o600)
	}
	if err == nil {
		err = os.Rename(a.path+".new", a.path)
	}
	return err
}

func topic(key []byte, direction string) string {
	h := sha256.Sum256(append([]byte("topic "+direction+" "), key...))
	return "pi-" + hex.EncodeToString(h[:16])
}

func aead(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // the key is always 32 bytes
	}
	g, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return g
}

// The direction is authenticated too, so a message can't be bounced back at its sender.
func seal(key, plain []byte, direction string) string {
	return b64.EncodeToString(aead(key).Seal(nil, nil, plain, []byte(direction)))
}

func open(key []byte, msg, direction string) ([]byte, error) {
	b, err := b64.DecodeString(msg)
	if err != nil {
		return nil, err
	}
	return aead(key).Open(nil, nil, b, []byte(direction))
}

// start talks to the phones until the pairing is reset. It must be called with a.mu held.
func (a *app) start() {
	if a.stop != nil || len(a.Key) != 32 {
		return
	}
	var ctx context.Context
	ctx, a.stop = context.WithCancel(context.Background())
	key, server := a.Key, a.Server
	if server != publicServer {
		go func() {
			for ctx.Err() == nil {
				err := a.listen(ctx, server, key)
				if ctx.Err() == nil {
					a.st.problem("Phone app", err)
					time.Sleep(30 * time.Second)
				}
			}
		}()
	}
	go func() { // so that the app has something to show even if the Pi is off
		for ctx.Err() == nil {
			if err := a.publish(ctx, server, key, true); ctx.Err() == nil {
				a.st.problem("Phone app", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(updateEvery):
			}
		}
	}()
}

// listen waits for messages from the phones.
func (a *app) listen(ctx context.Context, server string, key []byte) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", server+"/"+topic(key, "to-pi")+"/json", nil)
	if err != nil {
		return err
	}
	quiet := time.AfterFunc(3*time.Minute, cancel) // ntfy sends a keepalive every 45 seconds
	defer quiet.Stop()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return errors.New("cannot reach " + server)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s said %s", server, resp.Status)
	}
	a.st.problem("Phone app", nil)
	for sc := bufio.NewScanner(resp.Body); sc.Scan(); {
		quiet.Reset(3 * time.Minute)
		var m struct{ Event, Message string }
		if json.Unmarshal(sc.Bytes(), &m) != nil || m.Event != "message" {
			continue
		}
		plain, err := open(key, m.Message, "to-pi")
		if err != nil {
			continue // not from a paired phone
		}
		if err := a.command(plain, time.Now()); err != nil {
			log.Printf("phone app: %v", err)
		}
		if err := a.publish(ctx, server, key, false); err != nil {
			log.Printf("phone app: %v", err)
		}
	}
	return errors.New("lost the connection to " + server)
}

// update sends fresh numbers in the background, if any phone is paired.
func (a *app) update(force bool) {
	a.mu.Lock()
	server, key, on := a.Server, a.Key, a.stop != nil
	a.mu.Unlock()
	if !on {
		return
	}
	go func() {
		if err := a.publish(context.Background(), server, key, force); err != nil {
			log.Printf("phone app: %v", err)
		}
	}()
}

// direct takes messages that a phone sends by opening a link to the Pi. It needs no dashboard
// password: only a paired phone can write one, and it stops working after 10 minutes.
func (a *app) direct(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	key := a.Key
	a.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	say := func(code int, title, text string) {
		w.WriteHeader(code)
		fmt.Fprintf(w, `<!doctype html><meta name="viewport" content="width=device-width"><title>%[1]s</title>
<body style="font:18px/1.5 system-ui;color-scheme:light dark;max-width:30em;margin:15vh auto;padding:0 24px"><h1>%[1]s</h1><p>%[2]s`, title, text)
	}
	var plain []byte
	err := errors.New("not paired")
	if len(key) == 32 {
		plain, err = open(key, r.FormValue("m"), "to-pi")
	}
	var c struct {
		T    int64
		List []json.RawMessage
	}
	if err == nil {
		err = json.Unmarshal(plain, &c)
	}
	if err != nil {
		say(http.StatusForbidden, "That didn't work", "This device isn't connected to this Pi any more. Connect it again from the Pi's dashboard.")
		return
	}
	now := time.Now()
	if !recent(c.T, now) {
		say(http.StatusBadRequest, "That link is too old", "Go back to the app and send it again. If this keeps happening, check that the time is right on the Pi and this device.")
		return
	}
	var slow [][]byte
	for _, raw := range c.List[:min(len(c.List), 100)] {
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		m["t"] = c.T
		b, _ := json.Marshal(m)
		if m["do"] != "name" {
			slow = append(slow, b)
		} else if err := a.command(b, now); err != nil {
			log.Printf("phone app: %v", err)
		}
	}
	a.mu.Lock()
	a.done = max(a.done, c.T)
	a.mu.Unlock()
	go func() {
		a.update(true) // tells the app that it arrived
		var wg sync.WaitGroup
		for _, b := range slow {
			wg.Go(func() {
				if err := a.command(b, now); err != nil {
					log.Printf("phone app: %v", err)
				}
			})
		}
		wg.Wait()
		if len(slow) > 0 {
			a.update(true)
		}
	}()
	say(http.StatusOK, "Your Pi has it", "Go back to the app. It updates by itself in a few seconds.")
}

// home is the dashboard's address on the home network, and through Tailscale if the Pi has it.
func (a *app) home() (lan, tail string) {
	if a.port == "" || a.Server != publicServer {
		return "", ""
	}
	if i, err := net.InterfaceByName("tailscale0"); err == nil {
		addrs, _ := i.Addrs()
		for _, x := range addrs {
			if n, ok := x.(*net.IPNet); ok && n.IP.To4() != nil {
				tail = "http://" + net.JoinHostPort(n.IP.String(), a.port)
			}
		}
	}
	router, _, _ := strings.Cut(a.st.router(), " ")
	if router == "" {
		return "", tail
	}
	c, err := net.Dial("udp", net.JoinHostPort(router, "9")) // sends nothing, only picks the network card
	if err != nil {
		return "", tail
	}
	defer c.Close()
	ip, _, _ := net.SplitHostPort(c.LocalAddr().String())
	return "http://" + net.JoinHostPort(ip, a.port), tail
}

func recent(t int64, now time.Time) bool { return now.Sub(time.UnixMilli(t)).Abs() <= 10*time.Minute }

// command does what a paired phone asked. Every command is also a request for fresh numbers.
func (a *app) command(plain []byte, now time.Time) error {
	var c struct {
		T         int64
		Do        string
		Mac, Name string
		Sub       subscription
	}
	if err := json.Unmarshal(plain, &c); err != nil {
		return err
	}
	// A copied message can be sent again for 10 minutes, but repeating any of these does nothing new.
	if !recent(c.T, now) {
		return errors.New("ignored an old message: is the time right on the Pi and the phone?")
	}
	switch c.Do {
	case "name":
		a.st.name(c.Mac, c.Name, true)
	case "look":
		return a.st.identify(c.Mac)
	case "subscribe":
		if err := c.Sub.check(); err != nil {
			return err
		}
		a.mu.Lock()
		a.Phones = slices.DeleteFunc(a.Phones, func(s subscription) bool { return s.Endpoint == c.Sub.Endpoint })
		a.Phones = append(a.Phones, c.Sub)
		a.Phones = a.Phones[max(0, len(a.Phones)-maxPhones):]
		err := a.save()
		key := a.Vapid
		a.mu.Unlock()
		if err != nil {
			return err
		}
		err = sendPush(c.Sub, key, a.url, note("test", "Notifications are on. This is how an alert will look."))
		a.st.problem("Notifications", err) // shown in the app, where the person is waiting for it
		return err
	case "unsubscribe":
		a.forget(c.Sub.Endpoint)
	}
	return nil
}

func (a *app) forget(endpoint string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Phones = slices.DeleteFunc(a.Phones, func(s subscription) bool { return s.Endpoint == endpoint })
	if err := a.save(); err != nil {
		log.Printf("saving %s: %v", a.path, err)
	}
}

func note(kind, text string) map[string]string {
	return map[string]string{"kind": kind, "text": text[:min(len(text), 1500)], "home": os.Getenv("HOME_NAME")}
}

// alert sends a notification to every phone. It fails only if no phone could be reached.
func (a *app) alert(kind, text string) error {
	a.mu.Lock()
	phones, key := slices.Clone(a.Phones), a.Vapid
	a.mu.Unlock()
	var last error
	ok := len(phones) == 0
	for _, p := range phones {
		err := sendPush(p, key, a.url, note(kind, strings.ToValidUTF8(text, "")))
		switch {
		case err == nil:
			ok = true
		case errors.Is(err, errGone):
			a.forget(p.Endpoint)
			ok = true
		default:
			last = err
		}
	}
	if ok {
		last = nil
	}
	a.st.problem("Notifications", last)
	a.update(false)
	return last
}

// publish sends the current numbers to the phones. Forced and regular updates aren't limited.
func (a *app) publish(ctx context.Context, server string, key []byte, force bool) error {
	now := time.Now()
	a.mu.Lock()
	if day := now.Format(time.DateOnly); day != a.day {
		a.day, a.sent = day, 0
	}
	if !force && (now.Sub(a.last) < 5*time.Second || a.sent >= dailyReplies) {
		a.mu.Unlock()
		return nil
	}
	a.last = now
	a.sent++
	done := a.done
	pub := ""
	if k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), a.Vapid); err == nil {
		if p, err := k.PublicKey.Bytes(); err == nil {
			pub = b64.EncodeToString(p)
		}
	}
	a.mu.Unlock()

	stats := a.stats()
	stats["push"], stats["done"] = pub, done
	stats["home"], stats["tail"] = a.home()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if err := json.NewEncoder(z).Encode(stats); err != nil {
		return err
	}
	z.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", server+"/"+topic(key, "to-app"), strings.NewReader(seal(key, buf.Bytes(), "to-app")))
	if err != nil {
		return err
	}
	req.Header.Set("Firebase", "no")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return errors.New("cannot reach " + server)
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s said %s", server, resp.Status)
	}
	return nil
}

// ServeHTTP is the dashboard's pairing panel: pair makes a link, reset cuts off every phone.
func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]any{}
	if r.Method == "POST" {
		switch r.FormValue("do") {
		case "pair":
			if len(a.Key) != 32 {
				a.Key = make([]byte, 32)
				rand.Read(a.Key)
				k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err == nil {
					a.Vapid, err = k.Bytes()
				}
				if err != nil {
					http.Error(w, "could not make a key", http.StatusInternalServerError)
					return
				}
			}
			code := b64.EncodeToString(a.Key)
			if a.Server != publicServer {
				code += "@" + a.Server
			}
			out["code"], out["link"] = code, a.url+"#"+code
		case "reset":
			if a.stop != nil {
				a.stop()
				a.stop = nil
			}
			a.Key, a.Vapid, a.Phones = nil, nil, nil
		}
		if err := a.save(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		a.start()
	}
	out["paired"], out["phones"] = len(a.Key) == 32, len(a.Phones)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}
