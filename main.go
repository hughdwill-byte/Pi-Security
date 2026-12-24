// tiny-ssh-honeypot logs SSH login attempts as JSON lines and never lets anyone in.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"flag"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"os"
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

func newConfig(key ssh.Signer, l *slog.Logger) *ssh.ServerConfig {
	attempt := func(c ssh.ConnMetadata, field, value string) (*ssh.Permissions, error) {
		l.Info("login", "remote", c.RemoteAddr().String(), "client", cut(string(c.ClientVersion())),
			"user", cut(c.User()), field, cut(value))
		return nil, errDenied
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
		MaxAuthTries:  6,
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			return attempt(c, "password", string(pw))
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			return attempt(c, "pubkey", ssh.FingerprintSHA256(k))
		},
	}
	cfg.AddHostKey(key)
	return cfg
}

func serve(ln net.Listener, cfg *ssh.ServerConfig, l *slog.Logger) error {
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
			l.Info("connect", "remote", c.RemoteAddr().String())
			c.SetDeadline(time.Now().Add(connTimeout))
			// Every callback denies, so this only ever returns an error.
			ssh.NewServerConn(c, cfg)
		}()
	}
}

func main() {
	addr := flag.String("addr", ":2222", "listen address")
	keyPath := flag.String("key", "host_key", "host key file, created if missing")
	flag.Parse()

	key, err := hostKey(*keyPath)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	l := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	log.Fatal(serve(ln, newConfig(key, l), l))
}
