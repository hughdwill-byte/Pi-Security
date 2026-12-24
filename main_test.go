package main

import (
	"bytes"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestHoneypot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	key, err := hostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	again, err := hostKey(path)
	if err != nil || !bytes.Equal(key.PublicKey().Marshal(), again.PublicKey().Marshal()) {
		t.Fatal("host key not persisted", err)
	}

	var buf bytes.Buffer // read only after the handler has logged and denied
	l := slog.New(slog.NewJSONHandler(&buf, nil))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := newConfig(key, l)
	go serve(ln, "SSH", l, newAlerter(l), func(c net.Conn) { ssh.NewServerConn(c, cfg) })

	_, err = ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(key),
			ssh.Password("hunter2\n{\"fake\":1}" + strings.Repeat("A", 5000))},
		HostKeyCallback: ssh.FixedHostKey(key.PublicKey()),
	})
	if err == nil {
		t.Fatal("honeypot let someone in")
	}
	out := buf.String()
	for _, want := range []string{`"user":"root"`, `"password":"hunter2\n{\"fake\":1}A`, `"pubkey":"SHA256:`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
	if n := strings.Count(out, "\n"); n != 4 { // connect, alert, pubkey, password
		t.Errorf("want 4 log lines, got %d: %s", n, out)
	}
	if len(out) > 2000 {
		t.Errorf("oversized password not truncated: %d bytes", len(out))
	}
}

func TestDashboard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(path, []byte("old\nnew\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := dashboard(path, "", nil, nil)
	for _, c := range []struct {
		host, path, rng string
		code            int
		body            string
	}{
		{"localhost:8080", "/", "", 200, "<!doctype html>"},
		{"127.0.0.1:8080", "/log", "bytes=4-", 206, "new\n"},
		{"[::1]:8080", "/log", "bytes=-4000000", 206, "old\nnew\n"},
		{"localhost:8080", "/log", "bytes=8-", 416, ""},
		{"localhost:8080", "/host_key", "", 404, ""},
		{"localhost:8080", "/network", "", 404, ""},
		{"evil.example:8080", "/log", "", 403, ""},
		{"203.0.113.9:8080", "/log", "", 403, ""},
	} {
		r := httptest.NewRequest("GET", c.path, nil)
		r.Host = c.host
		if c.rng != "" {
			r.Header.Set("Range", c.rng)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code || !strings.HasPrefix(w.Body.String(), c.body) {
			t.Errorf("%s%s: got %d %.40q", c.host, c.path, w.Code, w.Body)
		}
	}
}

func TestDashboardPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := dashboard(path, "s3cret", nil, nil)
	for pw, code := range map[string]int{"s3cret": 200, "wrong": 401, "": 401} {
		for _, host := range []string{"192.0.2.1:8080", "localhost:8080"} {
			r := httptest.NewRequest("GET", "/log", nil)
			r.Host = host
			if pw != "" {
				r.SetBasicAuth("anyone", pw)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != code {
				t.Errorf("%s with %q: got %d, want %d", host, pw, w.Code, code)
			}
		}
	}
}
