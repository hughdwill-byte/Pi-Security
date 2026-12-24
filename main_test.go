package main

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	go serve(ln, newConfig(key, l), l, notifier(""))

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
	if n := strings.Count(out, "\n"); n != 3 { // connect, pubkey, password
		t.Errorf("want 3 log lines, got %d: %s", n, out)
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
	h := dashboard(path, "")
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
	h := dashboard(path, "s3cret")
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

func TestNotifier(t *testing.T) {
	got := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer srv.Close()
	notify := notifier(srv.URL)
	for range 5 {
		notify(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 4000})
	}
	select {
	case m := <-got:
		if !strings.HasSuffix(m, ": something at 192.0.2.7 tried to connect") {
			t.Errorf("got %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notification")
	}
	select {
	case m := <-got:
		t.Errorf("not rate limited: %q", m)
	case <-time.After(300 * time.Millisecond):
	}
}
