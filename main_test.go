package main

import (
	"bytes"
	"log/slog"
	"net"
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
	go serve(ln, newConfig(key, l), l)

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
