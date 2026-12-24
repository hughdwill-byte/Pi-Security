package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/textproto"
	"strconv"
	"strings"
)

// startTraps opens the extra fake services. One that can't start is skipped, since
// something real may be using its port.
func startTraps(l *slog.Logger, al *alerter) {
	for _, t := range []struct {
		name, addr string
		handle     func(net.Conn, func(user, pw string))
	}{
		{"Telnet", ":23", telnet},
		{"file sharing", ":445", func(c net.Conn, _ func(string, string)) { c.Read(make([]byte, 1)) }},
		{"camera", ":554", camera},
	} {
		ln, err := net.Listen("tcp", t.addr)
		if err != nil {
			log.Printf("skipping the %s trap: %v", t.name, err)
			continue
		}
		go serve(ln, t.name, l, al, func(c net.Conn) {
			t.handle(c, func(user, pw string) {
				l.Info("login", "remote", c.RemoteAddr().String(), "client", t.name, "user", cut(user), "password", cut(pw))
			})
		})
	}
}

// telnet asks for a username and password three times and always refuses.
func telnet(c net.Conn, login func(user, pw string)) {
	r := bufio.NewReader(c)
	for range 3 {
		io.WriteString(c, "\r\nlogin: ")
		user, err := telnetLine(r)
		if err != nil {
			return
		}
		io.WriteString(c, "Password: ")
		pw, err := telnetLine(r)
		if err != nil {
			return
		}
		login(user, pw)
		io.WriteString(c, "\r\nLogin incorrect\r\n")
	}
}

// telnetLine reads one line without the option negotiation that clients mix in.
func telnetLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		switch {
		case b == 255: // IAC: a command, and for WILL/WONT/DO/DONT an option
			if cmd, _ := r.ReadByte(); cmd >= 251 && cmd <= 254 {
				r.ReadByte()
			}
		case b == '\n':
			return string(line), nil
		case b == '\r' || b == 0:
			// Clients end lines with \r\n, \r\0 or \n.
			if b == '\r' {
				if next, err := r.Peek(1); err == nil && (next[0] == '\n' || next[0] == 0) {
					r.ReadByte()
				}
				return string(line), nil
			}
		case len(line) <= maxField:
			line = append(line, b)
		}
	}
}

// camera speaks just enough RTSP to make a client send its password.
func camera(c net.Conn, login func(user, pw string)) {
	r := textproto.NewReader(bufio.NewReader(io.LimitReader(c, 16<<10)))
	for {
		if _, err := r.ReadLine(); err != nil {
			return
		}
		h, err := r.ReadMIMEHeader()
		if err != nil {
			return
		}
		if b64, ok := strings.CutPrefix(h.Get("Authorization"), "Basic "); ok {
			if b, err := base64.StdEncoding.DecodeString(b64); err == nil {
				user, pw, _ := strings.Cut(string(b), ":")
				login(user, pw)
			}
		}
		seq, _ := strconv.Atoi(h.Get("CSeq"))
		fmt.Fprintf(c, "RTSP/1.0 401 Unauthorized\r\nCSeq: %d\r\nWWW-Authenticate: Basic realm=\"IP Camera\"\r\n\r\n", seq)
	}
}
