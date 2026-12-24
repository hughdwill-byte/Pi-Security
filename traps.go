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
	"sync"
	"time"
)

// visit is one connection to a trap, and what it gave away.
type visit struct {
	remote, trap string
	l            *slog.Logger

	mu    sync.Mutex
	clues []string
}

func (v *visit) login(user, pw string) {
	v.l.Info("login", "remote", v.remote, "client", v.trap, "user", cut(user), "password", cut(pw))
}

func (v *visit) clue(what, text string) {
	if text = printable(text, maxCommand); text == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.clues) >= maxClues {
		return
	}
	v.clues = append(v.clues, what+": "+printable(text, 200))
	v.l.Info("clue", "remote", v.remote, "trap", v.trap, "what", what, "text", text)
}

func (v *visit) summary() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	text := strings.Join(v.clues[:min(len(v.clues), 8)], "\n")
	if len(v.clues) > 8 {
		text += fmt.Sprintf("\n...and %d more. See the dashboard.", len(v.clues)-8)
	}
	return text
}

// startTraps opens the extra fake services. One that can't start is skipped, since
// something real may be using its port.
func startTraps(l *slog.Logger, al *alerter, in *lure) {
	for _, t := range []struct {
		name, addr string
		handle     func(net.Conn, *visit)
	}{
		{"Telnet", ":23", func(c net.Conn, v *visit) { telnet(c, v, in) }},
		{"file sharing", ":445", smb},
		{"camera", ":554", camera},
	} {
		ln, err := net.Listen("tcp", t.addr)
		if err != nil {
			log.Printf("skipping the %s trap: %v", t.name, err)
			continue
		}
		go serve(ln, t.name, l, al, t.handle)
	}
}

// telnet asks for a username and password, and now and then pretends one was right.
func telnet(c net.Conn, v *visit, in *lure) {
	r := &lines{r: bufio.NewReader(c)}
	for range letInEvery {
		io.WriteString(c, "\r\nlogin: ")
		user, err := r.next()
		if err != nil {
			return
		}
		io.WriteString(c, "Password: ")
		pw, err := r.next()
		if err != nil {
			return
		}
		v.login(user, pw)
		if in.tempt(v.remote) {
			in.enter()
			defer in.leave()
			c.SetDeadline(time.Now().Add(insideTime))
			shell(c, r, v)
			return
		}
		io.WriteString(c, "\r\nLogin incorrect\r\n")
	}
}

// camera speaks just enough RTSP to make a client send its password.
func camera(c net.Conn, v *visit) {
	asked := ""
	r := textproto.NewReader(bufio.NewReader(io.LimitReader(c, 16<<10)))
	for {
		line, err := r.ReadLine()
		if err != nil {
			return
		}
		h, err := r.ReadMIMEHeader()
		if err != nil {
			return
		}
		if line != asked { // the same address again says nothing new
			asked = line
			v.clue("asked for", line)
			v.clue("software", h.Get("User-Agent"))
		}
		if b64, ok := strings.CutPrefix(h.Get("Authorization"), "Basic "); ok {
			if b, err := base64.StdEncoding.DecodeString(b64); err == nil {
				user, pw, _ := strings.Cut(string(b), ":")
				v.login(user, pw)
			}
		}
		seq, _ := strconv.Atoi(h.Get("CSeq"))
		fmt.Fprintf(c, "RTSP/1.0 401 Unauthorized\r\nCSeq: %d\r\nWWW-Authenticate: Basic realm=\"IP Camera\"\r\n\r\n", seq)
	}
}

func itoa(n uint32) string { return strconv.FormatUint(uint64(n), 10) }
