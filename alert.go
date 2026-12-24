package main

import (
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	notifyEvery = 10 * time.Minute // per kind of alert; anything held back is sent together afterwards
	maxLog      = 20 << 20         // at this size the log becomes <name>.1, replacing the previous one
)

// alerter writes alerts to the log and sends them on through its channels.
type alerter struct {
	l       *slog.Logger
	kick    chan struct{}
	who     func(ip string) string // names a device at home, or returns the address
	touched func(ip string)        // looks into whoever touched a trap

	mu       sync.Mutex
	quiet    map[string]time.Time // message -> don't repeat it before
	channels []*channel
}

type channel struct {
	name    string
	send    func(kind, text string) error
	next    map[string]time.Time // kind -> don't send before
	pending map[string][]string  // kind -> messages waiting
}

func newAlerter(l *slog.Logger) *alerter {
	return &alerter{l: l, who: func(ip string) string { return ip }, touched: func(string) {}, kick: make(chan struct{}, 1), quiet: map[string]time.Time{}}
}

func (a *alerter) channel(name string, send func(kind, text string) error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.channels = append(a.channels, &channel{name, send, map[string]time.Time{}, map[string][]string{}})
}

func (a *alerter) run() {
	tick := time.NewTicker(15 * time.Second)
	for {
		select {
		case <-a.kick:
		case <-tick.C:
		}
		a.flush()
	}
}

func (a *alerter) trap(ip, trap string) {
	who := a.who(ip)
	if who == ip {
		who = "something at " + ip
	}
	a.add("trap", who+" tried the fake "+trap+" login", 10*time.Minute)
	go a.touched(ip)
}

// add reports msg, unless the same message was reported within the last quiet.
func (a *alerter) add(kind, msg string, quiet time.Duration) {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Before(a.quiet[msg]) {
		return
	}
	if len(a.quiet) > 1000 {
		for m, t := range a.quiet {
			if now.After(t) {
				delete(a.quiet, m)
			}
		}
	}
	a.quiet[msg] = now.Add(quiet)
	a.l.Info("alert", "kind", kind, "text", msg)
	for _, c := range a.channels {
		if len(c.pending[kind]) < 1000 {
			c.pending[kind] = append(c.pending[kind], msg)
		}
	}
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// flush sends what is due. Only run calls it.
func (a *alerter) flush() {
	a.mu.Lock()
	channels := a.channels
	a.mu.Unlock()
	for _, c := range channels {
		now := time.Now()
		due := map[string][]string{}
		a.mu.Lock()
		for kind, msgs := range c.pending {
			if len(msgs) > 0 && !now.Before(c.next[kind]) {
				due[kind] = msgs
				c.pending[kind] = nil
				c.next[kind] = now.Add(notifyEvery)
			}
		}
		a.mu.Unlock()
		for kind, msgs := range due {
			text := strings.Join(msgs[:min(len(msgs), 5)], "\n")
			if len(msgs) > 5 {
				text += fmt.Sprintf("\n...and %d more. See the dashboard.", len(msgs)-5)
			}
			if err := c.send(kind, text); err != nil {
				log.Printf("%s notification failed, will retry: %v", c.name, err)
				a.mu.Lock()
				c.pending[kind] = append(msgs, c.pending[kind]...)
				c.next[kind] = time.Now().Add(time.Minute)
				a.mu.Unlock()
			}
		}
	}
}

var client = &http.Client{Timeout: 15 * time.Second}

// ntfy posts alerts to an ntfy topic.
func ntfy(url string) func(kind, text string) error {
	host, _ := os.Hostname()
	return func(_, text string) error {
		resp, err := client.Post(url, "text/plain; charset=utf-8", strings.NewReader(host+": "+text))
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return errors.New(resp.Status)
		}
		return nil
	}
}

// logFile is an append-only file that can't fill the disk.
type logFile struct {
	path   string
	f      *os.File
	n, max int64
}

func openLog(path string, max int64) (*logFile, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return &logFile{path, f, fi.Size(), max}, nil
}

// Write needs no lock: slog's handler makes one call at a time.
func (w *logFile) Write(b []byte) (int, error) {
	if w.n+int64(len(b)) > w.max {
		if err := os.Rename(w.path, w.path+".1"); err == nil {
			if nw, err := openLog(w.path, w.max); err == nil {
				w.f.Close()
				*w = *nw
			}
		}
	}
	n, err := w.f.Write(b)
	w.n += int64(n)
	return n, err
}
