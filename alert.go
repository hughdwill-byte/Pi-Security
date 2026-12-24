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

// alerter writes alerts to the log and posts them to url (an ntfy topic).
type alerter struct {
	url, host string
	l         *slog.Logger
	kick      chan struct{}

	mu      sync.Mutex
	quiet   map[string]time.Time // message -> don't repeat it before
	next    map[string]time.Time // kind -> don't send before
	pending map[string][]string  // kind -> messages waiting
}

func newAlerter(url string, l *slog.Logger) *alerter {
	host, _ := os.Hostname()
	a := &alerter{url: url, host: host, l: l, kick: make(chan struct{}, 1),
		quiet: map[string]time.Time{}, next: map[string]time.Time{}, pending: map[string][]string{}}
	if url != "" {
		go func() {
			tick := time.NewTicker(15 * time.Second)
			for {
				select {
				case <-a.kick:
				case <-tick.C:
				}
				a.flush()
			}
		}()
	}
	return a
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
	if a.url == "" {
		return
	}
	if len(a.pending[kind]) < 1000 {
		a.pending[kind] = append(a.pending[kind], msg)
	}
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// flush sends what is due. Only the goroutine in newAlerter calls it.
func (a *alerter) flush() {
	now := time.Now()
	due := map[string][]string{}
	a.mu.Lock()
	for kind, msgs := range a.pending {
		if len(msgs) > 0 && !now.Before(a.next[kind]) {
			due[kind] = msgs
			a.pending[kind] = nil
			a.next[kind] = now.Add(notifyEvery)
		}
	}
	a.mu.Unlock()
	for kind, msgs := range due {
		text := strings.Join(msgs[:min(len(msgs), 5)], "\n")
		if len(msgs) > 5 {
			text += fmt.Sprintf("\n...and %d more. See the dashboard.", len(msgs)-5)
		}
		if err := a.send(text); err != nil {
			log.Printf("notification failed, will retry: %v", err)
			a.mu.Lock()
			a.pending[kind] = append(msgs, a.pending[kind]...)
			a.next[kind] = time.Now().Add(time.Minute)
			a.mu.Unlock()
		}
	}
}

var client = &http.Client{Timeout: 15 * time.Second}

func (a *alerter) send(text string) error {
	resp, err := client.Post(a.url, "text/plain; charset=utf-8", strings.NewReader(a.host+": "+text))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return errors.New(resp.Status)
	}
	return nil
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
