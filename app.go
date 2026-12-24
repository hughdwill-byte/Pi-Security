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
	maxPhones     = 20
	dailyReplies  = 180 // ntfy.sh allows 250 messages a day, and alerts need some of them
)

// app is the link to the phone app. The page itself is public and holds nothing. The Pi
// and the paired phones talk through an ntfy server, encrypted with a key only they have.
type app struct {
	url, path string
	st        *state
	stats     func() map[string]any

	mu     sync.Mutex
	stop   context.CancelFunc
	day    string // for dailyReplies
	sent   int
	last   time.Time
	Server string
	Key    []byte // shared with paired phones, empty until the first one
	Vapid  []byte
	Phones []subscription
}

func loadApp(path, appURL, ntfyURL string) (*app, error) {
	a := &app{path: path, url: cmp.Or(appURL, defaultAppURL), Server: "https://ntfy.sh"}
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
	go func() {
		for ctx.Err() == nil {
			err := a.listen(ctx, server, key)
			if ctx.Err() == nil {
				a.st.problem("Phone app", err)
				time.Sleep(30 * time.Second)
			}
		}
	}()
	go func() { // so that the app has something to show even if the Pi is off
		for ctx.Err() == nil {
			if err := a.publish(ctx, server, key, true); ctx.Err() == nil {
				a.st.problem("Phone app", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Hour):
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
	if d := now.Sub(time.UnixMilli(c.T)); d.Abs() > 10*time.Minute {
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
	return map[string]string{"kind": kind, "text": text[:min(len(text), 1500)]}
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
	return last
}

// publish sends the current numbers to the phones. Replies are limited, the hourly update isn't.
func (a *app) publish(ctx context.Context, server string, key []byte, hourly bool) error {
	now := time.Now()
	a.mu.Lock()
	if day := now.Format(time.DateOnly); day != a.day {
		a.day, a.sent = day, 0
	}
	if !hourly && (now.Sub(a.last) < 5*time.Second || a.sent >= dailyReplies) {
		a.mu.Unlock()
		return nil
	}
	a.last = now
	a.sent++
	pub := ""
	if k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), a.Vapid); err == nil {
		if p, err := k.PublicKey.Bytes(); err == nil {
			pub = b64.EncodeToString(p)
		}
	}
	a.mu.Unlock()

	stats := a.stats()
	stats["push"] = pub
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
			if a.Server != "https://ntfy.sh" {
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
