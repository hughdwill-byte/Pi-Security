package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func raw(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The worked example from RFC 8291, appendix A.
func TestPushEncrypt(t *testing.T) {
	phone, err := ecdh.P256().NewPublicKey(raw(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"))
	if err != nil {
		t.Fatal(err)
	}
	ours, err := ecdh.P256().NewPrivateKey(raw(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := pushEncrypt([]byte("When I grow up, I want to be a watermelon"), phone, raw(t, "BTBZMqHH6r4Tts7J_aSIgg"), ours, raw(t, "DGv6ra1nlYgDCS1FRnbzlw"))
	const want = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if err != nil || b64.EncodeToString(got) != want {
		t.Errorf("got %s, %v", b64.EncodeToString(got), err)
	}
}

func TestVapid(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	h, err := vapid(key, "https://push.example/send/abc", "https://app.example/", time.Unix(1e9, 0))
	if err != nil {
		t.Fatal(err)
	}
	token, _, _ := strings.Cut(strings.TrimPrefix(h, "vapid t="), ", k=")
	p := strings.Split(token, ".")
	if c := string(raw(t, p[1])); c != `{"aud":"https://push.example","exp":1000043200,"sub":"https://app.example/"}` {
		t.Error(c)
	}
	sum, sig := sha256.Sum256([]byte(p[0]+"."+p[1])), raw(t, p[2])
	if !ecdsa.Verify(&key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("bad signature")
	}
}

func TestApp(t *testing.T) {
	status, pushes := 201, 0
	push := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { pushes++; w.WriteHeader(status) }))
	defer push.Close()
	defer func(c *http.Client) { client = c }(client)
	client = push.Client()

	path := filepath.Join(t.TempDir(), "app.json")
	st, _ := loadState(filepath.Join(t.TempDir(), "network.json"))
	st.Devices["m"] = &device{}
	a, err := loadApp(path, "", "http://127.0.0.1:1/topic")
	if err != nil {
		t.Fatal(err)
	}
	a.st, a.stats = st, func() map[string]any { return map[string]any{} }
	h := dashboard("", "", st, a)
	do := func(what, origin string) (int, map[string]any) {
		r := httptest.NewRequest("POST", "/app", strings.NewReader(url.Values{"do": {what}}.Encode()))
		r.Host = "localhost:8080"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	if c, _ := do("pair", "http://evil.example"); c != 403 {
		t.Error("another website could get the code", c)
	}
	_, one := do("pair", "http://localhost:8080")
	_, two := do("pair", "http://localhost:8080")
	if one["code"] != two["code"] || !strings.HasPrefix(one["link"].(string), defaultAppURL+"#") {
		t.Error(one, two)
	}

	// Only the key opens a message, and only in the direction it was sent.
	msg := seal(a.Key, []byte("hi"), "to-pi")
	if b, err := open(a.Key, msg, "to-pi"); err != nil || string(b) != "hi" {
		t.Error(err)
	}
	if _, err := open(a.Key, msg, "to-app"); err == nil {
		t.Error("a message could be bounced back")
	}
	if _, err := open(make([]byte, 32), msg, "to-pi"); err == nil {
		t.Error("opened with the wrong key")
	}

	now := time.Now()
	cmd := func(at time.Time, m map[string]any) error {
		m["t"] = at.UnixMilli()
		b, _ := json.Marshal(m)
		return a.command(b, now)
	}
	if cmd(now.Add(-time.Hour), map[string]any{"do": "name", "mac": "m", "name": "old"}) == nil || st.Devices["m"].Known {
		t.Error("an old message was obeyed")
	}
	if err := cmd(now, map[string]any{"do": "name", "mac": "m", "name": "TV"}); err != nil || st.Devices["m"].Name != "TV" {
		t.Error(err)
	}
	phone, _ := ecdh.P256().GenerateKey(rand.Reader)
	sub := func(u string) map[string]any {
		return map[string]any{"do": "subscribe", "sub": map[string]any{"endpoint": u, "keys": map[string]any{"p256dh": b64.EncodeToString(phone.PublicKey().Bytes()), "auth": "BTBZMqHH6r4Tts7J_aSIgg"}}}
	}
	if cmd(now, sub("http://192.0.2.1/")) == nil {
		t.Error("accepted an insecure push address")
	}
	for range 2 { // subscribing twice must not double the alerts
		if err := cmd(now, sub(push.URL)); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.Phones) != 1 || pushes != 2 {
		t.Error(len(a.Phones), pushes)
	}
	status = 500
	if a.alert("trap", "x") == nil {
		t.Error("a failed notification must be retried")
	}
	if !strings.Contains(st.problems["Notifications"], "500") {
		t.Error("the app doesn't say why notifications fail", st.problems)
	}
	status = 410
	if err := a.alert("trap", "x"); err != nil || len(a.Phones) != 0 {
		t.Error("a phone that left must be forgotten", err)
	}
	do("reset", "http://localhost:8080")
	if a, err := loadApp(path, "", ""); err != nil || len(a.Key) != 0 {
		t.Error("reset did not remove the key", err)
	}
}

func TestLogStats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	now := time.Now()
	line := func(ago time.Duration, rest string) string {
		return `{"time":"` + now.Add(-ago).Format(time.RFC3339) + `",` + rest + "}\n"
	}
	os.WriteFile(path, []byte("junk\n"+
		line(8*24*time.Hour, `"msg":"connect","remote":"192.0.2.9:1"`)+
		line(0, `"msg":"connect","remote":"192.0.2.5:1","trap":"Telnet"`)+
		line(0, `"msg":"login","remote":"192.0.2.5:1","client":"Telnet","user":"root","password":"x"`)+
		line(25*time.Hour, `"msg":"login","remote":"[2001:db8::1]:1","client":"SSH-2.0-Go","user":"root","pubkey":"SHA256:y"`)+
		line(0, `"msg":"alert","kind":"trap","text":"hello"`)), 0o600)
	traps, alerts := logStats(path, now)
	b, _ := json.Marshal(traps)
	for _, want := range []string{`"byTrap":[{"name":"Telnet","n":1}]`, `"sources":1`, `"users":[{"name":"root","n":2}]`, `"passwords":[{"name":"x","n":1}]`, `"ip":"2001:db8::1"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s in %s", want, b)
		}
	}
	if l := traps["logins"].([]int); l[statHours-1] != 1 || l[statHours-26] != 1 || len(alerts) != 1 {
		t.Error(l, alerts)
	}
}

func TestNoteNamesTheHouse(t *testing.T) {
	t.Setenv("HOME_NAME", "Parents")
	if n := note("trap", "x"); n["home"] != "Parents" {
		t.Error(n)
	}
}

// With ntfy.sh, phones send by opening a link to the Pi.
func TestDirect(t *testing.T) {
	st, _ := loadState(filepath.Join(t.TempDir(), "network.json"))
	st.Devices["a"], st.Devices["b"] = &device{}, &device{}
	a, _ := loadApp(filepath.Join(t.TempDir(), "app.json"), "", "")
	a.st, a.Key = st, make([]byte, 32)
	h := dashboard("", "s3cret", st, a)
	get := func(m string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/do?m="+url.QueryEscape(m), nil))
		return w.Code
	}
	msg := func(at time.Time) []byte {
		b, _ := json.Marshal(map[string]any{"t": at.UnixMilli(), "list": []any{map[string]any{"do": "name", "mac": "a", "name": "TV"}, "junk", map[string]any{"do": "name", "mac": "b", "name": "Printer"}}})
		return b
	}
	now := time.Now()
	for name, m := range map[string]string{"nothing": "", "wrong key": seal(append(make([]byte, 31), 1), msg(now), "to-pi"),
		"the Pi's own message": seal(a.Key, msg(now), "to-app"), "an old link": seal(a.Key, msg(now.Add(-time.Hour)), "to-pi")} {
		if c := get(m); c < 400 || st.Devices["a"].Known {
			t.Errorf("%s was accepted: %d", name, c)
		}
	}
	if c := get(seal(a.Key, msg(now), "to-pi")); c != 200 || st.Devices["a"].Name != "TV" || st.Devices["b"].Name != "Printer" || a.done != now.UnixMilli() {
		t.Error(c, st.Devices["a"], a.done)
	}
	a.mu.Lock()
	a.Key = nil
	a.mu.Unlock()
	if c := get(seal(make([]byte, 32), msg(now), "to-pi")); c != 403 {
		t.Error("accepted while unpaired", c)
	}
}
