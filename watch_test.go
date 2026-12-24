package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// alerts returns an alerter without a phone, and the log it writes to.
func alerts() (*alerter, *bytes.Buffer) {
	var buf bytes.Buffer
	return newAlerter(slog.New(slog.NewJSONHandler(&buf, nil))), &buf
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAlerter(t *testing.T) {
	defer func(c *http.Client) { client = c }(client)
	synctest.Test(t, func(t *testing.T) {
		var got []string
		host, _ := os.Hostname()
		down := false
		client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if down {
				return nil, errors.New("offline")
			}
			b, _ := io.ReadAll(r.Body)
			got = append(got, strings.TrimPrefix(string(b), host+": "))
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		})}
		a, _ := alerts()
		a.channel("test", ntfy("http://ntfy.example/t"))
		check := func(want ...string) {
			t.Helper()
			a.flush()
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
			got = nil
		}
		a.add("trap", "one", time.Hour)
		a.add("trap", "one", time.Hour)
		check("one")
		a.add("trap", "two", time.Hour)
		a.add("trap", "three", time.Hour)
		a.add("login", "someone", time.Hour) // another kind isn't held back
		check("someone")
		time.Sleep(notifyEvery)
		check("two\nthree")
		down = true
		a.add("router", "changed", time.Hour)
		check()
		down = false
		check() // waits a minute before trying again
		time.Sleep(time.Minute)
		check("changed")
	})
}

func TestLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	w, err := openLog(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"aaaa\n", "bbbb\n", "cccc\n"} {
		w.Write([]byte(s))
	}
	now, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".1")
	if string(now) != "cccc\n" || string(old) != "aaaa\nbbbb\n" {
		t.Errorf("got %q and %q", now, old)
	}
}

func TestTraps(t *testing.T) {
	tel := func(c net.Conn, v *visit) { telnet(c, v, &lure{}) }
	for _, c := range []struct {
		handle         func(net.Conn, *visit)
		send, user, pw string
	}{
		{tel, "\xff\xfd\x01\xff\xfb\x1fadmin\r\nhunter2\r\x00", "admin", "hunter2"},
		{tel, strings.Repeat("A", 9000) + "\n\n", strings.Repeat("A", maxField), ""},
		{camera, "DESCRIBE rtsp://x/ RTSP/1.0\r\nCSeq: 2\r\nAuthorization: Basic YWRtaW46YTpi\r\n\r\n", "admin", "a:b"},
		{camera, "junk\r\nnot a header\r\n\r\n", "", ""},
	} {
		us, them := net.Pipe()
		us.SetDeadline(time.Now().Add(5 * time.Second))
		go io.Copy(io.Discard, them)
		go func() { io.WriteString(them, c.send); time.Sleep(50 * time.Millisecond); them.Close() }()
		var buf bytes.Buffer
		c.handle(us, &visit{l: slog.New(slog.NewJSONHandler(&buf, nil))})
		want := fmt.Sprintf(`"user":%q,"password":%q`, c.user, c.pw)
		if got := buf.String(); (c.user != "") != strings.Contains(got, `"login"`) || c.user != "" && !strings.Contains(got, want) {
			t.Errorf("%.30q: got %.300s, want %.300s", c.send, got, want)
		}
	}
}

func TestNetworkTables(t *testing.T) {
	iface, gw, err := defaultRoute(`Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	01020AC0	0003	0	0	700	00000000	0	0	0
wlan0	00000000	010200C0	0003	0	0	600	00000000	0	0	0
wlan0	000200C0	00000000	0001	0	0	600	00FFFFFF	0	0	0
`)
	if iface != "wlan0" || gw.String() != "192.0.2.1" || err != nil {
		t.Error(iface, gw, err)
	}
	got := neighbours(`IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         00:00:5e:00:53:01     *        wlan0
192.0.2.8        0x1         0x0         00:00:00:00:00:00     *        wlan0
198.51.100.2     0x1         0x2         00:00:5e:00:53:02     *        docker0
`, "wlan0")
	if want := map[string]string{"00:00:5e:00:53:01": "192.0.2.1"}; !reflect.DeepEqual(got, want) {
		t.Error(got)
	}
}

func TestDevices(t *testing.T) {
	al, log := alerts()
	path := filepath.Join(t.TempDir(), "network.json")
	s, _ := loadState(path)
	const router, phone, spy = "00:00:5e:00:53:01", "02:00:5e:00:53:02", "00:00:5e:00:53:03"
	now := s.Started
	step := func(wantAlert string, found map[string]string) {
		t.Helper()
		log.Reset()
		s.update(al, found, map[string]profile{spy: {Host: "cam"}}, "192.0.2.1", true, true, now)
		if out := log.String(); (wantAlert == "") != (out == "") || !strings.Contains(out, wantAlert) {
			t.Errorf("want %q, got %q", wantAlert, out)
		}
	}
	step("", map[string]string{router: "192.0.2.1"})
	now = now.Add(2 * time.Hour)
	step("hides its real address", map[string]string{router: "192.0.2.1", phone: "192.0.2.5"})
	step("", map[string]string{router: "192.0.2.1", phone: "192.0.2.6"})
	step("new device on your network: cam (192.0.2.7)", map[string]string{spy: "192.0.2.7"})
	step("router changed", map[string]string{spy: "192.0.2.1"})

	h := dashboard("", "", s, nil)
	post := func(mac, origin string) int {
		r := httptest.NewRequest("POST", "/network", strings.NewReader(url.Values{"mac": {mac}, "name": {"Mum's\nphone"}, "known": {"true"}}.Encode()))
		r.Host = "localhost:8080"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := post(phone, "http://evil.example"); c != 403 {
		t.Error("another website could name devices", c)
	}
	if c := post("nope", "http://localhost:8080"); c != 404 {
		t.Error(c)
	}
	if c := post(phone, "http://localhost:8080"); c != 200 {
		t.Error(c)
	}
	s, err := loadState(path)
	if err != nil || !s.Devices[phone].Known || s.Devices[phone].Name != "Mum'sphone" {
		t.Error("name not saved", err)
	}
	os.WriteFile(path, []byte(`{"Dev`), 0o600)
	if s, err := loadState(path); err != nil || len(s.Devices) != 0 {
		t.Error("a damaged file must not stop the honeypot", err)
	}
}

func TestThreats(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("needs sqlite3")
	}
	dir := t.TempDir()
	ftl, gravity := filepath.Join(dir, "ftl.db"), filepath.Join(dir, "gravity.db")
	sql := func(db, q string) {
		t.Helper()
		if out, err := exec.Command("sqlite3", db, q).CombinedOutput(); err != nil {
			t.Fatalf("%s", out)
		}
	}
	sql(ftl, `CREATE TABLE queries(id INTEGER PRIMARY KEY, client, domain, status, additional_info); `)
	sql(gravity, `CREATE TABLE adlist(id, address, comment, enabled); CREATE TABLE gravity(domain, adlist_id); INSERT INTO adlist VALUES(1,'https://x/pro.txt','ads',1)`)
	al, log := alerts()
	s, _ := loadState(filepath.Join(dir, "network.json"))
	if err := s.threatsIn(al, ftl, gravity); err == nil {
		t.Error("a missing malware list went unnoticed")
	}
	sql(gravity, `INSERT INTO adlist VALUES(2,'https://x/adblock/tif.medium.txt','',1); INSERT INTO gravity VALUES('||bad.example^',2),('ads.example',1),('worse.example',2),('worse.example',1)`)
	if err := s.threatsIn(al, ftl, gravity); err != nil {
		t.Fatal(err)
	}
	// A new Pi-hole starts counting at 0.
	sql(ftl, `INSERT INTO queries(id,client,domain,status,additional_info) VALUES(0,'192.0.2.5','a.b.bad.example',1,NULL)`)
	sql(ftl, `INSERT INTO queries(client,domain,status,additional_info) VALUES ('192.0.2.6','ads.example',1,NULL), ('192.0.2.7','notbad.example',1,NULL),
		('192.0.2.8','innocent.example',9,'worse.example'), ('192.0.2.9','x'') OR 1=1 --',1,NULL), ('192.0.2.10','a.bad.example',2,NULL)`)
	if err := s.threatsIn(al, ftl, gravity); err != nil {
		t.Fatal(err)
	}
	out := log.String()
	if strings.Count(out, "\n") != 2 || !strings.Contains(out, "192.0.2.5 tried to reach a.b.bad.example,") || !strings.Contains(out, "192.0.2.8 tried to reach worse.example,") {
		t.Error(out)
	}
	al, log = alerts()
	s.LastQuery = -2
	if err := s.threatsIn(al, ftl, gravity); err != nil || log.Len() > 0 {
		t.Error("history must not alert", err, log)
	}
}

func TestCheckup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer func(p map[uint16]string) { risky = p }(risky)
	risky = map[uint16]string{uint16(ln.Addr().(*net.TCPAddr).Port): "Telnet login", 1: "nothing"}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log")
	os.WriteFile(logPath, []byte(`{"time":"2020-01-01T00:00:00Z","msg":"alert","kind":"trap"}`+"\n"+
		`{"time":"`+time.Now().Format(time.RFC3339)+`","msg":"alert","kind":"trap"}`+"\n"), 0o600)
	al, log := alerts()
	s, _ := loadState(filepath.Join(dir, "network.json"))
	s.Devices["00:00:5e:00:53:01"] = &device{IP: "127.0.0.1", Name: "camera", Last: time.Now()}
	s.checkup(al, logPath)
	for _, want := range []string{"1 devices seen", "1 in the list not confirmed", "1 trap alerts", "camera (127.0.0.1): Telnet login, port"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("missing %q in %s", want, log)
		}
	}
	if strings.Contains(log.String(), "nothing") {
		t.Error("closed port reported")
	}
}
