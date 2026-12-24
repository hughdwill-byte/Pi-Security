package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	learning   = time.Hour // after the first start, devices are listed without an alert
	week       = 7 * 24 * time.Hour
	forget     = 90 * 24 * time.Hour
	maxDevices = 2000
	piholeDB   = "/etc/pihole/pihole-FTL.db"
	gravityDB  = "/etc/pihole/gravity.db"
)

type device struct {
	IP, Name    string
	Known       bool
	First, Last time.Time
	Open        []string // risky services found by the weekly check-up
	profile
}

func (d *device) label() string {
	n := d.Name
	if n == "" && d.Kind != "" { // not named yet, so say what it seems to be
		n = strings.TrimPrefix(d.Host+", probably "+d.Kind, ", ")
	}
	if n = cmp.Or(n, d.Host); n != "" {
		return n + " (" + d.IP + ")"
	}
	return d.IP
}

// state is everything the watcher remembers, saved as JSON.
type state struct {
	mu       sync.Mutex
	path     string
	problems map[string]string // check -> why it isn't working
	looking  map[string]bool   // MACs being identified now
	reported map[string]time.Time

	Started, Checkup time.Time
	Router           string // address and MAC
	LastQuery        int64  // newest Pi-hole query already looked at, -2 before the first look
	Devices          map[string]*device
}

func loadState(path string) (*state, error) {
	s := &state{path: path, problems: map[string]string{}, looking: map[string]bool{}, reported: map[string]time.Time{}, Started: time.Now(), LastQuery: -2, Devices: map[string]*device{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil || s.Devices == nil { // damaged: the traps matter more than the list
		log.Printf("%s is damaged, kept as %s.bad, starting again: %v", path, path, err)
		os.Rename(path, path+".bad")
		return loadState(path)
	}
	return s, nil
}

// save must be called with s.mu held. The rename means a power cut can't leave half a file.
func (s *state) save() {
	b, err := json.Marshal(s)
	if err == nil {
		err = os.WriteFile(s.path+".new", b, 0o600)
	}
	if err == nil {
		err = os.Rename(s.path+".new", s.path)
	}
	if err != nil {
		log.Printf("saving %s: %v", s.path, err)
	}
}

func (s *state) router() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Router
}

func (s *state) problem(check string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.problems, check)
	} else if s.problems[check] != err.Error() {
		s.problems[check] = err.Error()
		log.Printf("%s: %v", check, err)
	}
}

func (s *state) serveNetwork(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"devices": s.Devices, "problems": s.problems, "router": s.Router})
}

func (s *state) nameDevice(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	ok := false
	if r.FormValue("do") == "look" {
		ok = s.identify(r.FormValue("mac")) == nil
	} else {
		ok = s.name(r.FormValue("mac"), r.FormValue("name"), r.FormValue("known") == "true")
	}
	if !ok {
		http.Error(w, "no such device", http.StatusNotFound)
	}
}

func (s *state) name(mac, name string, known bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.Devices[mac]
	if d != nil {
		d.Name, d.Known = clean(name), known
		if known {
			d.forgetSites()
		}
		s.save()
	}
	return d != nil
}

// clean makes a name from the network safe to put in an alert.
func clean(s string) string { return printable(s, 60) }

func printable(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	return strings.ToValidUTF8(s[:min(len(s), n)], "")
}

// watch runs every check that isn't named in off.
func (s *state) watch(al *alerter, logPath string, off []string, heartbeat string) {
	on := func(name string) bool { return !slices.Contains(off, name) }
	if on("logins") {
		go func() {
			for {
				s.problem("Login alerts", followLogins(al))
				time.Sleep(time.Minute)
			}
		}()
	}
	for n := 0; ; n++ {
		if on("devices") || on("router") || on("checkup") {
			s.problem("Device list", s.scan(al, on("devices"), on("router"), on("identify")))
		}
		if on("threats") {
			s.problem("Infected device check", s.threats(al))
		}
		s.mu.Lock()
		due := time.Since(s.Started) > learning && time.Since(s.Checkup) > week
		s.save()
		s.mu.Unlock()
		if on("checkup") && due {
			s.checkup(al, logPath)
		}
		if heartbeat != "" && n%5 == 0 {
			resp, err := client.Get(heartbeat)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode >= 300 {
					err = errors.New(resp.Status)
				}
			} else {
				err = errors.New("cannot reach the check-in address") // the real error contains the secret URL
			}
			s.problem("Offline alert", err)
		}
		time.Sleep(time.Minute)
	}
}

// defaultRoute finds the network card and router in the format of /proc/net/route.
func defaultRoute(table string) (iface string, router netip.Addr, err error) {
	best := -1
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		metric, err := strconv.Atoi(f[6])
		gw, err2 := hex.DecodeString(f[2])
		if err != nil || err2 != nil || len(gw) != 4 || best >= 0 && metric >= best {
			continue
		}
		slices.Reverse(gw) // the kernel prints it in machine order, little-endian on every Pi
		best, iface, router = metric, f[0], netip.AddrFrom4([4]byte(gw))
	}
	if best < 0 {
		return "", router, errors.New("no network connection")
	}
	return iface, router, nil
}

// neighbours reads MAC -> IP for one network card in the format of /proc/net/arp.
func neighbours(table, iface string) map[string]string {
	found := map[string]string{}
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) == 6 && f[5] == iface && f[2] == "0x2" && f[3] != "00:00:00:00:00:00" {
			found[f[3]] = f[0]
		}
	}
	return found
}

// sweep sends one tiny packet to every address nearby, so the kernel has to ask who is there.
func sweep(iface string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() {
			continue
		}
		// ponytail: on networks bigger than a /24, only the Pi's own /24 is swept
		p = netip.PrefixFrom(p.Addr(), max(p.Bits(), 24)).Masked()
		for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
			if c, err := net.Dial("udp", netip.AddrPortFrom(ip, 9).String()); err == nil {
				c.Write([]byte{0})
				c.Close()
			}
		}
	}
	time.Sleep(3 * time.Second)
	return nil
}

func (s *state) scan(al *alerter, devices, router, identify bool) error {
	routes, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return err
	}
	iface, gw, err := defaultRoute(string(routes))
	if err != nil {
		return err
	}
	if err := sweep(iface); err != nil {
		return err
	}
	arp, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return err
	}
	found := neighbours(string(arp), iface)
	profiles := map[string]profile{}
	if identify {
		var mu sync.Mutex
		var wg sync.WaitGroup
		n := 0
		for mac, ip := range found {
			s.mu.Lock()
			d := s.Devices[mac]
			fresh := d != nil && !d.Looked.IsZero()
			known := d != nil && d.Known
			s.mu.Unlock()
			if fresh || n >= 8 && d != nil || n >= 32 { // 8 a minute, but new ones at once so that the alert can say what they are
				continue
			}
			n++
			wg.Go(func() {
				p := look(mac, ip, gw.String(), piholeDB, !known)
				mu.Lock()
				profiles[mac] = p
				mu.Unlock()
			})
		}
		wg.Wait()
	}
	s.update(al, found, profiles, gw.String(), devices, router, time.Now())
	return nil
}

// update compares what is on the network now with what was there before.
func (s *state) update(al *alerter, found map[string]string, profiles map[string]profile, gw string, devices, router bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for mac, ip := range found {
		if ip == gw {
			if r := gw + " " + mac; r != s.Router {
				if s.Router != "" && router {
					al.add("router", "your router changed from "+s.Router+" to "+r+". If you didn't replace it, something may be impersonating it", time.Hour)
				}
				s.Router = r
			}
		}
		d := s.Devices[mac]
		if d == nil {
			if len(s.Devices) >= maxDevices {
				continue
			}
			d = &device{First: now, IP: ip, profile: profiles[mac]}
			s.Devices[mac] = d
			if devices && now.Sub(s.Started) > learning {
				msg := "new device on your network: " + d.label() + ", " + mac
				if d.Vendor != "" {
					msg += ", made by " + d.Vendor
				}
				if private(mac) {
					msg += ". It hides its real address, as phones do, so it may be one you know"
				}
				al.add("device", msg, time.Hour)
			}
		}
		if p, ok := profiles[mac]; ok {
			d.learn(p)
		}
		d.IP = ip
		d.Last = now
	}
	maps.DeleteFunc(s.Devices, func(_ string, d *device) bool { return now.Sub(d.Last) > forget })
}

// query runs SQL on one of Pi-hole's databases, which it can only read.
func query(db, sql string, rows any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var stderr strings.Builder
	cmd := exec.CommandContext(ctx, "sqlite3", "-readonly", "-json", "-cmd", ".timeout 10000", db, sql)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("reading %s: %w %s", db, err, strings.TrimSpace(stderr.String()))
	}
	if len(out) == 0 { // no rows
		return nil
	}
	return json.Unmarshal(out, rows)
}

var dnsName = regexp.MustCompile(`^[a-z0-9._-]{1,253}$`)

// listed gives every way a Pi-hole list can contain domain: itself, or it or a parent as ||name^.
func listed(domain string) []string {
	forms := []string{domain}
	for d, ok := domain, true; ok; _, d, ok = strings.Cut(d, ".") {
		forms = append(forms, "||"+d+"^")
	}
	return forms
}

// threats looks for devices whose blocked lookups are on a malware list. Pi-hole only
// records one list per lookup, often an ad list, so this checks the malware lists itself.
func (s *state) threats(al *alerter) error {
	return s.threatsIn(al, piholeDB, gravityDB)
}

func (s *state) threatsIn(al *alerter, piholeDB, gravityDB string) error {
	var lists []struct{ ID int }
	if err := query(gravityDB, `SELECT id FROM adlist WHERE enabled AND (address LIKE '%/tif%'
		OR address||ifnull(comment,'') LIKE '%malware%' OR address||ifnull(comment,'') LIKE '%phishing%'
		OR address||ifnull(comment,'') LIKE '%threat%')`, &lists); err != nil {
		return err
	}
	if len(lists) == 0 {
		return errors.New("Pi-hole has no malware list yet, see the Pi-hole section of the guide")
	}
	var newest []struct{ ID int64 }
	if err := query(piholeDB, `SELECT ifnull(max(id),-1) AS id FROM queries`, &newest); err != nil || len(newest) == 0 {
		return err
	}
	last := s.LastQuery // only this goroutine uses it, except for saving
	setLast := func() { s.mu.Lock(); s.LastQuery = newest[0].ID; s.mu.Unlock() }
	if last == -2 { // history is not news
		setLast()
		return nil
	}
	if newest[0].ID < last { // Pi-hole started a new database
		last = -1
	}
	var blocked []struct{ Client, Domain string }
	if err := query(piholeDB, fmt.Sprintf(`SELECT DISTINCT client, CASE status WHEN 9 THEN additional_info ELSE domain END AS domain
		FROM queries WHERE id > %d AND id <= %d AND status IN (1,9) LIMIT 5000`, last, newest[0].ID), &blocked); err != nil {
		return err
	}
	forms := map[string]bool{}
	for _, b := range blocked {
		if dnsName.MatchString(b.Domain) { // devices choose these names: nothing else may reach the SQL
			for _, f := range listed(b.Domain) {
				forms["'"+f+"'"] = true
			}
		}
	}
	bad := map[string]bool{}
	ids := make([]string, len(lists))
	for i, l := range lists {
		ids[i] = strconv.Itoa(l.ID)
	}
	for chunk := range slices.Chunk(slices.Collect(maps.Keys(forms)), 300) {
		var hits []struct{ Domain string }
		if err := query(gravityDB, fmt.Sprintf(`SELECT DISTINCT domain FROM gravity WHERE domain IN (%s) AND adlist_id IN (%s)`,
			strings.Join(chunk, ","), strings.Join(ids, ",")), &hits); err != nil {
			return err
		}
		for _, h := range hits {
			bad[h.Domain] = true
		}
	}
	for _, b := range blocked {
		if dnsName.MatchString(b.Domain) && slices.ContainsFunc(listed(b.Domain), func(f string) bool { return bad[f] }) {
			al.add("threat", s.who(b.Client)+" tried to reach "+b.Domain+", a known malware or scam site. Pi-hole blocked it", 24*time.Hour)
		}
	}
	setLast()
	return nil
}

// who names the device at an address, or returns the address.
func (s *state) who(ip string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *device
	for _, d := range s.Devices {
		if d.IP == ip && (best == nil || d.Last.After(best.Last)) {
			best = d
		}
	}
	if best == nil {
		return ip
	}
	return best.label()
}

var accepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port `)

// followLogins reports successful logins to the real SSH as the system journal records them.
func followLogins(al *alerter) error {
	cmd := exec.Command("journalctl", "-q", "-f", "-n", "0", "-o", "cat", "-t", "sshd", "-t", "sshd-session")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	for sc := bufio.NewScanner(out); sc.Scan(); {
		if m := accepted.FindStringSubmatch(sc.Text()); m != nil {
			al.add("login", fmt.Sprintf("%s logged in to this Pi from %s with a %s at %s", m[2], m[3],
				strings.Replace(m[1], "publickey", "key", 1), time.Now().Format("15:04:05")), time.Hour)
		}
	}
	cmd.Process.Kill()
	return fmt.Errorf("the system journal stopped: %v %s", cmd.Wait(), strings.TrimSpace(stderr.String()))
}

var risky = map[uint16]string{
	21: "FTP file transfer", 23: "Telnet login", 445: "Windows file sharing", 1883: "smart home messages (MQTT)",
	2323: "Telnet login", 3389: "Windows remote desktop", 5555: "Android debugging", 5900: "VNC screen sharing", 7547: "remote router management",
}

func openPorts(ip string, ports map[uint16]string) []string {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var open []string
	for port, name := range ports {
		wg.Go(func() {
			c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(int(port))), 2*time.Second)
			if err == nil {
				c.Close()
				mu.Lock()
				open = append(open, fmt.Sprintf("%s, port %d", name, port))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	slices.Sort(open)
	return open
}

// checkup looks for risky services on every device seen in the last day, then sums up the week.
func (s *state) checkup(al *alerter, logPath string) {
	now := time.Now()
	s.mu.Lock()
	recent := map[string]string{}
	for mac, d := range s.Devices {
		if now.Sub(d.Last) < 24*time.Hour {
			recent[mac] = d.IP
		}
	}
	s.mu.Unlock()
	var doors []string
	for mac, ip := range recent {
		open := openPorts(ip, risky)
		s.mu.Lock()
		if d := s.Devices[mac]; d != nil {
			d.Open = open
			for _, o := range open {
				doors = append(doors, "- "+d.label()+": "+o)
			}
		}
		s.mu.Unlock()
	}
	slices.Sort(doors)
	n := countLog(now.Add(-week), logPath+".1", logPath)

	s.mu.Lock()
	unknown := 0
	for _, d := range s.Devices {
		if !d.Known {
			unknown++
		}
	}
	text := fmt.Sprintf("weekly check-up\n%d devices seen today, %d in the list not confirmed as yours\n%d trap alerts, %d malware alerts, %d logins to this Pi",
		len(recent), unknown, n["trap"], n["threat"], n["login"])
	if len(doors) > 0 {
		text += "\nServices worth turning off if you don't use them:\n" + strings.Join(doors[:min(len(doors), 10)], "\n")
	}
	for check := range s.problems {
		text += "\nNOT WORKING: " + check + ". See the dashboard"
	}
	s.Checkup = now
	s.save()
	s.mu.Unlock()
	al.add("checkup", text, time.Hour)
}

// countLog counts alerts of each kind since a time.
func countLog(since time.Time, paths ...string) map[string]int {
	n := map[string]int{}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		for sc := bufio.NewScanner(f); sc.Scan(); {
			var e struct {
				Time      time.Time
				Msg, Kind string
			}
			if json.Unmarshal(sc.Bytes(), &e) == nil && e.Msg == "alert" && e.Time.After(since) {
				n[e.Kind]++
			}
		}
		f.Close()
	}
	return n
}
