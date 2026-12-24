package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Everything a device says about itself is a claim: it can lie, so nothing here is proof.

const maxFacts = 40

type fact struct{ K, V string }

// profile is what could be found out about a device without logging in to it.
type profile struct {
	Host, Vendor string
	Kind         string // a best guess, like "a printer"
	Info         []fact
	Looked       time.Time
}

// services are tried when looking closer at a device. The risky ones are listed in watch.go.
var services = map[uint16]string{
	21: "file transfer (FTP)", 22: "remote login (SSH)", 23: "remote login (Telnet)", 53: "DNS server", 80: "web page",
	135: "Windows", 139: "Windows file sharing", 443: "web page", 445: "file sharing (SMB)", 515: "printing", 548: "Apple file sharing",
	554: "camera video (RTSP)", 631: "printing", 1400: "Sonos speaker", 1883: "smart home messages (MQTT)", 2323: "remote login (Telnet)",
	3000: "LG TV or web app", 3389: "Windows remote desktop", 5000: "web page or AirPlay", 5001: "web page", 5555: "Android debugging",
	5900: "screen sharing (VNC)", 6466: "Android TV remote", 6668: "Tuya smart device", 7000: "AirPlay", 7547: "remote router management",
	8001: "Samsung TV", 8008: "Chromecast", 8009: "Chromecast", 8060: "Roku", 8080: "web page", 8123: "Home Assistant",
	8443: "web page", 9100: "printing", 32400: "Plex", 49152: "UPnP", 62078: "iPhone or iPad sync",
}

// kinds are guesses in order: the first whose clue appears in what was found wins.
var kinds = []struct {
	kind string
	clue *regexp.Regexp
}{
	{"a printer", regexp.MustCompile(`_ipps?\.|_printer\.|_pdl-datastream|\bport (9100|515|631)\b|printer|laserjet|officejet`)},
	{"a security camera", regexp.MustCompile(`\bport 554\b|\bip ?camera|onvif|hikvision|dahua|reolink|\bwyze\b|\barlo\b`)},
	{"a games console", regexp.MustCompile(`nintendo|playstation|\bxbox|sony interactive`)},
	{"a speaker", regexp.MustCompile(`_sonos|\bsonos\b|\bport 1400\b|homepod|audioaccessory|google home|nest (mini|audio|hub)|\becho (dot|show)|\bbose\b`)},
	{"a TV or streaming box", regexp.MustCompile(`_androidtvremote|_googlecast|appletv|apple tv|\broku\b|bravia|webos|mediarenderer|\bport (8001|8009|8060|6466)\b|chromecast|fire ?tv|smart ?tv`)},
	{"network storage", regexp.MustCompile(`synology|qnap|diskstation|truenas|western digital`)},
	{"an iPhone or iPad", regexp.MustCompile(`\bport 62078\b|\biphone|\bipad`)},
	{"a Mac", regexp.MustCompile(`macbook|\bimac|mac ?mini|macmini|macpro|\bmac\d+,\d`)},
	{"an Android phone or tablet", regexp.MustCompile(`\bandroid|galaxy|\bpixel\b|oneplus`)},
	{"a Raspberry Pi", regexp.MustCompile(`raspberry ?pi`)},
	{"a smart home device", regexp.MustCompile(`_hap\.|_matter|\btuya|\bport 6668\b|espressif|shelly|tasmota|philips (hue|lighting)|signify|\blifx\b|sonoff|nest labs|\bring\b`)},
	{"a Windows computer", regexp.MustCompile(`\bport (135|139|3389)\b|\bwindows\b|desktop-[a-z0-9]{7}\b`)},
	{"network equipment", regexp.MustCompile(`internetgatewaydevice|\brouter\b|access point|ubiquiti|mikrotik|netgear|tp-link|\beero\b`)},
	{"an Apple device", regexp.MustCompile(`\bapple\b|_airplay|_companion-link`)},
	{"a computer or server running Linux", regexp.MustCompile(`openssh|_workstation|_ssh\.|debian|ubuntu`)},
}

func guess(p profile, mac string, router bool) string {
	if router {
		return "your router"
	}
	text := strings.ToLower(p.Host + "\n" + p.Vendor + "\n")
	for _, f := range p.Info {
		if f.K != "Sites" { // what it visits says little about what it is
			text += strings.ToLower(f.V) + "\n"
		}
	}
	for _, k := range kinds {
		if k.clue.MatchString(text) {
			return k.kind
		}
	}
	if private(mac) {
		return "a phone, tablet or laptop"
	}
	return ""
}

// private reports whether a device made up its hardware address, as phones do.
func private(mac string) bool {
	b, err := strconv.ParseUint(mac[:min(2, len(mac))], 16, 8)
	return err == nil && b&2 != 0
}

var looks = make(chan struct{}, 8) // each needs about a megabyte

// look finds out what it can about one device at home, in about 10 seconds. It only asks
// questions that any device on the network could: it never tries a password.
func look(mac, ip, router, pihole string, sites bool) profile {
	looks <- struct{}{}
	defer func() { <-looks }()
	var p profile
	var ping, ports, mdns, upnp, netbios, records []fact
	var dns string
	var wg sync.WaitGroup
	wg.Go(func() { ping = pingFacts(ip) })
	wg.Go(func() { ports = portFacts(ip) })
	wg.Go(func() { mdns = mdnsFacts(ip) })
	wg.Go(func() { upnp = upnpFacts(ip) })
	wg.Go(func() { netbios = netbiosFacts(ip) })
	wg.Go(func() { dns = reverse(ip, router) })
	wg.Go(func() { p.Vendor, records = piholeFacts(pihole, mac, ip, sites) })
	wg.Wait()
	if dns != "" {
		p.Info = append(p.Info, fact{"Name on the router", dns})
	}
	seen := map[fact]bool{}
	for _, f := range slices.Concat(mdns, upnp, netbios, records, ping, ports) {
		f.V = short(f.V, 160)
		if f.V != "" && !seen[f] && len(p.Info) < maxFacts {
			seen[f] = true
			p.Info = append(p.Info, f)
		}
	}
	for _, k := range []string{"Calls itself", "Name on the router", "Computer name", "Network name", "Model"} {
		if i := slices.IndexFunc(p.Info, func(f fact) bool { return f.K == k }); i >= 0 && p.Host == "" {
			p.Host = clean(p.Info[i].V)
		}
	}
	p.Vendor = clean(p.Vendor)
	p.Kind = guess(p, mac, ip == router)
	p.Looked = time.Now()
	return p
}

// reverse asks the router, which hands out the addresses and so usually knows the names, then the Pi's own DNS.
func reverse(ip, router string) string {
	viaRouter := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(router, "53"))
	}}
	for _, r := range []*net.Resolver{viaRouter, net.DefaultResolver} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		names, err := r.LookupAddr(ctx, ip)
		cancel()
		if err == nil && len(names) > 0 {
			return strings.TrimSuffix(names[0], ".")
		}
	}
	return ""
}

// piholeFacts reads what Pi-hole has recorded: the maker and, for a device that isn't
// confirmed yet, the sites it looks up most, which often give away what it is.
func piholeFacts(db, mac, ip string, sites bool) (vendor string, facts []fact) {
	if _, err := net.ParseMAC(mac); err != nil {
		return "", nil
	}
	if _, err := netip.ParseAddr(ip); err != nil { // both go into the SQL below
		return "", nil
	}
	var rows []struct{ Vendor, Name string }
	query(db, fmt.Sprintf(`SELECT ifnull(macVendor,'') AS vendor, ifnull((SELECT name FROM network_addresses WHERE network_id = network.id
		AND name <> '' ORDER BY lastSeen DESC LIMIT 1),'') AS name FROM network WHERE hwaddr = '%s' COLLATE NOCASE`, mac), &rows)
	if len(rows) > 0 {
		vendor = rows[0].Vendor
		if rows[0].Name != "" {
			facts = append(facts, fact{"Name in Pi-hole", rows[0].Name})
		}
	}
	if sites {
		var top []struct{ Domain string }
		query(db, fmt.Sprintf(`SELECT domain FROM queries WHERE client = '%s' AND timestamp > %d GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 8`,
			ip, time.Now().Unix()-24*3600), &top)
		var names []string
		for _, t := range top {
			names = append(names, t.Domain)
		}
		if len(names) > 0 {
			facts = append(facts, fact{"Sites", strings.Join(names, ", ")})
		}
	}
	return vendor, facts
}

func pingFacts(ip string) []fact {
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return nil // not allowed here: saying "no answer" would be wrong
	}
	defer c.Close()
	c.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true)
	best, ttl, answers := time.Duration(0), 0, 0
	buf := make([]byte, 1500)
	for i := range 3 {
		msg, _ := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{Seq: i, Data: []byte("home security")}}).Marshal(nil)
		start := time.Now()
		if _, err := c.WriteTo(msg, &net.UDPAddr{IP: net.ParseIP(ip)}); err != nil {
			continue
		}
		c.SetReadDeadline(start.Add(time.Second))
		n, cm, from, err := c.IPv4PacketConn().ReadFrom(buf)
		if err != nil {
			continue
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if a, ok := from.(*net.UDPAddr); err != nil || m.Type != ipv4.ICMPTypeEchoReply || !ok || a.IP.String() != ip {
			continue
		}
		answers++
		if d := time.Since(start); best == 0 || d < best {
			best = d
		}
		if cm != nil {
			ttl = cm.TTL
		}
	}
	if answers == 0 {
		return []fact{{"Ping", "no answer. Phones often ignore it while asleep"}}
	}
	facts := []fact{{"Ping", fmt.Sprintf("%d of 3 answered, fastest in %.1f ms", answers, float64(best.Microseconds())/1000)}}
	switch { // every system starts from its own number
	case ttl > 64 && ttl <= 128:
		facts = append(facts, fact{"System", "probably Windows"})
	case ttl > 0 && ttl <= 64:
		facts = append(facts, fact{"System", "probably Linux, Android or Apple"})
	}
	return facts
}

// portFacts lists the services that answer, and what they say when greeted.
func portFacts(ip string) []fact {
	var mu sync.Mutex
	var wg sync.WaitGroup
	found := map[uint16][]fact{}
	for port, name := range services {
		wg.Go(func() {
			addr := net.JoinHostPort(ip, strconv.Itoa(int(port)))
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			facts := []fact{{"Open", fmt.Sprintf("%s, port %d", name, port)}}
			switch port {
			case 21, 22, 23, 2323:
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				b := make([]byte, 200)
				n, _ := c.Read(b)
				if s := short(string(b[:n]), 120); len(s) > 2 {
					facts = append(facts, fact{"Greeting", s})
				}
			case 80, 1400, 3000, 5000, 8001, 8008, 8060, 8080, 8123, 32400, 49152:
				facts = append(facts, webFacts("http://"+addr+"/", ip)...)
			case 443, 5001, 8443:
				facts = append(facts, webFacts("https://"+addr+"/", ip)...)
			}
			mu.Lock()
			found[port] = facts
			mu.Unlock()
		})
	}
	wg.Wait()
	var all []fact
	for _, port := range slices.Sorted(maps.Keys(found)) {
		all = append(all, found[port]...)
	}
	return all
}

var errElsewhere = errors.New("the device pointed somewhere else")

// fetch reads a page from the device itself. It never follows it to another address.
func fetch(u, ip string) (*http.Response, []byte, error) {
	if p, err := url.Parse(u); err != nil || p.Hostname() != ip || p.Scheme != "http" && p.Scheme != "https" {
		return nil, nil, errElsewhere
	}
	c := http.Client{
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, // no proxy
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // home devices sign their own; only the names in it are read
	}
	resp, err := c.Get(u)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp, b, nil
}

var (
	title = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	realm = regexp.MustCompile(`(?i)realm="([^"]+)"`)
)

func webFacts(u, ip string) (facts []fact) {
	resp, body, err := fetch(u, ip)
	if err != nil {
		return nil
	}
	if m := title.FindSubmatch(body); m != nil {
		facts = append(facts, fact{"Web page", html.UnescapeString(string(m[1]))})
	}
	if m := realm.FindStringSubmatch(resp.Header.Get("WWW-Authenticate")); m != nil {
		facts = append(facts, fact{"Login page", m[1]})
	}
	facts = append(facts, fact{"Web server", resp.Header.Get("Server")})
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		s := resp.TLS.PeerCertificates[0].Subject
		facts = append(facts, fact{"Certificate", strings.Join(append(s.Organization, s.CommonName), " ")})
	}
	return facts
}

// upnpFacts asks for the description that TVs, routers and speakers publish about themselves.
func upnpFacts(ip string) (facts []fact) {
	reply := ask(ip, 1900, []byte("M-SEARCH * HTTP/1.1\r\nHOST: "+ip+":1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"), 1)
	if len(reply) == 0 {
		return nil
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(reply[0])), nil)
	if err != nil {
		return nil
	}
	resp.Body.Close()
	facts = append(facts, fact{"UPnP", resp.Header.Get("Server")})
	_, body, err := fetch(resp.Header.Get("Location"), ip)
	if err != nil {
		return facts
	}
	var d struct {
		Device struct {
			Type   string `xml:"deviceType"`
			Name   string `xml:"friendlyName"`
			Maker  string `xml:"manufacturer"`
			Model  string `xml:"modelName"`
			Number string `xml:"modelNumber"`
			About  string `xml:"modelDescription"`
		} `xml:"device"`
	}
	if xml.Unmarshal(body, &d) != nil {
		return facts
	}
	v := d.Device
	return append([]fact{{"Calls itself", v.Name}, {"Maker", v.Maker}, {"Model", strings.TrimSpace(v.Model + " " + v.Number)}, {"About", v.About}, {"Type", v.Type}}, facts...)
}

// ask sends one packet and collects up to max replies from that device.
func ask(ip string, port int, packet []byte, max int) (replies [][]byte) {
	c, err := net.Dial("udp", net.JoinHostPort(ip, strconv.Itoa(port))) // connected, so only its replies arrive
	if err != nil {
		return nil
	}
	defer c.Close()
	for range 2 { // once more if the first was lost
		c.Write(packet)
		c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		for len(replies) < max {
			b := make([]byte, 9000)
			n, err := c.Read(b)
			if err != nil {
				break
			}
			replies = append(replies, b[:n])
		}
		if len(replies) > 0 {
			break
		}
	}
	return replies
}

// netbiosFacts asks a Windows computer for its name and workgroup.
func netbiosFacts(ip string) []fact {
	q := append([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32}, "CK"+strings.Repeat("A", 30)...)
	r := ask(ip, 137, append(q, 0, 0, 33, 0, 1), 1)
	if len(r) == 0 {
		return nil
	}
	return netbiosNames(r[0])
}

func netbiosNames(b []byte) (facts []fact) {
	const head = 57 // up to the list: 12 header, 34 name, 10 record, 1 count
	if len(b) < head {
		return nil
	}
	for i := range int(b[head-1]) {
		at := head + i*18
		if at+18 > len(b) {
			break
		}
		name, group := strings.TrimSpace(string(b[at:at+15])), b[at+16]&0x80 != 0
		if b[at+15] == 0 && group {
			facts = append(facts, fact{"Workgroup", name})
		} else if b[at+15] == 0 {
			facts = append(facts, fact{"Computer name", name})
		}
	}
	return facts
}

// asked are the announcements worth asking for by name, as many devices don't list them.
var asked = []string{"_services._dns-sd._udp", "_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_ipp._tcp", "_printer._tcp", "_hap._tcp",
	"_companion-link._tcp", "_androidtvremote2._tcp", "_spotify-connect._tcp", "_smb._tcp", "_ssh._tcp", "_http._tcp", "_sonos._tcp", "_workstation._tcp"}

// mdnsFacts asks a device what it announces on the network (Bonjour).
func mdnsFacts(ip string) []fact {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return nil
	}
	b := addr.As4()
	names := []string{fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])}
	for _, s := range asked {
		names = append(names, s+".local.")
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var records []dnsmessage.Resource
	send := func(name string, t dnsmessage.Type) {
		n, err := dnsmessage.NewName(name)
		if err != nil {
			return
		}
		q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: n, Type: t, Class: dnsmessage.ClassINET}}}
		packet, err := q.Pack()
		if err != nil {
			return
		}
		wg.Go(func() {
			for _, r := range ask(ip, 5353, packet, 1) {
				var m dnsmessage.Message
				if m.Unpack(r) == nil {
					mu.Lock()
					records = append(append(records, m.Answers...), m.Additionals...)
					mu.Unlock()
				}
			}
		})
	}
	for _, n := range names {
		send(n, dnsmessage.TypePTR)
	}
	wg.Wait()
	// Then ask about the things it named: more services, and the details of each.
	more := map[string]dnsmessage.Type{}
	for _, r := range records {
		if p, ok := r.Body.(*dnsmessage.PTRResource); ok && len(more) < 30 {
			target := p.PTR.String()
			switch {
			case strings.HasPrefix(target, "_") && !slices.Contains(names, target):
				more[target] = dnsmessage.TypePTR
			case strings.Contains(target, "._"):
				more[target] = dnsmessage.TypeTXT
				host, _, _ := strings.Cut(target, "._")
				more[host+"._device-info._tcp.local."] = dnsmessage.TypeTXT
			}
		}
	}
	for n, t := range more {
		send(n, t)
	}
	wg.Wait()
	return announced(records)
}

// txtKeys are the details devices attach to announcements that help to recognise them.
var txtKeys = map[string]string{"fn": "Calls itself", "md": "Model", "model": "Model", "am": "Model", "ty": "Model", "product": "Model",
	"manufacturer": "Maker", "usb_mfg": "Maker", "usb_mdl": "Model", "note": "Location", "osxvers": "macOS version", "adminurl": "Settings page"}

func announced(records []dnsmessage.Resource) (facts []fact) {
	var types []string
	for _, r := range records {
		switch b := r.Body.(type) {
		case *dnsmessage.PTRResource:
			owner, target := r.Header.Name.String(), b.PTR.String()
			if strings.HasSuffix(owner, ".arpa.") {
				facts = append(facts, fact{"Network name", strings.TrimSuffix(target, ".")})
				continue
			}
			kind := target
			if name, rest, ok := strings.Cut(target, "._"); ok && !strings.HasPrefix(target, "_") {
				kind = "_" + rest
				// Some put an ID before the name, as in A1B2C3@Kitchen.
				if _, after, ok := strings.Cut(name, "@"); ok {
					name = after
				}
				if !strings.HasPrefix(rest, "googlecast") && !strings.HasPrefix(rest, "spotify") { // those are IDs
					facts = append(facts, fact{"Announced name", unescape(name)})
				}
			}
			if kind = strings.TrimSuffix(kind, ".local."); strings.HasPrefix(kind, "_") && !slices.Contains(types, kind) {
				types = append(types, kind)
			}
		case *dnsmessage.TXTResource:
			for _, s := range b.TXT {
				k, v, _ := strings.Cut(s, "=")
				if label := txtKeys[strings.ToLower(k)]; label != "" && v != "" {
					facts = append(facts, fact{label, v})
				}
			}
		}
	}
	if len(types) > 0 {
		slices.Sort(types)
		facts = append(facts, fact{"Announces", strings.Join(types, ", ")})
	}
	slices.SortStableFunc(facts, func(a, b fact) int { return cmp.Compare(rank(a), rank(b)) })
	return facts
}

func rank(f fact) int {
	return slices.Index([]string{"Calls itself", "Announced name", "Network name", "Maker", "Model"}, f.K) & 0xff // the rest last
}

func unescape(s string) string { return strings.ReplaceAll(s, `\`, "") }

// short makes one printable line of at most n bytes.
func short(s string, n int) string {
	return printable(strings.Join(strings.Fields(s), " "), n)
}

// identify looks at a device and remembers what it finds.
func (s *state) identify(mac string) error {
	s.mu.Lock()
	d := s.Devices[mac]
	if d == nil {
		s.mu.Unlock()
		return errors.New("no such device")
	}
	if s.looking[mac] || time.Since(d.Looked) < 20*time.Second {
		s.mu.Unlock()
		return nil // the same request again
	}
	s.looking[mac] = true
	ip, known := d.IP, d.Known
	router, _, _ := strings.Cut(s.Router, " ")
	s.mu.Unlock()

	p := look(mac, ip, router, piholeDB, !known)

	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.looking, mac)
	if d = s.Devices[mac]; d != nil {
		d.learn(p)
		s.save()
	}
	return nil
}

func (d *device) learn(p profile) {
	p.Host, p.Vendor, p.Kind = cmp.Or(p.Host, d.Host), cmp.Or(p.Vendor, d.Vendor), cmp.Or(p.Kind, d.Kind)
	d.profile = p
	if d.Known {
		d.forgetSites()
	}
}

// forgetSites: which sites a device visits only matters until you know whose it is.
func (d *device) forgetSites() {
	d.Info = slices.DeleteFunc(slices.Clone(d.Info), func(f fact) bool { return f.K == "Sites" })
}

// culprit looks into a device at home that touched a trap, and reports what it is.
func (s *state) culprit(al *alerter, ip string) {
	s.mu.Lock()
	mac := ""
	for m, d := range s.Devices {
		if d.IP == ip && (mac == "" || d.Last.After(s.Devices[mac].Last)) {
			mac = m
		}
	}
	skip := mac == "" || time.Since(s.reported[mac]) < 10*time.Minute
	if !skip {
		s.reported[mac] = time.Now()
	}
	s.mu.Unlock()
	if skip {
		return
	}
	if err := s.identify(mac); err != nil {
		log.Printf("looking at %s: %v", ip, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.Devices[mac]; d != nil {
		al.l.Info("device", "ip", ip, "mac", mac, "name", d.Name, "profile", d.profile) // as it was then, for evidence
		al.add("clues", "what touched your trap: "+d.describe(mac), 10*time.Minute)
	}
}

// describe sums a device up in a few lines.
func (d *device) describe(mac string) string {
	text := d.label() + "\nHardware address: " + mac
	if d.Vendor != "" {
		text += ", made by " + d.Vendor
	}
	for _, f := range d.Info[:min(len(d.Info), 8)] {
		text += "\n" + f.K + ": " + f.V
	}
	return text
}
