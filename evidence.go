package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

const stamp = "2006-01-02 15:04:05.000 UTC"

var rdapURL = "https://rdap.org/ip/" // sends on to the registry that is responsible for the address

// arpMAC returns the hardware address using an IP address on the home network right now.
func arpMAC(ip string) string {
	b, _ := os.ReadFile("/proc/net/arp")
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) == 6 && f[0] == ip && f[3] != "00:00:00:00:00:00" {
			return f[3]
		}
	}
	return ""
}

func atHome(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// owner asks the public registry who runs the network an address belongs to.
func owner(ip netip.Addr) ([]string, error) {
	resp, err := client.Get(rdapURL + ip.String())
	if err != nil {
		return nil, errors.New("the registry could not be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("the registry said %s", resp.Status)
	}
	type entity struct {
		Roles    []string
		VCard    []json.RawMessage `json:"vcardArray"`
		Entities []json.RawMessage
	}
	var n struct {
		Handle, Name, Country, StartAddress, EndAddress string
		Entities                                        []json.RawMessage
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&n); err != nil {
		return nil, errors.New("the registry's answer could not be read")
	}
	out := []string{"Network: " + n.Name + " (" + n.Handle + ")", "Range: " + n.StartAddress + " to " + n.EndAddress}
	if n.Country != "" {
		out = append(out, "Country it is registered in: "+n.Country)
	}
	for list, i := n.Entities, 0; i < len(list) && i < 50; i++ { // contacts can be inside other contacts
		var e entity
		if json.Unmarshal(list[i], &e) != nil {
			continue
		}
		list = append(list, e.Entities...)
		var card [][]any
		if len(e.VCard) == 2 {
			json.Unmarshal(e.VCard[1], &card)
		}
		for _, f := range card {
			if len(f) < 4 {
				continue
			}
			if v, ok := f[3].(string); ok && v != "" && (f[0] == "fn" || f[0] == "email" || f[0] == "tel") {
				out = append(out, strings.Join(e.Roles, ", ")+": "+v)
			}
		}
	}
	for i := range out {
		out[i] = short(out[i], 200)
	}
	slices.Sort(out[2:])
	return slices.Compact(out), nil
}

// evidence writes a zip about one address: a report for people, the original records, and
// checksums that show later whether either was changed.
func evidence(w io.Writer, logPath string, ip netip.Addr, st *state, now time.Time) (int, error) {
	z := zip.NewWriter(w)
	var sums strings.Builder
	file := func(name string) (io.Writer, func(), error) { // done adds its checksum
		f, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now})
		h := sha256.New()
		return io.MultiWriter(f, h), func() { fmt.Fprintf(&sums, "%x  %s\n", h.Sum(nil), name) }, err
	}
	raw, done, err := file("original-records.jsonl") // straight into the zip: a log can be 40 MB
	if err != nil {
		return 0, err
	}
	const each = 1000 // events listed from the start and from the end
	var start, end, clues []string
	records, total := 0, 0
	event := func(line string) {
		if total++; len(start) < each {
			start = append(start, line)
			return
		}
		if end = append(end, line); len(end) >= 2*each {
			end = slices.Clone(end[each:])
		}
	}
	seen := map[string]bool{}
	macs := []string{}
	var first, last time.Time
	n := map[string]int{}
	for _, p := range []string{logPath + ".1", logPath} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		for sc := bufio.NewScanner(f); sc.Scan(); {
			var e struct {
				Time                                                               time.Time
				Msg, Remote, Trap, Client, User, Pubkey, What, Text, MAC, IP, Kind string
				Password                                                           *string
			}
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				continue
			}
			host, port, _ := net.SplitHostPort(e.Remote)
			if a, err := netip.ParseAddr(cmp.Or(e.IP, host)); err != nil || a.Unmap() != ip {
				continue
			}
			if _, err := raw.Write(append(sc.Bytes(), '\n')); err != nil {
				f.Close()
				return 0, err
			}
			records++
			if e.MAC != "" && !slices.Contains(macs, e.MAC) {
				macs = append(macs, e.MAC)
			}
			if first.IsZero() {
				first = e.Time
			}
			last = e.Time
			n[e.Msg]++
			at := e.Time.UTC().Format(stamp) + "  port " + port + "  "
			switch e.Msg {
			case "connect":
				event(at + "connected to the fake " + cmp.Or(e.Trap, "SSH") + " service")
			case "login":
				with := "password " + fmt.Sprintf("%q", deref(e.Password))
				if e.Pubkey != "" {
					with = "SSH key " + e.Pubkey
				} else if e.Password == nil {
					with = "a password that was not kept"
				}
				event(at + fmt.Sprintf("tried username %q with %s, using %s", e.User, with, printable(e.Client, 120)))
			case "clue":
				event(at + e.What + ": " + printable(e.Text, maxCommand))
				if c := "- " + e.What + ": " + printable(e.Text, 300); !seen[c] && len(clues) < 200 {
					seen[c] = true
					clues = append(clues, c)
				}
			case "device":
				event(e.Time.UTC().Format(stamp) + "  the Pi examined the device, see the end of original-records.jsonl")
			}
		}
		f.Close()
	}
	if records == 0 {
		return 0, nil
	}
	done()

	var r strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&r, format+"\n", a...) }
	host, _ := os.Hostname()
	p("EVIDENCE REPORT: ACCESS ATTEMPTS FROM %s\n", ip)
	p("Made on:   %s", now.UTC().Format(stamp))
	p("Recorded by: %s, a decoy (honeypot) on a private network, running Pi Security", host)
	p("           https://github.com/hughdwill-byte/Pi-Security")
	if _, err := os.Stat("/run/systemd/timesync/synchronized"); err == nil {
		p("Clock:     set from internet time servers")
	} else {
		p("Clock:     could not confirm that it was set from internet time servers. Compare it with an accurate clock")
	}
	p("\nFILL IN BEFORE SENDING\n  Your name and contact details:\n  Address where the device is installed:\n  What happened, and any loss or damage:\n  Was anyone at home given permission to test the network?")

	p("\nSUMMARY\n  First record: %s\n  Last record:  %s\n  Connections: %d. Login attempts: %d. Other records: %d.", first.UTC().Format(stamp), last.UTC().Format(stamp), n["connect"], n["login"], n["clue"])
	p("  The services were decoys with no legitimate use. No real account or file was opened through them.")

	p("\nWHERE IT CAME FROM")
	if atHome(ip) {
		p("  %s is a private address: the device was connected to this home's own network, by Wi-Fi or\n  cable, or to a private network linked to it. On Wi-Fi, that places it within range of the router\n  at the times below. The address can't be traced on the internet.", ip)
		for _, m := range macs {
			p("  Hardware (MAC) address at the time: %s", m)
			if private(m) {
				p("    It was made up by the device, as phones do, so the maker can't be looked up from it.")
			}
		}
		if st != nil {
			st.mu.Lock()
			for _, m := range macs {
				if d := st.Devices[m]; d != nil {
					p("\n  WHAT IS KNOWN ABOUT %s\n  Name given by the owner: %s\n  Confirmed as belonging to the home: %t\n  On this network from %s to %s", m, cmp.Or(d.Name, "none"), d.Known, d.First.UTC().Format(stamp), d.Last.UTC().Format(stamp))
					p("  Own name: %s\n  Maker: %s\n  Best guess: %s", cmp.Or(d.Host, "unknown"), cmp.Or(d.Vendor, "unknown"), cmp.Or(d.Kind, "unknown"))
					for _, f := range d.Info {
						p("  %s: %s", f.K, f.V)
					}
				}
			}
			st.mu.Unlock()
		}
		p("  Also save your router's own log and device list, which can show when it joined and by which Wi-Fi network.")
	} else {
		p("  %s is a public internet address. Its provider can tell the police which customer was using it,\n  and needs the exact times and port numbers below, because many customers can share one address.\n  Providers often keep these records only briefly, so report it soon.", ip)
		lines, err := owner(ip)
		if err != nil {
			p("  The owner of the network is not included: %v. Look it up at https://lookup.icann.org", err)
		}
		for _, l := range lines {
			p("  %s", l)
		}
		p("  This is where the network is registered, not where the person is. The address may belong to a\n  hacked computer, a VPN or a shared connection.")
	}

	if len(clues) > 0 {
		p("\nWHAT THE VISITOR GAVE AWAY\n%s", strings.Join(clues, "\n"))
	}
	p("\nTIMELINE, IN UTC. The port is the visitor's own.")
	if end = end[max(0, len(end)-each):]; total > len(start)+len(end) {
		p("  Only the first and last %d of %d are listed here. All are in original-records.jsonl.", each, total)
		start = append(start, "...")
	}
	p("%s", strings.Join(append(start, end...), "\n"))
	p("\nHOW TO USE THIS\n  Keep the zip file unchanged, with a copy somewhere else. SHA256SUMS.txt shows later whether a file\n  in it was altered, but not who made it. Names and software are what the device said about itself,\n  which can be false. Don't try to get into the other person's device: that can be a crime.")

	report, done, err := file("report.txt")
	if err != nil {
		return 0, err
	}
	io.WriteString(report, r.String())
	done()
	list, err := z.Create("SHA256SUMS.txt")
	if err != nil {
		return 0, err
	}
	io.WriteString(list, sums.String())
	return records, z.Close() // which also reports any failed write
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func serveEvidence(logPath string, st *state) http.HandlerFunc {
	one := make(chan struct{}, 1) // a long log takes a while
	return func(w http.ResponseWriter, r *http.Request) {
		ip, err := netip.ParseAddr(r.FormValue("ip"))
		if err != nil {
			http.Error(w, "not an address", http.StatusBadRequest)
			return
		}
		one <- struct{}{}
		defer func() { <-one }()
		var buf bytes.Buffer
		now := time.Now()
		n, err := evidence(&buf, logPath, ip.Unmap(), st, now)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if n == 0 {
			http.Error(w, "there are no records of that address", http.StatusNotFound)
			return
		}
		name := strings.NewReplacer(":", "-", "%", "-").Replace(ip.String())
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="evidence-%s-%s.zip"`, name, now.UTC().Format("20060102-150405")))
		w.Write(buf.Bytes())
	}
}
