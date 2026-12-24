package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const statHours = 7 * 24 // hourly numbers cover a week, ending with the current hour

type count struct {
	Name string `json:"name"`
	N    int    `json:"n"`
	Of   int    `json:"of,omitempty"`
}

func top(counts map[string]int, n int) []count {
	list := []count{}
	for name, c := range counts {
		list = append(list, count{Name: name, N: c})
	}
	slices.SortFunc(list, func(a, b count) int { return cmp.Or(b.N-a.N, strings.Compare(a.Name, b.Name)) })
	return list[:min(len(list), n)]
}

// tail reads the end of a log. ponytail: 4 MB, about 20,000 lines; a database if you need more
func tail(path string) []byte {
	const size = 4 << 20
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > size {
		f.Seek(-size, io.SeekEnd)
	}
	b, _ := io.ReadAll(io.LimitReader(f, size))
	return b
}

type hit struct {
	T    int64  `json:"t"`
	IP   string `json:"ip"`
	User string `json:"user"`
	Pass string `json:"pass"`
	Trap string `json:"trap"`
}

type clueEntry struct {
	T    int64  `json:"t"`
	IP   string `json:"ip"`
	Trap string `json:"trap"`
	What string `json:"what"`
	Text string `json:"text"`
}

type alertEntry struct {
	T    int64  `json:"t"`
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// logStats sums up the traps and alerts of the past week.
func logStats(logPath string, now time.Time) (traps map[string]any, alerts []alertEntry) {
	first := now.Unix()/3600 - statHours + 1
	logins, conns := make([]int, statHours), make([]int, statHours)
	byTrap, ips, users, pws := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	recent := []hit{}
	alerts = []alertEntry{}
	clues := []clueEntry{}
	for line := range bytes.Lines(append(tail(logPath+".1"), tail(logPath)...)) {
		var e struct {
			Time                                                      time.Time
			Msg, Remote, Trap, Client, User, Pubkey, Kind, Text, What string
			Password                                                  *string
		}
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		h := e.Time.Unix()/3600 - first
		if h < 0 || h >= statHours {
			continue
		}
		ip, _, _ := net.SplitHostPort(e.Remote)
		switch e.Msg {
		case "connect":
			conns[h]++
			byTrap[cmp.Or(e.Trap, "SSH")]++
			ips[ip]++
		case "login":
			logins[h]++
			users[e.User]++
			pass := e.Pubkey
			if e.Password != nil {
				pass = *e.Password
				pws[pass]++
			} else if pass == "" {
				pass = "(not kept)" // file sharing only sends proof of a password
			}
			trap := "SSH"
			if !strings.HasPrefix(e.Client, "SSH-") {
				trap = e.Client
			}
			recent = append(recent, hit{e.Time.Unix(), ip, e.User, pass, trap})
		case "clue":
			clues = append(clues, clueEntry{e.Time.Unix(), ip, e.Trap, e.What, short(e.Text, 300)})
		case "alert":
			alerts = append(alerts, alertEntry{e.Time.Unix(), e.Kind, e.Text})
		}
	}
	slices.Reverse(recent)
	slices.Reverse(alerts)
	slices.Reverse(clues)
	return map[string]any{
		"logins": logins, "conns": conns, "byTrap": top(byTrap, 8), "ips": top(ips, 8), "sources": len(ips),
		"users": top(users, 8), "passwords": top(pws, 8), "recent": recent[:min(len(recent), 15)], "clues": clues[:min(len(clues), 40)],
	}, alerts[:min(len(alerts), 60)]
}

const blockedStatus = "(1,4,5,6,7,8,9,10,11,15,16,18)" // from Pi-hole's database documentation

// piholeStats sums up a week of lookups. It names blocked sites and busy devices, but never
// which allowed sites anyone visited.
func (s *state) piholeStats(db string, now time.Time) (map[string]any, error) {
	first := now.Unix()/3600 - statHours + 1
	var hours []struct{ H, N, B int64 }
	if err := query(db, fmt.Sprintf(`SELECT CAST(timestamp AS INTEGER)/3600 AS h, count(*) AS n, sum(status IN %s) AS b
		FROM query_storage WHERE timestamp >= %d GROUP BY 1`, blockedStatus, first*3600), &hours); err != nil {
		return nil, err
	}
	total, blocked := make([]int64, statHours), make([]int64, statHours)
	for _, h := range hours {
		if i := h.H - first; i >= 0 && i < statHours {
			total[i], blocked[i] = h.N, h.B
		}
	}
	day := now.Unix() - 24*3600
	sites, devices := []count{}, []count{}
	if err := query(db, fmt.Sprintf(`SELECT domain AS name, count(*) AS n FROM queries
		WHERE timestamp >= %d AND status IN %s GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 8`, day, blockedStatus), &sites); err != nil {
		return nil, err
	}
	if err := query(db, fmt.Sprintf(`SELECT client AS name, count(*) AS n, sum(status IN %s) AS "of" FROM queries
		WHERE timestamp >= %d GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 8`, blockedStatus, day), &devices); err != nil {
		return nil, err
	}
	for i := range sites {
		sites[i].Name = clean(sites[i].Name)
	}
	for i := range devices {
		devices[i].Name = s.who(devices[i].Name)
	}
	return map[string]any{"total": total, "blocked": blocked, "sites": sites, "devices": devices}, nil
}

// machine describes the Pi's own health. Anything it can't read is left out.
func machine() map[string]any {
	m := map[string]any{"cpus": countCPUs()}
	read := func(path string) []string {
		b, _ := os.ReadFile(path)
		return strings.Fields(string(b))
	}
	num := func(name string, f []string, i int, scale float64) {
		if i < len(f) {
			if v, err := strconv.ParseFloat(f[i], 64); err == nil {
				m[name] = v * scale
			}
		}
	}
	num("temp", read("/sys/class/thermal/thermal_zone0/temp"), 0, 0.001)
	num("uptime", read("/proc/uptime"), 0, 1)
	num("load", read("/proc/loadavg"), 0, 1)
	mem := read("/proc/meminfo")
	num("memTotal", mem, slices.Index(mem, "MemTotal:")+1, 1024)
	num("memFree", mem, slices.Index(mem, "MemAvailable:")+1, 1024)
	if out, err := exec.Command("df", "-Pk", ".").Output(); err == nil {
		if lines := strings.Split(string(out), "\n"); len(lines) > 1 {
			num("diskTotal", strings.Fields(lines[1]), 1, 1024)
			num("diskFree", strings.Fields(lines[1]), 3, 1024)
		}
	}
	return m
}

func countCPUs() int {
	b, _ := os.ReadFile("/proc/cpuinfo")
	return max(1, bytes.Count(b, []byte("processor\t:")))
}

// snapshots returns a function that gathers everything the phone app shows.
func (s *state) snapshots(logPath string, off []string) func() map[string]any {
	var mu sync.Mutex
	var pihole map[string]any
	var next time.Time
	host, _ := os.Hostname()
	host = cmp.Or(os.Getenv("HOME_NAME"), host)
	return func() map[string]any {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		if now.After(next) { // the heaviest part, so every 5 minutes at most
			next = now.Add(5 * time.Minute)
			pihole = nil
			if _, err := os.Stat(piholeDB); err == nil {
				var err error
				pihole, err = s.piholeStats(piholeDB, now)
				s.problem("Pi-hole numbers", err)
			}
		}
		traps, alerts := logStats(logPath, now)
		s.mu.Lock()
		devices := map[string]device{}
		for mac, d := range s.Devices {
			devices[mac] = *d
		}
		problems := maps.Clone(s.problems)
		router, checkup, started := s.Router, s.Checkup, s.Started
		s.mu.Unlock()
		return map[string]any{
			"v": 1, "t": now.Unix(), "host": host, "hour": now.Unix()/3600 - statHours + 1, "off": off,
			"alerts": alerts, "traps": traps, "pihole": pihole, "system": machine(), "problems": problems,
			"devices": devices, "router": router, "checkup": checkup.Unix(), "started": started.Unix(),
		}
	}
}
