package main

import (
	"bufio"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// The fake computer behind the SSH and Telnet traps. It only ever compares what is typed
// with a list of prepared answers: nothing is run, opened or downloaded.

const (
	letInEvery = 4 // most guesses are refused, to collect more of them
	maxInside  = 8 // visitors in the fake computer at once; the rest are refused as before
	maxCommand = 1024
	maxClues   = 50
	insideTime = 3 * time.Minute
)

// lure decides who gets in.
type lure struct {
	mu     sync.Mutex
	tries  map[string]int
	inside int
}

// tempt reports whether this guess should seem right.
func (l *lure) tempt(remote string) bool {
	ip, _, _ := net.SplitHostPort(remote)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tries == nil || len(l.tries) > 1000 {
		l.tries = map[string]int{}
	}
	l.tries[ip]++
	return l.tries[ip]%letInEvery == 0 && l.inside < maxInside
}

func (l *lure) enter() {
	l.mu.Lock()
	l.inside++
	l.mu.Unlock()
}

func (l *lure) leave() {
	l.mu.Lock()
	l.inside--
	l.mu.Unlock()
}

const prompt = "root@server:~# "

var answers = map[string]string{
	"id": "uid=0(root) gid=0(root) groups=0(root)", "whoami": "root", "pwd": "/root", "hostname": "server",
	"uname": "Linux", "uname -a": "Linux server 6.8.0-45-generic #45-Ubuntu SMP x86_64 GNU/Linux", "uname -m": "x86_64",
	"ls": "backup.tar.gz  notes.txt", "w": " 09:14:02 up 41 days,  2 users,  load average: 0.08, 0.03, 0.01",
	"nproc": "2", "ps": "    PID TTY          TIME CMD\n   1204 pts/0    00:00:00 bash\n   1311 pts/0    00:00:00 ps",
	"cat notes.txt":   "remember to move the backups off this machine",
	"cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin",
	"cat /etc/shadow": "cat: /etc/shadow: Input/output error",
}

var (
	separators = regexp.MustCompile(`&&|\|\||[;|&]`)
	silent     = regexp.MustCompile(`^(cd|export|unset|rm|chmod|chown|mkdir|touch|mv|cp|kill|killall|pkill|history|sleep|sh|bash|enable|system|shell|su|sudo|crontab|nohup|)$`)
	fetches    = regexp.MustCompile(`^(wget|curl|tftp|ftpget|ftp|scp|git)$`)
)

func answer(line string) string {
	var out []string
	for _, part := range separators.Split(line, 20) {
		part = strings.TrimSpace(part)
		name, rest, _ := strings.Cut(part, " ")
		name = name[strings.LastIndex(name, "/")+1:]
		if a, ok := answers[strings.TrimSpace(name+" "+rest)]; ok {
			out = append(out, a)
		} else if name == "echo" {
			out = append(out, strings.Trim(rest, `"'`))
		} else if fetches.MatchString(name) {
			out = append(out, name+": connection timed out") // the address it wanted is in the log
		} else if a, ok := answers[name]; ok {
			out = append(out, a)
		} else if !silent.MatchString(name) {
			out = append(out, "-bash: "+cut(name)+": command not found")
		}
	}
	return strings.Join(out, "\n")
}

// shell keeps someone busy and records every line they type.
func shell(rw io.ReadWriter, r *lines, v *visit) {
	io.WriteString(rw, "\r\nWelcome to Ubuntu 24.04.1 LTS\r\n\r\nLast login: Mon 06:12 from 10.0.0.4\r\n")
	for range maxClues {
		io.WriteString(rw, prompt)
		line, err := r.next()
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		v.clue("typed", line)
		if line == "exit" || line == "logout" {
			return
		}
		if a := answer(line); a != "" {
			io.WriteString(rw, strings.ReplaceAll(a, "\n", "\r\n")+"\r\n")
		}
	}
}

// lines reads what a person or bot types, over Telnet or SSH.
type lines struct {
	r    *bufio.Reader
	echo io.Writer // set when the other side expects to see its own typing
	cr   bool
}

func (l *lines) next() (string, error) {
	var line []byte
	for {
		b, err := l.r.ReadByte()
		if err != nil {
			return "", err
		}
		after := l.cr
		l.cr = false
		switch {
		case b == 255: // Telnet's IAC: a command, and for WILL/WONT/DO/DONT an option
			if cmd, _ := l.r.ReadByte(); cmd >= 251 && cmd <= 254 {
				l.r.ReadByte()
			}
		case after && (b == '\n' || b == 0): // the rest of \r\n or \r\0
		case b == '\r' || b == '\n':
			l.cr = b == '\r'
			if l.echo != nil {
				io.WriteString(l.echo, "\r\n")
			}
			return string(line), nil
		case l.echo != nil && (b == 3 || b == 4): // Ctrl+C or Ctrl+D
			return "", io.EOF
		case b == 127 || b == 8:
			if len(line) > 0 {
				line = line[:len(line)-1]
				if l.echo != nil {
					io.WriteString(l.echo, "\b \b")
				}
			}
		case b >= 32 && len(line) <= maxCommand:
			line = append(line, b)
			if l.echo != nil {
				l.echo.Write([]byte{b})
			}
		}
	}
}

// insideSSH plays the fake computer to someone whose password was "accepted".
func insideSSH(channels <-chan ssh.NewChannel, requests <-chan *ssh.Request, v *visit) {
	go ssh.DiscardRequests(requests)
	opened := false
	for nc := range channels {
		if nc.ChannelType() != "session" {
			var to struct {
				Host     string
				Port     uint32
				From     string
				FromPort uint32
			}
			if ssh.Unmarshal(nc.ExtraData(), &to) == nil && nc.ChannelType() == "direct-tcpip" {
				v.clue("tried to connect onwards to", net.JoinHostPort(to.Host, itoa(to.Port)))
			}
			nc.Reject(ssh.Prohibited, "administratively prohibited")
			continue
		}
		if opened { // one is enough, and each needs memory
			nc.Reject(ssh.ResourceShortage, "too many sessions")
			continue
		}
		opened = true
		ch, reqs, err := nc.Accept()
		if err != nil {
			return
		}
		go session(ch, reqs, v)
	}
}

func session(ch ssh.Channel, reqs <-chan *ssh.Request, v *visit) {
	defer ch.Close()
	var echo io.Writer
	for req := range reqs {
		var text struct{ Text string }
		switch req.Type {
		case "env":
			var env struct{ Name, Value string }
			if ssh.Unmarshal(req.Payload, &env) == nil {
				v.clue("setting", env.Name+"="+env.Value) // often gives away the visitor's language
			}
			req.Reply(true, nil)
		case "pty-req":
			var pty struct {
				Term                         string
				Columns, Rows, Width, Height uint32
				Modes                        string
			}
			if ssh.Unmarshal(req.Payload, &pty) == nil {
				v.clue("screen", pty.Term+" "+itoa(pty.Columns)+"x"+itoa(pty.Rows))
			}
			echo = ch
			req.Reply(true, nil)
		case "shell":
			req.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			shell(ch, &lines{r: bufio.NewReader(ch), echo: echo}, v)
			ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			return
		case "exec":
			if ssh.Unmarshal(req.Payload, &text) != nil {
				return
			}
			req.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			go io.Copy(io.Discard, ch) // an upload goes nowhere
			v.clue("ran", text.Text)
			if a := answer(text.Text); a != "" {
				io.WriteString(ch, a+"\n")
			}
			ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			return
		case "subsystem":
			if ssh.Unmarshal(req.Payload, &text) == nil {
				v.clue("asked for", text.Text)
			}
			req.Reply(false, nil)
		default:
			req.Reply(false, nil)
		}
	}
}
