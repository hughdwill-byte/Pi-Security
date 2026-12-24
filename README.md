# tiny-ssh-honeypot

Pretends to be OpenSSH, logs every login attempt as a JSON line, never lets anyone in.

```bash
go build && ./tiny-ssh-honeypot -addr :2222 | tee -a attempts.jsonl
```

To catch real traffic on port 22, move your real sshd to another port first
(and check you can log in there), then redirect, so the honeypot needn't run as root:

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
```

Top passwords:

```bash
jq -r 'select(.password).password' attempts.jsonl | sort | uniq -c | sort -rn | head
```

Run it as an unprivileged user. Logs hold whatever people type, including real
passwords typed at the wrong host, so keep them private. Nothing rotates the log file.

Test with `go test`.
