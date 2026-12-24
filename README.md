# tiny-ssh-honeypot

A fake SSH server that never lets anyone in. It records every password and key people try,
shows them on a live dashboard, and sends an alert to your phone. It is one small Go program,
light enough to share a 512 MB Raspberry Pi with other services.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.png">
  <img src="docs/dashboard-light.png" alt="Dashboard showing login attempts per hour, the top addresses, usernames and passwords, and the latest attempts">
</picture>

<sub>Sample data, using addresses reserved for documentation. The `<script>` password is there
on purpose: attackers control this text, so the page only ever shows it as text.</sub>

## Why run one

Nothing on a home network has a normal reason to log in to a honeypot. If something does, it
is probably a hacked device, someone exploring your Wi-Fi, or a network scanner. On a public
server, it shows you what bots try all day.

## How it works

```mermaid
flowchart LR
    A[Bot, hacked device<br>or curious person] -->|port 22| H[Honeypot]
    H -->|always: permission denied| A
    H -->|every attempt| L[(attempts.jsonl)]
    H -->|address only,<br>at most every 10 min| N[ntfy] --> P[Your phone]
    L --> D[Dashboard<br>port 8080] --> Y[Your browser]
    U[You, logging in] -->|port 2200| S[Your real SSH]
```

Each attempt is one line of JSON:

```json
{"time":"2026-12-24T01:30:22Z","level":"INFO","msg":"login","remote":"203.0.113.7:40022","client":"SSH-2.0-Go","user":"root","password":"123456"}
```

## The parts

| File | What it does |
|---|---|
| [`main.go`](main.go) | The honeypot, log, dashboard server and phone alerts |
| [`dashboard.html`](dashboard.html) | The live page: plain HTML, CSS and JavaScript, built into the program |
| [`setup.sh`](setup.sh) | Moves your real SSH to port 2200 and installs the honeypot on 22, without risking a lockout |
| [`tiny-ssh-honeypot.service`](tiny-ssh-honeypot.service) | Runs it under systemd with few permissions and a memory limit |
| [`main_test.go`](main_test.go) | Tests, using a real SSH client |

The only dependency is Go's own [`x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh).

## Design choices

- **There is no way in.** Every login check returns "denied". There is no shell, fake or real,
  so there is nothing to break out of.
- **Attackers control the log, so nothing trusts it.** Values are cut to 256 bytes and written
  as JSON. The dashboard never treats them as HTML.
- **The dashboard is closed by default.** Without a password it only answers on localhost,
  which also blocks DNS rebinding. With one, it can be opened from other devices.
- **Alerts leak nothing useful.** They contain your machine's name and the source address,
  never usernames or passwords.
- **It can't starve its host.** There are at most 256 connections, each cut off after 30
  seconds, and systemd caps memory at 96 MB. In a 12-second flood from 300 clients on a
  development machine, it handled 36,000 logins and peaked at 28 MB.
- **Setup proves you can get back in.** `setup.sh` only gives up port 22 when it is run from a
  login on the new port. If a step fails, it restores your SSH settings.

## Try it on your computer

Needs [Go](https://go.dev/dl/).

```bash
go build && ./tiny-ssh-honeypot
```

Open <http://localhost:8080>, then make an attempt from another terminal with a made-up password:

```bash
ssh -p 2222 root@localhost
```

## Install it on a Raspberry Pi

For a 64-bit Raspberry Pi OS that you log in to over SSH. It is fine alongside Pi-hole.

1. On your computer, in this repo, build it for the Pi and copy it over:

   ```bash
   GOOS=linux GOARCH=arm64 go build
   ssh you@your-pi mkdir -p honeypot
   scp tiny-ssh-honeypot tiny-ssh-honeypot.service setup.sh you@your-pi:honeypot/
   ```

2. Log in to the Pi and run the script. It opens port 2200 for your real SSH:

   ```bash
   bash honeypot/setup.sh
   ```

3. Keep that window open. In a new one, log in with `ssh -p 2200 you@your-pi` and run the same
   script again. It hands port 22 to the honeypot, then prints your dashboard link, password
   and alert topic.

4. Install the [ntfy](https://ntfy.sh) app on your phone and subscribe to that topic. Test it
   from the Pi with a made-up password:

   ```bash
   ssh -p 22 root@localhost
   ```

From now on, log in with `-p 2200`. Port 22 is the trap, so never type a real password there.

**Keep it on your home network.** Forwarding port 22 from your router invites attackers to a
device inside your home. Don't do that on a Pi you rely on for anything else.

## Install it on a server

For Ubuntu 24.04 or Debian 12, with Go 1.21 or newer. Debian 12's own package is too old, so
use the [official download](https://go.dev/dl/) there.
**Keep your current SSH session open until step 2 works, or you can lock yourself out.**

1. Allow TCP ports 22 and 2200 in your cloud provider's firewall (and `ufw`, if you use it),
   then move the real SSH:

   ```bash
   echo 'Port 2200' | sudo tee /etc/ssh/sshd_config.d/port.conf
   sudo sshd -t && sudo systemctl daemon-reload
   if systemctl is-active -q ssh.socket; then sudo systemctl restart ssh.socket; else sudo systemctl restart ssh; fi
   ```

2. From a **new** terminal on your computer, check you can still get in:

   ```bash
   ssh -p 2200 you@your-server
   ```

3. On the server, in this repo, install and start the honeypot:

   ```bash
   go build
   sudo install tiny-ssh-honeypot /usr/local/bin/
   sudo cp tiny-ssh-honeypot.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now tiny-ssh-honeypot
   ```

4. On your computer, open a tunnel, leave it running, and visit <http://localhost:8080>:

   ```bash
   ssh -p 2200 -L 8080:localhost:8080 you@your-server
   ```

## Settings

Options are listed by `./tiny-ssh-honeypot -h`. These go in `/etc/tiny-ssh-honeypot.env`
(mode 600), followed by `sudo systemctl restart tiny-ssh-honeypot`. `setup.sh` fills them in
for you.

| Setting | Effect |
|---|---|
| `DASH_PASSWORD=...` | Lets other devices open the dashboard with this password and any username. Also add `-http :8080` to `ExecStart` in the service file. It is plain HTTP, so never expose port 8080 to the internet. |
| `NTFY_URL=https://ntfy.sh/your-topic` | Sends phone alerts. Anyone who knows the topic can read them, so make it long and random. |

## Good to know

- It only sees traffic to its own port, not logins to your real SSH or attacks on other devices.
- The log is `/var/lib/tiny-ssh-honeypot/attempts.jsonl` under systemd, or `attempts.jsonl` in
  the current folder otherwise. It can contain real passwords typed at the wrong machine, so
  keep it private.
- Nothing trims the log. `sudo truncate -s 0 <file>` empties it safely while it runs.
- Some routers and antivirus programs scan the network and cause harmless alerts.
- Someone who studies it can tell it isn't a real OpenSSH server.

## Remove it

```bash
sudo systemctl disable --now tiny-ssh-honeypot
sudo rm /etc/ssh/sshd_config.d/port.conf
sudo systemctl daemon-reload
if systemctl is-active -q ssh.socket; then sudo systemctl restart ssh.socket; else sudo systemctl restart ssh; fi
```

Your real SSH is then back on port 22. The log stays in `/var/lib/tiny-ssh-honeypot`.

## Tests

```bash
go test ./...
```

They log in with a real SSH client and check that it is refused, that attempts are logged and
cut to size, that the dashboard turns away strangers, and that alerts are rate limited.
