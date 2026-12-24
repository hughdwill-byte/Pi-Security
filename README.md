# Home security on a Raspberry Pi

A 512 MB Raspberry Pi that watches your home network and tells your phone when something looks
wrong: a stranger's device, an infected gadget, someone trying passwords, or a login to the Pi
itself. It runs happily next to [Pi-hole](https://pi-hole.net).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.png">
  <img src="docs/dashboard-light.png" alt="Dashboard showing recent alerts, the devices on the network with a button to confirm each one, and login attempts caught by the traps">
</picture>

It also has a [phone and computer app](docs/guide.md#phone-app) with notifications, which works
away from home:

<img src="docs/app-phone.png" alt="Three phone screens of the app: the home screen with a 24-hour timeline of alerts, the traps section in orange and the Pi-hole section in green">

<sub>Made-up sample data, using addresses reserved for documentation.</sub>

## What it does

| Feature | What your phone tells you | Explained |
|---|---|---|
| **Traps** | Something tried to log in to a fake SSH, Telnet, file sharing or camera service | [Traps](docs/guide.md#traps) |
| **New devices** | A device you haven't seen before joined your network | [New devices](docs/guide.md#new-devices) |
| **Infected devices** | One of your devices looked up a known malware or scam site | [Infected devices](docs/guide.md#infected-devices) |
| **Router check** | Your router's hardware changed, or something is impersonating it | [Router check](docs/guide.md#router-check) |
| **Real logins** | Someone logged in to the Pi itself | [Real logins](docs/guide.md#real-logins) |
| **Phone app** | All of these, with charts for every part, wherever you are | [Phone app](docs/guide.md#phone-app) |
| **Weekly check-up** | A summary, plus risky services your devices leave open | [Weekly check-up](docs/guide.md#weekly-check-up) |
| **Offline alert** | The Pi lost power or internet (optional) | [Offline alert](docs/guide.md#offline-alert) |
| **Locked-down Pi** | Nothing: it updates itself, refuses passwords and firewalls the Pi (optional) | [Locking down the Pi](docs/guide.md#locking-down-the-pi) |
| **Safe browsing when out** | Nothing: your phone uses your home connection on public Wi-Fi (optional) | [Safe browsing when out](docs/guide.md#safe-browsing-when-out) |

The [guide](docs/guide.md) explains how each one works, what to do about an alert, and what it can't see.

## How it fits together

```mermaid
flowchart LR
    X[Hacked device or<br>curious person] -->|ports 22, 23, 445, 554| T[Traps]
    N[Every device<br>at home] -->|who is there?| W[Watcher]
    N -->|website lookups| PH[Pi-hole] -->|blocked lookups| W
    S[Your real SSH<br>port 2200] -->|logins| W
    T --> L[(Log)]
    W --> L
    L --> D[Dashboard<br>port 8080]
    T --> A[ntfy] --> P[Your phone]
    W --> A
    L -->|encrypted| APP[Phone app]
```

| File | What it does |
|---|---|
| [`main.go`](main.go) | The SSH trap and the dashboard server |
| [`traps.go`](traps.go) | The Telnet, file sharing and camera traps |
| [`shell.go`](shell.go), [`smb.go`](smb.go) | The fake computer behind the logins, and fake file sharing |
| [`identify.go`](identify.go) | Works out what a device is: names, maker, ping and open services |
| [`evidence.go`](evidence.go) | Makes a report about one address that you can give to the police |
| [`watch.go`](watch.go) | Devices, router, malware lookups, logins and the weekly check-up |
| [`alert.go`](alert.go) | Phone alerts, and a log that can't fill the memory card |
| [`app.go`](app.go), [`stats.go`](stats.go), [`push.go`](push.go) | The Pi's side of the phone app: encrypted link, numbers and notifications |
| [`docs/app`](docs/app) | The phone app: a plain web page on GitHub Pages |
| [`dashboard.html`](dashboard.html) | The live page: plain HTML, CSS and JavaScript, built into the program |
| [`setup.sh`](setup.sh) | Installs or updates everything, without risking a lockout |
| [`harden.sh`](harden.sh) | Optional: updates, key-only logins and a firewall |
| [`tiny-ssh-honeypot.service`](tiny-ssh-honeypot.service) | Runs it with few permissions and a memory limit |

It is one Go program that only depends on Go's own extra packages, for
[SSH](https://pkg.go.dev/golang.org/x/crypto/ssh) and [network messages](https://pkg.go.dev/golang.org/x/net).

## Install it on your own Pi

You need a Pi running 64-bit Raspberry Pi OS that you can log in to over SSH, and
[Go](https://go.dev/dl/) on your computer. Replace `you@your-pi` with your own login.

1. **Optional, for infected-device alerts:** [install Pi-hole](docs/guide.md#pi-hole) first. The setup adds a malware list.

2. **Build it.** In this folder on your computer, on Mac or Linux:

   ```bash
   GOOS=linux GOARCH=arm64 go build -o tiny-ssh-honeypot
   ```

   or in Windows PowerShell:

   ```powershell
   $env:GOOS="linux"; $env:GOARCH="arm64"; go build -o tiny-ssh-honeypot; $env:GOOS=""; $env:GOARCH=""
   ```

3. **Copy it to the Pi:**

   ```bash
   ssh you@your-pi mkdir -p honeypot
   scp tiny-ssh-honeypot tiny-ssh-honeypot.service setup.sh harden.sh you@your-pi:honeypot/
   ```

4. **Log in to the Pi and run the installer.** It opens port 2200 for your real SSH:

   ```bash
   bash honeypot/setup.sh
   ```

5. **Run it again from the new port.** Keep that window open. In a new one, log in with
   `ssh -p 2200 you@your-pi` and run the same command. It then prints your dashboard link,
   password and alert topic.

6. **Get the alerts.** Install the [ntfy](https://ntfy.sh) app on your phone and subscribe to
   that topic. Test it from the Pi with a made-up password:

   ```bash
   ssh -p 22 root@localhost
   ```

7. **Confirm your devices.** For the first hour it learns quietly. Then open the dashboard and
   press **It's mine** next to each device you recognise.

8. **Optional:** connect the [phone app](docs/guide.md#phone-app), [lock down the Pi](docs/guide.md#locking-down-the-pi), add an
   [offline alert](docs/guide.md#offline-alert) or [safe browsing](docs/guide.md#safe-browsing-when-out).

From now on, log in with `-p 2200`. Port 22 is a trap, so never type a real password there.

**Keep it on your home network.** Never forward ports to it from your router.

**To update,** repeat steps 2 and 3, then run `setup.sh` once from a login on port 2200. Your
password, topic, log and device names are kept.

## Settings

These go in `/etc/tiny-ssh-honeypot.env`, then run `sudo systemctl restart tiny-ssh-honeypot`.
`setup.sh` fills in the first two.

| Setting | Effect |
|---|---|
| `DASH_PASSWORD=...` | The dashboard password, used with any username. Without one, it only opens on the Pi itself. |
| `NTFY_URL=https://ntfy.sh/your-topic` | Where alerts go. Anyone who knows the topic can read them, so keep it long and random. |
| `HEARTBEAT_URL=https://...` | An address to contact every five minutes, for the [offline alert](docs/guide.md#offline-alert). |
| `APP_URL=https://...` | Your own copy of the phone app, if you don't want to use this repo's. |
| `OFF=checkup,router` | Turns features off: `traps`, `devices`, `identify`, `threats`, `router`, `logins`, `checkup`. |

## Design choices

- **There is no way in through the traps.** Some guesses seem to work, but what they open is a fake:
  it answers from a short list, can't run or download anything, and can't be used to reach other
  computers. At most 8 visitors at once get in, for 3 minutes.
- **Nothing from the network is trusted.** Names, passwords and lookups are cut to size, kept
  out of commands and database queries, and only ever shown as plain text.
- **It has very little power.** It runs as a throwaway user that can open low ports, write to
  its own folder, and *read* Pi-hole's records and the login journal. It can't change either.
  The traps share that access, a trade-off for keeping this to one small program.
- **It can't starve the Pi.** Connections, memory and log size are all capped. In a 12-second
  flood on a development machine, with 3,000 visits to the fake
  computer each trying to upload 8 MB, the SSH trap refused 150,000 logins and peaked at 35 MB.
- **It admits when it's blind.** If a check stops working, the dashboard and the weekly summary say so.
- **Setup proves you can get back in** before it changes SSH or the firewall for good.
- **The phone app can't be read on the way.** The Pi encrypts everything with a key that only
  your devices have. GitHub hosts an empty page, and the relay only sees scrambled text.
- **Plain ntfy alerts go through ntfy.sh,** a public service. They include device names and blocked sites,
  but never passwords. You can [run your own](https://docs.ntfy.sh/install/) instead.

## Just the SSH trap

Without `-watch`, the program is only a fake SSH server and its dashboard. Try it on a computer:

```bash
go build -o tiny-ssh-honeypot && ./tiny-ssh-honeypot
```

Open <http://localhost:8080>, then run `ssh -p 2222 root@localhost` with a made-up password. To
run it on a public server, see [the guide](docs/guide.md#on-a-public-server).

## Remove it

Log in on port 2200, then:

```bash
bash honeypot/harden.sh undo
sudo systemctl disable --now tiny-ssh-honeypot
sudo rm /etc/ssh/sshd_config.d/port.conf
sudo systemctl restart ssh
```

Your real SSH is back on port 22. The log stays in `/var/lib/tiny-ssh-honeypot`.

## Tests

```bash
go test ./...
```

They log in to the traps for real and check that nothing they type is ever run, then stage each incident and
check its alert: a new device, a changed router, a malware lookup and an open port. The malware
test needs `sqlite3` and is skipped without it.
