# Guide

What each part does, how it works, what to do about an alert, and what it can't see.
Alerts of the same kind are grouped if they arrive within 10 minutes of each other.

- [Traps](#traps)
- [New devices](#new-devices)
- [Infected devices](#infected-devices)
- [Router check](#router-check)
- [Real logins](#real-logins)
- [Weekly check-up](#weekly-check-up)
- [Offline alert](#offline-alert)
- [Phone app](#phone-app)
- [Pi-hole](#pi-hole)
- [Locking down the Pi](#locking-down-the-pi)
- [Safe browsing when out](#safe-browsing-when-out)
- [On a public server](#on-a-public-server)
- [Files and problems](#files-and-problems)

## Traps

> something at 192.0.2.57 tried the fake Telnet login

**What it is.** Four fake services that nothing at home has a reason to use:

| Port | Pretends to be | Who goes looking for it |
|---|---|---|
| 22 | SSH, for logging in to computers | Password-guessing bots |
| 23 | Telnet, SSH's insecure ancestor | Malware that infects cameras and routers |
| 445 | Windows file sharing | Ransomware spreading between computers |
| 554 | A security camera | People and bots hunting for cameras |

**How it works.** Usernames and passwords are recorded, and refused. But every fourth guess from an
address on SSH or Telnet seems to work, and opens a fake computer. It runs nothing: it compares what
is typed with a short list of prepared answers. A second alert then says what the visitor gave away:

- **SSH and Telnet:** every command, the addresses it tried to download from or connect to, its
  software, and sometimes its language.
- **File sharing:** the visitor's computer name, domain and username. The proof of their password
  is not kept.
- **Camera:** the video address it asked for, and its software.
- **From inside your home:** the Pi also [looks closer](#new-devices) at the device that did it.

**If you get an alert.** Find the address in the dashboard's device list. If it's yours, ask
whoever uses it whether they were scanning the network. Some routers, antivirus programs and
network apps do that harmlessly. If nobody was, disconnect the device, update or reset it, and
change its password.

**Reporting someone.** On the dashboard, under **Top addresses**, choose **Evidence**. You get a zip
with a report to fill in, the original records, and checksums that show if they are changed later.
The report has exact times in UTC, port numbers, everything the visitor typed or gave away, and:

- **for a device in your home,** its hardware address at the time and all that is known about it
- **for an address on the internet,** the network's owner, country and abuse contact, looked up in
  the public registry when you download it.

Give it to the police or your country's cybercrime reporting site, and send internet addresses to
the abuse contact. Do it soon: old records make way for new ones, on the Pi and at the provider.

**It can't give you a precise location.** A login attempt doesn't contain one. Someone on your Wi-Fi
is within its range. For an internet address, only the provider knows the customer, and it will only
tell the police. Never break into the other device to find out more: that can be a crime too.

**What it can't see.** Attacks on your other devices. It only notices things that touch the Pi.

## New devices

> new device on your network: android-7f2c (192.0.2.57), 00:00:5e:00:53:4d

**How it works.** Once a minute, the Pi sends one tiny packet to every address on the network.
To deliver it, the Pi has to ask "who has this address?", and even devices that ignore the
packet answer that. Each one is remembered by its hardware (MAC) address.

**What is it?** The Pi asks each device about itself, which takes about 10 seconds, and puts a best
guess in the alert. To ask again, open **Details** under a device and press **Look closer**. It
gathers:

- its name, from your router, Pi-hole, Bonjour and Windows
- its maker, which needs Pi-hole, and often the model
- whether it answers a ping, and the services it has open, with their greetings and page titles
- the sites it looks up most, from Pi-hole. This is only for devices you haven't confirmed, and
  is deleted once you press **It's mine**.

It only asks what any device on your Wi-Fi could, and never tries a password. Some antivirus
programs may mention it. Devices describe themselves, so treat the answers as clues, not proof.
To only do this when you press the button, add `OFF=identify` to the settings.

**If you get an alert.** If you know the device, open the dashboard, name it and press **It's
mine**. If not, change your Wi-Fi password, which disconnects everyone.

**What it can't see.**
- Phones often use a made-up hardware address for each network. The alert says so when it sees
  one. A phone that changes it will look new again.
- Someone can copy the address of a device you trust.
- Guest networks are usually kept separate, and only the nearest 254 addresses are checked.

## Infected devices

> Garage camera (192.0.2.31) tried to reach update.malware.example, a known malware or scam site. Pi-hole blocked it

**How it works.** Devices ask Pi-hole for the address of every site they visit. Once a minute,
this reads the lookups Pi-hole blocked and checks them against your malware lists. Ad blocking
never causes an alert. It needs [Pi-hole with a malware list](#pi-hole).

**If you get an alert.** The site was blocked, so one alert on a phone or computer is often just
a bad link or advert. Be suspicious if it repeats, or comes from something nobody browses on,
like a camera or a plug. Disconnect that device, update it, and reset it if it carries on.

**What it can't see.** Devices that don't use Pi-hole for lookups, including browsers with their
own "secure DNS" switched on, and malware sites that aren't on a list yet. Lists also make mistakes.

## Router check

> your router changed from 192.0.2.1 00:00:5e:00:53:01 to 192.0.2.1 00:00:5e:00:53:99

**How it works.** An attacker on your Wi-Fi can claim to be the router, so that traffic passes
through them (ARP spoofing). The Pi remembers the router's hardware address and tells you if it changes.

**If you get an alert.** If you just replaced or reset your router, ignore it. If not, treat the
network as unsafe: check the dashboard for unknown devices and change your Wi-Fi password.

**What it can't see.** An attacker who tricks other devices but leaves the Pi alone.

## Real logins

> pi logged in to this Pi from 192.0.2.42 with a key at 19:04:11

**How it works.** It follows the system's own login records and reports each successful SSH login.
You will get one when you log in yourself.

**If you get an alert that wasn't you.** Unplug the Pi. Set it up again on a freshly written
memory card, and change any password you kept on it.

**What it can't see.** Someone with the Pi in their hands, or logins while the service is stopped.

## Weekly check-up

**How it works.** An hour after installing, and then every week, it tries nine risky services on
each device, such as Telnet, remote desktop and Android debugging. It then sends a summary of the
week, including any check that has stopped working. It never tries to log in to anything.

**What to do.** For each service listed, ask whether you use it. If not, turn it off in that
device's settings. Windows file sharing on a computer or network drive is often intended.

**What it can't see.** Other ports, or devices that are off at the time.

## Offline alert

A Pi with no power can't tell you so. Instead it can check in with an outside service, which
alerts you when the check-ins stop.

1. Make a free account at [healthchecks.io](https://healthchecks.io) and add a check. Set the
   period to 5 minutes and the grace time to 10 minutes.
2. Under Integrations, choose email or ntfy.
3. Copy the check's ping address into the settings on the Pi, then restart:

   ```bash
   echo 'HEARTBEAT_URL=https://hc-ping.com/your-check-id' | sudo tee -a /etc/tiny-ssh-honeypot.env >/dev/null
   sudo systemctl restart tiny-ssh-honeypot
   ```

It alerts for a lost internet connection too, since the two look the same from outside.

## Phone app

A web app for phones and computers, with charts for the traps, Pi-hole, your network and the Pi
itself, every alert from the past week, and notifications. It works away from home.
[Try it with sample data](https://hughdwill-byte.github.io/Pi-Security/app/#demo).

**Connect a device.** At home, open the Pi's dashboard and press **Connect a device** under
**Phone app**. Then:

- **iPhone or iPad:** open the app's page in Safari, tap **Share → Add to Home Screen**, open it
  from there and paste the code. Notifications only work from the Home Screen, on iOS 16.4 or newer.
- **Android:** open the link, then choose **Add to Home screen** in the browser's menu.
- **Computer:** open the link, or paste the code. Most browsers can also install it.

Press **Turn on notifications**, then **Send to your Pi**. A test notification should follow. If you
also use the ntfy app, you'll get each alert twice, so you can unsubscribe there.

**Sending something to the Pi** only works at home, or anywhere if the Pi and your phone both have
[Tailscale](#safe-browsing-when-out). Turning on notifications, naming a device and
looking closer all wait in a bar at the bottom of the app until you press **Send to your Pi** on
your home Wi-Fi. One press sends everything that is waiting.

**More than one house.** Put a Pi in each and give it a name when you run the setup. It then also
prints the code for the app:

```bash
bash honeypot/setup.sh "Beach house"
```

In the app, open **The Pi**, press **Add another house** and paste the code. Switch houses at the top
of the page. Turn on notifications once for each house: they start with its name.

**How it works.** The page on GitHub is empty until it's paired. The Pi encrypts its numbers with
the key in your code and leaves them on an ntfy server every 10 minutes and after each alert, where
the app picks them up. Notifications go from the Pi to Apple, Google or Mozilla, encrypted so that
only your phone can read them. In the other direction, the button opens a link to the Pi that holds
an encrypted message, because ntfy.sh
[doesn't let web pages send](https://blog.ntfy.sh/2026/12/16/abuse-cross-site-publishing/). With your
own ntfy server in `NTFY_URL`, the app sends through that instead, from anywhere.

**Keep the code private.** Anyone who has it can see your devices, alerts and the passwords tried
on the traps, and can name devices or look closer at them. They can't log in to the Pi or change anything else. If a phone
is lost, press **Disconnect all devices** on the dashboard and connect the others again.

**What it can't do.** It needs the Pi to be online: if not, it shows the last numbers and when they
are from. Anyone who can change the page on GitHub could read your code, so protect that account
with two-step login, or host your own copy: turn on GitHub Pages for the `docs` folder of your
fork and set `APP_URL`.

## Pi-hole

Pi-hole answers your devices' website lookups and refuses the bad ones.

1. Give the Pi a fixed address in your router's settings, then install
   [Pi-hole](https://docs.pi-hole.net/main/basic-install/) version 6 on it.
2. Run `setup.sh`, again if you already have. It adds this malware and scam list, unless you have
   one, and lets the alerts read Pi-hole's records:

   ```text
   https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.medium.txt
   ```

3. In your router's settings, set the DNS server to the Pi's address.

Any list counts as a malware list if its address or comment contains `malware`, `phishing` or
`threat`, or it is one of HaGeZi's `tif` lists. Run `setup.sh` from port 2200 when updating.

## Locking down the Pi

`harden.sh` protects the Pi itself. It does three things:

1. **Automatic updates** for security fixes.
2. **Key-only logins,** so guessing passwords can't work. It only does this if you logged in with
   a key, which proves you have one.
3. **A firewall** that only lets in your home network and Tailscale. It switches itself off after
   3 minutes unless you confirm that you can still log in.

First, make a key on your computer if you don't have one, and copy it to the Pi. On Mac or Linux:

```bash
ssh-keygen -t ed25519
ssh-copy-id -p 2200 you@your-pi
```

In Windows PowerShell:

```powershell
ssh-keygen -t ed25519
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh -p 2200 you@your-pi "mkdir -p .ssh && cat >> .ssh/authorized_keys"
```

Log in again with `ssh -p 2200 you@your-pi`. It shouldn't ask for the Pi's password. Then run:

```bash
bash honeypot/harden.sh
```

Keep a copy of the key somewhere safe: without it, you need a screen and keyboard to get in.
`bash honeypot/harden.sh undo` removes the firewall and allows passwords again. If your devices
reach Pi-hole at a public IPv6 address, give them its private address instead.

## Safe browsing when out

[Tailscale](https://tailscale.com) makes a private, encrypted link between your phone and the Pi.
On public Wi-Fi, your phone can send everything through home. No router ports need opening.

1. On the Pi, install Tailscale and let it pass traffic on:

   ```bash
   curl -fsSL https://tailscale.com/install.sh | sh
   printf 'net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n' | sudo tee /etc/sysctl.d/99-tailscale.conf
   sudo sysctl -p /etc/sysctl.d/99-tailscale.conf
   sudo tailscale up --advertise-exit-node --accept-dns=false
   ```

2. In the [admin console](https://login.tailscale.com/admin/machines), open the Pi, choose
   **Edit exit node** and allow exit node routing.
3. Install Tailscale on your phone with the same account. When you're out, choose the Pi as the **exit node**.

To block ads and scams while out as well, run `harden.sh` first, because this makes Pi-hole
answer everyone the firewall lets in:

1. In Pi-hole, open **Settings → DNS**, switch to **Expert** and choose **Permit all origins**.
2. In Tailscale's admin console, under **DNS**, add the Pi's Tailscale address as a global
   nameserver and turn on overriding local DNS.

A Pi Zero is slower than most home connections, so expect browsing speed rather than fast downloads.

## On a public server

On the internet, the SSH trap shows you what bots try all day. Use a server you can afford to
lose, and leave out `-watch`, which is for home networks. For Ubuntu 24.04 or Debian 12, with Go
1.21 or newer. **Keep your current session open until step 2 works, or you can lock yourself out.**

1. Allow TCP ports 22 and 2200 in your provider's firewall, then move the real SSH:

   ```bash
   echo 'Port 2200' | sudo tee /etc/ssh/sshd_config.d/port.conf
   sudo sshd -t && sudo systemctl daemon-reload
   if systemctl is-active -q ssh.socket; then sudo systemctl restart ssh.socket; else sudo systemctl restart ssh; fi
   ```

2. From a **new** terminal, check that `ssh -p 2200 you@your-server` works.

3. On the server, in this repo:

   ```bash
   go build -o tiny-ssh-honeypot
   sudo install tiny-ssh-honeypot /usr/local/bin/
   sudo cp tiny-ssh-honeypot.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now tiny-ssh-honeypot
   ```

4. On your computer, open a tunnel, leave it running, and visit <http://localhost:8080>:

   ```bash
   ssh -p 2200 -L 8080:localhost:8080 you@your-server
   ```

## Files and problems

Everything is in `/var/lib/tiny-ssh-honeypot`:

- `attempts.jsonl` holds alerts and login attempts, one JSON line each. At 20 MB it becomes
  `attempts.jsonl.1`, replacing the previous one. It can contain real passwords typed at the
  wrong machine, so keep it private.
- `network.json` holds the device list. Delete it and restart to learn the network again.

If a check isn't working, the dashboard says why under **Needs attention**. For more detail:

```bash
sudo journalctl -u tiny-ssh-honeypot -n 30
```

The dashboard is plain HTTP. Never open it to the internet.
