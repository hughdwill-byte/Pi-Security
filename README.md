# tiny-ssh-honeypot

Pretends to be OpenSSH, logs every login attempt as a JSON line, never lets anyone in.
Comes with a live dashboard.

## Try it on your computer

Needs [Go](https://go.dev/dl/).

```bash
go build && ./tiny-ssh-honeypot
```

Open <http://localhost:8080>, then make an attempt from another terminal (any password):

```bash
ssh -p 2222 root@localhost
```

## Run it on a server (Ubuntu 24.04 or Debian 12)

Needs Go 1.21 or newer. Debian 12's own package is too old, so use the
[official download](https://go.dev/dl/) there.

The honeypot takes port 22, so your real SSH moves to 2200 first.
**Keep your current SSH session open until step 2 works, or you can lock yourself out.**

1. Allow TCP ports 22 and 2200 in your cloud provider's firewall (and `ufw`, if you
   use it), then move the real SSH:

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
   systemctl status tiny-ssh-honeypot
   ```

4. On your computer, open a tunnel, leave it running, and visit <http://localhost:8080>:

   ```bash
   ssh -p 2200 -L 8080:localhost:8080 you@your-server
   ```

Without a password the dashboard only answers on localhost, so use the tunnel.

To open it from any device on a home network, add `-http :8080` to `ExecStart` in the
service file and put `DASH_PASSWORD=something` in `/etc/tiny-ssh-honeypot.env` (mode 600).
Log in with any username. It is plain HTTP, so never expose port 8080 to the internet.

## Run it on a Raspberry Pi at home

On a Pi with 512 MB of memory, build on another computer instead, then copy the program over:
`GOOS=linux GOARCH=arm64 go build` (64-bit OS).

Leave the Pi's real SSH on port 22 and skip steps 1 and 2 above. Run the honeypot on 2222:

```bash
go build
sudo install tiny-ssh-honeypot /usr/local/bin/
sed 's/-addr :22$/-addr :2222/' tiny-ssh-honeypot.service | sudo tee /etc/systemd/system/tiny-ssh-honeypot.service
sudo systemctl daemon-reload
sudo systemctl enable --now tiny-ssh-honeypot
```

To attract internet traffic, forward **external port 22 to the Pi's port 2222** on your
router. Never forward to the Pi's port 22: that is the real SSH.
Don't do this on a Pi that also runs something you rely on, such as Pi-hole.

### Honeypot on port 22

`setup.sh` does this without risking a lockout: put it in a folder with the built program and
`tiny-ssh-honeypot.service`, copy the folder to the Pi, and run `bash setup.sh`. It opens port
2200 for your real SSH; log in through that and run it again to hand port 22 to the honeypot.

## Phone notifications

Install the [ntfy](https://ntfy.sh) app, subscribe to a long random topic name, and add
`NTFY_URL=https://ntfy.sh/that-topic` to `/etc/tiny-ssh-honeypot.env`. You get at most one
alert every 10 minutes. It contains the source address, never usernames or passwords.

## Good to know

- It sees traffic to the honeypot's port only, not logins to your real SSH.
- The log is `attempts.jsonl` in the current directory, or
  `/var/lib/tiny-ssh-honeypot/attempts.jsonl` under systemd. It can contain real
  passwords typed at the wrong host, so keep it private.
- Nothing trims the log. Check its size now and then; `sudo truncate -s 0 <file>` is safe
  while it runs.
- Options: `./tiny-ssh-honeypot -h`. Tests: `go test`.
