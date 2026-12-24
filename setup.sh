#!/bin/bash
# Gives port 22 to the honeypot and moves the real SSH to 2200. Run it twice:
# the second run must come in through port 2200, which proves you can't be locked out.
set -euo pipefail
cd "$(dirname "$0")"
CONF=/etc/ssh/sshd_config.d/port.conf
ENVFILE=/etc/tiny-ssh-honeypot.env
came_in_on=$(awk '{print $4}' <<<"${SSH_CONNECTION:-}")

# set_ports 22 2200: make sshd use exactly these ports, or put things back and stop.
set_ports() {
	local old
	old=$(sudo cat "$CONF" 2>/dev/null || true)
	printf 'Port %s\n' "$@" | sudo tee "$CONF" >/dev/null
	if sudo sshd -t && [ "$(sudo sshd -T | awk '$1=="port"{print $2}' | sort -n | xargs)" = "$*" ] &&
		sudo systemctl restart ssh && sleep 2 && sudo ss -Hltnp | grep sshd | grep -q ':2200 '; then
		return
	fi
	if [ -n "$old" ]; then echo "$old" | sudo tee "$CONF" >/dev/null; else sudo rm -f "$CONF"; fi
	sudo systemctl restart ssh || true
	echo "STOPPED: could not set the SSH ports to: $*. Your old SSH settings are back."
	exit 1
}

if systemctl is-active -q ssh.socket; then
	echo "STOPPED: this system starts SSH through ssh.socket, which this script doesn't handle."
	exit 1
fi

if [ "$came_in_on" != 2200 ]; then
	if systemctl is-active -q tiny-ssh-honeypot; then
		echo "Already installed. To update it, log in with -p 2200 and run this again."
		exit 1
	fi
	set_ports 22 2200
	echo "STEP 1 DONE. Keep this window open. In a NEW window, log in with:"
	echo "    ssh -p 2200 $USER@$(hostname)"
	echo "and run this script again there."
	exit
fi

set_ports 2200
if ! sudo test -s "$ENVFILE"; then
	printf 'DASH_PASSWORD=%s\nNTFY_URL=https://ntfy.sh/%s-%s\n' \
		"$(openssl rand -hex 6)" "$(hostname)" "$(openssl rand -hex 8)" | sudo install -m 600 /dev/stdin "$ENVFILE"
fi
if ! command -v sqlite3 >/dev/null; then # reads Pi-hole's records
	sudo apt-get update -q && sudo apt-get install -yq sqlite3
fi
sudo install tiny-ssh-honeypot /usr/local/bin/
# The dashboard is reachable from the network; the password above protects it.
sed 's/-addr :22$/-addr :22 -http :8080 -watch/' tiny-ssh-honeypot.service |
	if getent group pihole >/dev/null; then sed 's/^SupplementaryGroups=.*/& pihole/'; else cat; fi |
	sudo install -m 644 /dev/stdin /etc/systemd/system/tiny-ssh-honeypot.service
sudo systemctl daemon-reload
sudo systemctl enable tiny-ssh-honeypot
sudo systemctl restart tiny-ssh-honeypot
sleep 3
if ! systemctl is-active -q tiny-ssh-honeypot; then
	echo "PROBLEM: the honeypot didn't start. Your SSH still works on port 2200."
	sudo journalctl -u tiny-ssh-honeypot -n 20 --no-pager
	exit 1
fi
echo
echo "ALL DONE on $(hostname)"
echo "  Real SSH:       ssh -p 2200 $USER@$(hostname)"
echo "  Dashboard:      http://$(hostname):8080 (any username)"
sudo sed -n 's/^DASH_PASSWORD=/  Password:       /p; s|^NTFY_URL=https://ntfy.sh/|  Alert topic:    |p' "$ENVFILE"
