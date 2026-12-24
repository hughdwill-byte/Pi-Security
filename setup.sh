#!/bin/bash
# Gives port 22 to the honeypot and moves the real SSH to 2200. Run it twice:
# the second run must come in through port 2200, which proves you can't be locked out.
# With a name for the house, as in "setup.sh Parents", it also connects the phone app and prints its code.
set -euo pipefail
cd "$(dirname "$0")"
CONF=/etc/ssh/sshd_config.d/port.conf
ENVFILE=/etc/tiny-ssh-honeypot.env
NAME=${1:-}
if [ -n "$NAME" ] && ! [[ $NAME =~ ^[A-Za-z0-9][A-Za-z0-9\ -]{0,29}$ ]]; then
	echo "STOPPED: use only letters, numbers, spaces and hyphens in the name."
	exit 1
fi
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
if [ -n "$NAME" ]; then
	sudo sed -i '/^HOME_NAME=/d' "$ENVFILE"
	echo "HOME_NAME=$NAME" | sudo tee -a "$ENVFILE" >/dev/null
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
# Infected-device alerts need a list of malware sites, chosen as in watch.go and downloaded.
G=/etc/pihole/gravity.db
if command -v pihole >/dev/null && sudo test -f $G && [ "$(sudo sqlite3 $G "SELECT count(*) FROM adlist WHERE enabled AND number > 0 AND (address LIKE '%/tif%'
	OR address||ifnull(comment,'') LIKE '%malware%' OR address||ifnull(comment,'') LIKE '%phishing%' OR address||ifnull(comment,'') LIKE '%threat%')")" = 0 ]; then
	echo "Adding a malware and scam list to Pi-hole. This can take a few minutes..."
	# shellcheck disable=SC2024 # the log belongs to you, not root
	if sudo sqlite3 -cmd '.timeout 10000' $G "INSERT INTO adlist (address, comment) VALUES
		('https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.medium.txt', 'Malware and scams, added by Pi Security')
		ON CONFLICT DO UPDATE SET enabled = 1" && sudo pihole -g >pihole-lists.log 2>&1; then
		echo "Malware list added."
	else
		echo "PROBLEM: the malware list was not added. Everything else works. See $PWD/pihole-lists.log"
	fi
fi
echo
echo "ALL DONE on $(hostname)"
echo "  Real SSH:       ssh -p 2200 $USER@$(hostname)"
echo "  Dashboard:      http://$(hostname):8080 (any username)"
sudo sed -n 's/^DASH_PASSWORD=/  Password:       /p; s|^NTFY_URL=https://ntfy.sh/|  Alert topic:    |p' "$ENVFILE"
if [ -n "$NAME" ]; then
	code=$(sudo sed -n 's/^DASH_PASSWORD=\(.*\)/user = "x:\1"/p' "$ENVFILE" | curl -s -m 10 -K - -d do=pair http://localhost:8080/app |
		sed -n 's/.*"code":"\([^"]*\)".*/\1/p') || true
	echo "  Phone app code: ${code:-not available, press Connect a device on the dashboard}"
fi
