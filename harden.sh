#!/bin/bash
# Locks down the Pi itself: automatic security updates, key-only SSH and a firewall.
# Run it after setup.sh, from a login on port 2200 that used an SSH key.
# Each change is undone if it would lock you out. "harden.sh undo" removes the last two.
set -euo pipefail
SSHCONF=/etc/ssh/sshd_config.d/10-keys-only.conf
TABLE=/etc/tiny-ssh-honeypot.nft
UNIT=/etc/systemd/system/tiny-ssh-honeypot-firewall.service

if [ "${1:-}" = undo ]; then
	sudo systemctl disable --now tiny-ssh-honeypot-firewall 2>/dev/null || true
	sudo rm -f "$SSHCONF" "$TABLE" "$UNIT"
	sudo systemctl daemon-reload
	sudo systemctl restart ssh
	echo "Firewall removed and password logins allowed again."
	exit
fi

read -r client client_port _ server_port <<<"${SSH_CONNECTION:-}" || true
if [ "${server_port:-}" != 2200 ]; then
	echo "STOPPED: run setup.sh first, then log in with -p 2200 and run this."
	exit 1
fi

echo "1/3 Automatic security updates"
sudo apt-get update -q
sudo apt-get install -yq unattended-upgrades nftables
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' |
	sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null

echo "2/3 Key-only SSH"
# Only if this very login used a key, which proves keys work.
if sudo journalctl -q -o cat -t sshd -t sshd-session | grep -F "Accepted publickey for $USER from $client port $client_port " >/dev/null; then
	printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' | sudo tee "$SSHCONF" >/dev/null
	if sudo sshd -t && [ "$(sudo sshd -T | grep -cE '^(password|kbdinteractive)authentication no$')" = 2 ]; then
		sudo systemctl restart ssh
	else
		sudo rm -f "$SSHCONF"
		echo "SKIPPED: another SSH setting overrides this. Passwords still work."
	fi
else
	echo "SKIPPED: you logged in with a password. Set up a key (see the README), log in with it, and run this again."
fi

echo "3/3 Firewall"
# Only private addresses and Tailscale get in, so nothing on the internet can, even over IPv6.
sudo tee "$TABLE" >/dev/null <<'EOF'
table inet tiny_ssh_honeypot
delete table inet tiny_ssh_honeypot
table inet tiny_ssh_honeypot {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iifname { "lo", "tailscale0" } accept
		meta l4proto { icmp, ipv6-icmp } accept
		udp dport { 67, 547, 41641 } accept
		udp sport { 67, 547 } udp dport { 68, 546 } accept
		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept
		ip6 saddr { fe80::/10, fc00::/7 } accept
	}
}
EOF
sudo tee "$UNIT" >/dev/null <<EOF
[Unit]
Description=Firewall: only the home network may connect
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $TABLE
ExecStop=/usr/sbin/nft delete table inet tiny_ssh_honeypot

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
# Removes itself in 3 minutes unless a new login shows that it lets you in.
sudo systemctl restart tiny-ssh-honeypot-firewall
sudo systemd-run -q --on-active=180 --unit=tiny-ssh-honeypot-rollback systemctl stop tiny-ssh-honeypot-firewall
echo "The firewall is on for 3 minutes as a test. In a NEW window, log in with:"
echo "    ssh -p 2200 $USER@$(hostname)"
read -rp "Did that work? Type yes to keep the firewall: " ok || true
if [ "${ok:-}" = yes ]; then
	sudo systemctl stop tiny-ssh-honeypot-rollback.timer 2>/dev/null || true
	sudo systemctl enable --now tiny-ssh-honeypot-firewall
	echo "DONE. To undo: bash harden.sh undo"
else
	sudo systemctl stop tiny-ssh-honeypot-firewall
	echo "Firewall removed. The other steps above still apply."
fi
