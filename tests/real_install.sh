#!/usr/bin/env bash
# The way a site owner would do it: nginx from apt, a site in /etc/nginx, systemd, and sudo.
# It changes the machine it runs on, so it only starts on a throwaway one.
set -euo pipefail
if [ "${QUANTUMLATCH_THROWAWAY_MACHINE:-}" != yes ]; then
  echo "This rewrites /etc/nginx. Set QUANTUMLATCH_THROWAWAY_MACHINE=yes only on a machine you can lose."
  exit 2
fi
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }
expect() { if [ "$2" = "$3" ]; then echo "ok    $1: $2"; else echo "FAIL  $1: wanted '$3', got '$2'"; exit 1; fi; }
ql() { sudo python3 quantumlatch.py "$@"; }
code() { local c=0; "$@" >/tmp/out 2>&1 || c=$?; echo "$c"; }
verdict() { { python3 quantumlatch.py check shop.test:8443 --connect 127.0.0.1 --json || true; } | python3 -c 'import json,sys; print(json.load(sys.stdin)["verdict"])'; }
cause() { { ql doctor --json || true; } | python3 -c 'import json,sys; print(next(s["cause"] for s in json.load(sys.stdin)["servers"] if s["server"] == "nginx"))'; }
# contents, owner and mode of everything nginx reads
state() { sudo find /etc/nginx \( -type f -exec sha256sum {} + \) -o -type l -print | sort | sha256sum; sudo find /etc/nginx -printf '%p %U %G %m\n' | sort | sha256sum; }
page() { curl -sk --max-time 5 --resolve shop.test:8443:127.0.0.1 https://shop.test:8443/; }

restart_nginx() {
  sudo systemctl restart nginx && return
  echo "FAIL  nginx did not start. Its own account of why:"
  sudo nginx -t || true
  sudo journalctl -u nginx --no-pager -n 25 || true
  sudo ss -ltnp '( sport = :80 or sport = :8443 )' || true
  exit 1
}

# Port 8443, because GitHub's machines sometimes run a proxy of their own on 443.
step "Install nginx and put a site on it"
sudo apt-get update -q >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q nginx openssl curl >/dev/null
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=shop.test \
  -keyout /etc/ssl/private/shop.key -out /etc/ssl/certs/shop.pem 2>/dev/null
sudo tee /etc/nginx/snippets/ssl-params.conf >/dev/null <<'CONF'
# pasted from an old hardening guide
ssl_session_timeout 1d;
ssl_ecdh_curve X25519:prime256v1:secp384r1;
CONF
sudo tee /etc/nginx/sites-available/shop >/dev/null <<'CONF'
server {
    listen 8443 ssl;
    listen [::]:8443 ssl;
    server_name shop.test;
    ssl_certificate /etc/ssl/certs/shop.pem;
    ssl_certificate_key /etc/ssl/private/shop.key;
    include snippets/ssl-params.conf;
    location / { return 200 "shop"; }
}
CONF
sudo chown root:adm /etc/nginx/snippets/ssl-params.conf
sudo chmod 640 /etc/nginx/snippets/ssl-params.conf
sudo ln -s ../sites-available/shop /etc/nginx/sites-enabled/shop
restart_nginx
nginx -V 2>&1 | head -2
before=$(state)

step "Before"
expect "page" "$(page)" shop
expect "verdict" "$(verdict)" off

if ! openssl version | grep -qE '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])'; then
  step "This OpenSSL is too old, so it must explain and change nothing"
  expect "cause" "$(cause)" library_too_old
  expect "on --yes exit code" "$(code ql on --yes)" 1
  expect "config untouched" "$(state)" "$before"
  exit 0
fi

expect "cause" "$(cause)" config
expect "on without sudo is refused" "$(code python3 quantumlatch.py on --yes)" 2
expect "on without --yes" "$(code ql on)" 0
expect "config untouched so far" "$(state)" "$before"

step "Turn it on"
ql on --yes
expect "verdict" "$(verdict)" on
expect "page" "$(page)" shop
expect "nginx service" "$(systemctl is-active nginx)" active
expect "owner and mode kept" "$(sudo stat -c '%U:%G %a' /etc/nginx/snippets/ssl-params.conf)" "root:adm 640"
expect "backup is private to root" "$(sudo sh -c 'stat -c "%U %a" /var/lib/quantumlatch/2*')" "root 700"
expect "doctor" "$(cause)" none
restart_nginx
expect "still on after a service restart" "$(verdict)" on

step "Turn it off"
ql off
expect "config exactly as it was" "$(state)" "$before"
expect "verdict" "$(verdict)" off
expect "page" "$(page)" shop
expect "nginx service" "$(systemctl is-active nginx)" active
