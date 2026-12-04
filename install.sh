#!/bin/bash
# Installation / mise à jour du serveur Mercure VPN (API + panneau) sur Ubuntu 22.04.
# Usage :  curl -fsSL https://raw.githubusercontent.com/melkiortadjuidje-design/mercure-server/main/install.sh | bash
set -euo pipefail

DOMAIN="${DOMAIN:-mercurevpn.duckdns.org}"
REPO="${REPO:-https://github.com/melkiortadjuidje-design/mercure-server.git}"
DIR=/opt/mercure
GREEN="\033[1;32m"; CYAN="\033[1;36m"; RED="\033[1;31m"; N="\033[0m"
step() { echo -e "\n${CYAN}▶ $*${N}"; }

[ "$(id -u)" = 0 ] || { echo -e "${RED}Lancez ce script en root.${N}"; exit 1; }
[ -f /etc/wireguard/wg0.conf ] || { echo -e "${RED}WireGuard (wg0) n'est pas installé. Faites d'abord l'installation de WireGuard.${N}"; exit 1; }

step "Installation des paquets"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y -qq
apt-get install -y -qq python3-venv python3-pip git curl gnupg sqlite3 debian-keyring debian-archive-keyring apt-transport-https >/dev/null

if ! command -v caddy >/dev/null; then
  step "Installation de Caddy (HTTPS automatique)"
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -y -qq && apt-get install -y -qq caddy >/dev/null
fi

step "Téléchargement de Mercure"
if [ -d "$DIR/src/.git" ]; then
  git -C "$DIR/src" fetch -q --depth 1 origin main && git -C "$DIR/src" reset -q --hard origin/main
else
  mkdir -p "$DIR" && git clone -q --depth 1 "$REPO" "$DIR/src"
fi
python3 -m venv "$DIR/venv"
"$DIR/venv/bin/pip" install -q --upgrade pip
"$DIR/venv/bin/pip" install -q -r "$DIR/src/requirements.txt"
mkdir -p "$DIR/data" "$DIR/backups" && chmod 700 "$DIR/data" "$DIR/backups"

if [ ! -f "$DIR/mercure.env" ]; then
  step "Création de la configuration"
  cat > "$DIR/mercure.env" <<EOF
MERCURE_SECRET=$(openssl rand -hex 32)
MERCURE_DB=$DIR/data/mercure.db
MERCURE_ENDPOINT=$DOMAIN
MERCURE_WG_IFACE=wg0
MERCURE_WG_NET=10.8.0.0/16
MERCURE_DNS="1.1.1.1, 8.8.8.8"
EOF
  chmod 600 "$DIR/mercure.env"
fi

if grep -q "10.8.0.1/24" /etc/wireguard/wg0.conf; then
  step "Agrandissement du réseau WireGuard (65 000 appareils)"
  cp /etc/wireguard/wg0.conf /etc/wireguard/wg0.conf.bak
  sed -i 's#10\.8\.0\.1/24#10.8.0.1/16#; s#10\.8\.0\.0/24#10.8.0.0/16#g' /etc/wireguard/wg0.conf
  systemctl restart wg-quick@wg0
fi

step "Service de l'API"
cat > /etc/systemd/system/mercure-api.service <<EOF
[Unit]
Description=Mercure VPN - API et panneau
After=network-online.target wg-quick@wg0.service
Wants=network-online.target

[Service]
EnvironmentFile=$DIR/mercure.env
WorkingDirectory=$DIR/src
ExecStart=$DIR/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable -q mercure-api
systemctl restart mercure-api

step "HTTPS pour $DOMAIN"
cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
	encode gzip
	reverse_proxy 127.0.0.1:8000
}
EOF
systemctl enable -q caddy
systemctl restart caddy
if command -v ufw >/dev/null; then
  ufw allow OpenSSH >/dev/null; ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; ufw allow 51820/udp >/dev/null
fi

step "Sauvegarde automatique (chaque nuit, 14 jours gardés)"
cat > /etc/cron.daily/mercure-backup <<EOF
#!/bin/sh
sqlite3 $DIR/data/mercure.db ".backup '$DIR/backups/mercure-\$(date +%F).db'"
find $DIR/backups -name 'mercure-*.db' -mtime +14 -delete
EOF
chmod +x /etc/cron.daily/mercure-backup

sleep 2
ADMINS=$(sqlite3 "$DIR/data/mercure.db" "SELECT COUNT(*) FROM users WHERE role='admin'" 2>/dev/null || echo 0)
if [ "$ADMINS" = "0" ]; then
  step "Création de votre compte administrateur"
  read -r -p "Identifiant administrateur : " ADMIN </dev/tty
  ( cd "$DIR/src" && set -a && . "$DIR/mercure.env" && set +a && "$DIR/venv/bin/python" -m app.manage create-admin "$ADMIN" </dev/tty )
fi

if systemctl is-active -q mercure-api && curl -fs http://127.0.0.1:8000/api/v1/health >/dev/null; then
  echo -e "\n${GREEN}✅ Mercure VPN est installé.${N}"
  echo -e "   Panneau : ${CYAN}https://$DOMAIN${N}  (le certificat HTTPS peut prendre 1 minute)"
  echo -e "   API     : https://$DOMAIN/api/v1/health"
else
  echo -e "\n${RED}L'API ne répond pas. Envoyez le résultat de : journalctl -u mercure-api -n 30${N}"
  exit 1
fi
