#!/usr/bin/env bash
# One-shot AWS EC2 Free Tier (Ubuntu 24.04 LTS, t2.micro / t3.micro) setup for RideSync.
# Usage:
#   sudo bash deploy/ec2/setup.sh <ec2-origin-domain> [public-app-url]
# Examples:
#   Direct EC2:        sudo bash deploy/ec2/setup.sh 13-233-45-67.sslip.io
#   Cloudflare Pages:  sudo bash deploy/ec2/setup.sh 13-233-45-67.sslip.io https://ridesync.pages.dev

set -euo pipefail

DOMAIN="${1:-}"
PUBLIC_URL="${2:-https://${DOMAIN}}"
PUBLIC_URL="${PUBLIC_URL%/}"
if [[ -z "$DOMAIN" ]]; then
  echo "Usage: sudo bash deploy/ec2/setup.sh <ec2-origin-domain> [public-app-url]"
  echo "Tip: No paid domain? Use <EC2-IP-with-dashes>.sslip.io (e.g., 13-233-45-67.sslip.io)"
  exit 1
fi

if [[ "$EUID" -ne 0 ]]; then
  echo "Please run with sudo: sudo bash deploy/ec2/setup.sh $DOMAIN"
  exit 1
fi

APP_DIR="/opt/ridesync"
DATA_DIR="/var/lib/ridesync"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

echo "==> [1/7] Adding 1GB swapfile (prevents OOM on 1GB Free Tier EC2)..."
if [[ ! -f /swapfile ]]; then
  fallocate -l 1G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

echo "==> [2/7] Installing Python 3, venv, UFW, and Caddy (automatic HTTPS)..."
apt-get update -y
apt-get install -y python3 python3-venv python3-pip git ufw curl debian-keyring debian-archive-keyring apt-transport-https

if ! command -v caddy >/dev/null 2>&1; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
  apt-get update -y
  apt-get install -y caddy
fi

echo "==> [3/7] Creating unprivileged ridesync user and directories..."
id -u ridesync >/dev/null 2>&1 || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin ridesync
mkdir -p "$APP_DIR" "$DATA_DIR"

if [[ "$SRC_DIR" != "$APP_DIR" ]]; then
  echo "==> Copying project files from $SRC_DIR to $APP_DIR..."
  cp -a "$SRC_DIR"/. "$APP_DIR"/
fi

echo "==> [4/7] Creating Python virtualenv and installing dependencies..."
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

echo "==> [5/7] Generating production .env (if not already present)..."
if [[ ! -f "$APP_DIR/.env" ]]; then
  PEPPER="$("$APP_DIR/.venv/bin/python" -c "import secrets; print(secrets.token_hex(32))")"
  SESS="$("$APP_DIR/.venv/bin/python" -c "import secrets; print(secrets.token_hex(32))")"
  cat > "$APP_DIR/.env" <<EOF
APP_ENV=production
APP_BASE_URL=${PUBLIC_URL}
APP_SECRET_PEPPER=${PEPPER}
SESSION_SECRET=${SESS}

# Fill in Microsoft Entra ID credentials below for real SNUC/SSN login.
# Leave blank temporarily ONLY if you want to test Dev Sandbox first.
AZURE_CLIENT_ID=
AZURE_CLIENT_SECRET=
AZURE_TENANT_ID=organizations
AZURE_ALLOWED_TENANT_IDS=
ALLOWED_DOMAINS=snuchennai.edu.in,ssn.edu.in

# One-time campus geofence (coordinates checked in RAM, never stored)
ENFORCE_GEOFENCE=true
CAMPUS_GEOFENCE_LAT=12.7520
CAMPUS_GEOFENCE_LNG=80.1973
CAMPUS_GEOFENCE_RADIUS_M=1500
CAMPUS_GEOFENCE_MAX_ACCURACY_M=500
GEOFENCE_VALID_HOURS=12

# Dev sandbox is auto-disabled as soon as AZURE_CLIENT_ID & AZURE_CLIENT_SECRET are set
ENABLE_DEV_AUTH=true

DB_PATH=${DATA_DIR}/ridesync.db
HOST=127.0.0.1
PORT=8000
EOF
  chmod 600 "$APP_DIR/.env"
  echo "Created $APP_DIR/.env with fresh random secrets."
fi

chown -R ridesync:ridesync "$APP_DIR" "$DATA_DIR"

echo "==> [6/7] Installing systemd service and Caddyfile..."
cp "$APP_DIR/deploy/ec2/ridesync.service" /etc/systemd/system/ridesync.service
sed "s|YOUR_DOMAIN|${DOMAIN}|g" "$APP_DIR/deploy/ec2/Caddyfile" > /etc/caddy/Caddyfile

systemctl daemon-reload
systemctl enable --now ridesync
systemctl enable --now caddy
systemctl reload caddy

echo "==> [7/7] Configuring UFW firewall (SSH 22, HTTP 80, HTTPS 443 only)..."
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable

sleep 2
echo "==> Verifying local healthcheck..."
curl -fsS http://127.0.0.1:8000/healthz && echo ""
echo ""
echo "Deployment complete!"
echo "  Origin URL:   https://${DOMAIN}"
echo "  Public URL:   ${PUBLIC_URL}"
echo "  Edit config:  sudo nano ${APP_DIR}/.env"
echo "  Restart app:  sudo systemctl restart ridesync"
echo "  Live logs:    sudo journalctl -u ridesync -f"
