#!/usr/bin/env bash
# Zero-friction redeploy script on AWS EC2.
# Usage: sudo bash /opt/ridesync/deploy/ec2/update.sh

set -euo pipefail

APP_DIR="/opt/ridesync"
cd "$APP_DIR"

if [[ -d "$APP_DIR/.git" ]]; then
  echo "==> Pulling latest commits..."
  git pull --ff-only
fi

echo "==> Updating Python dependencies..."
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

ENV_FILE="$APP_DIR/.env"
if [[ -f "$ENV_FILE" ]] && ! grep -q '^VAPID_PUBLIC_KEY=' "$ENV_FILE"; then
  echo "==> Generating Web Push VAPID keys in .env..."
  "$APP_DIR/.venv/bin/python" -c "
import sys
sys.path.insert(0, '$APP_DIR')
from app.push import generate_vapid_keys
pub, priv = generate_vapid_keys()
with open('$ENV_FILE', 'a', encoding='utf-8') as f:
    f.write(f'\nVAPID_PUBLIC_KEY={pub}\nVAPID_PRIVATE_KEY={priv}\n')
print('Generated VAPID keys.')
"
fi

chown -R ridesync:ridesync "$APP_DIR"

echo "==> Restarting ridesync service..."
systemctl restart ridesync
sleep 2

echo "==> Checking /healthz..."
curl -fsS http://127.0.0.1:8000/healthz && echo ""
echo "Update complete."
