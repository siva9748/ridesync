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

chown -R ridesync:ridesync "$APP_DIR"

echo "==> Restarting ridesync service..."
systemctl restart ridesync
sleep 2

echo "==> Checking /healthz..."
curl -fsS http://127.0.0.1:8000/healthz && echo ""
echo "Update complete."
