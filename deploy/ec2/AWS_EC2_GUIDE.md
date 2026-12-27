# Deploying RideSync on AWS EC2 Free Tier (Ubuntu 24.04 LTS)

This guide deploys RideSync on a **₹0 / Free Tier AWS EC2 instance** with **automatic HTTPS (Caddy + Let's Encrypt)**, **WebSocket support**, **1 GB swap**, and **systemd auto-restart**.

> **Why HTTPS is mandatory:** Mobile browsers block `navigator.geolocation` (campus geofence verification) and PWA home-screen install on plain `http://`. Caddy handles Let's Encrypt HTTPS certificates automatically with zero maintenance.

---

## Step 1 — Launch a Free Tier EC2 Instance

1. Sign in to **AWS Console → EC2**.
2. Switch Region (top right) to **Asia Pacific (Mumbai) `ap-south-1`** (~20 ms latency to SSN/SNUC Chennai).
3. Click **Launch instance**:
   - **Name:** `ridesync-ssn-snuc`
   - **AMI:** **Ubuntu Server 24.04 LTS (HVM), SSD Volume Type** *(Free tier eligible)*
   - **Instance type:** **`t2.micro`** or **`t3.micro`** *(Free tier eligible — 1 vCPU, 1 GB RAM; easily handles thousands of campus students)*
   - **Key pair:** Create a new `.pem` key pair (e.g. `ridesync.pem`) and save it safely.
   - **Network settings (Security Group) — Inbound rules:**
     - `SSH (TCP 22)` → **My IP**
     - `HTTP (TCP 80)` → **Anywhere (`0.0.0.0/0`, `::/0`)** *(required for Let's Encrypt HTTPS challenge & redirect)*
     - `HTTPS (TCP 443)` → **Anywhere (`0.0.0.0/0`, `::/0`)**
     - *Do NOT open port `8000` publicly — Uvicorn listens strictly on `127.0.0.1:8000` behind Caddy.*
   - **Storage:** `20 GiB` `gp3` *(Free Tier includes up to 30 GiB total EBS)*.
4. Click **Launch instance**.

### Optional: Attach a Free Elastic IP (Recommended)
- In **EC2 → Network & Security → Elastic IPs → Allocate Elastic IP → Associate** it with your running instance.
- *Cost note:* 1 Elastic IP is free while associated with a running EC2 instance (release it if you ever stop/terminate the instance).

---

## Step 2 — Point a Domain to Your EC2 Public IP

Caddy needs a domain name to issue a real HTTPS certificate. Pick either:

- **Option A — Paid domain** (e.g. `ridesync.in`): Add an `A` record pointing `@` (or `pool`) to your EC2 Public IP.
- **Option B — 100% Free Domain (DuckDNS)**:
  1. Go to `https://www.duckdns.org`, sign in, and claim `ridesync.duckdns.org` (or similar).
  2. Paste your EC2 Public IP and click **update ip**.
- **Option C — Zero-Signup Instant Domain (`sslip.io`)**:
  - Replace dots in your EC2 IP with dashes, e.g. `13-233-45-67.sslip.io` (resolves automatically to `13.233.45.67`!).
  - **Want `https://ridesync.pages.dev` in front of this?** Pass it as the 2nd arg to `setup.sh` and follow [CLOUDFLARE_PAGES_GUIDE.md](../cloudflare-pages/CLOUDFLARE_PAGES_GUIDE.md).

---

## Step 3 — Upload Project & Run One-Shot Setup

From PowerShell on your Windows machine, copy the project folder to your EC2 instance (or `git clone` if you pushed it to GitHub):

```powershell
# Option 1: Copy directly from your PC via SCP
scp -i "C:\path\to\ridesync.pem" -r "d:\Sivasujay\SNUC CGPA calc\carpool app" ubuntu@<EC2-PUBLIC-IP>:~/ridesync
```

Now SSH into your EC2 instance:

```powershell
ssh -i "C:\path\to\ridesync.pem" ubuntu@<EC2-PUBLIC-IP>
```

On the EC2 Ubuntu terminal, run the automated setup script (replacing `<your-domain>` with your domain from Step 2):

```bash
cd ~/ridesync
sudo bash deploy/ec2/setup.sh <your-domain>
```

`setup.sh` automatically:
1. Creates a **1 GB swapfile** (prevents out-of-memory errors on 1 GB Free Tier RAM).
2. Installs **Python 3, venv, UFW firewall, and Caddy**.
3. Copies the app to `/opt/ridesync` and stores SQLite safely in `/var/lib/ridesync/ridesync.db`.
4. Generates fresh 64-hex random `APP_SECRET_PEPPER` & `SESSION_SECRET` in `/opt/ridesync/.env`.
5. Installs and starts `ridesync.service` (`systemd`) + `caddy.service` with automatic HTTPS.
6. Verifies `http://127.0.0.1:8000/healthz` returns `{"ok": true, "db": "ok"}`.

Open **`https://<your-domain>`** on your phone — you should see the green HTTPS lock, installable PWA prompt, and working GPS geofence check!

---

## Step 4 — Enable Real SNUC / SSN Microsoft Sign-In

1. In **Azure Portal → Microsoft Entra ID → App registrations**, add Web Redirect URI:
   ```text
   https://<your-domain>/auth/microsoft/callback
   ```
2. Edit `/opt/ridesync/.env` on EC2:
   ```bash
   sudo nano /opt/ridesync/.env
   ```
   Fill in `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, and (recommended) `AZURE_ALLOWED_TENANT_IDS`.
   *(Setting `AZURE_CLIENT_ID` & `AZURE_CLIENT_SECRET` automatically disables the Dev Sandbox!)*
3. Restart the service:
   ```bash
   sudo systemctl restart ridesync
   ```

---

## Day-2 Operations & Useful Commands

| Task | Command on EC2 |
| :--- | :--- |
| Check service status | `sudo systemctl status ridesync caddy` |
| Stream live app logs | `sudo journalctl -u ridesync -f` |
| Health check | `curl https://<your-domain>/healthz` |
| Pull & redeploy updates | `sudo bash /opt/ridesync/deploy/ec2/update.sh` |
| Backup SQLite DB | `sudo sqlite3 /var/lib/ridesync/ridesync.db ".backup /tmp/ridesync-backup.db"` |

---

## Free Tier Cost-Safety Checklist

- **Keep 1 single `t2.micro` / `t3.micro`** running (750 hrs/month Free Tier covers 1 instance 24/7).
- **Keep EBS storage `<= 30 GiB`** total across snapshots & volumes.
- **Set an AWS Zero-Spend Budget Alert:** Go to **AWS Billing → Budgets → Create budget → Zero spend budget** (alerts you by email if projected charges exceed \$0.01).
- **Zero paid APIs:** RideSync uses SQLite, Caddy Let's Encrypt, and zero external map/SMS/payment APIs — ongoing infra cost stays **\$0** on Free Tier.
