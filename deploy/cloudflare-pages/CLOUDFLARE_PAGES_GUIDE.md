# Cloudflare Pages Proxy Setup (`ridesync.pages.dev` → AWS EC2)

This setup gives RideSync a clean, free, permanent HTTPS URL (**`https://ridesync.pages.dev`**) while keeping your existing **Python + SQLite + WebSocket** backend running on your Free Tier AWS EC2 instance (`https://<EC2-IP-with-dashes>.sslip.io` via Caddy).

```mermaid
flowchart LR
    P["Student Phone (PWA)"] -->|"HTTPS / WSS"| CF["Cloudflare Pages (ridesync.pages.dev)"]
    CF -->|"HTTPS / WSS (Functions [[path]].js)"| C["EC2 Caddy (13-233-45-67.sslip.io)"]
    C -->|"127.0.0.1:8000"| U["Uvicorn + SQLite (RideSync)"]
```

### What `deploy/cloudflare-pages/functions/[[path]].js` Already Handles
- Proxies all HTTP methods (`GET`, `POST`, `PATCH`, `DELETE`, etc.) and **WebSocket upgrades** (`/ws/rooms/*`).
- Preserves **multiple `Set-Cookie` headers** individually (required for OAuth state clearing + session creation).
- Uses `redirect: "manual"` and rewrites `Location` headers pointing to EC2 back to `https://ridesync.pages.dev` while leaving Microsoft OAuth redirects (`login.microsoftonline.com`) untouched.
- Forwards `X-Forwarded-Host`, `X-Forwarded-Proto`, and `X-Real-IP` cleanly.
- Leaves `public/` without an `index.html` so `/` and `/static/*` always serve fresh from EC2 (no stale frontend mismatch).
- Supports an optional `ORIGIN_PROXY_SECRET` header so you can later block direct access to the raw `sslip.io` URL.

---

## Step-by-Step Setup (~10 Minutes)

### Step 1 — Set Up the EC2 HTTPS Origin (with `sslip.io` + Caddy)
1. Launch a Free Tier **Ubuntu 24.04 (`t2.micro` / `t3.micro`)** EC2 instance in **Mumbai (`ap-south-1`)** with Security Group ports `22` (My IP), `80`, and `443` open. (See [AWS_EC2_GUIDE.md](../ec2/AWS_EC2_GUIDE.md).)
2. Turn your EC2 Public IP into a free automatic domain using **`sslip.io`** (replace dots with dashes):
   - Example: if EC2 IP is `13.233.45.67` → origin domain is **`13-233-45-67.sslip.io`**
3. Upload the project to EC2 and run `setup.sh`, passing your **public Cloudflare Pages URL** as the 2nd argument so `APP_BASE_URL` (OAuth redirects & CSRF Origin checks) matches `ridesync.pages.dev`:
   ```bash
   cd ~/ridesync
   sudo bash deploy/ec2/setup.sh 13-233-45-67.sslip.io https://ridesync.pages.dev
   ```
4. Confirm Caddy got its HTTPS certificate and `/healthz` works directly:
   ```bash
   curl https://13-233-45-67.sslip.io/healthz
   ```
   Expected output: `{"ok":true,"db":"ok"}`.

---

### Step 2 — Deploy the Proxy on Cloudflare Pages
1. Push this repo to **GitHub** (private or public).
2. Log in to **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**.
3. Select your repository and configure the build:
   - **Project name:** `ridesync` *(gives you `ridesync.pages.dev`; if already taken, pick `snuc-ridesync` etc. and update `APP_BASE_URL` on EC2 to match!)*
   - **Production branch:** `main`
   - **Framework preset:** `None`
   - **Root directory:** `deploy/cloudflare-pages`
   - **Build command:** *(leave empty)*
   - **Build output directory:** `public`
4. Click **Save and Deploy** (first build finishes in ~15 seconds).

*(Alternative CLI deploy if you install Node/Wrangler later: `cd deploy/cloudflare-pages && npx wrangler pages deploy public --project-name=ridesync`.)*

---

### Step 3 — Set `ORIGIN_URL` in Cloudflare Pages
1. In your Cloudflare Pages project, go to **Settings → Environment variables**.
2. Add a variable for **Production** (and Preview if desired):
   - **Variable name:** `ORIGIN_URL`
   - **Value:** `https://13-233-45-67.sslip.io` *(your exact EC2 `sslip.io` URL, **no trailing slash**)*
3. Trigger a **Retry deployment** (Deployments → `⋮` → Retry deployment) so the Pages Function picks up `ORIGIN_URL`.

---

### Step 4 — Verify Everything End-to-End
1. Open **`https://ridesync.pages.dev/healthz`** → should return `{"ok":true,"db":"ok"}`.
2. Open **`https://ridesync.pages.dev`** on your phone:
   - Verify the HTTPS lock, installable PWA prompt, and **Sign In** (Dev Sandbox or Microsoft).
   - Verify the **One-Time Campus Geofence** check works.
   - Test opening a **Ride Room** and sending a chat message (confirms WebSockets proxy cleanly over `wss://ridesync.pages.dev/ws/rooms/...`).

---

### Step 5 — Wire Microsoft Entra ID (When Ready for Real Login)
1. In **Azure Portal → Microsoft Entra ID → App registrations**, set the Web Redirect URI to:
   ```text
   https://ridesync.pages.dev/auth/microsoft/callback
   ```
2. On EC2, update `/opt/ridesync/.env` with `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, and `AZURE_ALLOWED_TENANT_IDS`, confirm `APP_BASE_URL=https://ridesync.pages.dev`, and restart:
   ```bash
   sudo systemctl restart ridesync
   ```

---

### Optional Hardening — Lock Down Direct EC2 `sslip.io` Access
Once `https://ridesync.pages.dev` works cleanly, you can block direct hits to `13-233-45-67.sslip.io`:
1. Generate a secret: `python3 -c "import secrets; print(secrets.token_hex(32))"`
2. Add it as a Secret env var in **Cloudflare Pages → Settings → Environment variables**:
   - Name: `ORIGIN_PROXY_SECRET`
   - Value: `<your-secret>`
3. Uncomment the two `@direct` lines in `/etc/caddy/Caddyfile` with the exact same secret, then run:
   ```bash
   sudo systemctl reload caddy
   ```
4. Re-deploy Cloudflare Pages. Now only traffic routed through `ridesync.pages.dev` is accepted by EC2.
