# RideSync · SSN & SNUC

A zero-PII, mobile-first Progressive Web App (PWA) for **SSN College of Engineering** and **Shiv Nadar University Chennai (SNUC)** students at Kalavakkam to coordinate shared rides **leaving SSN Main Gate**.

> **Pure peer-to-peer coordination:** No fare estimates, no fare-split calculator, no UPI/QR handling, no cab booking integration, and no `Own Car` / return-to-campus flow. Students pick a destination (preset or custom), preferred app (`Any`, `Uber`, `Ola`, `Rapido`, `Auto`), and departure window, match with verified peers, and meet at **SSN Main Gate** using an anonymous color + code handshake.

---

## Key Features & Privacy Guarantees

1. **SNUC Email Format + Phone Number Sign-In (No OTP / No Azure Consent Block)**
   - Validates institutional format `name<8-digits>@snuchennai.edu.in` via regex (`^[a-zA-Z][a-zA-Z.]*[0-9]{8}@snuchennai\.edu\.in$`) alongside a 10-digit Indian mobile number (`+91...`).
   - Raw email is immediately hashed with `HMAC-SHA256` and discarded (never persisted).
   - **Anti-Impersonation:** Returning sign-ins must match the registered **Email + Phone Number**; anti-spam cooldowns apply across both email hash and phone hash.
   - **Scoped Phone Sharing:** Phone numbers are **never** shown on Public Board or Radar — they are revealed **only inside an accepted Ride Room** with 1-tap **Call** & **WhatsApp** buttons.
   - *(The earlier Microsoft Entra ID OIDC release is preserved at git tag `v0.1`, and Entra OIDC routes remain dormant if configured in `.env`.)*
2. **One-Time Campus Geofence Verification (Zero Stored GPS)**
   - After sign-in, users run a single Haversine check (`POST /api/auth/verify-location`) confirming they are within **1.5 km** of SSN/SNUC Kalavakkam (with `<= 500m` accuracy).
   - Coordinates are discarded immediately after checking—only the `geofence_verified_at` timestamp is stored (valid **12h**, auto-cleared by `purge_expired()`).
   - Rate-limited to **6 checks / 10 min** per user to prevent boundary probing, with a clear indoor GPS hint if accuracy is coarse.
3. **Leaving SSN Main Gate Only**
   - Single pickup zone (`SSN Main Gate`, easy to expand in `app/spots.py`).
   - Supports **Preset destinations** (Quick Hops `<10 km`, OMR, GST/West) and **Custom Destinations** (case-insensitive normalized slug matching, max 48 chars, blocked against URLs/emails/phones, no en-route stops on custom spots).
   - Supports **Quick Time Presets** (`Now (15m)`, campus bells, dawn) and **Custom Departure** (`From`/`To` within 24h, auto-fills `To` to +30 min).
   - **Preferred App** tag (`Any`, `Uber`, `Ola`, `Rapido`, `Auto`).
4. **Dual Discovery, Radar & Ride Room**
   - **Private Beacon (`PRIVATE_BEACON`)**: Invisible on Public Board; revealed only in Radar when another verified peer picks the same spot & overlapping window (or same corridor when both preset spots opt into en-route stops).
   - **Public Board (`PUBLIC_BOARD`)**: Opt-in cards with active custom destination chips, Women-Only isolation, Party of 2+, Waitlist, and **Group Merge (`2+2 → 4`)**.
   - **Auto-polling Radar**: Refreshes every 18s when visible (`visibilitychange`) with optional Browser Notification alerts.
   - **Shareable Links**: WhatsApp bridge shares `/r/<ride_id>` (public) or `/?spot=<CODE>` (beacon).
   - **Active Ride Room**: Full-screen **Visual Gate Handshake**, **Pre-departure "Still Going?" Check-In** (`<= 30m` before departure), 4-state live WebSocket **Roll-Call** (`Heading`, `At Gate`, `In Cab`, `+20m Delay`), ephemeral chat (URL/email/phone blocked, 10 msgs/min), and **Safety Share** (optional cab plate + Copy/WhatsApp summary).
5. **Cloud Save, Transparency & Control**
   - **Cloud State & Action Log (EC2 SQLite):** Saves each user's live `current_status`, `last_active_tab`, and a 14-day structured action timeline (`GET /api/me/activity`) so refreshes and new devices restore seamlessly.
   - **My Data (`GET /api/me/data-audit`):** Inspect exact stored SQLite JSON, edit mobile number (`PATCH /api/me/phone`), view Recent Activity, and check geofence expiry + **Re-verify**.
   - **Delete My Account & Data (`DELETE /api/me`):** One-tap erasure cascading phone number, action log, rides, requests, memberships, and flags immediately.
6. **Hard TTL Auto-Purge, Anti-Spam & Security Headers**
   - Rides hard-expire within **24h**; rooms/messages wipe **6h post-trip** (30m after completion).
   - Starlette middleware sets `Content-Security-Policy` (self + `ws:`/`wss:`), `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.

---

## Quickstart

Requires Python 3.12+ (no Node.js or build step):

```bash
pip install -r requirements.txt
python run.py
```

Open `http://127.0.0.1:8000`.

### Local Multi-User Testing (Dev Sandbox)
When `AZURE_CLIENT_ID` / `AZURE_CLIENT_SECRET` are unset, the **Local Campus Sandbox** is automatically enabled:
- Sign in as **SNUC A**, **SNUC B**, or **SSN C** across separate browser windows/profiles.
- Use **Simulate Campus Location (Dev)** on the geofence gate to test on desktop without campus GPS.
- Configuring Microsoft Entra ID credentials **force-disables** Dev Sandbox automatically.

### Run Automated Tests
```bash
python -m unittest discover -s tests -v
```

---

## Microsoft Entra ID Setup (Production)

1. In **Azure Portal → Microsoft Entra ID → App registrations**, create a registration with Web redirect URI `https://<your-domain>/auth/microsoft/callback`.
2. Create a client secret (`AZURE_CLIENT_SECRET`) and copy the Application ID (`AZURE_CLIENT_ID`).
3. Under **Token configuration → Add optional claim → ID token**, enable **`email`** (and optionally `xms_edov`).
4. Keep **API permissions** strictly to `openid` and `email` (no Graph/Mail/OneDrive permissions).
5. Copy `.env.example` to `.env`, set `APP_ENV=production`, strong random `APP_SECRET_PEPPER` & `SESSION_SECRET`, `APP_BASE_URL`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, and `AZURE_ALLOWED_TENANT_IDS`.

---

## Project Structure

> **Deployment Guides:** [AWS EC2 Free Tier](deploy/ec2/AWS_EC2_GUIDE.md) · [Cloudflare Pages Proxy (`ridesync.pages.dev` → EC2)](deploy/cloudflare-pages/CLOUDFLARE_PAGES_GUIDE.md)

```text
carpool app/
├── run.py                      # Uvicorn launcher
├── .env.example                # Environment template
├── .gitignore                  # Excludes DB, .env, __pycache__
├── app/
│   ├── config.py               # Secrets, geofence, anti-spam & product constants
│   ├── database.py             # Zero-PII SQLite schema, migrations, delete & TTL purge
│   ├── auth.py                 # Entra OIDC (PKCE + JWKS), geofence check & data audit
│   ├── antispam.py             # 6-layer anti-spam, custom spot filter & geofence rate limit
│   ├── spots.py                # SSN Main Gate, OMR/GST spots, Preferred Apps, bell presets
│   ├── matching.py             # Public board, custom spots, Blind Radar, 2+2 Merge, k-anon pulse
│   ├── realtime.py             # WebSocket RoomHub
│   ├── main.py                 # Starlette app factory, CSP/security headers, PWA serving
│   └── routes/
│       ├── common.py           # Shared helpers & room serializer
│       ├── auth.py             # OIDC, sandbox, verify-location, DELETE /api/me
│       ├── rides.py            # Catalog, pulse, rides, /r/{id}, requests, waitlist
│       └── rooms.py            # Active room, check-in, roll-call, chat, WebSocket
├── static/
│   ├── index.html              # Zero-CDN 4-tab PWA with unified SVG icon sprite
│   ├── manifest.webmanifest    # Standalone PWA manifest
│   ├── sw.js                   # Offline Service Worker (ridesync-shell-v6)
│   ├── css/app.css             # Midnight Violet-Indigo + Sunset Coral design tokens
│   ├── js/
│   │   ├── api.js              # REST + resilient RoomSocket client
│   │   ├── helpers.js          # Safety summary & share link formatters
│   │   └── app.js              # State, polling, notifications, custom spot/time UI
│   └── icons/                  # Matching indigo/coral SVG + PNG icons
└── tests/
    └── test_app.py             # Full security, privacy, anti-spam, WS & PWA test suite
```
