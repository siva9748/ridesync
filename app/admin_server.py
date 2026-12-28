"""RideSync Localhost-Only Admin Panel (127.0.0.1:8081).

SECURITY: This app is NEVER mounted on the public RideSync ASGI server and NEVER routed
through Caddy or Cloudflare Pages. Run it on-demand on your EC2 server via `python run_admin.py`
and access it strictly through an SSH local port forward (`ssh -L 8081:127.0.0.1:8081 ...`).
"""

from __future__ import annotations

import sqlite3
import tempfile
from datetime import timedelta
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from . import auth, config
from .database import Database, iso_now, parse_iso, utcnow
from .spots import PREFERRED_APP_LABELS, format_spot_names


def _get_db(request: Request) -> Database:
    return request.app.state.db


async def admin_index(request: Request) -> HTMLResponse:
    return HTMLResponse(ADMIN_HTML)


async def admin_overview(request: Request) -> JSONResponse:
    db = _get_db(request)
    now_iso = iso_now()
    with db.connection() as conn:
        total_users = conn.execute("SELECT COUNT(*) FROM anon_users").fetchone()[0]
        active_rides = conn.execute(
            "SELECT COUNT(*) FROM rides WHERE status IN ('ACTIVE', 'FULL') AND expires_at > ?",
            (now_iso,),
        ).fetchone()[0]
        open_rooms = conn.execute(
            "SELECT COUNT(*) FROM ride_rooms WHERE status = 'OPEN' AND expires_at > ?",
            (now_iso,),
        ).fetchone()[0]
        active_cooldowns = conn.execute(
            "SELECT COUNT(*) FROM anon_users WHERE cooldown_until IS NOT NULL AND cooldown_until > ?",
            (now_iso,),
        ).fetchone()[0]
        impact = conn.execute("SELECT rides_completed FROM campus_impact WHERE id = 1").fetchone()
        completed_trips = int(impact["rides_completed"]) if impact else 0

        ride_rows = conn.execute(
            """
            SELECT r.*, u.alias AS creator_alias, u.phone_number AS creator_phone
            FROM rides r
            JOIN anon_users u ON u.id = r.creator_id
            ORDER BY r.created_at DESC
            LIMIT 100
            """
        ).fetchall()

        room_rows = conn.execute(
            """
            SELECT rr.*,
                   (SELECT COUNT(*) FROM room_members rm WHERE rm.room_id = rr.id) AS member_count,
                   (SELECT GROUP_CONCAT(u.alias, ', ')
                    FROM room_members rm JOIN anon_users u ON u.id = rm.user_id
                    WHERE rm.room_id = rr.id) AS member_aliases
            FROM ride_rooms rr
            ORDER BY rr.created_at DESC
            LIMIT 60
            """
        ).fetchall()

        reset_rows = conn.execute(
            """
            SELECT pr.*, u.alias AS user_alias
            FROM passcode_reset_requests pr
            LEFT JOIN anon_users u ON u.id = pr.user_id
            WHERE pr.status = 'PENDING'
            ORDER BY pr.created_at DESC
            LIMIT 50
            """
        ).fetchall()

        user_rows = conn.execute(
            """
            SELECT id, campus, alias, phone_number, completed_rides, spam_strikes,
                   cooldown_until, geofence_verified_at, current_status, last_seen_at, created_at
            FROM anon_users
            ORDER BY COALESCE(last_seen_at, created_at) DESC
            LIMIT 200
            """
        ).fetchall()

    rides = []
    for raw in ride_rows:
        r = dict(raw)
        _, short_name = format_spot_names(r["spot_code"], r.get("custom_spot_label"))
        rides.append(
            {
                "id": r["id"],
                "destination": short_name,
                "vehicle": PREFERRED_APP_LABELS.get(r.get("preferred_app") or "TAXI", "Taxi"),
                "women_only": r.get("gender_pref") == "WOMEN_ONLY",
                "seats": f"{r['seats_taken']}/{r['total_seats']}",
                "creator_alias": r["creator_alias"],
                "creator_phone": r.get("creator_phone") or "—",
                "window_start": r["window_start"],
                "status": r["status"],
                "note": r.get("note") or "",
            }
        )

    rooms = []
    for raw in room_rows:
        rm = dict(raw)
        _, short_name = format_spot_names(rm["spot_code"], rm.get("custom_spot_label"))
        rooms.append(
            {
                "id": rm["id"],
                "destination": short_name,
                "handshake_code": rm["handshake_code"],
                "member_count": int(rm["member_count"] or 0),
                "member_aliases": rm.get("member_aliases") or "",
                "cab_plate": rm.get("cab_plate") or "—",
                "status": rm["status"],
                "expires_at": rm["expires_at"],
            }
        )

    now_dt = utcnow()
    users = []
    for raw in user_rows:
        u = dict(raw)
        cd = parse_iso(u.get("cooldown_until"))
        geo = parse_iso(u.get("geofence_verified_at"))
        users.append(
            {
                "id": u["id"],
                "alias": u["alias"],
                "campus": u["campus"],
                "phone_number": u.get("phone_number") or "—",
                "completed_rides": int(u["completed_rides"]),
                "spam_strikes": int(u["spam_strikes"]),
                "in_cooldown": bool(cd and cd > now_dt),
                "cooldown_until": u.get("cooldown_until"),
                "geofence_verified": bool(geo and (geo + timedelta(hours=config.GEOFENCE_VALID_HOURS)) > now_dt),
                "created_at": u["created_at"],
            }
        )

    db_size_kb = round(db.db_path.stat().st_size / 1024.0, 1) if db.db_path.exists() else 0.0
    return JSONResponse(
        {
            "stats": {
                "total_users": total_users,
                "active_rides": active_rides,
                "open_rooms": open_rooms,
                "completed_trips": completed_trips,
                "active_cooldowns": active_cooldowns,
                "db_size_kb": db_size_kb,
                "db_path": str(db.db_path),
                "require_snuc_email": config.REQUIRE_SNUC_EMAIL,
            },
            "announcement": db.get_setting("announcement", ""),
            "reset_requests": [dict(r) for r in reset_rows],
            "rides": rides,
            "rooms": rooms,
            "users": users,
        }
    )


async def set_announcement(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)
    text = str(body.get("announcement") or "").strip()[:220]
    _get_db(request).set_setting("announcement", text)
    return JSONResponse({"ok": True, "announcement": text})


async def admin_delete_ride(request: Request) -> JSONResponse:
    ride_id = request.path_params["ride_id"]
    with _get_db(request).connection() as conn:
        conn.execute("UPDATE join_requests SET status = 'CANCELLED' WHERE ride_id = ? AND status = 'PENDING'", (ride_id,))
        conn.execute("DELETE FROM rides WHERE id = ?", (ride_id,))
    return JSONResponse({"ok": True})


async def admin_close_room(request: Request) -> JSONResponse:
    room_id = request.path_params["room_id"]
    with _get_db(request).connection() as conn:
        conn.execute("UPDATE ride_rooms SET status = 'CLOSED' WHERE id = ?", (room_id,))
        conn.execute("UPDATE rides SET status = 'CANCELLED' WHERE room_id = ? AND status IN ('ACTIVE', 'FULL')", (room_id,))
    return JSONResponse({"ok": True})


async def admin_cooldown_user(request: Request) -> JSONResponse:
    user_id = request.path_params["user_id"]
    until = (utcnow() + timedelta(hours=24)).isoformat()
    with _get_db(request).connection() as conn:
        conn.execute("UPDATE anon_users SET cooldown_until = ?, spam_strikes = spam_strikes + 1 WHERE id = ?", (until, user_id))
    return JSONResponse({"ok": True, "cooldown_until": until})


async def admin_clear_cooldown(request: Request) -> JSONResponse:
    user_id = request.path_params["user_id"]
    with _get_db(request).connection() as conn:
        conn.execute(
            "UPDATE anon_users SET cooldown_until = NULL, switch_cooldown_until = NULL, spot_switches_1h = 0 WHERE id = ?",
            (user_id,),
        )
    return JSONResponse({"ok": True})


async def admin_delete_user(request: Request) -> JSONResponse:
    user_id = request.path_params["user_id"]
    _get_db(request).delete_user_account(user_id)
    return JSONResponse({"ok": True})


async def admin_reset_temp_pin(request: Request) -> JSONResponse:
    import secrets
    reset_id = request.path_params["reset_id"]
    db = _get_db(request)
    temp_pin = f"{secrets.randbelow(10000):04d}"
    pin_hash = auth.hash_passcode(temp_pin)
    now_iso = iso_now()
    with db.connection() as conn:
        req = conn.execute("SELECT * FROM passcode_reset_requests WHERE id = ?", (reset_id,)).fetchone()
        if not req:
            return JSONResponse({"error": "Reset request not found"}, status_code=404)
        conn.execute(
            "UPDATE anon_users SET passcode_hash = ?, failed_pin_attempts = 0, pin_locked_until = NULL WHERE phone_hmac = ?",
            (pin_hash, req["phone_hmac"]),
        )
        conn.execute(
            "UPDATE passcode_reset_requests SET status = 'RESOLVED', resolved_at = ? WHERE id = ?",
            (now_iso, reset_id),
        )
    return JSONResponse({"ok": True, "temp_pin": temp_pin, "phone_number": req["phone_number"]})


async def admin_reset_clear_pin(request: Request) -> JSONResponse:
    reset_id = request.path_params["reset_id"]
    db = _get_db(request)
    now_iso = iso_now()
    with db.connection() as conn:
        req = conn.execute("SELECT * FROM passcode_reset_requests WHERE id = ?", (reset_id,)).fetchone()
        if not req:
            return JSONResponse({"error": "Reset request not found"}, status_code=404)
        conn.execute(
            "UPDATE anon_users SET passcode_hash = NULL, failed_pin_attempts = 0, pin_locked_until = NULL WHERE phone_hmac = ?",
            (req["phone_hmac"],),
        )
        conn.execute(
            "UPDATE passcode_reset_requests SET status = 'RESOLVED', resolved_at = ? WHERE id = ?",
            (now_iso, reset_id),
        )
    return JSONResponse({"ok": True})


async def admin_reset_dismiss(request: Request) -> JSONResponse:
    reset_id = request.path_params["reset_id"]
    with _get_db(request).connection() as conn:
        conn.execute(
            "UPDATE passcode_reset_requests SET status = 'DISMISSED', resolved_at = ? WHERE id = ?",
            (iso_now(), reset_id),
        )
    return JSONResponse({"ok": True})


async def admin_purge(request: Request) -> JSONResponse:
    result = _get_db(request).purge_expired()
    return JSONResponse({"ok": True, "purged": result})


async def admin_backup(request: Request) -> Response:
    db = _get_db(request)
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        src = sqlite3.connect(str(db.db_path), timeout=15.0)
        dst = sqlite3.connect(str(tmp_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        data = tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="ridesync-backup-{stamp}.db"'},
    )


class AdminSecurityMiddleware(BaseHTTPMiddleware):
    """Block cross-site CSRF & DNS rebinding on the localhost-only Admin Panel."""

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = (request.headers.get("origin") or "").rstrip("/").lower()
            if origin and not (
                origin.startswith("http://127.0.0.1") or origin.startswith("http://localhost")
            ):
                return JSONResponse({"error": "Untrusted origin."}, status_code=403)
            # Require custom header when Origin is present (blocks simple cross-site form/fetch CSRF)
            if origin and request.headers.get("x-admin-ui") != "1":
                return JSONResponse({"error": "Missing admin header."}, status_code=403)
        resp = await call_next(request)
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp


def create_admin_app(db_path: Path | str | None = None) -> Starlette:
    db = Database(db_path)
    routes = [
        Route("/", admin_index, methods=["GET"]),
        Route("/admin/api/overview", admin_overview, methods=["GET"]),
        Route("/admin/api/announcement", set_announcement, methods=["POST"]),
        Route("/admin/api/rides/{ride_id}", admin_delete_ride, methods=["DELETE"]),
        Route("/admin/api/rooms/{room_id}/close", admin_close_room, methods=["POST"]),
        Route("/admin/api/users/{user_id}/cooldown", admin_cooldown_user, methods=["POST"]),
        Route("/admin/api/users/{user_id}/clear-cooldown", admin_clear_cooldown, methods=["POST"]),
        Route("/admin/api/users/{user_id}", admin_delete_user, methods=["DELETE"]),
        Route("/admin/api/resets/{reset_id}/temp-pin", admin_reset_temp_pin, methods=["POST"]),
        Route("/admin/api/resets/{reset_id}/clear-pin", admin_reset_clear_pin, methods=["POST"]),
        Route("/admin/api/resets/{reset_id}/dismiss", admin_reset_dismiss, methods=["POST"]),
        Route("/admin/api/purge", admin_purge, methods=["POST"]),
        Route("/admin/api/backup", admin_backup, methods=["GET"]),
    ]
    app = Starlette(
        debug=False,
        routes=routes,
        middleware=[
            Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"]),
            Middleware(AdminSecurityMiddleware),
        ],
    )
    app.state.db = db
    return app


ADMIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>RideSync Admin · Localhost Only</title>
<style>
  :root {
    --bg: #0f0e1a; --card: #18162a; --input: #111020; --border: rgba(255,255,255,.1);
    --text: #f5f3ff; --muted: #a6a0c4; --accent: #ff6b4a; --amber: #ffbe55;
    --ok: #34d399; --danger: #fb7185;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  .top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 22px; }
  .top h1 { margin: 0; font-size: 1.45rem; }
  .pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: .78rem; font-weight: 700; background: rgba(52,211,153,.15); color: var(--ok); border: 1px solid rgba(52,211,153,.3); }
  .pill-warn { background: rgba(255,190,85,.15); color: var(--amber); border-color: rgba(255,190,85,.35); }
  .pill-danger { background: rgba(251,113,133,.15); color: var(--danger); border-color: rgba(251,113,133,.35); }
  .pill-pink { background: rgba(244,114,182,.15); color: #f9a8d4; border-color: rgba(244,114,182,.35); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 16px; margin-bottom: 18px; }
  .kpi-val { font-size: 1.7rem; font-weight: 800; color: var(--amber); }
  .kpi-lbl { font-size: .82rem; color: var(--muted); }
  .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
  input[type=text] { flex: 1; min-width: 220px; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border); background: var(--input); color: var(--text); font-size: .95rem; }
  button, a.btn { padding: 8px 14px; border-radius: 10px; border: 1px solid var(--border); background: #24213d; color: var(--text); font-weight: 600; font-size: .86rem; cursor: pointer; text-decoration: none; display: inline-flex; align-items: center; gap: 6px; }
  button.primary, a.btn.primary { background: linear-gradient(135deg, #ff6b4a, #ff8f5a); color: #140b12; border: none; }
  button.danger { background: rgba(251,113,133,.15); color: var(--danger); border-color: rgba(251,113,133,.35); }
  button.sm { padding: 5px 10px; font-size: .78rem; }
  table { width: 100%; border-collapse: collapse; font-size: .88rem; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid rgba(255,255,255,.06); vertical-align: middle; }
  th { color: var(--muted); font-size: .78rem; text-transform: uppercase; letter-spacing: .06em; }
  .scroll { overflow-x: auto; }
  .muted { color: var(--muted); font-size: .84rem; }
  h2 { margin: 0 0 12px; font-size: 1.08rem; }
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <h1>RideSync Admin <span class="pill">LOCALHOST ONLY</span></h1>
      <div class="muted" id="db-meta">Loading…</div>
    </div>
    <div class="row">
      <button onclick="loadAll()">Refresh</button>
      <button onclick="runPurge()">Run TTL Purge</button>
      <a class="btn primary" href="/admin/api/backup">Download SQLite Backup</a>
    </div>
  </div>

  <div class="grid" id="kpi-grid"></div>

  <div class="card">
    <h2>Broadcast Announcement Banner</h2>
    <p class="muted" style="margin-top:0">Shown at the top of RideSync for all students. Clear it to hide the banner.</p>
    <div class="row">
      <input type="text" id="ann-input" maxlength="220" placeholder="e.g. Heavy rain near Main Gate — book early!" />
      <button class="primary" onclick="saveAnnouncement()">Save Banner</button>
      <button onclick="clearAnnouncement()">Clear</button>
    </div>
  </div>

  <div class="card">
    <h2>Passcode Reset Requests</h2>
    <div class="scroll"><table><thead><tr><th>Phone</th><th>Alias</th><th>Note</th><th>Actions</th></tr></thead><tbody id="resets-tb"></tbody></table></div>
  </div>

  <div class="card">
    <h2>Rides</h2>
    <div class="scroll"><table><thead><tr><th>Destination</th><th>Vehicle</th><th>Seats</th><th>Creator</th><th>Status</th><th>Action</th></tr></thead><tbody id="rides-tb"></tbody></table></div>
  </div>

  <div class="card">
    <h2>Ride Rooms</h2>
    <div class="scroll"><table><thead><tr><th>Destination</th><th>Handshake</th><th>Members</th><th>Plate</th><th>Status</th><th>Action</th></tr></thead><tbody id="rooms-tb"></tbody></table></div>
  </div>

  <div class="card">
    <h2>Users</h2>
    <div class="scroll"><table><thead><tr><th>Alias</th><th>Phone</th><th>Campus</th><th>Geo</th><th>Strikes / Cooldown</th><th>Actions</th></tr></thead><tbody id="users-tb"></tbody></table></div>
  </div>
</div>

<script>
const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
async function api(url, opts={}) {
  const headers = Object.assign({'X-Admin-UI': '1'}, opts.headers || {});
  const r = await fetch(url, Object.assign({}, opts, { headers }));
  return r.json();
}
async function loadAll() {
  const d = await api('/admin/api/overview');
  const s = d.stats;
  document.getElementById('db-meta').textContent = `DB: ${s.db_path} (${s.db_size_kb} KB) · SNUC Email Required: ${s.require_snuc_email ? 'ON' : 'OFF'}`;
  document.getElementById('ann-input').value = d.announcement || '';
  document.getElementById('kpi-grid').innerHTML = [
    ['Users', s.total_users], ['Active Rides', s.active_rides], ['Open Rooms', s.open_rooms],
    ['Completed Trips', s.completed_trips], ['Cooldowns', s.active_cooldowns]
  ].map(([k,v]) => `<div class="card" style="margin:0"><div class="kpi-val">${v}</div><div class="kpi-lbl">${k}</div></div>`).join('');

  document.getElementById('resets-tb').innerHTML = (d.reset_requests || []).map(rr => `<tr>
    <td><strong>${esc(rr.phone_number)}</strong></td>
    <td>${esc(rr.user_alias || '—')}</td>
    <td class="muted">${esc(rr.note || '—')}</td>
    <td class="row">
      <button class="sm primary" onclick="genPin('${esc(rr.id)}')">Gen Temp PIN</button>
      <button class="sm" onclick="clearPin('${esc(rr.id)}')">Allow New PIN</button>
      <button class="sm danger" onclick="dismissReset('${esc(rr.id)}')">Dismiss</button>
    </td>
  </tr>`).join('') || '<tr><td colspan="4" class="muted">No pending passcode reset requests.</td></tr>';

  document.getElementById('rides-tb').innerHTML = d.rides.map(r => `<tr>
    <td><strong>${esc(r.destination)}</strong> ${r.women_only ? '<span class="pill pill-pink">Women-Only</span>' : ''}<div class="muted">${esc(r.note)}</div></td>
    <td>${esc(r.vehicle)}</td>
    <td>${esc(r.seats)}</td>
    <td>${esc(r.creator_alias)}<div class="muted">${esc(r.creator_phone)}</div></td>
    <td><span class="pill ${r.status==='ACTIVE'?'':'pill-warn'}">${esc(r.status)}</span></td>
    <td><button class="sm danger" onclick="delRide('${esc(r.id)}')">Delete</button></td>
  </tr>`).join('') || '<tr><td colspan="6" class="muted">No rides.</td></tr>';

  document.getElementById('rooms-tb').innerHTML = d.rooms.map(rm => `<tr>
    <td><strong>${esc(rm.destination)}</strong></td>
    <td>${esc(rm.handshake_code)}</td>
    <td>${rm.member_count} (${esc(rm.member_aliases)})</td>
    <td>${esc(rm.cab_plate)}</td>
    <td><span class="pill ${rm.status==='OPEN'?'':'pill-warn'}">${esc(rm.status)}</span></td>
    <td>${rm.status==='OPEN' ? `<button class="sm danger" onclick="closeRoom('${esc(rm.id)}')">Force Close</button>` : '—'}</td>
  </tr>`).join('') || '<tr><td colspan="6" class="muted">No rooms.</td></tr>';

  document.getElementById('users-tb').innerHTML = d.users.map(u => `<tr>
    <td><strong>${esc(u.alias)}</strong></td>
    <td>${esc(u.phone_number)}</td>
    <td>${esc(u.campus)}</td>
    <td>${u.geofence_verified ? '<span class="pill">Verified</span>' : '<span class="muted">No</span>'}</td>
    <td>${u.spam_strikes} strikes ${u.in_cooldown ? '<span class="pill pill-danger">Cooldown</span>' : ''}</td>
    <td class="row">
      ${u.in_cooldown ? `<button class="sm" onclick="clearCd('${esc(u.id)}')">Clear CD</button>` : `<button class="sm" onclick="addCd('${esc(u.id)}')">24h CD</button>`}
      <button class="sm danger" onclick="delUser('${esc(u.id)}')">Delete</button>
    </td>
  </tr>`).join('') || '<tr><td colspan="6" class="muted">No users.</td></tr>';
}
async function saveAnnouncement() {
  await api('/admin/api/announcement', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({announcement: document.getElementById('ann-input').value}) });
  loadAll();
}
async function clearAnnouncement() {
  document.getElementById('ann-input').value = '';
  await saveAnnouncement();
}
async function runPurge() { const r = await api('/admin/api/purge', {method:'POST'}); alert('Purged: ' + JSON.stringify(r.purged)); loadAll(); }
async function delRide(id) { if(confirm('Delete this ride?')) { await api('/admin/api/rides/'+id, {method:'DELETE'}); loadAll(); } }
async function closeRoom(id) { if(confirm('Force close this room?')) { await api('/admin/api/rooms/'+id+'/close', {method:'POST'}); loadAll(); } }
async function addCd(id) { await api('/admin/api/users/'+id+'/cooldown', {method:'POST'}); loadAll(); }
async function clearCd(id) { await api('/admin/api/users/'+id+'/clear-cooldown', {method:'POST'}); loadAll(); }
async function delUser(id) { if(confirm('Permanently delete this user and their rides?')) { await api('/admin/api/users/'+id, {method:'DELETE'}); loadAll(); } }
async function genPin(id) { const r = await api('/admin/api/resets/'+id+'/temp-pin', {method:'POST'}); if(r.temp_pin) alert('Temporary 4-digit PIN for ' + r.phone_number + ': ' + r.temp_pin); loadAll(); }
async function clearPin(id) { await api('/admin/api/resets/'+id+'/clear-pin', {method:'POST'}); alert('Passcode cleared — user can now set a new 4-digit PIN on next login.'); loadAll(); }
async function dismissReset(id) { await api('/admin/api/resets/'+id+'/dismiss', {method:'POST'}); loadAll(); }
loadAll();
</script>
</body>
</html>
"""
