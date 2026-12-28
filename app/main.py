"""Starlette ASGI Application Factory for RideSync (SSN / SNUC).

Modular route handlers live in `app/routes/{auth,rides,rooms}.py`.
Strictly peer-to-peer ride coordination leaving SSN Main Gate (no fares, no booking, no Own Car).
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles

from . import antispam, auth, config
from .database import Database
from .realtime import RoomHub
from .routes import auth as auth_routes
from .routes import push as push_routes
from .routes import rides as ride_routes
from .routes import rooms as room_routes

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not auth.is_trusted_origin(request):
            return JSONResponse({"error": "Untrusted request origin."}, status_code=403)
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", CSP_POLICY)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        path = request.url.path
        if path.startswith("/static/js/") or path.startswith("/static/css/"):
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
        return response


async def healthz(request: Request) -> JSONResponse:
    """Lightweight liveness + SQLite readiness check for systemd / uptime monitors."""
    try:
        with request.app.state.db.connection() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        return JSONResponse({"ok": False, "db": "error"}, status_code=503)
    return JSONResponse({"ok": True, "db": "ok"})


async def serve_index(request: Request) -> Response:
    index_path = config.STATIC_DIR / "index.html"
    if not index_path.exists():
        return JSONResponse({"error": "Frontend static/index.html not found."}, status_code=404)
    return FileResponse(str(index_path), headers={"Cache-Control": "no-cache"})


async def serve_manifest(request: Request) -> Response:
    manifest_path = config.STATIC_DIR / "manifest.webmanifest"
    if not manifest_path.exists():
        return JSONResponse({"error": "manifest.webmanifest not found."}, status_code=404)
    return FileResponse(
        str(manifest_path),
        media_type="application/manifest+json",
        headers={"Cache-Control": "no-cache"},
    )


async def serve_sw(request: Request) -> Response:
    sw_path = config.STATIC_DIR / "sw.js"
    if not sw_path.exists():
        return JSONResponse({"error": "sw.js not found."}, status_code=404)
    return FileResponse(
        str(sw_path),
        media_type="application/javascript",
        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
    )


def create_app(
    db_path: Path | str | None = None,
    purge_interval_seconds: int = 300,
) -> Starlette:
    """Create a configured Starlette ASGI application with isolated DB & RoomHub."""
    db = Database(db_path)
    hub = RoomHub()

    @contextlib.asynccontextmanager
    async def lifespan(starlette_app: Starlette):
        db.purge_expired()
        purge_task: asyncio.Task | None = None

        async def _periodic_purge() -> None:
            while True:
                await asyncio.sleep(purge_interval_seconds)
                with contextlib.suppress(Exception):
                    db.purge_expired()

        if purge_interval_seconds > 0:
            purge_task = asyncio.create_task(_periodic_purge())
        try:
            yield
        finally:
            if purge_task:
                purge_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await purge_task

    async def handle_antispam_error(request: Request, exc: antispam.AntiSpamError) -> JSONResponse:
        return JSONResponse({"error": exc.message}, status_code=exc.status_code)

    routes = [
        # PWA shell, healthcheck & manifest
        Route("/", serve_index, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/r/{ride_id}", ride_routes.share_ride_redirect, methods=["GET"]),
        Route("/manifest.webmanifest", serve_manifest, methods=["GET"]),
        Route("/sw.js", serve_sw, methods=["GET"]),
        # Auth, Passcode, Geofence & Cloud State
        Route("/api/auth/config", auth_routes.auth_config, methods=["GET"]),
        Route("/api/auth/check-phone", auth_routes.check_phone, methods=["POST"]),
        Route("/api/auth/login", auth_routes.snuc_login, methods=["POST"]),
        Route("/api/auth/forgot-request", auth_routes.forgot_passcode_request, methods=["POST"]),
        Route("/api/auth/forgot-reset", auth_routes.forgot_passcode_self_reset, methods=["POST"]),
        Route("/auth/microsoft/login", auth_routes.microsoft_login, methods=["GET"]),
        Route("/auth/microsoft/callback", auth_routes.microsoft_callback, methods=["GET"]),
        Route("/api/auth/dev-login", auth_routes.dev_login, methods=["POST"]),
        Route("/api/auth/verify-location", auth_routes.verify_location, methods=["POST"]),
        Route("/api/auth/logout", auth_routes.logout, methods=["POST"]),
        Route("/api/me", auth_routes.get_me, methods=["GET"]),
        Route("/api/me", auth_routes.delete_me, methods=["DELETE"]),
        Route("/api/me/alias", auth_routes.update_alias, methods=["PATCH"]),
        Route("/api/me/phone", auth_routes.update_phone_route, methods=["PATCH"]),
        Route("/api/me/state", auth_routes.update_cloud_state, methods=["PATCH"]),
        Route("/api/me/activity", auth_routes.get_my_activity, methods=["GET"]),
        Route("/api/me/data-audit", auth_routes.data_audit, methods=["GET"]),
        # Web Push (VAPID)
        Route("/api/push/public-key", push_routes.push_public_key, methods=["GET"]),
        Route("/api/push/subscribe", push_routes.subscribe_push, methods=["POST"]),
        Route("/api/push/subscribe", push_routes.unsubscribe_push, methods=["DELETE"]),
        # Catalog & Pulse
        Route("/api/catalog", ride_routes.get_catalog, methods=["GET"]),
        Route("/api/pulse", ride_routes.get_pulse, methods=["GET"]),
        # Rides, Custom Destinations, Blind Radar, Merges & Waitlist
        Route("/api/rides/public", ride_routes.list_public_rides_endpoint, methods=["GET"]),
        Route("/api/rides", ride_routes.create_ride, methods=["POST"]),
        Route("/api/rides/mine", ride_routes.get_my_rides, methods=["GET"]),
        Route("/api/rides/{ride_id}/heartbeat", ride_routes.heartbeat_ride, methods=["POST"]),
        Route("/api/rides/{ride_id}", ride_routes.delete_ride, methods=["DELETE"]),
        Route("/api/rides/{ride_id}/request", ride_routes.create_join_request, methods=["POST"]),
        Route("/api/requests/{req_id}/dm", ride_routes.get_request_dm, methods=["GET"]),
        Route("/api/requests/{req_id}/dm", ride_routes.post_request_dm, methods=["POST"]),
        Route("/api/requests/{req_id}/confirm", ride_routes.confirm_join_request, methods=["POST"]),
        Route("/api/requests/{req_id}/respond", ride_routes.respond_join_request, methods=["POST"]),
        Route("/api/requests/{req_id}", ride_routes.cancel_join_request, methods=["DELETE"]),
        Route("/api/rides/{ride_id}/waitlist", ride_routes.join_waitlist, methods=["POST"]),
        Route("/api/rides/{ride_id}/waitlist", ride_routes.leave_waitlist, methods=["DELETE"]),
        # Active Ride Room & Realtime
        Route("/api/rooms/active", room_routes.get_active_room, methods=["GET"]),
        Route("/api/rooms/{room_id}/messages", room_routes.post_room_message, methods=["POST"]),
        Route("/api/rooms/{room_id}/roll-call", room_routes.update_roll_call, methods=["PATCH"]),
        Route("/api/rooms/{room_id}/check-in", room_routes.check_in_member, methods=["POST"]),
        Route("/api/rooms/{room_id}/cab-plate", room_routes.update_cab_plate, methods=["PATCH"]),
        Route("/api/rooms/{room_id}/complete", room_routes.complete_room, methods=["POST"]),
        Route("/api/rooms/{room_id}/leave", room_routes.leave_room, methods=["POST"]),
        Route("/api/rooms/{room_id}/flag", room_routes.flag_room_member, methods=["POST"]),
        WebSocketRoute("/ws/rooms/{room_id}", room_routes.room_websocket),
        # Static assets
        Mount("/static", app=StaticFiles(directory=str(config.STATIC_DIR), check_dir=False), name="static"),
    ]

    application = Starlette(
        debug=False,
        routes=routes,
        lifespan=lifespan,
        middleware=[Middleware(SecurityHeadersMiddleware)],
        exception_handlers={antispam.AntiSpamError: handle_antispam_error},
    )
    application.state.db = db
    application.state.room_hub = hub
    return application


app = create_app()
