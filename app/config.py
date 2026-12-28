"""Central configuration for the SSN/SNUC Privacy-First Carpool PWA.

All values come from environment variables (optionally loaded from a local `.env`).
Security-relevant defaults are fail-safe:
- Dev Campus Sandbox login is FORCE-DISABLED whenever Microsoft Entra ID is configured,
  so a copied `.env` can never leave an email-impersonation backdoor open in production.
- Default (public) secrets trigger a loud warning; set APP_ENV=production to make them fatal.
"""

from __future__ import annotations

import os
import warnings
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"


def _load_dotenv() -> None:
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key and key not in os.environ:
            os.environ[key] = val


_load_dotenv()


def _env_str(name: str, default: str = "") -> str:
    """Return a stripped env value; blank values fall back to the default."""
    val = os.environ.get(name, "").strip()
    return val if val else default


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name, "").strip().lower()
    if not val:
        return default
    return val in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


APP_ENV = _env_str("APP_ENV", "development").lower()
IS_PRODUCTION = APP_ENV in ("prod", "production")

_DEFAULT_PEPPER = "dev-ssn-snuc-ridesync-pepper-replace-in-prod-9f8e7d6c"
_DEFAULT_SESSION_SECRET = "dev-ssn-snuc-session-secret-replace-in-prod-1a2b3c4d"

APP_SECRET_PEPPER = _env_str("APP_SECRET_PEPPER", _DEFAULT_PEPPER)
SESSION_SECRET = _env_str("SESSION_SECRET", _DEFAULT_SESSION_SECRET)
APP_BASE_URL = _env_str("APP_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
COOKIE_SECURE = APP_BASE_URL.startswith("https://")

AZURE_CLIENT_ID = _env_str("AZURE_CLIENT_ID")
AZURE_CLIENT_SECRET = _env_str("AZURE_CLIENT_SECRET")
AZURE_TENANT_ID = _env_str("AZURE_TENANT_ID", "common")
# Optional pin-list of Entra tenant GUIDs (comma-separated). Strongly recommended when
# AZURE_TENANT_ID is `common`/`organizations` so foreign tenants cannot assert campus emails.
AZURE_ALLOWED_TENANT_IDS = tuple(
    t.strip().lower() for t in _env_str("AZURE_ALLOWED_TENANT_IDS").split(",") if t.strip()
)
# Personal Microsoft accounts (outlook.com etc.) tenant — never accepted.
MICROSOFT_CONSUMER_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad"
MULTI_TENANT_ALIASES = ("common", "organizations", "consumers")

ALLOWED_DOMAINS = tuple(
    d.strip().lower().lstrip("@")
    for d in _env_str("ALLOWED_DOMAINS", "snuchennai.edu.in,ssn.edu.in").split(",")
    if d.strip()
)

MICROSOFT_AUTH_CONFIGURED = bool(AZURE_CLIENT_ID and AZURE_CLIENT_SECRET)
# Dev sandbox is only ever available when Microsoft auth is NOT configured.
ENABLE_DEV_AUTH = (not MICROSOFT_AUTH_CONFIGURED) and _env_bool("ENABLE_DEV_AUTH", True)

_db_raw = Path(_env_str("DB_PATH", "ridesync.db"))
DB_PATH = _db_raw if _db_raw.is_absolute() else (BASE_DIR / _db_raw)
HOST = _env_str("HOST", "127.0.0.1")
PORT = _env_int("PORT", 8000)

USING_DEFAULT_SECRETS = (
    APP_SECRET_PEPPER == _DEFAULT_PEPPER or SESSION_SECRET == _DEFAULT_SESSION_SECRET
)
if USING_DEFAULT_SECRETS:
    _msg = (
        "APP_SECRET_PEPPER / SESSION_SECRET are using public development defaults. "
        "Set long random values in .env before any real deployment."
    )
    if IS_PRODUCTION:
        raise RuntimeError(_msg)
    if MICROSOFT_AUTH_CONFIGURED:
        warnings.warn(_msg, RuntimeWarning, stacklevel=1)
if IS_PRODUCTION and APP_SECRET_PEPPER == SESSION_SECRET:
    raise RuntimeError("APP_SECRET_PEPPER and SESSION_SECRET must be different values.")

# One-time Campus Geofence Verification (coordinates checked in memory, never stored)
CAMPUS_GEOFENCE_LAT = _env_float("CAMPUS_GEOFENCE_LAT", 12.7520)
CAMPUS_GEOFENCE_LNG = _env_float("CAMPUS_GEOFENCE_LNG", 80.1973)
CAMPUS_GEOFENCE_RADIUS_M = _env_int("CAMPUS_GEOFENCE_RADIUS_M", 1500)  # 1.5 km covers SSN & SNUC
CAMPUS_GEOFENCE_MAX_ACCURACY_M = _env_int("CAMPUS_GEOFENCE_MAX_ACCURACY_M", 500)
GEOFENCE_VALID_HOURS = _env_int("GEOFENCE_VALID_HOURS", 12)
GEOFENCE_MAX_CHECKS_PER_WINDOW = _env_int("GEOFENCE_MAX_CHECKS_PER_WINDOW", 6)
GEOFENCE_RATE_WINDOW_MINUTES = _env_int("GEOFENCE_RATE_WINDOW_MINUTES", 10)
ENFORCE_GEOFENCE = _env_bool("ENFORCE_GEOFENCE", True)

# Product Constants
VEHICLE_TYPES = ("TAXI", "AUTO")
PREFERRED_APPS = ("TAXI", "AUTO", "ANY", "UBER", "OLA", "RAPIDO")
CUSTOM_SPOT_MAX_LENGTH = 48
CHECKIN_WINDOW_MINUTES = 30
REQUIRE_SNUC_EMAIL = _env_bool("REQUIRE_SNUC_EMAIL", False)
SNUC_EMAIL_REGEX = r"^[a-zA-Z][a-zA-Z.]*[0-9]{8}@snuchennai\.edu\.in$"
INDIAN_MOBILE_REGEX = r"^[6-9][0-9]{9}$"
PASSCODE_REGEX = r"^[0-9]{4}$"
PASSCODE_MAX_ATTEMPTS = _env_int("PASSCODE_MAX_ATTEMPTS", 5)
PASSCODE_LOCKOUT_MINUTES = _env_int("PASSCODE_LOCKOUT_MINUTES", 10)
VALID_TABS = ("browse", "post", "radar", "room")
ACTION_LOG_RETENTION_DAYS = _env_int("ACTION_LOG_RETENTION_DAYS", 14)
ACTION_LOG_MAX_RETURN = _env_int("ACTION_LOG_MAX_RETURN", 50)
ADMIN_HOST = _env_str("ADMIN_HOST", "127.0.0.1")
ADMIN_PORT = _env_int("ADMIN_PORT", 8081)

# Web Push (VAPID) — optional; enables OS notification-bar alerts even when app is closed.
VAPID_PUBLIC_KEY = _env_str("VAPID_PUBLIC_KEY")
VAPID_PRIVATE_KEY = _env_str("VAPID_PRIVATE_KEY")
VAPID_SUBJECT = _env_str("VAPID_SUBJECT", "mailto:ridesync@snuchennai.edu.in")

# Anti-Spam & Lifecycle Constants (easy to tune in one place)
MAX_SPOT_SWITCHES_PER_HOUR = 2
SPOT_SWITCH_WINDOW_MINUTES = 60
SPOT_SWITCH_COOLDOWN_MINUTES = 15
MAX_PENDING_JOIN_REQUESTS = 3
CHAT_RATE_LIMIT_PER_MIN = 10
CHAT_MAX_LENGTH = 280
K_ANONYMITY_THRESHOLD = 3
RIDE_MAX_TTL_HOURS = 24 * 31  # Allow scheduling rides up to 30+ days ahead (never in the past)
POST_TRIP_PURGE_HOURS = 6
COMPLETED_ROOM_PURGE_MINUTES = 30  # accelerated purge after a room is marked COMPLETED
GRACEFUL_CANCEL_MINUTES = 60
LATE_CANCEL_STRIKE_THRESHOLD = 3  # late cancels within the rolling window -> 1 spam strike
LATE_CANCEL_WINDOW_DAYS = 7
CONSENSUS_FLAG_THRESHOLD = 2
CONSENSUS_FLAG_WINDOW_DAYS = 7
COOLDOWN_ESCALATION_HOURS = (24, 72, 168)  # 24h -> 72h -> 7 days
FLAG_REASONS = ("NO_SHOW", "LATE_CANCEL", "SPAM", "HARASSMENT", "UNSAFE", "OTHER")
ALIAS_MAX_LENGTH = 24
SESSION_COOKIE_NAME = "ridesync_session"
OAUTH_STATE_COOKIE = "ridesync_oauth_state"
OAUTH_STATE_MAX_AGE_SECONDS = 600
SESSION_MAX_AGE_SECONDS = 60 * 60 * 24 * 30  # 30 days
