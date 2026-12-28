"""Zero-PII Microsoft Entra ID (OIDC) & Local Campus Sandbox Authentication.

Privacy Guarantee:
- Requests strictly `openid email` scopes from Microsoft Entra ID (zero Mail, OneDrive, Teams, or Graph access).
- Authorization Code flow + PKCE (S256) + signed one-time CSRF `state` cookie + ID-token `nonce`.
- Verifies the ID token RS256 signature against Microsoft's JWKS using `cryptography`, and validates
  `iss` (per-tenant v2.0 issuer), `tid` (consumer tenant rejected, optional tenant pinning), `aud`,
  `exp`/`nbf`/`iat` and `nonce`.
- Validates institutional domain (`@snuchennai.edu.in` / `@ssn.edu.in`).
- Immediately computes `HMAC-SHA256("ms:" + tid + ":" + oid, APP_SECRET_PEPPER)` and discards the raw
  email, name, claims and tokens (they never leave local scope and are never logged or stored).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
import unicodedata
import urllib.parse
from collections import defaultdict, deque
from datetime import timedelta
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from starlette.requests import HTTPConnection
from starlette.responses import Response

from . import config
from .database import Database, generate_default_alias, generate_id, iso_now, parse_iso, utcnow

OIDC_SCOPE = "openid email"  # Strictly minimal OIDC — zero Graph / Mail / OneDrive access
MICROSOFT_AUTHORITY = "https://login.microsoftonline.com"
_CLOCK_SKEW_SECONDS = 120
_JWKS_TTL_SECONDS = 3600
_JWKS_MIN_REFRESH_SECONDS = 60
_GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ALIAS_ALLOWED_RE = re.compile(r"[^A-Za-z0-9 _.\-]")
_SNUC_EMAIL_RE = re.compile(config.SNUC_EMAIL_REGEX, re.IGNORECASE)
_INDIAN_MOBILE_RE = re.compile(config.INDIAN_MOBILE_REGEX)
_PASSCODE_RE = re.compile(config.PASSCODE_REGEX)
_PBKDF2_ITERS = 200_000

_passcode_failures: dict[str, deque[float]] = defaultdict(deque)
_passcode_lock = threading.Lock()
_auth_ip_buckets: dict[str, deque[float]] = defaultdict(deque)
_auth_ip_lock = threading.Lock()


def check_auth_endpoint_rate_limit(key: str, max_hits: int = 12, window_seconds: float = 600.0) -> None:
    """Rate-limit unauthenticated auth endpoints (check-phone, forgot-request, forgot-reset)."""
    now = time.monotonic()
    with _auth_ip_lock:
        bucket = _auth_ip_buckets[key]
        while bucket and (now - bucket[0]) >= window_seconds:
            bucket.popleft()
        if len(bucket) >= max_hits:
            raise AuthError("Too many requests. Please wait a few minutes and try again.", status_code=429)
        bucket.append(now)
        if len(_auth_ip_buckets) > 2000:
            for k in [kk for kk, v in _auth_ip_buckets.items() if not v or now - v[-1] >= window_seconds]:
                _auth_ip_buckets.pop(k, None)

_session_signer = URLSafeTimedSerializer(config.SESSION_SECRET, salt="ridesync-session-v1")
_oauth_signer = URLSafeTimedSerializer(config.SESSION_SECRET, salt="ridesync-oauth-v1")
_jwks_cache: dict[str, Any] = {"keys": [], "fetched_at": 0.0}


class AuthError(ValueError):
    """Raised for any authentication failure. Message is safe to show to the user."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Hashing & domain validation
# ---------------------------------------------------------------------------


def compute_subject_hmac(raw_subject: str) -> str:
    """Compute irreversible HMAC-SHA256 hash so no PII is ever persisted."""
    normalized = raw_subject.strip().lower().encode("utf-8")
    pepper = config.APP_SECRET_PEPPER.encode("utf-8")
    return hmac.new(pepper, normalized, hashlib.sha256).hexdigest()


def extract_campus_from_email(email: str) -> str | None:
    """Validate that an email belongs to an allowed SSN/SNUC domain and return campus tag."""
    if not isinstance(email, str):
        return None
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or cleaned.count("@") != 1 or any(c.isspace() for c in cleaned):
        return None
    local_part, domain = cleaned.split("@", 1)
    if not local_part or not re.fullmatch(r"[a-z0-9._%+\-]+", local_part):
        return None
    if domain not in config.ALLOWED_DOMAINS:
        return None
    if domain == "snuchennai.edu.in" or domain.endswith(".snuchennai.edu.in"):
        return "SNUC"
    if domain == "ssn.edu.in" or domain.endswith(".ssn.edu.in"):
        return "SSN"
    return domain.split(".")[0].upper()[:12]


def sanitize_alias(alias: str | None, *, required: bool = False) -> str | None:
    """Normalize a user-chosen alias (2-24 chars of letters/digits/space/_ . -).

    Returns None for empty input when not `required`; raises AuthError when invalid.
    Aliases are display-only pseudonyms; HTML-significant characters are stripped.
    """
    raw = unicodedata.normalize("NFKC", alias or "")
    cleaned = _ALIAS_ALLOWED_RE.sub("", raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()[: config.ALIAS_MAX_LENGTH].strip()
    if not cleaned:
        if required:
            raise AuthError(f"Alias must be 2-{config.ALIAS_MAX_LENGTH} letters/digits.")
        return None
    if len(cleaned) < 2:
        raise AuthError(f"Alias must be 2-{config.ALIAS_MAX_LENGTH} letters/digits.")
    return cleaned


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    rem = len(data) % 4
    if rem:
        data += "=" * (4 - rem)
    return base64.urlsafe_b64decode(data.encode("ascii"))


# ---------------------------------------------------------------------------
# Microsoft Entra ID OIDC
# ---------------------------------------------------------------------------


def microsoft_redirect_uri() -> str:
    return f"{config.APP_BASE_URL}/auth/microsoft/callback"


def create_microsoft_login_url() -> tuple[str, str]:
    """Generate a PKCE-hardened Entra ID authorization URL + signed state cookie value.

    Store the second value with `set_oauth_state_cookie(response, value)`.
    """
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)  # 86 chars (RFC 7636: 43-128)
    code_challenge = _b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())

    params = {
        "client_id": config.AZURE_CLIENT_ID,
        "response_type": "code",
        "redirect_uri": microsoft_redirect_uri(),
        "response_mode": "query",
        "scope": OIDC_SCOPE,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    auth_url = (
        f"{MICROSOFT_AUTHORITY}/{urllib.parse.quote(config.AZURE_TENANT_ID, safe='')}/oauth2/v2.0/authorize?"
        + urllib.parse.urlencode(params)
    )
    signed_cookie = _oauth_signer.dumps(
        {"state": state, "nonce": nonce, "code_verifier": code_verifier}
    )
    return auth_url, signed_cookie


def set_oauth_state_cookie(response: Response, signed_value: str) -> None:
    # SameSite=Lax is required: the callback is a top-level cross-site GET from Microsoft.
    response.set_cookie(
        key=config.OAUTH_STATE_COOKIE,
        value=signed_value,
        max_age=config.OAUTH_STATE_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=config.COOKIE_SECURE,
        path="/auth/microsoft",
    )


def clear_oauth_state_cookie(response: Response) -> None:
    """Always call on the callback response (success or failure): the state is one-time."""
    response.delete_cookie(
        key=config.OAUTH_STATE_COOKIE,
        path="/auth/microsoft",
        secure=config.COOKIE_SECURE,
        httponly=True,
        samesite="lax",
    )


async def _fetch_microsoft_jwks(force_refresh: bool = False) -> list[dict[str, Any]]:
    now = time.time()
    age = now - _jwks_cache["fetched_at"]
    if _jwks_cache["keys"] and (age < _JWKS_TTL_SECONDS) and not (
        force_refresh and age > _JWKS_MIN_REFRESH_SECONDS
    ):
        return _jwks_cache["keys"]
    url = f"{MICROSOFT_AUTHORITY}/{urllib.parse.quote(config.AZURE_TENANT_ID, safe='')}/discovery/v2.0/keys"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            keys = resp.json().get("keys", [])
    except (httpx.HTTPError, ValueError) as exc:
        if _jwks_cache["keys"]:
            return _jwks_cache["keys"]
        raise AuthError("Could not reach Microsoft to verify sign-in. Try again shortly.") from exc
    if not isinstance(keys, list):
        raise AuthError("Microsoft returned an invalid signing key set.")
    _jwks_cache["keys"] = keys
    _jwks_cache["fetched_at"] = now
    return keys


def _decode_jwt_parts(id_token: str) -> tuple[dict, dict, bytes, bytes]:
    if not isinstance(id_token, str):
        raise AuthError("Malformed ID token")
    parts = id_token.split(".")
    if len(parts) != 3:
        raise AuthError("Malformed ID token")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except (ValueError, UnicodeError) as exc:
        raise AuthError("Malformed ID token") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise AuthError("Malformed ID token")
    return header, payload, signature, f"{header_b64}.{payload_b64}".encode("ascii")


def _validate_issuer_and_tenant(payload: dict[str, Any]) -> str:
    tid = str(payload.get("tid") or "").lower()
    if not _GUID_RE.match(tid):
        raise AuthError("ID token is missing a valid tenant id.")
    if tid == config.MICROSOFT_CONSUMER_TENANT_ID:
        raise AuthError("Personal Microsoft accounts are not allowed. Use your campus account.")
    if payload.get("iss") != f"{MICROSOFT_AUTHORITY}/{tid}/v2.0":
        raise AuthError("Invalid token issuer.")
    configured = config.AZURE_TENANT_ID.lower()
    if configured not in config.MULTI_TENANT_ALIASES and configured != tid:
        raise AuthError("Account belongs to an unexpected Microsoft tenant.")
    if config.AZURE_ALLOWED_TENANT_IDS and tid not in config.AZURE_ALLOWED_TENANT_IDS:
        raise AuthError("Account belongs to a Microsoft tenant that is not allowed.")
    return tid


def _verify_rs256_jwt(id_token: str, jwks: list[dict[str, Any]], expected_nonce: str) -> dict[str, Any]:
    """Verify Microsoft OIDC RS256 ID token signature, iss/tid, aud, exp/nbf/iat and nonce."""
    header, payload, signature, signing_input = _decode_jwt_parts(id_token)

    if header.get("alg") != "RS256":
        raise AuthError("Unsupported JWT signing algorithm")

    kid = header.get("kid")
    jwk = next((k for k in jwks if isinstance(k, dict) and kid and k.get("kid") == kid), None)
    if not jwk:
        raise AuthError("Signing key not found in Microsoft JWKS")
    if jwk.get("kty") != "RSA" or jwk.get("use", "sig") != "sig":
        raise AuthError("Unsupported signing key type")

    try:
        n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
        pub_key = rsa.RSAPublicNumbers(e, n).public_key()
        pub_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise AuthError("ID token signature verification failed") from exc
    except (KeyError, ValueError, TypeError) as exc:
        raise AuthError("Invalid Microsoft signing key") from exc

    now = int(time.time())
    try:
        exp = int(payload.get("exp", 0))
        nbf = int(payload.get("nbf", 0) or 0)
        iat = int(payload.get("iat", 0) or 0)
    except (TypeError, ValueError) as exc:
        raise AuthError("Invalid token timestamps") from exc
    if exp <= 0 or exp < now - _CLOCK_SKEW_SECONDS:
        raise AuthError("Microsoft ID token expired")
    if nbf and nbf > now + _CLOCK_SKEW_SECONDS:
        raise AuthError("Microsoft ID token not yet valid")
    if iat and iat > now + _CLOCK_SKEW_SECONDS:
        raise AuthError("Microsoft ID token issued in the future")

    aud = payload.get("aud")
    aud_ok = aud == config.AZURE_CLIENT_ID or (
        isinstance(aud, list) and config.AZURE_CLIENT_ID in aud and len(aud) == 1
    )
    if not config.AZURE_CLIENT_ID or not aud_ok:
        raise AuthError("Invalid token audience")

    token_nonce = payload.get("nonce")
    if not isinstance(token_nonce, str) or not expected_nonce or not hmac.compare_digest(
        token_nonce.encode("utf-8"), expected_nonce.encode("utf-8")
    ):
        raise AuthError("OAuth nonce mismatch")

    _validate_issuer_and_tenant(payload)
    return payload


async def exchange_microsoft_code(code: str, oauth_cookie: str, returned_state: str) -> tuple[str, str]:
    """Exchange OAuth code for verified (subject_hmac, campus) and immediately discard PII.

    Raises AuthError (subclass of ValueError) with a user-safe message on any failure.
    """
    if not (config.AZURE_CLIENT_ID and config.AZURE_CLIENT_SECRET):
        raise AuthError("Microsoft sign-in is not configured on this server.")
    if not code or not oauth_cookie or not returned_state:
        raise AuthError("Login session expired. Please try signing in again.")
    try:
        saved = _oauth_signer.loads(oauth_cookie, max_age=config.OAUTH_STATE_MAX_AGE_SECONDS)
    except (BadSignature, SignatureExpired) as exc:
        raise AuthError("Login session expired. Please try signing in again.") from exc
    if not isinstance(saved, dict) or not all(
        isinstance(saved.get(k), str) and saved.get(k) for k in ("state", "nonce", "code_verifier")
    ):
        raise AuthError("Login session expired. Please try signing in again.")

    if not hmac.compare_digest(saved["state"].encode("utf-8"), str(returned_state).encode("utf-8")):
        raise AuthError("OAuth state verification failed.")

    token_url = f"{MICROSOFT_AUTHORITY}/{urllib.parse.quote(config.AZURE_TENANT_ID, safe='')}/oauth2/v2.0/token"
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            resp = await client.post(
                token_url,
                data={
                    "client_id": config.AZURE_CLIENT_ID,
                    "client_secret": config.AZURE_CLIENT_SECRET,
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": microsoft_redirect_uri(),
                    "code_verifier": saved["code_verifier"],
                    "scope": OIDC_SCOPE,
                },
                headers={"Accept": "application/json"},
            )
    except httpx.HTTPError as exc:
        raise AuthError("Could not reach Microsoft to complete sign-in.") from exc
    if resp.status_code != 200:
        raise AuthError("Microsoft token exchange failed. Check Azure App Registration.")
    try:
        id_token = resp.json().get("id_token")
    except ValueError as exc:
        raise AuthError("Microsoft returned an invalid token response.") from exc
    del resp  # drop access token / raw response from scope immediately
    if not id_token:
        raise AuthError("Microsoft did not return an ID token.")

    header, _, _, _ = _decode_jwt_parts(id_token)
    jwks = await _fetch_microsoft_jwks()
    if not any(isinstance(k, dict) and k.get("kid") == header.get("kid") for k in jwks):
        jwks = await _fetch_microsoft_jwks(force_refresh=True)  # key rotation
    claims = _verify_rs256_jwt(id_token, jwks, saved["nonce"])

    # Reject emails Microsoft marks as coming from an unverified domain (spoofing defence).
    if claims.get("xms_edov") is False or str(claims.get("xms_edov", "")).lower() == "false":
        raise AuthError("Your account email domain is not verified by Microsoft.")

    # Extract email strictly in memory to verify campus domain, then discard.
    email = claims.get("email") or claims.get("preferred_username") or ""
    campus = extract_campus_from_email(email if isinstance(email, str) else "")
    if not campus:
        raise AuthError(
            f"Only institutional accounts ({', '.join('@' + d for d in config.ALLOWED_DOMAINS)}) are allowed."
        )

    stable_sub = claims.get("oid") or claims.get("sub")
    if not stable_sub:
        raise AuthError("Microsoft did not return a stable account identifier.")
    subject_hmac = compute_subject_hmac(f"ms:{claims['tid']}:{stable_sub}")
    # Raw email, claims and tokens go out of scope here and are never stored or logged.
    del email, claims, id_token
    return subject_hmac, campus


def validate_snuc_email_regex(email: str) -> str:
    """Validate SNUC institutional email format."""
    if not isinstance(email, str):
        raise AuthError("Enter your official SNUC college mail.")
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not _SNUC_EMAIL_RE.fullmatch(cleaned):
        raise AuthError("Please enter your official SNUC college mail.")
    return cleaned


def normalize_indian_phone(phone: str) -> tuple[str, str]:
    """Validate a 10-digit Indian mobile number and return (normalized +91..., phone_hmac)."""
    if not isinstance(phone, str):
        raise AuthError("Enter a valid 10-digit Indian mobile number.")
    digits = re.sub(r"[\s\-().+]", "", phone.strip())
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]
    if not _INDIAN_MOBILE_RE.fullmatch(digits):
        raise AuthError("Enter a valid 10-digit Indian mobile number (starting with 6-9).")
    normalized = f"+91{digits}"
    return normalized, compute_subject_hmac(f"phone:{normalized}")


def hash_passcode(pin: str) -> str:
    """Validate a 4-digit numeric passcode and return a salted PBKDF2-SHA256 hash."""
    cleaned = str(pin or "").strip()
    if not _PASSCODE_RE.fullmatch(cleaned):
        raise AuthError("Passcode must be exactly 4 digits (0-9).", status_code=400)
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", cleaned.encode("utf-8"), salt, _PBKDF2_ITERS)
    return f"pbkdf2_sha256${_PBKDF2_ITERS}${salt.hex()}${dk.hex()}"


def verify_passcode(pin: str, stored_hash: str) -> bool:
    """Constant-time verification of a 4-digit passcode against a stored PBKDF2 hash."""
    cleaned = str(pin or "").strip()
    if not cleaned or not stored_hash:
        return False
    try:
        algo, iters_s, salt_hex, dk_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", cleaned.encode("utf-8"), bytes.fromhex(salt_hex), int(iters_s))
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def _check_passcode_lockout(phone_hmac: str) -> None:
    window_s = config.PASSCODE_LOCKOUT_MINUTES * 60.0
    now = time.monotonic()
    with _passcode_lock:
        bucket = _passcode_failures[phone_hmac]
        while bucket and (now - bucket[0]) >= window_s:
            bucket.popleft()
        if len(bucket) >= config.PASSCODE_MAX_ATTEMPTS:
            raise AuthError(
                f"Too many wrong passcodes. Try again in {config.PASSCODE_LOCKOUT_MINUTES} minutes or reset your passcode.",
                status_code=429,
            )


def _record_passcode_failure(phone_hmac: str) -> None:
    with _passcode_lock:
        _passcode_failures[phone_hmac].append(time.monotonic())


def _clear_passcode_failures(phone_hmac: str) -> None:
    with _passcode_lock:
        _passcode_failures.pop(phone_hmac, None)


def reset_passcode_rate_limits() -> None:
    """Helper for automated tests."""
    with _passcode_lock:
        _passcode_failures.clear()
    with _auth_ip_lock:
        _auth_ip_buckets.clear()


def check_phone_status(db: Database, phone: str) -> dict:
    """Check whether a mobile number is already registered and whether it needs a passcode."""
    _, phone_hmac = normalize_indian_phone(phone)
    with db.connection() as conn:
        row = conn.execute(
            "SELECT id, passcode_hash FROM anon_users WHERE phone_hmac = ?", (phone_hmac,)
        ).fetchone()
    if not row:
        return {"exists": False, "needs_passcode_setup": True}
    return {"exists": True, "needs_passcode_setup": not bool(row["passcode_hash"])}


def request_passcode_reset(db: Database, phone: str, note: str = "") -> dict:
    """Record a passcode reset request for the Admin Panel queue."""
    normalized_phone, phone_hmac = normalize_indian_phone(phone)
    clean_note = str(note or "").strip()[:140]
    now_iso = iso_now()
    with db.connection() as conn:
        user = conn.execute("SELECT id FROM anon_users WHERE phone_hmac = ?", (phone_hmac,)).fetchone()
        existing = conn.execute(
            "SELECT id FROM passcode_reset_requests WHERE phone_hmac = ? AND status = 'PENDING'",
            (phone_hmac,),
        ).fetchone()
        if existing:
            return {"ok": True, "request_id": existing["id"], "already_pending": True}
        req_id = generate_id("rst")
        conn.execute(
            """
            INSERT INTO passcode_reset_requests (id, user_id, phone_number, phone_hmac, note, status, created_at)
            VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
            """,
            (req_id, user["id"] if user else None, normalized_phone, phone_hmac, clean_note, now_iso),
        )
    return {"ok": True, "request_id": req_id, "already_pending": False}


def self_reset_account_by_phone(db: Database, phone: str) -> list[str]:
    """Wipe a forgotten account's data so the user can re-register with a fresh 4-digit passcode.

    Blocks self-reset if the account is currently in an active anti-spam cooldown so
    penalized accounts cannot evade cooldowns by wiping and re-registering.
    """
    _, phone_hmac = normalize_indian_phone(phone)
    with db.connection() as conn:
        row = conn.execute(
            "SELECT id, cooldown_until FROM anon_users WHERE phone_hmac = ?", (phone_hmac,)
        ).fetchone()
    if not row:
        return []
    cd = parse_iso(row["cooldown_until"])
    if cd and cd > utcnow():
        raise AuthError(
            "This account is in an active anti-spam cooldown and cannot self-reset. Contact Admin.",
            status_code=429,
        )
    _clear_passcode_failures(phone_hmac)
    return db.delete_user_account(row["id"])


def resolve_snuc_regex_login(
    db: Database,
    email: str | None,
    phone: str,
    custom_alias: str | None = None,
    passcode: str | None = None,
) -> dict:
    """Sign in or register using unique phone number + 4-digit passcode (+ optional SNUC email).

    Enforces unique `phone_hmac` across accounts, salted PBKDF2-SHA256 4-digit passcode
    verification with brute-force lockout, and email+phone consistency when email is given.
    """
    normalized_phone, phone_hmac = normalize_indian_phone(phone)
    raw_email = (email or "").strip()

    if config.REQUIRE_SNUC_EMAIL or raw_email:
        clean_email = validate_snuc_email_regex(raw_email)
        subject_hmac = compute_subject_hmac(f"snuc:{clean_email}")
        del clean_email  # Never stored or logged
    else:
        subject_hmac = phone_hmac

    try:
        clean_alias = sanitize_alias(custom_alias)
    except AuthError:
        clean_alias = None

    raw_pin = str(passcode).strip() if passcode is not None else ""
    now_iso = iso_now()

    with db.connection() as conn:
        by_subject = conn.execute(
            "SELECT * FROM anon_users WHERE subject_hmac = ?", (subject_hmac,)
        ).fetchone()
        by_phone = conn.execute(
            "SELECT * FROM anon_users WHERE phone_hmac = ?", (phone_hmac,)
        ).fetchone()

        if by_subject and by_phone and by_subject["id"] != by_phone["id"]:
            raise AuthError(
                "This mobile number is already registered to another account.",
                status_code=409,
            )

        existing = by_subject or by_phone
        if existing:
            stored_phone_hmac = existing["phone_hmac"]
            if stored_phone_hmac and not hmac.compare_digest(stored_phone_hmac, phone_hmac):
                raise AuthError(
                    "This SNUC email is already registered with a different phone number.",
                    status_code=403,
                )

            stored_pin_hash = existing["passcode_hash"]
            new_pin_hash = stored_pin_hash
            if stored_pin_hash:
                # SQLite-backed lockout check (survives restarts & syncs across admin process)
                locked_until = parse_iso(existing["pin_locked_until"])
                now_dt = utcnow()
                if locked_until and locked_until > now_dt:
                    raise AuthError(
                        f"Too many wrong passcodes. Try again in {config.PASSCODE_LOCKOUT_MINUTES} minutes or reset your passcode.",
                        status_code=429,
                    )
                if not raw_pin:
                    raise AuthError("Enter your 4-digit passcode.", status_code=401)
                if not verify_passcode(raw_pin, stored_pin_hash):
                    attempts = int(existing["failed_pin_attempts"] or 0) + 1
                    new_lock = (
                        (now_dt + timedelta(minutes=config.PASSCODE_LOCKOUT_MINUTES)).isoformat()
                        if attempts >= config.PASSCODE_MAX_ATTEMPTS
                        else None
                    )
                    conn.execute(
                        "UPDATE anon_users SET failed_pin_attempts = ?, pin_locked_until = ? WHERE id = ?",
                        (0 if new_lock else attempts, new_lock, existing["id"]),
                    )
                    conn.commit()
                    raise AuthError("Incorrect 4-digit passcode.", status_code=401)
                conn.execute(
                    "UPDATE anon_users SET failed_pin_attempts = 0, pin_locked_until = NULL WHERE id = ?",
                    (existing["id"],),
                )
            elif raw_pin:
                new_pin_hash = hash_passcode(raw_pin)

            new_alias = clean_alias or existing["alias"]
            conn.execute(
                """
                UPDATE anon_users
                SET phone_number = ?, phone_hmac = ?, passcode_hash = ?, alias = ?, last_seen_at = ?
                WHERE id = ?
                """,
                (normalized_phone, phone_hmac, new_pin_hash, new_alias, now_iso, existing["id"]),
            )
            row = conn.execute("SELECT * FROM anon_users WHERE id = ?", (existing["id"],)).fetchone()
            return dict(row)

        # New account registration
        new_pin_hash = hash_passcode(raw_pin) if raw_pin else None
        user_id = generate_id("u")
        conn.execute(
            """
            INSERT INTO anon_users (
                id, subject_hmac, campus, alias, phone_number, phone_hmac, passcode_hash,
                current_status, last_active_tab, last_seen_at, created_at
            )
            VALUES (?, ?, 'SNUC', ?, ?, ?, ?, 'IDLE', 'browse', ?, ?)
            """,
            (
                user_id,
                subject_hmac,
                clean_alias or generate_default_alias(),
                normalized_phone,
                phone_hmac,
                new_pin_hash,
                now_iso,
                now_iso,
            ),
        )
        row = conn.execute("SELECT * FROM anon_users WHERE id = ?", (user_id,)).fetchone()
        return dict(row)


def update_phone(db: Database, user_id: str, phone: str) -> dict:
    """Validate & update a signed-in user's unique phone number."""
    normalized_phone, phone_hmac = normalize_indian_phone(phone)
    with db.connection() as conn:
        conflict = conn.execute(
            "SELECT id FROM anon_users WHERE phone_hmac = ? AND id != ?",
            (phone_hmac, user_id),
        ).fetchone()
        if conflict:
            raise AuthError("This mobile number is already registered to another account.", status_code=409)
        conn.execute(
            "UPDATE anon_users SET phone_number = ?, phone_hmac = ?, last_seen_at = ? WHERE id = ?",
            (normalized_phone, phone_hmac, iso_now(), user_id),
        )
        row = conn.execute("SELECT * FROM anon_users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise AuthError("User not found.", status_code=404)
    return dict(row)


# ---------------------------------------------------------------------------
# Dev Campus Sandbox (only when Microsoft auth is NOT configured)
# ---------------------------------------------------------------------------


def resolve_dev_login(email: str) -> tuple[str, str]:
    """Validate a sandbox campus email and return (subject_hmac, campus). Email is discarded.

    Uses the same HMAC-SHA256 pepper hashing as production, namespaced with `dev:` so sandbox
    identities can never collide with (or take over) real Microsoft-backed accounts.
    """
    if not config.ENABLE_DEV_AUTH:
        raise AuthError("Dev sandbox sign-in is disabled on this server.")
    campus = extract_campus_from_email(email or "")
    if not campus:
        raise AuthError(
            f"Use an institutional email ({', '.join('@' + d for d in config.ALLOWED_DOMAINS)})."
        )
    return compute_subject_hmac(f"dev:{email.strip().lower()}"), campus


# ---------------------------------------------------------------------------
# One-Time Campus Geofence Verification (Zero Stored GPS Coordinates)
# ---------------------------------------------------------------------------


def haversine_distance_m(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    """Great-circle distance in meters between two WGS-84 coordinates."""
    r = 6_371_000.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lng2 - lng1)
    a = (
        math.sin(dphi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    )
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def get_geofence_expires_at(user: dict | None) -> str | None:
    if not user:
        return None
    verified_at = parse_iso(user.get("geofence_verified_at"))
    if not verified_at:
        return None
    exp = verified_at + timedelta(hours=config.GEOFENCE_VALID_HOURS)
    return exp.isoformat() if exp > utcnow() else None


def is_geofence_verified(user: dict | None) -> bool:
    """Return True when the user's one-time campus geofence check is still fresh."""
    return get_geofence_expires_at(user) is not None


def verify_campus_geofence(
    db: Database,
    user_id: str,
    lat: float,
    lng: float,
    accuracy_m: float | None = None,
) -> tuple[dict, float]:
    """Verify a one-time GPS ping is inside the SSN/SNUC campus geofence.

    Raw coordinates and accuracy are evaluated strictly in memory and NEVER stored
    or logged. Only `geofence_verified_at` (ISO UTC timestamp) is persisted.
    Returns `(updated_user_dict, distance_m)`. Raises `AuthError` on invalid input
    or out-of-geofence coordinates.
    """
    if not (math.isfinite(lat) and math.isfinite(lng)):
        raise AuthError("Invalid location coordinates.")
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
        raise AuthError("Location coordinates out of bounds.")

    if accuracy_m is not None:
        if not math.isfinite(accuracy_m) or accuracy_m < 0:
            raise AuthError("Invalid GPS accuracy value.")
        if accuracy_m > config.CAMPUS_GEOFENCE_MAX_ACCURACY_M:
            raise AuthError(
                f"GPS signal is too weak indoors (~{int(round(accuracy_m))}m accuracy). "
                f"Step near a window or outdoors for a lock within {config.CAMPUS_GEOFENCE_MAX_ACCURACY_M}m."
            )

    dist_m = haversine_distance_m(
        lat, lng, config.CAMPUS_GEOFENCE_LAT, config.CAMPUS_GEOFENCE_LNG
    )
    # Discard raw input values immediately after computing distance
    del lat, lng, accuracy_m

    if dist_m > config.CAMPUS_GEOFENCE_RADIUS_M:
        km = dist_m / 1000.0
        radius_km = config.CAMPUS_GEOFENCE_RADIUS_M / 1000.0
        raise AuthError(
            f"Outside SSN/SNUC campus area (~{km:.1f} km away). "
            f"You must be within {radius_km:.1f} km of campus to verify."
        )

    now_iso = iso_now()
    with db.connection() as conn:
        conn.execute(
            "UPDATE anon_users SET geofence_verified_at = ? WHERE id = ?",
            (now_iso, user_id),
        )
        row = conn.execute("SELECT * FROM anon_users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise AuthError("User not found.")
    return dict(row), dist_m


# ---------------------------------------------------------------------------
# Anonymous users & sessions
# ---------------------------------------------------------------------------


def upsert_anon_user(db: Database, subject_hmac: str, campus: str, custom_alias: str | None = None) -> dict:
    """Create or fetch an anonymous user row containing zero PII.

    An invalid custom alias is ignored here (login must not fail on a cosmetic field).
    """
    try:
        clean_alias = sanitize_alias(custom_alias)
    except AuthError:
        clean_alias = None
    with db.connection() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO anon_users (id, subject_hmac, campus, alias, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (generate_id("u"), subject_hmac, campus, clean_alias or generate_default_alias(), iso_now()),
        )
        row = conn.execute(
            "SELECT * FROM anon_users WHERE subject_hmac = ?", (subject_hmac,)
        ).fetchone()
        if clean_alias and clean_alias != row["alias"]:
            conn.execute("UPDATE anon_users SET alias = ? WHERE id = ?", (clean_alias, row["id"]))
            row = conn.execute("SELECT * FROM anon_users WHERE id = ?", (row["id"],)).fetchone()
        return dict(row)


def update_alias(db: Database, user_id: str, alias: str) -> dict:
    """Validate & persist a new alias. Raises AuthError (400) when invalid."""
    clean = sanitize_alias(alias, required=True)
    with db.connection() as conn:
        conn.execute("UPDATE anon_users SET alias = ? WHERE id = ?", (clean, user_id))
        row = conn.execute("SELECT * FROM anon_users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise AuthError("User not found.")
    return dict(row)


def set_session_cookie(response: Response, user_id: str) -> None:
    token = _session_signer.dumps({"uid": user_id})
    response.set_cookie(
        key=config.SESSION_COOKIE_NAME,
        value=token,
        max_age=config.SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=config.COOKIE_SECURE,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=config.SESSION_COOKIE_NAME,
        path="/",
        secure=config.COOKIE_SECURE,
        httponly=True,
        samesite="lax",
    )


def get_current_user(request: HTTPConnection, db: Database) -> dict | None:
    """Resolve the session cookie for a Request OR WebSocket into the anon user row."""
    cookie_val = request.cookies.get(config.SESSION_COOKIE_NAME)
    if not cookie_val:
        return None
    try:
        data = _session_signer.loads(cookie_val, max_age=config.SESSION_MAX_AGE_SECONDS)
    except (BadSignature, SignatureExpired):
        return None
    user_id = data.get("uid") if isinstance(data, dict) else None
    if not user_id or not isinstance(user_id, str):
        return None
    with db.connection() as conn:
        row = conn.execute("SELECT * FROM anon_users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None


def is_trusted_origin(conn: HTTPConnection) -> bool:
    """CSRF / cross-site WebSocket defence-in-depth for state-changing requests.

    Returns True when the Origin (or Referer) header is absent (non-browser clients, e.g. tests)
    or matches APP_BASE_URL / the request's own host. Returns False for foreign origins.
    """
    origin = conn.headers.get("origin")
    if not origin:
        referer = conn.headers.get("referer")
        if not referer:
            return True
        parsed = urllib.parse.urlsplit(referer)
        origin = f"{parsed.scheme}://{parsed.netloc}"
    origin = origin.rstrip("/").lower()
    if origin == "null":
        return False
    allowed = {config.APP_BASE_URL.lower()}
    host = conn.headers.get("host")
    if host:
        allowed.add(f"http://{host}".lower())
        allowed.add(f"https://{host}".lower())
    return origin in allowed


def build_data_audit_payload(db: Database, user: dict) -> dict:
    """Return the exact stored footprint for the user ('Inspect My Stored Data').

    Re-reads the row so the JSON mirrors precisely what SQLite holds right now.
    """
    with db.connection() as conn:
        fresh = conn.execute("SELECT * FROM anon_users WHERE id = ?", (user["id"],)).fetchone()
        u = dict(fresh) if fresh else dict(user)
        active_ride = conn.execute(
            """
            SELECT id, visibility, spot_code, custom_spot_label, pickup_zone, preferred_app,
                   party_size, total_seats, seats_taken, gender_pref, luggage_size, timing_flex,
                   note, window_start, window_end, status, room_id, created_at, expires_at
            FROM rides
            WHERE creator_id = ? AND status IN ('ACTIVE', 'FULL')
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (u["id"],),
        ).fetchone()
        room_membership = conn.execute(
            """
            SELECT rm.room_id, rm.role, rm.party_size, rm.drop_spot_code, rm.roll_call,
                   rm.delay_minutes, r.status AS room_status, r.expires_at
            FROM room_members rm
            JOIN ride_rooms r ON r.id = rm.room_id
            WHERE rm.user_id = ? AND r.status = 'OPEN'
            ORDER BY rm.joined_at DESC
            LIMIT 1
            """,
            (u["id"],),
        ).fetchone()
        counts = {
            "rides_in_db": conn.execute(
                "SELECT COUNT(*) FROM rides WHERE creator_id = ?", (u["id"],)
            ).fetchone()[0],
            "pending_requests": conn.execute(
                "SELECT COUNT(*) FROM join_requests WHERE requester_id = ? AND status = 'PENDING'",
                (u["id"],),
            ).fetchone()[0],
            "waitlist_watches": conn.execute(
                "SELECT COUNT(*) FROM waitlist_entries WHERE user_id = ?", (u["id"],)
            ).fetchone()[0],
            "chat_messages_not_yet_purged": conn.execute(
                "SELECT COUNT(*) FROM ephemeral_messages WHERE sender_id = ?", (u["id"],)
            ).fetchone()[0],
            "flags_you_filed": conn.execute(
                "SELECT COUNT(*) FROM abuse_flags WHERE reporter_user_id = ?", (u["id"],)
            ).fetchone()[0],
            "actions_logged": conn.execute(
                "SELECT COUNT(*) FROM user_actions WHERE user_id = ?", (u["id"],)
            ).fetchone()[0],
        }

    return {
        "privacy_guarantee": {
            "email_stored": False,
            "real_name_stored": False,
            "phone_number_stored": bool(u.get("phone_number")),
            "phone_sharing_scope": "Shared ONLY inside an accepted Ride Room (never on Public Board or Radar)",
            "gps_location_stored": False,
            "geofence_check": (
                f"One-time ping within {config.CAMPUS_GEOFENCE_RADIUS_M}m; "
                "coordinates discarded immediately"
            ),
            "cloud_state_saved": True,
            "action_log_ttl": f"Auto-deleted after {config.ACTION_LOG_RETENTION_DAYS} days (or instantly on Delete Account)",
            "microsoft_graph_access": f"NONE ({OIDC_SCOPE} only)",
            "identity": "HMAC-SHA256(SNUC email, server pepper) — irreversible",
            "ride_ttl": f"Rides/beacons hard-deleted within {config.RIDE_MAX_TTL_HOURS}h",
            "message_ttl": f"Auto-deleted {config.POST_TRIP_PURGE_HOURS}h after trip",
            "abuse_flag_ttl": f"Deleted after {config.CONSENSUS_FLAG_WINDOW_DAYS} days",
        },
        "exact_db_record": {
            "anon_id": u["id"],
            "subject_hmac_preview": f"{u['subject_hmac'][:12]}... (irreversible SHA-256 HMAC)",
            "campus": u["campus"],
            "alias": u["alias"],
            "phone_number": u.get("phone_number"),
            "current_status": u.get("current_status", "IDLE"),
            "last_active_tab": u.get("last_active_tab", "browse"),
            "last_seen_at": u.get("last_seen_at"),
            "completed_rides": u["completed_rides"],
            "spam_strikes": u["spam_strikes"],
            "cooldown_until": u.get("cooldown_until"),
            "late_cancels": u.get("late_cancels", 0),
            "spot_switches_1h": u.get("spot_switches_1h", 0),
            "switch_cooldown_until": u.get("switch_cooldown_until"),
            "spot_switch_window_start": u.get("spot_switch_window_start"),
            "last_spot_code": u.get("last_spot_code"),
            "last_spot_at": u.get("last_spot_at"),
            "late_cancel_window_start": u.get("late_cancel_window_start"),
            "last_strike_at": u.get("last_strike_at"),
            "geofence_verified": is_geofence_verified(u),
            "geofence_verified_at": u.get("geofence_verified_at"),
            "geofence_expires_at": get_geofence_expires_at(u),
            "created_at": u.get("created_at"),
            "active_ride_or_beacon": dict(active_ride) if active_ride else None,
            "active_ride_room": dict(room_membership) if room_membership else None,
            "related_row_counts": counts,
        },
    }
