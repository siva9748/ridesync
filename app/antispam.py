"""6-Layer Zero-PII Anti-Spam & Abuse Defense Engine.

All limits are enforced cleanly via the irreversible `subject_hmac` / `anon_id` without
requiring phone numbers, real identities, or hard campus-WiFi IP bans.

Layers:
1. One active ride/beacon per user        -> `enforce_single_active_ride` (+ DB partial unique index)
2. Spot-switch anti-fishing (2/h -> 15m)   -> `check_and_record_spot_switch` (catches cancel+repost)
3. Max 3 pending join/ping/merge requests  -> `check_pending_join_request_limit`
4. Chat URL/PII blocking + 10 msgs/min     -> `validate_chat_message`
5. Graceful vs late cancel tracking        -> `record_ride_cancellation`
6. Consensus peer flagging (>=2 peers)     -> `record_consensus_flag` (24h -> 72h -> 7d)

Every function raises `AntiSpamError(message, status_code)`; map it to `{"error": message}`.
"""

from __future__ import annotations

import re
import threading
import time
import unicodedata
from collections import defaultdict, deque
from datetime import datetime, timedelta

from . import config
from .database import Database, generate_id, iso_now, parse_iso, utcnow

# Block external links in ephemeral ride chat to prevent phishing/spam.
_TLDS = (
    "com|in|org|net|io|xyz|ly|me|gg|app|dev|co|info|biz|link|site|online|top|club|shop|store|"
    "live|tk|ml|ga|cf|gq|to|ai|us|uk|ru|cn|cc|tv|ws|page|click|lol|fun|vip|win|bit|onion"
)
URL_PATTERN = re.compile(
    r"(?:\b(?:https?|hxxps?|ftp)\s*:\s*/\s*/"  # scheme (also hxxp obfuscation)
    r"|\bwww\s*\."
    r"|\b(?:t|wa)\.me\b"
    r"|\b[a-z0-9-]+(?:\.|\s*(?:\[\.\]|\(\.\)|\[dot\]|\(dot\))\s*)(?:" + _TLDS + r")\b"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b)",  # raw IPv4
    re.IGNORECASE,
)
# Zero-PII chat: block emails and Indian mobile numbers (coordinate via handshake code instead).
EMAIL_PATTERN = re.compile(r"[a-z0-9._%+\-]+\s*@\s*[a-z0-9\-]+(?:\.[a-z0-9\-]+)+", re.IGNORECASE)
PHONE_PATTERN = re.compile(r"(?<!\d)(?:\+?91[\s\-]?)?0?[6-9](?:[\s\-]?\d){9}(?!\d)")
_INVISIBLE_RE = re.compile(r"[\u0000-\u0008\u000b-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")

# In-memory sliding windows for ephemeral chat & geofence anti-probing (per anon_id).
_chat_timestamps: dict[str, deque[float]] = defaultdict(deque)
_chat_lock = threading.Lock()
_geo_timestamps: dict[str, deque[float]] = defaultdict(deque)
_geo_lock = threading.Lock()
_CUSTOM_DEST_ALLOWED_RE = re.compile(r"[^A-Za-z0-9 &/.,'\-()]")
_CUSTOM_SLUG_RE = re.compile(r"[^a-z0-9]+")


class AntiSpamError(Exception):
    def __init__(self, message: str, status_code: int = 429) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _fmt_wait(until: datetime, now: datetime) -> str:
    mins = max(1, int((until - now).total_seconds() + 59) // 60)
    hours, rem = divmod(mins, 60)
    return f"{hours}h {rem}m" if hours else f"{rem}m"


# ---------------------------------------------------------------------------
# Account cooldown (result of layer 5/6 strikes)
# ---------------------------------------------------------------------------


def ensure_not_in_account_cooldown(user: dict, db: Database | None = None) -> None:
    """Block posting/requesting while a consensus or late-cancel cooldown is active.

    Dual-hash check: when `db` is provided and `user` has a `phone_hmac`, also checks
    whether any account sharing that phone hash is currently in cooldown so banned
    users cannot bypass penalties by typing a different 8-digit roll number.
    """
    now = utcnow()
    cd = parse_iso(user.get("cooldown_until"))
    if cd and cd > now:
        raise AntiSpamError(
            f"Your account is in a temporary anti-spam cooldown ({_fmt_wait(cd, now)} remaining).",
            status_code=429,
        )
    phone_hmac = user.get("phone_hmac")
    if db is not None and phone_hmac:
        with db.connection() as conn:
            rows = conn.execute(
                "SELECT cooldown_until FROM anon_users WHERE phone_hmac = ? AND cooldown_until IS NOT NULL",
                (phone_hmac,),
            ).fetchall()
        for row in rows:
            other_cd = parse_iso(row["cooldown_until"])
            if other_cd and other_cd > now:
                raise AntiSpamError(
                    f"This phone number is in a temporary anti-spam cooldown ({_fmt_wait(other_cd, now)} remaining).",
                    status_code=429,
                )


# ---------------------------------------------------------------------------
# Layer 1: one active ride/beacon per subject_hmac
# ---------------------------------------------------------------------------


def get_active_ride(db: Database, user_id: str) -> dict | None:
    with db.connection() as conn:
        row = conn.execute(
            """
            SELECT * FROM rides
            WHERE creator_id = ? AND status IN ('ACTIVE', 'FULL')
            ORDER BY created_at DESC LIMIT 1
            """,
            (user_id,),
        ).fetchone()
    return dict(row) if row else None


def enforce_single_active_ride(db: Database, user_id: str, allow_replace: bool = True) -> dict | None:
    """Return the user's current active ride (to be replaced/cancelled by the caller) or None.

    Raises 409 if one exists and `allow_replace` is False. The caller MUST set the old ride to
    CANCELLED/MERGED before inserting the new one: the DB unique index rejects two active rides.
    """
    existing = get_active_ride(db, user_id)
    if existing and not allow_replace:
        raise AntiSpamError(
            "You already have an active ride/beacon. Cancel it before posting another.",
            status_code=409,
        )
    return existing


# ---------------------------------------------------------------------------
# Layer 2: spot-switch anti-fishing
# ---------------------------------------------------------------------------


def check_and_record_spot_switch(db: Database, user: dict, new_spot_code: str) -> None:
    """Prevent destination-fishing/probing: max 2 spot switches per rolling hour -> 15 min cooldown.

    Call BEFORE creating/replacing a ride. A "switch" is posting a spot different from the user's
    previous spot within the last hour — whether the previous ride is still active OR was
    cancelled/expired (cancel + repost is caught via `anon_users.last_spot_code`).
    State is read fresh from SQLite and the cooldown is committed before the error is raised.
    """
    spot = (new_spot_code or "").strip().upper()
    now = utcnow()
    window = timedelta(minutes=config.SPOT_SWITCH_WINDOW_MINUTES)
    error: AntiSpamError | None = None

    with db.connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT spot_switches_1h, spot_switch_window_start, switch_cooldown_until,
                   last_spot_code, last_spot_at
            FROM anon_users WHERE id = ?
            """,
            (user["id"],),
        ).fetchone()
        if row is None:
            raise AntiSpamError("User not found.", status_code=401)

        switches = int(row["spot_switches_1h"] or 0)
        win_start = parse_iso(row["spot_switch_window_start"])
        switch_cd = parse_iso(row["switch_cooldown_until"])

        if switch_cd and switch_cd > now:
            error = AntiSpamError(
                f"Destination switch cooldown active ({_fmt_wait(switch_cd, now)} left) to prevent beacon fishing.",
                status_code=429,
            )
        else:
            if switch_cd and switch_cd <= now:
                # Cooldown served: start with a clean slate (no instant re-trigger).
                switches, win_start, switch_cd = 0, None, None
            if not win_start or (now - win_start) > window:
                win_start, switches = now, 0

            # Previous spot: current active ride, else the last spot posted within the window.
            active = conn.execute(
                """
                SELECT spot_code FROM rides
                WHERE creator_id = ? AND status IN ('ACTIVE', 'FULL')
                ORDER BY created_at DESC LIMIT 1
                """,
                (user["id"],),
            ).fetchone()
            prev_spot = None
            if active:
                prev_spot = (active["spot_code"] or "").upper()
            else:
                last_at = parse_iso(row["last_spot_at"])
                if row["last_spot_code"] and last_at and (now - last_at) <= window:
                    prev_spot = row["last_spot_code"].upper()

            is_switch = bool(prev_spot) and prev_spot != spot
            if is_switch:
                switches += 1

            if is_switch and switches > config.MAX_SPOT_SWITCHES_PER_HOUR:
                switch_cd = now + timedelta(minutes=config.SPOT_SWITCH_COOLDOWN_MINUTES)
                conn.execute(
                    """
                    UPDATE anon_users
                    SET spot_switches_1h = ?, spot_switch_window_start = ?, switch_cooldown_until = ?
                    WHERE id = ?
                    """,
                    (switches, win_start.isoformat(), switch_cd.isoformat(), user["id"]),
                )
                error = AntiSpamError(
                    f"Max {config.MAX_SPOT_SWITCHES_PER_HOUR} destination switches/hour reached. "
                    f"Cooldown of {config.SPOT_SWITCH_COOLDOWN_MINUTES} min applied to prevent beacon snooping.",
                    status_code=429,
                )
            else:
                conn.execute(
                    """
                    UPDATE anon_users
                    SET spot_switches_1h = ?, spot_switch_window_start = ?, switch_cooldown_until = NULL,
                        last_spot_code = ?, last_spot_at = ?
                    WHERE id = ?
                    """,
                    (switches, win_start.isoformat(), spot, now.isoformat(), user["id"]),
                )
    # Committed above; raise only after the transaction is persisted.
    if error:
        raise error


# ---------------------------------------------------------------------------
# Layer 3: pending join/ping/merge requests
# ---------------------------------------------------------------------------


def check_pending_join_request_limit(db: Database, user_id: str, ride_id: str | None = None) -> None:
    """Max 3 PENDING requests on live rides. With `ride_id`, also block duplicates & re-asks after DECLINE."""
    with db.connection() as conn:
        if ride_id:
            prior = conn.execute(
                """
                SELECT status FROM join_requests
                WHERE ride_id = ? AND requester_id = ? AND status IN ('PENDING', 'DECLINED')
                ORDER BY CASE status WHEN 'PENDING' THEN 0 ELSE 1 END LIMIT 1
                """,
                (ride_id, user_id),
            ).fetchone()
            if prior and prior["status"] == "PENDING":
                raise AntiSpamError("You already have a pending request for this ride.", status_code=409)
            if prior and prior["status"] == "DECLINED":
                raise AntiSpamError(
                    "This rider already declined your request. Try another ride or the waitlist.",
                    status_code=409,
                )
        count = conn.execute(
            """
            SELECT COUNT(*) AS c FROM join_requests jr
            JOIN rides r ON r.id = jr.ride_id
            WHERE jr.requester_id = ? AND jr.status = 'PENDING' AND r.status IN ('ACTIVE', 'FULL')
            """,
            (user_id,),
        ).fetchone()["c"]
    if count >= config.MAX_PENDING_JOIN_REQUESTS:
        raise AntiSpamError(
            f"You already have {config.MAX_PENDING_JOIN_REQUESTS} pending seat/ping requests. "
            "Wait for a reply or cancel one first.",
            status_code=429,
        )


# ---------------------------------------------------------------------------
# Layer 4: chat content + sliding-window rate limit
# ---------------------------------------------------------------------------


def validate_chat_message(user_id: str, body: str) -> str:
    """Return the cleaned message or raise (400 content, 429 rate). Only valid msgs consume quota."""
    if not isinstance(body, str):
        raise AntiSpamError("Message cannot be empty.", status_code=400)
    cleaned = _INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", body)).strip()
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    if not cleaned:
        raise AntiSpamError("Message cannot be empty.", status_code=400)
    if len(cleaned) > config.CHAT_MAX_LENGTH:
        raise AntiSpamError(
            f"Message too long (max {config.CHAT_MAX_LENGTH} characters).", status_code=400
        )
    if URL_PATTERN.search(cleaned):
        raise AntiSpamError(
            "External links are blocked in ephemeral ride chat to prevent spam/phishing.",
            status_code=400,
        )
    if EMAIL_PATTERN.search(cleaned) or PHONE_PATTERN.search(cleaned):
        raise AntiSpamError(
            "Phone numbers and emails are blocked in chat (zero-PII). Use the gate handshake code to meet.",
            status_code=400,
        )

    now = time.monotonic()
    with _chat_lock:
        bucket = _chat_timestamps[user_id]
        while bucket and (now - bucket[0]) >= 60.0:
            bucket.popleft()
        if len(bucket) >= config.CHAT_RATE_LIMIT_PER_MIN:
            raise AntiSpamError(
                f"Slow down — max {config.CHAT_RATE_LIMIT_PER_MIN} messages per minute.",
                status_code=429,
            )
        bucket.append(now)
        if len(_chat_timestamps) > 5000:  # opportunistic cleanup of idle buckets
            for uid in [k for k, v in _chat_timestamps.items() if not v or now - v[-1] >= 60.0]:
                _chat_timestamps.pop(uid, None)
    return cleaned


def validate_custom_destination(raw: str) -> tuple[str, str]:
    """Validate & normalize a custom destination into `(spot_code, display_label)`.

    Blocks URLs, emails, and phone numbers. Produces a deterministic case-insensitive
    trimmed slug (`CUSTOM:<slug>`) so Private Beacons match exact custom destinations.
    """
    if not isinstance(raw, str):
        raise AntiSpamError("Custom destination is required.", status_code=400)
    cleaned = _INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", raw))
    cleaned = _CUSTOM_DEST_ALLOWED_RE.sub("", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) < 2:
        raise AntiSpamError("Custom destination must be at least 2 characters.", status_code=400)
    if len(cleaned) > config.CUSTOM_SPOT_MAX_LENGTH:
        raise AntiSpamError(
            f"Custom destination too long (max {config.CUSTOM_SPOT_MAX_LENGTH} characters).",
            status_code=400,
        )
    if URL_PATTERN.search(cleaned):
        raise AntiSpamError("Links are not allowed in custom destinations.", status_code=400)
    if EMAIL_PATTERN.search(cleaned) or PHONE_PATTERN.search(cleaned):
        raise AntiSpamError("Emails and phone numbers are not allowed in custom destinations.", status_code=400)

    slug = _CUSTOM_SLUG_RE.sub("-", cleaned.lower()).strip("-")
    if not slug or len(slug) < 2:
        raise AntiSpamError("Enter a valid destination name (letters or numbers).", status_code=400)
    return f"CUSTOM:{slug}", cleaned


def check_geofence_rate_limit(user_id: str) -> None:
    """Limit geofence verification pings per user (6 / 10 min) to prevent boundary probing."""
    window_s = config.GEOFENCE_RATE_WINDOW_MINUTES * 60.0
    now = time.monotonic()
    with _geo_lock:
        bucket = _geo_timestamps[user_id]
        while bucket and (now - bucket[0]) >= window_s:
            bucket.popleft()
        if len(bucket) >= config.GEOFENCE_MAX_CHECKS_PER_WINDOW:
            raise AntiSpamError(
                f"Too many location checks — wait a few minutes "
                f"(max {config.GEOFENCE_MAX_CHECKS_PER_WINDOW} per {config.GEOFENCE_RATE_WINDOW_MINUTES} min).",
                status_code=429,
            )
        bucket.append(now)


def reset_geofence_rate_limits() -> None:
    """Helper for automated tests."""
    with _geo_lock:
        _geo_timestamps.clear()


def reset_chat_rate_limits() -> None:
    """Helper for automated tests."""
    with _chat_lock:
        _chat_timestamps.clear()


# ---------------------------------------------------------------------------
# Strikes (shared by layers 5 & 6)
# ---------------------------------------------------------------------------


def _apply_strike(conn, user_id: str, now: datetime) -> tuple[int, str]:
    target = conn.execute(
        "SELECT spam_strikes, cooldown_until FROM anon_users WHERE id = ?", (user_id,)
    ).fetchone()
    strikes = (int(target["spam_strikes"]) if target else 0) + 1
    idx = min(strikes - 1, len(config.COOLDOWN_ESCALATION_HOURS) - 1)
    until = now + timedelta(hours=config.COOLDOWN_ESCALATION_HOURS[idx])
    current = parse_iso(target["cooldown_until"]) if target else None
    if current and current > until:
        until = current
    conn.execute(
        "UPDATE anon_users SET spam_strikes = ?, cooldown_until = ?, last_strike_at = ? WHERE id = ?",
        (strikes, until.isoformat(), now.isoformat(), user_id),
    )
    return strikes, until.isoformat()


# ---------------------------------------------------------------------------
# Layer 5: graceful vs late cancellation
# ---------------------------------------------------------------------------


def is_graceful_cancel(
    window_start: str | datetime | None, *, waitlist_refilled: bool = False, has_co_riders: bool = True
) -> bool:
    """Penalty-free when >60 min before departure, a waitlisted rider refills the seat,
    or nobody else depends on the ride (solo beacon / no accepted co-riders)."""
    if waitlist_refilled or not has_co_riders:
        return True
    start = parse_iso(window_start)
    if start is None:
        return True
    return (start - utcnow()) > timedelta(minutes=config.GRACEFUL_CANCEL_MINUTES)


def record_ride_cancellation(
    db: Database,
    user_id: str,
    window_start: str | datetime | None,
    *,
    waitlist_refilled: bool = False,
    has_co_riders: bool = True,
) -> dict:
    """Classify a cancel / room step-out. Late cancels are tracked; 3 within 7 days -> 1 strike.

    Returns {"graceful": bool, "late_cancels": int, "strike_applied": bool,
             "cooldown_until": str|None, "message": str}.
    """
    if is_graceful_cancel(window_start, waitlist_refilled=waitlist_refilled, has_co_riders=has_co_riders):
        return {
            "graceful": True,
            "late_cancels": None,
            "strike_applied": False,
            "cooldown_until": None,
            "message": "Stepped out gracefully — no penalty.",
        }

    now = utcnow()
    window = timedelta(days=config.LATE_CANCEL_WINDOW_DAYS)
    strike_applied = False
    cooldown_until = None
    with db.connection() as conn:
        row = conn.execute(
            "SELECT late_cancels, late_cancel_window_start FROM anon_users WHERE id = ?", (user_id,)
        ).fetchone()
        if row is None:
            raise AntiSpamError("User not found.", status_code=401)
        count = int(row["late_cancels"] or 0)
        win_start = parse_iso(row["late_cancel_window_start"])
        if not win_start or (now - win_start) > window:
            win_start, count = now, 0
        count += 1
        if count >= config.LATE_CANCEL_STRIKE_THRESHOLD:
            _, cooldown_until = _apply_strike(conn, user_id, now)
            strike_applied = True
            count, win_start = 0, now
        conn.execute(
            "UPDATE anon_users SET late_cancels = ?, late_cancel_window_start = ? WHERE id = ?",
            (count, win_start.isoformat(), user_id),
        )
    return {
        "graceful": False,
        "late_cancels": count,
        "strike_applied": strike_applied,
        "cooldown_until": cooldown_until,
        "message": (
            "Repeated late cancellations — temporary cooldown applied."
            if strike_applied
            else f"Late cancel (< {config.GRACEFUL_CANCEL_MINUTES} min before departure) recorded."
        ),
    }


# ---------------------------------------------------------------------------
# Layer 6: consensus peer flagging
# ---------------------------------------------------------------------------


def normalize_flag_reason(reason: str | None) -> str:
    """Store only an enum code (never free text that could carry PII)."""
    code = re.sub(r"[^A-Z_]", "", (reason or "").strip().upper().replace(" ", "_").replace("-", "_"))
    if code in config.FLAG_REASONS:
        return code
    low = (reason or "").lower()
    if "show" in low:
        return "NO_SHOW"
    if "late" in low or "cancel" in low:
        return "LATE_CANCEL"
    if "spam" in low:
        return "SPAM"
    return "OTHER"


def record_consensus_flag(
    db: Database, reporter_id: str, target_user_id: str, room_id: str | None, reason: str | None
) -> dict:
    """Record a peer spam/no-show flag; apply escalating cooldown when >= 2 distinct verified
    co-riders flag the same user (since their last strike, within 7 days).

    Both users must be members of `room_id` (verified peers). One flag per reporter/target/room.
    """
    if reporter_id == target_user_id:
        raise AntiSpamError("You cannot flag yourself.", status_code=400)
    if not room_id:
        raise AntiSpamError("Flags can only be filed from a shared ride room.", status_code=400)

    clean_reason = normalize_flag_reason(reason)
    now = utcnow()
    cutoff = now - timedelta(days=config.CONSENSUS_FLAG_WINDOW_DAYS)

    with db.connection() as conn:
        members = {
            r["user_id"]
            for r in conn.execute(
                "SELECT user_id FROM room_members WHERE room_id = ? AND user_id IN (?, ?)",
                (room_id, reporter_id, target_user_id),
            ).fetchall()
        }
        if reporter_id not in members:
            raise AntiSpamError("You are not a member of this ride room.", status_code=403)
        if target_user_id not in members:
            # Also allow flagging a co-rider who already left the room (e.g. last-minute no-show).
            participated = conn.execute(
                """
                SELECT 1 FROM ephemeral_messages WHERE room_id = ? AND sender_id = ?
                UNION ALL
                SELECT 1 FROM join_requests jr
                JOIN ride_rooms rr ON rr.primary_ride_id = jr.ride_id
                WHERE rr.id = ? AND jr.requester_id = ? AND jr.status = 'ACCEPTED'
                LIMIT 1
                """,
                (room_id, target_user_id, room_id, target_user_id),
            ).fetchone()
            if not participated:
                raise AntiSpamError("That rider is not part of this ride room.", status_code=400)

        existing = conn.execute(
            "SELECT id FROM abuse_flags WHERE target_user_id = ? AND reporter_user_id = ? AND room_id = ?",
            (target_user_id, reporter_id, room_id),
        ).fetchone()
        if existing:
            return {
                "recorded": False,
                "consensus_reached": False,
                "message": "You already flagged this rider for this trip.",
            }

        conn.execute(
            """
            INSERT INTO abuse_flags (id, target_user_id, reporter_user_id, room_id, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (generate_id("flg"), target_user_id, reporter_id, room_id, clean_reason, now.isoformat()),
        )

        target = conn.execute(
            "SELECT last_strike_at FROM anon_users WHERE id = ?", (target_user_id,)
        ).fetchone()
        last_strike = parse_iso(target["last_strike_at"]) if target else None
        since = max(cutoff, last_strike) if last_strike else cutoff

        # Only flags filed AFTER the last strike count -> one incident yields one strike.
        distinct_reporters = conn.execute(
            """
            SELECT COUNT(DISTINCT reporter_user_id) AS c FROM abuse_flags
            WHERE target_user_id = ? AND julianday(created_at) > julianday(?)
            """,
            (target_user_id, since.isoformat()),
        ).fetchone()["c"]

        cooldown_applied = False
        cooldown_until = None
        if distinct_reporters >= config.CONSENSUS_FLAG_THRESHOLD:
            _, cooldown_until = _apply_strike(conn, target_user_id, now)
            cooldown_applied = True

    return {
        "recorded": True,
        "consensus_reached": cooldown_applied,
        "message": (
            "Flag recorded. Consensus threshold reached — temporary cooldown applied."
            if cooldown_applied
            else "Flag recorded confidentially."
        ),
    }


__all__ = [
    "AntiSpamError",
    "URL_PATTERN",
    "ensure_not_in_account_cooldown",
    "get_active_ride",
    "enforce_single_active_ride",
    "check_and_record_spot_switch",
    "check_pending_join_request_limit",
    "validate_chat_message",
    "validate_custom_destination",
    "check_geofence_rate_limit",
    "reset_geofence_rate_limits",
    "reset_chat_rate_limits",
    "is_graceful_cancel",
    "record_ride_cancellation",
    "normalize_flag_reason",
    "record_consensus_flag",
    "iso_now",
]
