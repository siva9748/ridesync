"""Zero-PII SQLite persistence layer with automatic TTL purging.

Stored user data is strictly limited to an irreversible HMAC-SHA256 hash of the
institutional Microsoft account ID (`subject_hmac`), campus tag (`SNUC` / `SSN`),
user-chosen alias, and anonymous reliability/anti-spam counters.
No emails, real names, roll numbers, phone numbers, or GPS coordinates are ever stored.

Hard TTL rules (enforced by `Database.purge_expired()` + schema CHECKs):
- A ride/beacon can never live longer than 24h after creation (CHECK constraint).
- Ride rooms and their ephemeral chat messages are deleted 6h after the trip window
  (or ~30 min after the room is marked COMPLETED via `schedule_room_purge`).
- Abuse flags older than the consensus window and stale anti-spam markers are wiped.

All timestamps are stored as ISO-8601 UTC strings (`to_utc_iso`). Purge queries compare
with SQLite `julianday()` so mixed offsets / fractional seconds can never break TTLs.
"""

from __future__ import annotations

import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from . import config

HANDSHAKE_ADJECTIVES = (
    "MINT",
    "AMBER",
    "CORAL",
    "COBALT",
    "TEAL",
    "GOLD",
    "INDIGO",
    "CRIMSON",
    "EMERALD",
    "VIOLET",
)
HANDSHAKE_NOUNS = (
    "FALCON",
    "OTTER",
    "TIGER",
    "COMET",
    "LOTUS",
    "ORBIT",
    "CEDAR",
    "SPARK",
    "HERON",
    "PEBBLE",
)
HANDSHAKE_COLORS = (
    "#0f766e",
    "#0369a1",
    "#b45309",
    "#6d28d9",
    "#be123c",
    "#15803d",
    "#1d4ed8",
    "#9333ea",
)

ACTIVE_RIDE_STATUSES = ("ACTIVE", "FULL")
TERMINAL_RIDE_STATUSES = ("COMPLETED", "CANCELLED", "EXPIRED", "MERGED")

# Max ride lifetime in julian days (+1 minute tolerance for clock jitter).
_RIDE_TTL_JD = (config.RIDE_MAX_TTL_HOURS * 60 + 1) / 1440.0

SCHEMA_SQL = f"""
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS anon_users (
    id TEXT PRIMARY KEY,
    subject_hmac TEXT UNIQUE NOT NULL,
    campus TEXT NOT NULL,
    alias TEXT NOT NULL,
    phone_number TEXT,
    phone_hmac TEXT,
    passcode_hash TEXT,
    failed_pin_attempts INTEGER NOT NULL DEFAULT 0,
    pin_locked_until TEXT,
    current_status TEXT NOT NULL DEFAULT 'IDLE',
    last_active_tab TEXT NOT NULL DEFAULT 'browse',
    last_seen_at TEXT,
    completed_rides INTEGER NOT NULL DEFAULT 0,
    spam_strikes INTEGER NOT NULL DEFAULT 0,
    cooldown_until TEXT,
    last_strike_at TEXT,
    late_cancels INTEGER NOT NULL DEFAULT 0,
    late_cancel_window_start TEXT,
    spot_switches_1h INTEGER NOT NULL DEFAULT 0,
    spot_switch_window_start TEXT,
    switch_cooldown_until TEXT,
    last_spot_code TEXT,
    last_spot_at TEXT,
    geofence_verified_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS passcode_reset_requests (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES anon_users(id) ON DELETE CASCADE,
    phone_number TEXT NOT NULL,
    phone_hmac TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING', 'RESOLVED', 'DISMISSED')),
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS user_actions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    action_type TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    target_id TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rides (
    id TEXT PRIMARY KEY,
    creator_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    visibility TEXT NOT NULL CHECK(visibility IN ('PRIVATE_BEACON', 'PUBLIC_BOARD')),
    direction TEXT NOT NULL DEFAULT 'FROM_CAMPUS' CHECK(direction = 'FROM_CAMPUS'),
    spot_code TEXT NOT NULL,
    custom_spot_label TEXT,
    corridor TEXT NOT NULL,
    allow_enroute INTEGER NOT NULL DEFAULT 0,
    pickup_zone TEXT NOT NULL DEFAULT 'SSN_MAIN_GATE',
    preferred_app TEXT NOT NULL DEFAULT 'TAXI' CHECK(preferred_app IN ('TAXI', 'AUTO', 'ANY', 'UBER', 'OLA', 'RAPIDO')),
    party_size INTEGER NOT NULL DEFAULT 1 CHECK(party_size >= 1),
    total_seats INTEGER NOT NULL DEFAULT 4 CHECK(total_seats >= 1),
    seats_taken INTEGER NOT NULL DEFAULT 1 CHECK(seats_taken >= 0),
    gender_pref TEXT NOT NULL DEFAULT 'ANY' CHECK(gender_pref IN ('ANY', 'WOMEN_ONLY')),
    luggage_size TEXT NOT NULL DEFAULT 'SMALL' CHECK(luggage_size IN ('SMALL', 'CABIN', 'LARGE')),
    timing_flex TEXT NOT NULL DEFAULT 'FLEXIBLE' CHECK(timing_flex IN ('FLEXIBLE', 'STRICT')),
    is_sprint_now INTEGER NOT NULL DEFAULT 0,
    round_trip_return TEXT,
    note TEXT NOT NULL DEFAULT '',
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'FULL', 'COMPLETED', 'CANCELLED', 'EXPIRED', 'MERGED')),
    room_id TEXT,
    last_heartbeat_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    CHECK(julianday(expires_at) - julianday(created_at) <= {_RIDE_TTL_JD:.8f})
);

CREATE TABLE IF NOT EXISTS ride_rooms (
    id TEXT PRIMARY KEY,
    primary_ride_id TEXT NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
    spot_code TEXT NOT NULL,
    custom_spot_label TEXT,
    pickup_zone TEXT NOT NULL DEFAULT 'SSN_MAIN_GATE',
    preferred_app TEXT NOT NULL DEFAULT 'ANY',
    handshake_code TEXT NOT NULL,
    handshake_color TEXT NOT NULL,
    cab_plate TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'COMPLETED', 'CLOSED')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS room_members (
    room_id TEXT NOT NULL REFERENCES ride_rooms(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    ride_id TEXT REFERENCES rides(id) ON DELETE SET NULL,
    role TEXT NOT NULL DEFAULT 'MEMBER' CHECK(role IN ('CREATOR', 'MEMBER')),
    party_size INTEGER NOT NULL DEFAULT 1 CHECK(party_size >= 1),
    luggage_size TEXT NOT NULL DEFAULT 'SMALL',
    drop_spot_code TEXT NOT NULL,
    roll_call TEXT NOT NULL DEFAULT 'HEADING' CHECK(roll_call IN ('HEADING', 'AT_PICKUP', 'IN_CAB', 'DELAYED')),
    delay_minutes INTEGER NOT NULL DEFAULT 0 CHECK(delay_minutes BETWEEN 0 AND 240),
    checked_in INTEGER NOT NULL DEFAULT 0,
    joined_at TEXT NOT NULL,
    PRIMARY KEY (room_id, user_id)
);

CREATE TABLE IF NOT EXISTS join_requests (
    id TEXT PRIMARY KEY,
    ride_id TEXT NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
    requester_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    requester_ride_id TEXT REFERENCES rides(id) ON DELETE SET NULL,
    requester_party_size INTEGER NOT NULL DEFAULT 1 CHECK(requester_party_size >= 1),
    requester_luggage TEXT NOT NULL DEFAULT 'SMALL',
    requester_drop_spot TEXT NOT NULL,
    request_type TEXT NOT NULL DEFAULT 'JOIN' CHECK(request_type IN ('JOIN', 'BEACON_PING', 'GROUP_MERGE')),
    host_confirmed INTEGER NOT NULL DEFAULT 0,
    requester_confirmed INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING', 'ACCEPTED', 'DECLINED', 'CANCELLED')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dm_messages (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES join_requests(id) ON DELETE CASCADE,
    sender_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    sender_alias TEXT NOT NULL,
    body TEXT NOT NULL,
    is_system INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS waitlist_entries (
    ride_id TEXT NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (ride_id, user_id)
);

CREATE TABLE IF NOT EXISTS ephemeral_messages (
    id TEXT PRIMARY KEY,
    room_id TEXT NOT NULL REFERENCES ride_rooms(id) ON DELETE CASCADE,
    sender_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    sender_alias TEXT NOT NULL,
    body TEXT NOT NULL,
    is_system INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abuse_flags (
    id TEXT PRIMARY KEY,
    target_user_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    reporter_user_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    room_id TEXT,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(target_user_id, reporter_user_id, room_id)
);

CREATE TABLE IF NOT EXISTS campus_impact (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    rides_completed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS site_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
    endpoint TEXT UNIQUE NOT NULL,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    created_at TEXT NOT NULL
);

INSERT OR IGNORE INTO campus_impact (id, rides_completed) VALUES (1, 0);

CREATE INDEX IF NOT EXISTS idx_rides_status_vis ON rides(status, visibility, direction, spot_code);
CREATE INDEX IF NOT EXISTS idx_rides_creator ON rides(creator_id, status);
CREATE INDEX IF NOT EXISTS idx_rides_expires ON rides(expires_at);
CREATE INDEX IF NOT EXISTS idx_rooms_expires ON ride_rooms(expires_at);
CREATE INDEX IF NOT EXISTS idx_room_members_user ON room_members(user_id);
CREATE INDEX IF NOT EXISTS idx_messages_room ON ephemeral_messages(room_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_expires ON ephemeral_messages(expires_at);
CREATE INDEX IF NOT EXISTS idx_join_req_ride ON join_requests(ride_id, status);
CREATE INDEX IF NOT EXISTS idx_join_req_requester ON join_requests(requester_id, status);
CREATE INDEX IF NOT EXISTS idx_flags_target ON abuse_flags(target_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_user_actions_user ON user_actions(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dm_messages_req ON dm_messages(request_id, created_at);
CREATE INDEX IF NOT EXISTS idx_reset_req_status ON passcode_reset_requests(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_push_subs_user ON push_subscriptions(user_id);
"""

# Created separately so legacy DBs with duplicate rows do not abort startup.
UNIQUE_INDEXES_SQL = (
    # Anti-spam layer 1 at the storage level: max ONE active ride/beacon per anonymous user.
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_one_active_ride_per_user "
    "ON rides(creator_id) WHERE status IN ('ACTIVE', 'FULL')",
    # At most one PENDING request per (ride, requester); re-requesting after a terminal
    # state is allowed at schema level (antispam blocks re-requests after DECLINE).
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_one_pending_request "
    "ON join_requests(ride_id, requester_id) WHERE status = 'PENDING'",
    # Fast dual-hash cooldown lookup by phone_hmac (created after _migrate adds phone_hmac).
    "CREATE INDEX IF NOT EXISTS idx_anon_users_phone_hmac ON anon_users(phone_hmac)",
    # Unique mobile number per account (partial index so legacy NULL rows don't conflict).
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_anon_users_phone_hmac ON anon_users(phone_hmac) WHERE phone_hmac IS NOT NULL",
)

# Columns added after v1 — applied to pre-existing DB files via ALTER TABLE.
_MIGRATION_COLUMNS = {
    "anon_users": (
        ("phone_number", "TEXT"),
        ("phone_hmac", "TEXT"),
        ("passcode_hash", "TEXT"),
        ("failed_pin_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("pin_locked_until", "TEXT"),
        ("current_status", "TEXT NOT NULL DEFAULT 'IDLE'"),
        ("last_active_tab", "TEXT NOT NULL DEFAULT 'browse'"),
        ("last_seen_at", "TEXT"),
        ("last_strike_at", "TEXT"),
        ("late_cancels", "INTEGER NOT NULL DEFAULT 0"),
        ("late_cancel_window_start", "TEXT"),
        ("last_spot_code", "TEXT"),
        ("last_spot_at", "TEXT"),
        ("geofence_verified_at", "TEXT"),
    ),
    "join_requests": (
        ("host_confirmed", "INTEGER NOT NULL DEFAULT 0"),
        ("requester_confirmed", "INTEGER NOT NULL DEFAULT 0"),
    ),
    "rides": (
        ("custom_spot_label", "TEXT"),
        ("preferred_app", "TEXT NOT NULL DEFAULT 'ANY'"),
    ),
    "ride_rooms": (
        ("custom_spot_label", "TEXT"),
        ("preferred_app", "TEXT NOT NULL DEFAULT 'ANY'"),
    ),
    "room_members": (
        ("checked_in", "INTEGER NOT NULL DEFAULT 0"),
    ),
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utcnow().isoformat()


def parse_iso(val: str | datetime | None) -> datetime | None:
    """Parse an ISO-8601 string (accepts trailing `Z`) into an aware UTC datetime."""
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        dt = val
    else:
        text = str(val).strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_utc_iso(val: str | datetime) -> str:
    """Normalize any ISO string/datetime to the canonical stored UTC ISO format.

    Raises ValueError for unparsable input (use it to validate client timestamps).
    """
    dt = parse_iso(val)
    if dt is None:
        raise ValueError("Timestamp is required")
    return dt.isoformat()


def compute_ride_expires_at(
    window_end: str | datetime, created_at: str | datetime | None = None, grace_minutes: int = 30
) -> str:
    """Ride TTL = window_end + small grace, hard-capped at created_at + 24h."""
    created = parse_iso(created_at) or utcnow()
    end = parse_iso(window_end) or created
    cap = created + timedelta(hours=config.RIDE_MAX_TTL_HOURS)
    return min(end + timedelta(minutes=grace_minutes), cap).isoformat()


def compute_room_expires_at(window_end: str | datetime) -> str:
    """Rooms (and their messages) auto-purge POST_TRIP_PURGE_HOURS after the trip window."""
    end = parse_iso(window_end) or utcnow()
    return (max(end, utcnow()) + timedelta(hours=config.POST_TRIP_PURGE_HOURS)).isoformat()


def generate_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def generate_handshake() -> tuple[str, str]:
    adj = secrets.choice(HANDSHAKE_ADJECTIVES)
    noun = secrets.choice(HANDSHAKE_NOUNS)
    num = secrets.randbelow(900) + 100
    color = secrets.choice(HANDSHAKE_COLORS)
    return f"{adj} {noun} · {num}", color


def generate_default_alias() -> str:
    adj = secrets.choice(HANDSHAKE_ADJECTIVES).title()
    noun = secrets.choice(HANDSHAKE_NOUNS).title()
    return f"{adj}{noun}{secrets.randbelow(90) + 10}"


class Database:
    """Thin SQLite wrapper configured for fast local runs and easy migration."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else config.DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 15000;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Transactional connection: commits on success, rolls back on ANY exception.

        NOTE: raising inside this block discards writes made in it. If you must persist
        state *and* then reject the request, raise after the `with` block exits.
        """
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connection() as conn:
            conn.executescript(SCHEMA_SQL)
            self._migrate_columns(conn)
        # Table rebuilds run on an autocommit connection so PRAGMA foreign_keys = OFF takes effect.
        self._rebuild_legacy_tables_if_needed()
        with self.connection() as conn:
            for stmt in UNIQUE_INDEXES_SQL:
                try:
                    conn.execute(stmt)
                except sqlite3.IntegrityError:
                    # Legacy duplicates: app-level checks still apply.
                    pass

    @staticmethod
    def _migrate_columns(conn: sqlite3.Connection) -> None:
        for table, columns in _MIGRATION_COLUMNS.items():
            existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            for name, decl in columns:
                if name not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")

    def _rebuild_legacy_tables_if_needed(self) -> None:
        # Rebuild legacy tables that still carry removed NOT NULL columns (`rides.mode`, `ride_rooms.direction`)
        # or older `preferred_app` CHECK constraints missing `'TAXI'`, or the old 24h TTL CHECK.
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            ride_cols = {row["name"] for row in conn.execute("PRAGMA table_info(rides)")}
            room_cols = {row["name"] for row in conn.execute("PRAGMA table_info(ride_rooms)")}
            rides_ddl_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='rides'"
            ).fetchone()
            rides_ddl = rides_ddl_row["sql"] if rides_ddl_row and rides_ddl_row["sql"] else ""
            needs_rides_rebuild = (
                ("mode" in ride_cols)
                or ("'TAXI'" not in rides_ddl)
                or (f"{_RIDE_TTL_JD:.8f}" not in rides_ddl)
            )
            if not (needs_rides_rebuild or "direction" in room_cols):
                return
            conn.execute("PRAGMA foreign_keys = OFF;")
            conn.execute("BEGIN IMMEDIATE;")
            try:
                if needs_rides_rebuild:
                    conn.execute(
                        f"""
                        CREATE TABLE rides_new (
                            id TEXT PRIMARY KEY,
                            creator_id TEXT NOT NULL REFERENCES anon_users(id) ON DELETE CASCADE,
                            visibility TEXT NOT NULL CHECK(visibility IN ('PRIVATE_BEACON', 'PUBLIC_BOARD')),
                            direction TEXT NOT NULL DEFAULT 'FROM_CAMPUS' CHECK(direction = 'FROM_CAMPUS'),
                            spot_code TEXT NOT NULL,
                            custom_spot_label TEXT,
                            corridor TEXT NOT NULL,
                            allow_enroute INTEGER NOT NULL DEFAULT 0,
                            pickup_zone TEXT NOT NULL DEFAULT 'SSN_MAIN_GATE',
                            preferred_app TEXT NOT NULL DEFAULT 'TAXI' CHECK(preferred_app IN ('TAXI', 'AUTO', 'ANY', 'UBER', 'OLA', 'RAPIDO')),
                            party_size INTEGER NOT NULL DEFAULT 1 CHECK(party_size >= 1),
                            total_seats INTEGER NOT NULL DEFAULT 4 CHECK(total_seats >= 1),
                            seats_taken INTEGER NOT NULL DEFAULT 1 CHECK(seats_taken >= 0),
                            gender_pref TEXT NOT NULL DEFAULT 'ANY' CHECK(gender_pref IN ('ANY', 'WOMEN_ONLY')),
                            luggage_size TEXT NOT NULL DEFAULT 'SMALL' CHECK(luggage_size IN ('SMALL', 'CABIN', 'LARGE')),
                            timing_flex TEXT NOT NULL DEFAULT 'FLEXIBLE' CHECK(timing_flex IN ('FLEXIBLE', 'STRICT')),
                            is_sprint_now INTEGER NOT NULL DEFAULT 0,
                            round_trip_return TEXT,
                            note TEXT NOT NULL DEFAULT '',
                            window_start TEXT NOT NULL,
                            window_end TEXT NOT NULL,
                            status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'FULL', 'COMPLETED', 'CANCELLED', 'EXPIRED', 'MERGED')),
                            room_id TEXT,
                            last_heartbeat_at TEXT NOT NULL,
                            created_at TEXT NOT NULL,
                            expires_at TEXT NOT NULL,
                            CHECK(julianday(expires_at) - julianday(created_at) <= {_RIDE_TTL_JD:.8f})
                        )
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO rides_new (
                            id, creator_id, visibility, direction, spot_code, custom_spot_label, corridor,
                            allow_enroute, pickup_zone, preferred_app, party_size, total_seats, seats_taken,
                            gender_pref, luggage_size, timing_flex, is_sprint_now, round_trip_return, note,
                            window_start, window_end, status, room_id, last_heartbeat_at, created_at, expires_at
                        )
                        SELECT
                            id, creator_id, visibility, 'FROM_CAMPUS', spot_code, custom_spot_label, corridor,
                            allow_enroute, COALESCE(NULLIF(pickup_zone, ''), 'SSN_MAIN_GATE'),
                            COALESCE(NULLIF(preferred_app, ''), 'TAXI'), party_size, total_seats, seats_taken,
                            gender_pref, luggage_size, timing_flex, is_sprint_now, round_trip_return, note,
                            window_start, window_end, status, room_id, last_heartbeat_at, created_at, expires_at
                        FROM rides
                        """
                    )
                    conn.execute("DROP TABLE rides")
                    conn.execute("ALTER TABLE rides_new RENAME TO rides")
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_rides_status_vis ON rides(status, visibility, direction, spot_code)")
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_rides_creator ON rides(creator_id, status)")
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_rides_expires ON rides(expires_at)")

                if "direction" in room_cols:
                    conn.execute(
                        """
                        CREATE TABLE ride_rooms_new (
                            id TEXT PRIMARY KEY,
                            primary_ride_id TEXT NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
                            spot_code TEXT NOT NULL,
                            custom_spot_label TEXT,
                            pickup_zone TEXT NOT NULL DEFAULT 'SSN_MAIN_GATE',
                            preferred_app TEXT NOT NULL DEFAULT 'TAXI',
                            handshake_code TEXT NOT NULL,
                            handshake_color TEXT NOT NULL,
                            cab_plate TEXT NOT NULL DEFAULT '',
                            status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'COMPLETED', 'CLOSED')),
                            created_at TEXT NOT NULL,
                            expires_at TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO ride_rooms_new (
                            id, primary_ride_id, spot_code, custom_spot_label, pickup_zone, preferred_app,
                            handshake_code, handshake_color, cab_plate, status, created_at, expires_at
                        )
                        SELECT
                            id, primary_ride_id, spot_code, custom_spot_label,
                            COALESCE(NULLIF(pickup_zone, ''), 'SSN_MAIN_GATE'),
                            COALESCE(NULLIF(preferred_app, ''), 'TAXI'),
                            handshake_code, handshake_color, cab_plate, status, created_at, expires_at
                        FROM ride_rooms
                        """
                    )
                    conn.execute("DROP TABLE ride_rooms")
                    conn.execute("ALTER TABLE ride_rooms_new RENAME TO ride_rooms")
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_rooms_expires ON ride_rooms(expires_at)")
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.execute("PRAGMA foreign_keys = ON;")
        finally:
            conn.close()

    def get_setting(self, key: str, default: str = "") -> str:
        with self.connection() as conn:
            row = conn.execute("SELECT value FROM site_settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO site_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, str(value or "").strip(), iso_now()),
            )

    def record_user_action(
        self,
        user_id: str,
        action_type: str,
        summary: str = "",
        target_id: str | None = None,
        *,
        status: str | None = None,
        last_active_tab: str | None = None,
    ) -> dict:
        """Append a cloud-saved user action and optionally update live cloud status/tab."""
        now_iso = iso_now()
        action_id = generate_id("act")
        clean_type = str(action_type or "EVENT").strip().upper()[:40]
        clean_summary = str(summary or "").strip()[:180]
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO user_actions (id, user_id, action_type, summary, target_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (action_id, user_id, clean_type, clean_summary, target_id, now_iso),
            )
            updates = ["last_seen_at = ?"]
            params: list = [now_iso]
            if status:
                updates.append("current_status = ?")
                params.append(str(status).strip().upper()[:32])
            if last_active_tab and last_active_tab in config.VALID_TABS:
                updates.append("last_active_tab = ?")
                params.append(last_active_tab)
            params.append(user_id)
            conn.execute(f"UPDATE anon_users SET {', '.join(updates)} WHERE id = ?", params)
        return {
            "id": action_id,
            "action_type": clean_type,
            "summary": clean_summary,
            "target_id": target_id,
            "created_at": now_iso,
        }

    def update_user_cloud_state(
        self,
        user_id: str,
        *,
        status: str | None = None,
        last_active_tab: str | None = None,
    ) -> dict | None:
        """Persist the user's latest live status and/or active tab to EC2 SQLite."""
        now_iso = iso_now()
        updates = ["last_seen_at = ?"]
        params: list = [now_iso]
        if status:
            updates.append("current_status = ?")
            params.append(str(status).strip().upper()[:32])
        if last_active_tab and last_active_tab in config.VALID_TABS:
            updates.append("last_active_tab = ?")
            params.append(last_active_tab)
        params.append(user_id)
        with self.connection() as conn:
            conn.execute(f"UPDATE anon_users SET {', '.join(updates)} WHERE id = ?", params)
            row = conn.execute(
                "SELECT id, current_status, last_active_tab, last_seen_at FROM anon_users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_user_actions(self, user_id: str, limit: int | None = None) -> list[dict]:
        """Return recent cloud-saved actions for the user, newest first."""
        lim = min(max(1, int(limit or config.ACTION_LOG_MAX_RETURN)), 100)
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, action_type, summary, target_id, created_at
                FROM user_actions
                WHERE user_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (user_id, lim),
            ).fetchall()
        return [dict(r) for r in rows]

    def schedule_room_purge(self, room_id: str, minutes: int | None = None) -> str:
        """Accelerate deletion of a room + its messages (e.g. after trip COMPLETED)."""
        mins = config.COMPLETED_ROOM_PURGE_MINUTES if minutes is None else max(0, int(minutes))
        new_exp = (utcnow() + timedelta(minutes=mins)).isoformat()
        with self.connection() as conn:
            conn.execute(
                "UPDATE ride_rooms SET expires_at = ? WHERE id = ? AND julianday(expires_at) > julianday(?)",
                (new_exp, room_id, new_exp),
            )
            conn.execute(
                "UPDATE ephemeral_messages SET expires_at = ? WHERE room_id = ? AND julianday(expires_at) > julianday(?)",
                (new_exp, room_id, new_exp),
            )
        return new_exp

    def delete_user_account(self, user_id: str) -> list[str]:
        """Immediately erase an anonymous user & cascade all personal rows.

        Returns room_ids where co-riders may need a roster refresh.
        """
        affected_rooms: list[str] = []
        with self.connection() as conn:
            rooms = conn.execute(
                """
                SELECT r.id, r.primary_ride_id, rm.role
                FROM room_members rm
                JOIN ride_rooms r ON r.id = rm.room_id
                WHERE rm.user_id = ? AND r.status = 'OPEN'
                """,
                (user_id,),
            ).fetchall()
            for r in rooms:
                affected_rooms.append(r["id"])
                other = conn.execute(
                    "SELECT user_id FROM room_members WHERE room_id = ? AND user_id != ? ORDER BY joined_at ASC LIMIT 1",
                    (r["id"], user_id),
                ).fetchone()
                if not other:
                    conn.execute("UPDATE ride_rooms SET status = 'CLOSED' WHERE id = ?", (r["id"],))
                elif r["role"] == "CREATOR":
                    conn.execute(
                        "UPDATE room_members SET role = 'CREATOR' WHERE room_id = ? AND user_id = ?",
                        (r["id"], other["user_id"]),
                    )
                    conn.execute(
                        "UPDATE rides SET creator_id = ? WHERE id = ?",
                        (other["user_id"], r["primary_ride_id"]),
                    )
            conn.execute("DELETE FROM abuse_flags WHERE target_user_id = ? OR reporter_user_id = ?", (user_id, user_id))
            conn.execute("DELETE FROM anon_users WHERE id = ?", (user_id,))
        return affected_rooms

    def purge_expired(self) -> dict[str, int]:
        """Enforce hard Zero-PII TTL rules. Safe to call frequently (idempotent)."""
        now = utcnow()
        now_iso = now.isoformat()
        flag_cutoff = (now - timedelta(days=config.CONSENSUS_FLAG_WINDOW_DAYS)).isoformat()
        spot_cutoff = (now - timedelta(minutes=config.SPOT_SWITCH_WINDOW_MINUTES)).isoformat()
        late_cutoff = (now - timedelta(days=config.LATE_CANCEL_WINDOW_DAYS)).isoformat()
        geo_cutoff = (now - timedelta(hours=config.GEOFENCE_VALID_HOURS)).isoformat()
        action_cutoff = (now - timedelta(days=config.ACTION_LOG_RETENTION_DAYS)).isoformat()

        with self.connection() as conn:
            msgs = conn.execute(
                "DELETE FROM ephemeral_messages WHERE julianday(expires_at) <= julianday(?)",
                (now_iso,),
            ).rowcount
            expired = conn.execute(
                """
                UPDATE rides SET status = 'EXPIRED'
                WHERE status IN ('ACTIVE', 'FULL') AND julianday(expires_at) <= julianday(?)
                """,
                (now_iso,),
            ).rowcount
            # Pending requests / waitlist watches on rides that are no longer live are void.
            conn.execute(
                """
                UPDATE join_requests SET status = 'CANCELLED'
                WHERE status = 'PENDING'
                  AND ride_id NOT IN (SELECT id FROM rides WHERE status IN ('ACTIVE', 'FULL'))
                """
            )
            conn.execute(
                """
                DELETE FROM waitlist_entries
                WHERE ride_id NOT IN (SELECT id FROM rides WHERE status IN ('ACTIVE', 'FULL'))
                """
            )
            rooms = conn.execute(
                "DELETE FROM ride_rooms WHERE julianday(expires_at) <= julianday(?)", (now_iso,)
            ).rowcount
            conn.execute(
                """
                UPDATE rides SET room_id = NULL
                WHERE room_id IS NOT NULL AND room_id NOT IN (SELECT id FROM ride_rooms)
                """
            )
            # Finished rides are deleted once past their TTL and no surviving room anchors them.
            old_rides = conn.execute(
                """
                DELETE FROM rides
                WHERE status IN ('EXPIRED', 'CANCELLED', 'COMPLETED', 'MERGED')
                  AND julianday(expires_at) <= julianday(?)
                  AND id NOT IN (SELECT primary_ride_id FROM ride_rooms)
                """,
                (now_iso,),
            ).rowcount
            flags = conn.execute(
                "DELETE FROM abuse_flags WHERE julianday(created_at) < julianday(?)", (flag_cutoff,)
            ).rowcount
            actions = conn.execute(
                "DELETE FROM user_actions WHERE julianday(created_at) < julianday(?)", (action_cutoff,)
            ).rowcount
            dm_cutoff = (now - timedelta(hours=config.POST_TRIP_PURGE_HOURS)).isoformat()
            conn.execute(
                """
                DELETE FROM dm_messages
                WHERE julianday(created_at) < julianday(?)
                  AND request_id IN (SELECT id FROM join_requests WHERE status != 'PENDING')
                """,
                (dm_cutoff,),
            )
            conn.execute(
                """
                DELETE FROM passcode_reset_requests
                WHERE status != 'PENDING' AND julianday(COALESCE(resolved_at, created_at)) < julianday(?)
                """,
                (flag_cutoff,),
            )
            # Data minimisation: wipe stale anti-spam markers (strike counters are kept).
            conn.execute(
                """
                UPDATE anon_users SET last_spot_code = NULL, last_spot_at = NULL
                WHERE last_spot_at IS NOT NULL AND julianday(last_spot_at) < julianday(?)
                """,
                (spot_cutoff,),
            )
            conn.execute(
                """
                UPDATE anon_users
                SET spot_switches_1h = 0, spot_switch_window_start = NULL, switch_cooldown_until = NULL
                WHERE (switch_cooldown_until IS NULL OR julianday(switch_cooldown_until) <= julianday(?))
                  AND spot_switch_window_start IS NOT NULL
                  AND julianday(spot_switch_window_start) < julianday(?)
                """,
                (now_iso, spot_cutoff),
            )
            conn.execute(
                """
                UPDATE anon_users SET cooldown_until = NULL
                WHERE cooldown_until IS NOT NULL AND julianday(cooldown_until) <= julianday(?)
                """,
                (now_iso,),
            )
            conn.execute(
                """
                UPDATE anon_users SET late_cancels = 0, late_cancel_window_start = NULL
                WHERE late_cancel_window_start IS NOT NULL
                  AND julianday(late_cancel_window_start) < julianday(?)
                """,
                (late_cutoff,),
            )
            # Clear expired one-time campus geofence timestamps (no GPS coordinates are ever stored).
            conn.execute(
                """
                UPDATE anon_users SET geofence_verified_at = NULL
                WHERE geofence_verified_at IS NOT NULL
                  AND julianday(geofence_verified_at) < julianday(?)
                """,
                (geo_cutoff,),
            )
            return {
                "messages_purged": msgs,
                "rides_expired": expired,
                "rooms_purged": rooms,
                "old_rides_purged": old_rides,
                "flags_purged": flags,
                "actions_purged": actions,
            }
