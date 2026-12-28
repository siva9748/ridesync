"""Shared helpers for route modules (auth checks, JSON parsing, room serialization)."""

from __future__ import annotations

import re
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.websockets import WebSocket

from .. import antispam, auth, config
from ..database import Database, generate_id, iso_now
from ..realtime import RoomHub
from ..spots import (
    CAMPUS_COORDS,
    DEFAULT_PICKUP_ZONE,
    PICKUP_BY_CODE,
    PREFERRED_APP_LABELS,
    SPOTS_BY_CODE,
    format_spot_names,
    is_custom_spot_code,
    recommend_vehicle,
)

ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{1,23}$")
CAB_PLATE_RE = re.compile(r"[^A-Z0-9 -]")

VALID_VISIBILITIES = ("PRIVATE_BEACON", "PUBLIC_BOARD")
VALID_GENDER_PREFS = ("ANY", "WOMEN_ONLY")
VALID_LUGGAGE = ("SMALL", "CABIN", "LARGE")
VALID_TIMING_FLEX = ("FLEXIBLE", "STRICT")
VALID_REQUEST_TYPES = ("JOIN", "BEACON_PING", "GROUP_MERGE")
VALID_ROLL_CALLS = ("HEADING", "AT_PICKUP", "IN_CAB", "DELAYED")


def json_error(message: str, status_code: int = 400, code: str | None = None) -> JSONResponse:
    body: dict[str, Any] = {"error": message}
    if code:
        body["code"] = code
    return JSONResponse(body, status_code=status_code)


async def read_json(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    try:
        data = await request.json()
    except Exception:
        return None, json_error("Invalid JSON request body.", 400)
    if not isinstance(data, dict):
        return None, json_error("Request body must be a JSON object.", 400)
    return data, None


def bool_query(val: str | None) -> bool:
    return (val or "").strip().lower() in ("1", "true", "yes", "on")


def get_db(conn: Request | WebSocket) -> Database:
    return conn.app.state.db


def get_hub(conn: Request | WebSocket) -> RoomHub:
    return conn.app.state.room_hub


def user_summary(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user["id"],
        "campus": user["campus"],
        "alias": user["alias"],
        "phone_number": user.get("phone_number"),
        "current_status": user.get("current_status") or "IDLE",
        "last_active_tab": user.get("last_active_tab") or "browse",
        "last_seen_at": user.get("last_seen_at"),
        "completed_rides": int(user["completed_rides"]),
        "spam_strikes": int(user["spam_strikes"]),
        "cooldown_until": user.get("cooldown_until"),
        "switch_cooldown_until": user.get("switch_cooldown_until"),
        "geofence_verified": auth.is_geofence_verified(user),
        "geofence_verified_at": user.get("geofence_verified_at"),
        "geofence_expires_at": auth.get_geofence_expires_at(user),
    }


def require_user(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    user = auth.get_current_user(request, get_db(request))
    if not user:
        return None, json_error("Authentication required.", 401)
    return user, None


def require_geofence(user: dict[str, Any]) -> JSONResponse | None:
    if not config.ENFORCE_GEOFENCE or auth.is_geofence_verified(user):
        return None
    return json_error(
        f"Verify you are on SSN/SNUC campus first (one-time location ping within "
        f"{config.CAMPUS_GEOFENCE_RADIUS_M / 1000.0:.1f} km).",
        status_code=403,
        code="GEOFENCE_REQUIRED",
    )


def validate_alias(raw: str) -> str:
    cleaned = " ".join((raw or "").strip().split())
    if not ALIAS_RE.match(cleaned):
        raise ValueError("Alias must be 2–24 characters (letters, numbers, spaces, _, -, .).")
    if antispam.URL_PATTERN.search(cleaned):
        raise ValueError("Links are not allowed in aliases.")
    if antispam.PHONE_PATTERN.search(cleaned) or antispam.EMAIL_PATTERN.search(cleaned):
        raise ValueError("Phone numbers and emails are not allowed in aliases.")
    return cleaned


def sanitize_cab_plate(raw: str) -> str:
    cleaned = CAB_PLATE_RE.sub("", (raw or "").strip().upper())
    return " ".join(cleaned.split())[:20]


def serialize_join_request(row: dict[str, Any]) -> dict[str, Any]:
    custom_label = row.get("target_custom_label")
    _, drop_short = format_spot_names(
        row["requester_drop_spot"],
        custom_label if row["requester_drop_spot"] == row["target_spot_code"] else None,
    )
    _, target_short = format_spot_names(row["target_spot_code"], custom_label)
    return {
        "id": row["id"],
        "ride_id": row["ride_id"],
        "host_id": row.get("host_id"),
        "host_alias": row.get("host_alias") or "Host",
        "requester_id": row["requester_id"],
        "requester_alias": row["requester_alias"],
        "requester_campus": row["requester_campus"],
        "requester_verified_rides": int(row["requester_verified_rides"]),
        "requester_ride_id": row["requester_ride_id"],
        "requester_party_size": int(row["requester_party_size"]),
        "requester_luggage": row["requester_luggage"],
        "requester_drop_spot": row["requester_drop_spot"],
        "requester_drop_label": drop_short,
        "request_type": row["request_type"],
        "host_confirmed": bool(row.get("host_confirmed", 0)),
        "requester_confirmed": bool(row.get("requester_confirmed", 0)),
        "dm_count": int(row.get("dm_count", 0)),
        "status": row["status"],
        "created_at": row["created_at"],
        "target_ride": {
            "id": row["ride_id"],
            "spot_code": row["target_spot_code"],
            "spot_short": target_short,
            "is_custom_spot": is_custom_spot_code(row["target_spot_code"]),
            "window_start": row["target_window_start"],
            "status": row["target_status"],
        },
    }


def fetch_join_request_view(conn: Any, req_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT jr.*,
               u.alias AS requester_alias,
               u.campus AS requester_campus,
               u.completed_rides AS requester_verified_rides,
               r.creator_id AS host_id,
               h.alias AS host_alias,
               r.spot_code AS target_spot_code,
               r.custom_spot_label AS target_custom_label,
               r.window_start AS target_window_start,
               r.status AS target_status,
               (SELECT COUNT(*) FROM dm_messages dm WHERE dm.request_id = jr.id) AS dm_count
        FROM join_requests jr
        JOIN anon_users u ON u.id = jr.requester_id
        JOIN rides r ON r.id = jr.ride_id
        JOIN anon_users h ON h.id = r.creator_id
        WHERE jr.id = ?
        """,
        (req_id,),
    ).fetchone()
    return serialize_join_request(dict(row)) if row else None


def insert_system_message(
    conn: Any, room_id: str, sender_id: str, sender_alias: str, body: str, expires_at: str
) -> dict[str, Any]:
    msg_id = generate_id("msg")
    created_at = iso_now()
    conn.execute(
        """
        INSERT INTO ephemeral_messages (id, room_id, sender_id, sender_alias, body, is_system, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, 1, ?, ?)
        """,
        (msg_id, room_id, sender_id, sender_alias, body, created_at, expires_at),
    )
    return {
        "id": msg_id,
        "room_id": room_id,
        "sender_id": sender_id,
        "sender_alias": sender_alias,
        "body": body,
        "is_system": True,
        "created_at": created_at,
    }


def check_user_active_room(conn: Any, user_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT r.*, rm.role AS my_role,
               (SELECT COUNT(*) FROM room_members rm2 WHERE rm2.room_id = r.id) AS member_count
        FROM room_members rm
        JOIN ride_rooms r ON r.id = rm.room_id
        WHERE rm.user_id = ? AND r.status = 'OPEN' AND r.expires_at > ?
        ORDER BY r.created_at DESC
        LIMIT 1
        """,
        (user_id, iso_now()),
    ).fetchone()
    return dict(row) if row else None


def build_room_detail(conn: Any, room_row: dict[str, Any], viewer_id: str) -> dict[str, Any]:
    primary_ride = conn.execute(
        "SELECT * FROM rides WHERE id = ?", (room_row["primary_ride_id"],)
    ).fetchone()
    member_rows = conn.execute(
        """
        SELECT rm.*, u.alias, u.campus, u.completed_rides, u.phone_number
        FROM room_members rm
        JOIN anon_users u ON u.id = rm.user_id
        WHERE rm.room_id = ?
        ORDER BY CASE WHEN rm.role = 'CREATOR' THEN 0 ELSE 1 END, rm.joined_at ASC
        """,
        (room_row["id"],),
    ).fetchall()
    msg_rows = conn.execute(
        """
        SELECT id, room_id, sender_id, sender_alias, body, is_system, created_at
        FROM ephemeral_messages
        WHERE room_id = ? AND expires_at > ?
        ORDER BY created_at ASC
        LIMIT 100
        """,
        (room_row["id"], iso_now()),
    ).fetchall()

    spot_code = room_row["spot_code"]
    custom_label = room_row.get("custom_spot_label")
    spot_name, spot_short = format_spot_names(spot_code, custom_label)
    members: list[dict[str, Any]] = []
    luggage_items: list[str] = []
    my_role = "MEMBER"
    total_riders = 0

    for raw in member_rows:
        m = dict(raw)
        _, drop_short = format_spot_names(m["drop_spot_code"], custom_label if m["drop_spot_code"] == spot_code else None)
        party = int(m["party_size"])
        total_riders += party
        luggage_items.extend([m["luggage_size"]] * max(1, party))
        if m["user_id"] == viewer_id:
            my_role = m["role"]
        members.append(
            {
                "user_id": m["user_id"],
                "alias": m["alias"],
                "campus": m["campus"],
                "phone_number": m.get("phone_number"),
                "completed_rides": int(m["completed_rides"]),
                "role": m["role"],
                "party_size": party,
                "luggage_size": m["luggage_size"],
                "drop_spot_code": m["drop_spot_code"],
                "drop_spot_short": drop_short,
                "roll_call": m["roll_call"],
                "delay_minutes": int(m["delay_minutes"]),
                "checked_in": bool(m.get("checked_in", 0)),
                "is_me": m["user_id"] == viewer_id,
            }
        )

    total_seats = int(primary_ride["total_seats"]) if primary_ride else max(4, total_riders)
    seats_open = max(0, total_seats - total_riders)
    vehicle_fit = recommend_vehicle(max(1, total_riders), luggage_items)
    pickup_zone = room_row.get("pickup_zone") or DEFAULT_PICKUP_ZONE
    pref_app = (room_row.get("preferred_app") or (primary_ride["preferred_app"] if primary_ride else "ANY")).upper()

    messages = [
        {
            "id": r["id"],
            "room_id": r["room_id"],
            "sender_id": r["sender_id"],
            "sender_alias": r["sender_alias"],
            "body": r["body"],
            "is_system": bool(r["is_system"]),
            "created_at": r["created_at"],
        }
        for r in msg_rows
    ]

    return {
        "id": room_row["id"],
        "primary_ride_id": room_row["primary_ride_id"],
        "spot_code": spot_code,
        "spot_name": spot_name,
        "spot_short": spot_short,
        "is_custom_spot": is_custom_spot_code(spot_code),
        "campus_coords": CAMPUS_COORDS,
        "pickup_zone": pickup_zone,
        "pickup_label": PICKUP_BY_CODE.get(pickup_zone, "SSN Main Gate"),
        "preferred_app": pref_app,
        "preferred_app_label": PREFERRED_APP_LABELS.get(pref_app, "Any"),
        "handshake_code": room_row["handshake_code"],
        "handshake_color": room_row["handshake_color"],
        "cab_plate": room_row["cab_plate"],
        "status": room_row["status"],
        "window_start": primary_ride["window_start"] if primary_ride else room_row["created_at"],
        "window_end": primary_ride["window_end"] if primary_ride else room_row["expires_at"],
        "created_at": room_row["created_at"],
        "expires_at": room_row["expires_at"],
        "my_role": my_role,
        "total_riders": total_riders,
        "total_seats": total_seats,
        "seats_open": seats_open,
        "vehicle_fit": vehicle_fit,
        "members": members,
        "messages": messages,
    }
