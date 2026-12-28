"""Active Ride Room, Pre-Departure Check-In, Ephemeral Chat & WebSocket Routes."""

from __future__ import annotations

import json
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.websockets import WebSocket, WebSocketDisconnect

from .. import antispam, auth, push
from ..database import generate_id, iso_now
from .common import (
    VALID_ROLL_CALLS,
    build_room_detail,
    get_db,
    get_hub,
    insert_system_message,
    json_error,
    read_json,
    require_user,
    sanitize_cab_plate,
)


async def get_active_room(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    with get_db(request).connection() as conn:
        room_raw = conn.execute(
            """
            SELECT r.*
            FROM room_members rm
            JOIN ride_rooms r ON r.id = rm.room_id
            WHERE rm.user_id = ? AND r.status = 'OPEN' AND r.expires_at > ?
            ORDER BY r.created_at DESC LIMIT 1
            """,
            (user["id"], iso_now()),
        ).fetchone()
        if not room_raw:
            return JSONResponse({"room": None})
        detail = build_room_detail(conn, dict(room_raw), user["id"])

    return JSONResponse({"room": detail})


async def post_room_message(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    antispam.ensure_not_in_account_cooldown(user, get_db(request))

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    room_id = request.path_params["room_id"]
    now_iso = iso_now()

    with get_db(request).connection() as conn:
        room = conn.execute(
            """
            SELECT r.id, r.status, r.expires_at
            FROM ride_rooms r JOIN room_members rm ON rm.room_id = r.id
            WHERE r.id = ? AND rm.user_id = ?
            """,
            (room_id, user["id"]),
        ).fetchone()
        if not room:
            return json_error("Ride room not found or access denied.", 403)
        if room["status"] != "OPEN" or room["expires_at"] <= now_iso:
            return json_error("Ride room is closed.", 409)

        cleaned_body = antispam.validate_chat_message(user["id"], str(body.get("body") or ""))
        msg_id = generate_id("msg")
        conn.execute(
            """
            INSERT INTO ephemeral_messages (id, room_id, sender_id, sender_alias, body, is_system, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (msg_id, room_id, user["id"], user["alias"], cleaned_body, now_iso, room["expires_at"]),
        )
        msg = {
            "id": msg_id,
            "room_id": room_id,
            "sender_id": user["id"],
            "sender_alias": user["alias"],
            "body": cleaned_body,
            "is_system": False,
            "created_at": now_iso,
        }
        other_members = [
            r["user_id"]
            for r in conn.execute(
                "SELECT user_id FROM room_members WHERE room_id = ? AND user_id != ?",
                (room_id, user["id"]),
            ).fetchall()
        ]

    await get_hub(request).broadcast(room_id, "chat_message", msg)
    await push.send_push_async(
        get_db(request),
        other_members,
        f"{user['alias']} · Ride Group",
        cleaned_body,
        url="/?tab=room",
        tag=f"group-{room_id}",
    )
    return JSONResponse({"message": msg}, status_code=201)


async def update_roll_call(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    roll_call = str(body.get("roll_call") or "").strip().upper()
    if roll_call not in VALID_ROLL_CALLS:
        return json_error("Invalid roll_call. Choose HEADING, AT_PICKUP, IN_CAB, or DELAYED.", 400)

    try:
        delay_minutes = int(body.get("delay_minutes", 20 if roll_call == "DELAYED" else 0))
    except (TypeError, ValueError):
        return json_error("delay_minutes must be an integer.", 400)

    delay_minutes = max(5, min(120, delay_minutes if delay_minutes > 0 else 20)) if roll_call == "DELAYED" else 0

    room_id = request.path_params["room_id"]
    sys_msg: dict[str, Any] | None = None

    with get_db(request).connection() as conn:
        room = conn.execute(
            """
            SELECT r.id, r.status, r.expires_at
            FROM ride_rooms r JOIN room_members rm ON rm.room_id = r.id
            WHERE r.id = ? AND rm.user_id = ?
            """,
            (room_id, user["id"]),
        ).fetchone()
        if not room:
            return json_error("Ride room not found or access denied.", 403)
        if room["status"] != "OPEN":
            return json_error("Ride room is closed.", 409)

        conn.execute(
            "UPDATE room_members SET roll_call = ?, delay_minutes = ? WHERE room_id = ? AND user_id = ?",
            (roll_call, delay_minutes, room_id, user["id"]),
        )
        if roll_call == "DELAYED":
            sys_msg = insert_system_message(
                conn,
                room_id,
                user["id"],
                user["alias"],
                f"{user['alias']} reported a +{delay_minutes}m delay.",
                room["expires_at"],
            )
        other_members = [
            r["user_id"]
            for r in conn.execute(
                "SELECT user_id FROM room_members WHERE room_id = ? AND user_id != ?",
                (room_id, user["id"]),
            ).fetchall()
        ]

    hub = get_hub(request)
    await hub.broadcast(
        room_id,
        "roll_call_updated",
        {
            "room_id": room_id,
            "user_id": user["id"],
            "alias": user["alias"],
            "roll_call": roll_call,
            "delay_minutes": delay_minutes,
        },
    )
    if sys_msg:
        await hub.broadcast(room_id, "chat_message", sys_msg)

    if roll_call in ("AT_PICKUP", "IN_CAB", "DELAYED"):
        rc_body = {
            "AT_PICKUP": f"{user['alias']} is at SSN Main Gate.",
            "IN_CAB": f"{user['alias']} is in the cab.",
            "DELAYED": f"{user['alias']} reported a +{delay_minutes}m delay.",
        }[roll_call]
        await push.send_push_async(
            get_db(request),
            other_members,
            "Ride Group update",
            rc_body,
            url="/?tab=room",
            tag=f"rc-{room_id}",
        )

    status_map = {
        "HEADING": "IN_RIDE_ROOM",
        "AT_PICKUP": "AT_GATE",
        "IN_CAB": "IN_CAB",
        "DELAYED": "DELAYED",
    }
    get_db(request).record_user_action(
        user["id"],
        "ROLL_CALL_UPDATED",
        f"Roll call: {roll_call.replace('_', ' ').title()}",
        room_id,
        status=status_map.get(roll_call, "IN_RIDE_ROOM"),
    )

    return JSONResponse({"ok": True, "roll_call": roll_call, "delay_minutes": delay_minutes})


async def check_in_member(request: Request) -> JSONResponse:
    """1-tap pre-departure 'Still Going?' confirmation to reduce gate ghosting."""
    user, err = require_user(request)
    if err:
        return err

    room_id = request.path_params["room_id"]
    sys_msg: dict[str, Any] | None = None

    with get_db(request).connection() as conn:
        room = conn.execute(
            """
            SELECT r.id, r.status, r.expires_at, rm.checked_in
            FROM ride_rooms r JOIN room_members rm ON rm.room_id = r.id
            WHERE r.id = ? AND rm.user_id = ?
            """,
            (room_id, user["id"]),
        ).fetchone()
        if not room:
            return json_error("Ride room not found or access denied.", 403)
        if room["status"] != "OPEN":
            return json_error("Ride room is closed.", 409)

        conn.execute(
            "UPDATE room_members SET checked_in = 1 WHERE room_id = ? AND user_id = ?",
            (room_id, user["id"]),
        )
        if not room["checked_in"]:
            sys_msg = insert_system_message(
                conn,
                room_id,
                user["id"],
                user["alias"],
                f"{user['alias']} confirmed: Still going!",
                room["expires_at"],
            )

    hub = get_hub(request)
    await hub.broadcast(
        room_id,
        "checkin_updated",
        {"room_id": room_id, "user_id": user["id"], "checked_in": True},
    )
    if sys_msg:
        await hub.broadcast(room_id, "chat_message", sys_msg)

    get_db(request).record_user_action(
        user["id"], "CHECKED_IN", "Confirmed Still Going", room_id
    )

    return JSONResponse({"ok": True, "checked_in": True})


async def update_cab_plate(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    cab_plate = sanitize_cab_plate(str(body.get("cab_plate") or ""))
    room_id = request.path_params["room_id"]
    sys_msg: dict[str, Any] | None = None

    with get_db(request).connection() as conn:
        room = conn.execute(
            """
            SELECT r.id, r.status, r.expires_at
            FROM ride_rooms r JOIN room_members rm ON rm.room_id = r.id
            WHERE r.id = ? AND rm.user_id = ?
            """,
            (room_id, user["id"]),
        ).fetchone()
        if not room:
            return json_error("Ride room not found or access denied.", 403)
        if room["status"] != "OPEN":
            return json_error("Ride room is closed.", 409)

        conn.execute("UPDATE ride_rooms SET cab_plate = ? WHERE id = ?", (cab_plate, room_id))
        if cab_plate:
            sys_msg = insert_system_message(
                conn,
                room_id,
                user["id"],
                user["alias"],
                f"{user['alias']} updated cab number plate: {cab_plate}",
                room["expires_at"],
            )

    hub = get_hub(request)
    await hub.broadcast(
        room_id,
        "cab_plate_updated",
        {"room_id": room_id, "cab_plate": cab_plate, "updated_by": user["alias"]},
    )
    if sys_msg:
        await hub.broadcast(room_id, "chat_message", sys_msg)

    return JSONResponse({"ok": True, "cab_plate": cab_plate})


async def complete_room(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    room_id = request.path_params["room_id"]
    db = get_db(request)

    with db.connection() as conn:
        room = conn.execute(
            """
            SELECT r.*
            FROM ride_rooms r JOIN room_members rm ON rm.room_id = r.id
            WHERE r.id = ? AND rm.user_id = ?
            """,
            (room_id, user["id"]),
        ).fetchone()
        if not room:
            return json_error("Ride room not found or access denied.", 403)
        if room["status"] != "OPEN":
            return json_error("Ride room is already completed or closed.", 409)

        members = conn.execute("SELECT user_id FROM room_members WHERE room_id = ?", (room_id,)).fetchall()
        conn.execute("UPDATE ride_rooms SET status = 'COMPLETED' WHERE id = ?", (room_id,))
        conn.execute(
            "UPDATE rides SET status = 'COMPLETED' WHERE id = ? OR (room_id = ? AND status IN ('ACTIVE', 'FULL'))",
            (room["primary_ride_id"], room_id),
        )
        conn.execute(
            "UPDATE join_requests SET status = 'CANCELLED' WHERE ride_id = ? AND status = 'PENDING'",
            (room["primary_ride_id"],),
        )
        for m in members:
            conn.execute(
                "UPDATE anon_users SET completed_rides = completed_rides + 1 WHERE id = ?",
                (m["user_id"],),
            )
        conn.execute("UPDATE campus_impact SET rides_completed = rides_completed + 1 WHERE id = 1")

    db.schedule_room_purge(room_id)
    for m in members:
        db.record_user_action(
            m["user_id"],
            "ROOM_COMPLETED",
            "Completed shared ride",
            room_id,
            status="TRIP_COMPLETED",
            last_active_tab="browse",
        )
    await get_hub(request).broadcast(
        room_id,
        "room_completed",
        {"room_id": room_id, "completed_by": user["alias"]},
    )
    return JSONResponse({"ok": True, "status": "COMPLETED"})


async def leave_room(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    room_id = request.path_params["room_id"]
    db = get_db(request)
    sys_msg: dict[str, Any] | None = None

    with db.connection() as conn:
        row = conn.execute(
            """
            SELECT r.*, rm.role AS my_role, rm.party_size AS my_party
            FROM ride_rooms r JOIN room_members rm ON rm.room_id = r.id
            WHERE r.id = ? AND rm.user_id = ?
            """,
            (room_id, user["id"]),
        ).fetchone()
        if not row:
            return json_error("Ride room not found or access denied.", 403)
        if row["status"] != "OPEN":
            return json_error("Ride room is already closed.", 409)

        primary_ride = dict(
            conn.execute("SELECT * FROM rides WHERE id = ?", (row["primary_ride_id"],)).fetchone()
        )
        remaining_others = conn.execute(
            "SELECT COUNT(*) AS c FROM room_members WHERE room_id = ? AND user_id != ?",
            (room_id, user["id"]),
        ).fetchone()["c"]
        waitlist_count = conn.execute(
            "SELECT COUNT(*) AS c FROM waitlist_entries WHERE ride_id = ?",
            (primary_ride["id"],),
        ).fetchone()["c"]

        conn.execute("DELETE FROM room_members WHERE room_id = ? AND user_id = ?", (room_id, user["id"]))
        rem_seats = int(
            conn.execute(
                "SELECT COALESCE(SUM(party_size), 0) AS s FROM room_members WHERE room_id = ?",
                (room_id,),
            ).fetchone()["s"]
        )

        room_closed = remaining_others == 0
        if room_closed:
            conn.execute("UPDATE ride_rooms SET status = 'CLOSED' WHERE id = ?", (room_id,))
            conn.execute(
                "UPDATE rides SET status = 'CANCELLED', seats_taken = 0 WHERE id = ?",
                (primary_ride["id"],),
            )
            conn.execute(
                "UPDATE join_requests SET status = 'CANCELLED' WHERE ride_id = ? AND status = 'PENDING'",
                (primary_ride["id"],),
            )
        else:
            if row["my_role"] == "CREATOR":
                next_creator = conn.execute(
                    "SELECT user_id FROM room_members WHERE room_id = ? ORDER BY joined_at ASC LIMIT 1",
                    (room_id,),
                ).fetchone()
                if next_creator:
                    conn.execute(
                        "UPDATE room_members SET role = 'CREATOR' WHERE room_id = ? AND user_id = ?",
                        (room_id, next_creator["user_id"]),
                    )
                    conn.execute(
                        "UPDATE rides SET creator_id = ? WHERE id = ?",
                        (next_creator["user_id"], primary_ride["id"]),
                    )

            conn.execute(
                "UPDATE rides SET seats_taken = ?, status = 'ACTIVE' WHERE id = ?",
                (rem_seats, primary_ride["id"]),
            )
            wl_note = f" {waitlist_count} waitlisted peer(s) alerted." if waitlist_count else ""
            sys_msg = insert_system_message(
                conn,
                room_id,
                user["id"],
                user["alias"],
                f"{user['alias']} stepped out quietly. Seat reopened.{wl_note}",
                row["expires_at"],
            )

    cancel_result = antispam.record_ride_cancellation(
        db,
        user["id"],
        primary_ride["window_start"],
        waitlist_refilled=waitlist_count > 0,
        has_co_riders=remaining_others > 0,
    )

    hub = get_hub(request)
    await hub.broadcast(
        room_id,
        "member_left",
        {
            "room_id": room_id,
            "user_id": user["id"],
            "alias": user["alias"],
            "graceful": cancel_result["graceful"],
            "room_closed": room_closed,
        },
    )
    if sys_msg:
        await hub.broadcast(room_id, "chat_message", sys_msg)

    db.record_user_action(
        user["id"],
        "STEPPED_OUT",
        "Stepped out of Ride Room",
        room_id,
        status="IDLE",
        last_active_tab="browse",
    )

    return JSONResponse(
        {
            "ok": True,
            "graceful": cancel_result["graceful"],
            "strike_applied": cancel_result["strike_applied"],
            "room_closed": room_closed,
            "waitlist_notified": waitlist_count,
        }
    )


async def flag_room_member(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    target_user_id = str(body.get("target_user_id") or "").strip()
    reason = str(body.get("reason") or "NO_SHOW").strip()
    if not target_user_id:
        return json_error("target_user_id is required.", 400)

    room_id = request.path_params["room_id"]
    db = get_db(request)
    result = antispam.record_consensus_flag(db, user["id"], target_user_id, room_id, reason)
    if result.get("recorded"):
        db.record_user_action(user["id"], "PEER_FLAGGED", f"Flagged peer ({reason})", room_id)
    return JSONResponse(result)


async def room_websocket(websocket: WebSocket) -> None:
    if not auth.is_trusted_origin(websocket):
        await websocket.close(code=4403)
        return

    db = get_db(websocket)
    hub = get_hub(websocket)
    room_id = websocket.path_params["room_id"]

    user = auth.get_current_user(websocket, db)
    if not user:
        await websocket.close(code=4401)
        return

    with db.connection() as conn:
        member = conn.execute(
            """
            SELECT r.status, r.expires_at
            FROM ride_rooms r JOIN room_members rm ON rm.room_id = r.id
            WHERE r.id = ? AND rm.user_id = ?
            """,
            (room_id, user["id"]),
        ).fetchone()

    if not member or member["status"] != "OPEN" or member["expires_at"] <= iso_now():
        await websocket.close(code=4403)
        return

    online_count = await hub.connect(room_id, websocket)
    try:
        await websocket.send_text(
            json.dumps({"type": "connected", "payload": {"room_id": room_id, "online_count": online_count}})
        )
        while True:
            raw_text = await websocket.receive_text()
            try:
                msg = json.loads(raw_text)
            except Exception:
                continue
            if isinstance(msg, dict) and msg.get("type") == "ping":
                await websocket.send_text(json.dumps({"type": "pong", "payload": {"ts": iso_now()}}))
    except WebSocketDisconnect:
        pass
    finally:
        hub.disconnect(room_id, websocket)
