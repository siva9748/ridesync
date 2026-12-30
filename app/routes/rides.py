"""Catalog, Pulse, Dual-Visibility Rides, Custom Destinations, Blind Radar, Merges & Waitlist Routes."""

from __future__ import annotations

from datetime import timedelta
from typing import Any
import urllib.parse

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from .. import antispam, config, matching, push
from ..database import (
    compute_ride_expires_at,
    compute_room_expires_at,
    generate_handshake,
    generate_id,
    iso_now,
    parse_iso,
    utcnow,
)
from ..spots import (
    DEFAULT_PICKUP_ZONE,
    SPOTS_BY_CODE,
    is_custom_spot_code,
    serialize_catalog,
    spots_enroute_compatible,
)
from .common import (
    VALID_GENDER_PREFS,
    VALID_LUGGAGE,
    VALID_REQUEST_TYPES,
    VALID_TIMING_FLEX,
    VALID_VISIBILITIES,
    bool_query,
    check_user_active_room,
    fetch_join_request_view,
    get_db,
    get_hub,
    insert_system_message,
    json_error,
    read_json,
    require_geofence,
    require_user,
    serialize_join_request,
)


async def get_catalog(request: Request) -> JSONResponse:
    catalog = serialize_catalog()
    catalog["limits"] = {
        "max_spot_switches_per_hour": config.MAX_SPOT_SWITCHES_PER_HOUR,
        "spot_switch_cooldown_minutes": config.SPOT_SWITCH_COOLDOWN_MINUTES,
        "max_pending_join_requests": config.MAX_PENDING_JOIN_REQUESTS,
        "chat_rate_limit_per_min": config.CHAT_RATE_LIMIT_PER_MIN,
        "k_anonymity_threshold": config.K_ANONYMITY_THRESHOLD,
        "post_trip_purge_hours": config.POST_TRIP_PURGE_HOURS,
        "graceful_cancel_minutes": config.GRACEFUL_CANCEL_MINUTES,
        "custom_spot_max_length": config.CUSTOM_SPOT_MAX_LENGTH,
        "checkin_window_minutes": config.CHECKIN_WINDOW_MINUTES,
    }
    return JSONResponse(catalog)


async def get_pulse(request: Request) -> JSONResponse:
    db = get_db(request)
    hotspots = matching.get_k_anonymous_demand_pulse(db)
    with db.connection() as conn:
        impact = conn.execute("SELECT rides_completed FROM campus_impact WHERE id = 1").fetchone()
    return JSONResponse(
        {
            "k_threshold": config.K_ANONYMITY_THRESHOLD,
            "hotspots": hotspots,
            "campus_impact": {
                "rides_completed": int(impact["rides_completed"]) if impact else 0,
            },
        }
    )


async def list_public_rides_endpoint(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    qp = request.query_params
    raw_spot = (qp.get("spot_code") or "").strip()
    spot_code = (
        f"CUSTOM:{raw_spot.split(':', 1)[1].lower()}"
        if raw_spot.upper().startswith("CUSTOM:")
        else raw_spot.upper()
    ) or None
    ride_id = (qp.get("ride_id") or "").strip() or None
    quick_hop_only = bool_query(qp.get("quick_hop"))
    women_only = bool_query(qp.get("women_only"))

    db = get_db(request)
    cards = matching.list_public_rides(
        db,
        viewer_id=user["id"],
        spot_code=spot_code,
        quick_hop_only=quick_hop_only,
        women_only=women_only,
        ride_id=ride_id,
    )
    custom_spots = matching.list_active_custom_spots(db)
    return JSONResponse({"rides": cards, "custom_spots": custom_spots})


async def share_ride_redirect(request: Request) -> Response:
    """Shareable `/r/{ride_id}` link -> redirects to Browse filtered on that ride/spot."""
    ride_id = request.path_params["ride_id"]
    with get_db(request).connection() as conn:
        row = conn.execute(
            "SELECT spot_code FROM rides WHERE id = ? AND visibility = 'PUBLIC_BOARD' AND status IN ('ACTIVE', 'FULL')",
            (ride_id,),
        ).fetchone()
    if row:
        spot_q = urllib.parse.quote(str(row["spot_code"]), safe="")
        ride_q = urllib.parse.quote(str(ride_id), safe="")
        return RedirectResponse(url=f"/?spot={spot_q}&ride={ride_q}", status_code=302)
    return RedirectResponse(url="/", status_code=302)


async def create_ride(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    geo_err = require_geofence(user)
    if geo_err:
        return geo_err

    db = get_db(request)
    antispam.ensure_not_in_account_cooldown(user, db)

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    visibility = str(body.get("visibility") or "PUBLIC_BOARD").strip().upper()
    if visibility not in VALID_VISIBILITIES:
        return json_error("Invalid visibility. Choose PRIVATE_BEACON or PUBLIC_BOARD.", 400)

    # Strictly trips leaving SSN/SNUC campus from SSN Main Gate
    raw_dir = body.get("direction")
    if raw_dir is not None and str(raw_dir).strip().upper() != "FROM_CAMPUS":
        return json_error("Only trips leaving SSN/SNUC campus are supported.", 400)

    raw_custom = str(body.get("destination") or body.get("custom_destination") or "").strip()
    custom_spot_label: str | None = None
    allow_enroute = bool(body.get("allow_enroute", False))

    if raw_custom:
        spot_code, custom_spot_label = antispam.validate_custom_destination(raw_custom)
        corridor = "CUSTOM"
        allow_enroute = False  # Custom destinations only match exact normalized slug
    else:
        spot_code = str(body.get("spot_code") or "").strip().upper()
        if spot_code not in SPOTS_BY_CODE:
            return json_error("Select a valid destination or enter a custom destination.", 400)
        corridor = SPOTS_BY_CODE[spot_code].corridor

    preferred_app = str(body.get("vehicle_type") or body.get("preferred_app") or "TAXI").strip().upper()
    if preferred_app not in config.PREFERRED_APPS:
        return json_error(
            f"Invalid vehicle type. Choose one of {', '.join(config.VEHICLE_TYPES)}.", 400
        )

    gender_pref = str(body.get("gender_pref") or "ANY").strip().upper()
    if gender_pref not in VALID_GENDER_PREFS:
        return json_error("Invalid gender_pref. Choose ANY or WOMEN_ONLY.", 400)

    luggage_size = str(body.get("luggage_size") or "SMALL").strip().upper()
    if luggage_size not in VALID_LUGGAGE:
        return json_error("Invalid luggage_size. Choose SMALL, CABIN, or LARGE.", 400)

    timing_flex = str(body.get("timing_flex") or "FLEXIBLE").strip().upper()
    if timing_flex not in VALID_TIMING_FLEX:
        return json_error("Invalid timing_flex. Choose FLEXIBLE or STRICT.", 400)

    try:
        party_size = int(body.get("party_size", 1))
        total_seats = int(body.get("total_seats", 4))
    except (TypeError, ValueError):
        return json_error("party_size and total_seats must be integers.", 400)

    if not (1 <= party_size <= 3):
        return json_error("party_size must be between 1 and 3.", 400)
    if not (2 <= total_seats <= 6):
        return json_error("total_seats must be between 2 and 6.", 400)
    if total_seats <= party_size:
        return json_error("total_seats must be greater than party_size so at least 1 seat is open.", 400)

    is_sprint_now = bool(body.get("is_sprint_now", False))

    note = str(body.get("note") or "").strip()[:140]
    if note and (antispam.URL_PATTERN.search(note) or antispam.PHONE_PATTERN.search(note) or antispam.EMAIL_PATTERN.search(note)):
        return json_error("Links, emails, and phone numbers are not allowed in ride notes.", 400)

    raw_rt = body.get("round_trip_return")
    round_trip_return = str(raw_rt).strip()[:40] if raw_rt else None
    if round_trip_return and (
        antispam.URL_PATTERN.search(round_trip_return)
        or antispam.PHONE_PATTERN.search(round_trip_return)
        or antispam.EMAIL_PATTERN.search(round_trip_return)
    ):
        return json_error("Links, emails, and phone numbers are not allowed in round-trip time.", 400)

    now = utcnow()
    max_horizon = now + timedelta(days=30)

    raw_start = body.get("ride_time") or body.get("window_start")
    raw_end = body.get("window_end")
    try:
        if is_sprint_now and not raw_start:
            start_dt = now
            end_dt = now + timedelta(minutes=15)
        else:
            start_dt = parse_iso(str(raw_start)) if raw_start else (now + timedelta(minutes=15))
            if not start_dt:
                raise ValueError("Invalid window_start")
            end_dt = parse_iso(str(raw_end)) if raw_end else (start_dt + timedelta(minutes=30))
            if not end_dt:
                raise ValueError("Invalid window_end")
    except ValueError:
        return json_error("Invalid ISO-8601 timestamp for window_start or window_end.", 400)

    if start_dt < now - timedelta(minutes=15):
        return json_error("Departure window cannot be in the past.", 400)
    if start_dt > max_horizon:
        return json_error("Rides can be posted up to 30 days ahead.", 400)
    if end_dt < start_dt:
        return json_error("End time must be after or equal to start time.", 400)
    if (end_dt - start_dt) > timedelta(hours=4):
        return json_error("Departure window cannot exceed 4 hours.", 400)

    grace_minutes = 30 if is_sprint_now else 60
    created_iso = now.isoformat()
    expires_iso = compute_ride_expires_at(end_dt, created_at=now, grace_minutes=grace_minutes)
    if parse_iso(expires_iso) <= now:
        expires_iso = (now + timedelta(minutes=30)).isoformat()

    with db.connection() as conn:
        active_room = check_user_active_room(conn, user["id"])
        if active_room and (active_room["my_role"] == "MEMBER" or int(active_room["member_count"]) >= 2):
            return json_error(
                "You are already in an active Ride Room. Complete or step out of it first.", 409
            )

    # Anti-fishing spot switch check (applies to both preset and custom destinations)
    antispam.check_and_record_spot_switch(db, user, spot_code)

    ride_id = generate_id("rid")
    replaced_previous = False

    with db.connection() as conn:
        prior_rows = conn.execute(
            "SELECT id, room_id FROM rides WHERE creator_id = ? AND status IN ('ACTIVE', 'FULL')",
            (user["id"],),
        ).fetchall()
        for pr in prior_rows:
            replaced_previous = True
            conn.execute("UPDATE rides SET status = 'CANCELLED' WHERE id = ?", (pr["id"],))
            conn.execute(
                "UPDATE join_requests SET status = 'CANCELLED' WHERE ride_id = ? AND status = 'PENDING'",
                (pr["id"],),
            )
            if pr["room_id"]:
                conn.execute(
                    "UPDATE ride_rooms SET status = 'CLOSED' WHERE id = ? AND status = 'OPEN'",
                    (pr["room_id"],),
                )

        conn.execute(
            """
            INSERT INTO rides (
                id, creator_id, visibility, direction, spot_code, custom_spot_label, corridor,
                allow_enroute, pickup_zone, preferred_app, party_size, total_seats, seats_taken,
                gender_pref, luggage_size, timing_flex, is_sprint_now, round_trip_return, note,
                window_start, window_end, status, room_id, last_heartbeat_at, created_at, expires_at
            )
            VALUES (?, ?, ?, 'FROM_CAMPUS', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', NULL, ?, ?, ?)
            """,
            (
                ride_id,
                user["id"],
                visibility,
                spot_code,
                custom_spot_label,
                corridor,
                1 if allow_enroute else 0,
                DEFAULT_PICKUP_ZONE,
                preferred_app,
                party_size,
                total_seats,
                party_size,
                gender_pref,
                luggage_size,
                timing_flex,
                1 if is_sprint_now else 0,
                round_trip_return,
                note,
                start_dt.isoformat(),
                end_dt.isoformat(),
                created_iso,
                created_iso,
                expires_iso,
            ),
        )
        created = dict(
            conn.execute(
                """
                SELECT r.*, u.campus, u.completed_rides
                FROM rides r JOIN anon_users u ON u.id = r.creator_id
                WHERE r.id = ?
                """,
                (ride_id,),
            ).fetchone()
        )

    ride_card = matching.enrich_ride_card(created, viewer_id=user["id"])
    vis_label = "Private Beacon" if visibility == "PRIVATE_BEACON" else "Public Ride"
    db.record_user_action(
        user["id"],
        "RIDE_POSTED",
        f"Posted {vis_label} to {ride_card['spot_short']}",
        ride_id,
        status="BEACON_ACTIVE" if visibility == "PRIVATE_BEACON" else "PUBLIC_RIDE_ACTIVE",
        last_active_tab="radar",
    )

    return JSONResponse(
        {
            "ride": ride_card,
            "replaced_previous": replaced_previous,
        },
        status_code=201,
    )


async def get_my_rides(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    db = get_db(request)
    now_iso = iso_now()

    with db.connection() as conn:
        my_ride_raw = conn.execute(
            """
            SELECT r.*, u.campus, u.completed_rides
            FROM rides r JOIN anon_users u ON u.id = r.creator_id
            WHERE r.creator_id = ? AND r.status IN ('ACTIVE', 'FULL') AND r.expires_at > ?
            ORDER BY r.created_at DESC LIMIT 1
            """,
            (user["id"], now_iso),
        ).fetchone()
        my_ride_row = dict(my_ride_raw) if my_ride_raw else None

        incoming_rows = conn.execute(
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
            WHERE r.creator_id = ? AND r.status IN ('ACTIVE', 'FULL')
              AND r.expires_at > ? AND jr.status = 'PENDING'
            ORDER BY jr.created_at ASC
            """,
            (user["id"], now_iso),
        ).fetchall()

        outgoing_rows = conn.execute(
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
            WHERE jr.requester_id = ? AND jr.status = 'PENDING'
              AND r.status IN ('ACTIVE', 'FULL') AND r.expires_at > ?
            ORDER BY jr.created_at DESC
            """,
            (user["id"], now_iso),
        ).fetchall()

        waitlist_rows = conn.execute(
            """
            SELECT r.*, u.campus, u.completed_rides
            FROM waitlist_entries w
            JOIN rides r ON r.id = w.ride_id
            JOIN anon_users u ON u.id = r.creator_id
            WHERE w.user_id = ? AND r.status IN ('ACTIVE', 'FULL') AND r.expires_at > ?
            ORDER BY r.window_start ASC
            """,
            (user["id"], now_iso),
        ).fetchall()

    my_ride_card = matching.enrich_ride_card(my_ride_row, viewer_id=user["id"]) if my_ride_row else None
    radar_matches = matching.find_blind_radar_matches(db, my_ride_row) if my_ride_row else []
    merge_suggestions = matching.find_group_merge_suggestions(db, my_ride_row) if my_ride_row else []

    waitlist_ids = {r["id"] for r in waitlist_rows}
    waitlist_cards = [
        matching.enrich_ride_card(dict(r), viewer_id=user["id"], waitlist_ids=waitlist_ids)
        for r in waitlist_rows
    ]

    return JSONResponse(
        {
            "my_ride": my_ride_card,
            "radar_matches": radar_matches,
            "merge_suggestions": merge_suggestions,
            "incoming_requests": [serialize_join_request(dict(r)) for r in incoming_rows],
            "outgoing_requests": [serialize_join_request(dict(r)) for r in outgoing_rows],
            "waitlist_rides": waitlist_cards,
        }
    )


async def heartbeat_ride(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    ride_id = request.path_params["ride_id"]
    now_iso = iso_now()
    with get_db(request).connection() as conn:
        ride = conn.execute("SELECT id, creator_id, status FROM rides WHERE id = ?", (ride_id,)).fetchone()
        if not ride:
            return json_error("Ride not found.", 404)
        if ride["creator_id"] != user["id"]:
            return json_error("Only the ride creator can send a heartbeat.", 403)
        if ride["status"] not in ("ACTIVE", "FULL"):
            return json_error("Ride is no longer active.", 409)
        conn.execute("UPDATE rides SET last_heartbeat_at = ? WHERE id = ?", (now_iso, ride_id))

    return JSONResponse({"ok": True, "last_heartbeat_at": now_iso})


async def delete_ride(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    ride_id = request.path_params["ride_id"]
    db = get_db(request)
    hub = get_hub(request)

    broadcast_room_id: str | None = None
    broadcast_payload: dict[str, Any] | None = None

    with db.connection() as conn:
        ride_raw = conn.execute("SELECT * FROM rides WHERE id = ?", (ride_id,)).fetchone()
        if not ride_raw:
            return json_error("Ride not found.", 404)
        ride = dict(ride_raw)
        if ride["creator_id"] != user["id"]:
            return json_error("Only the ride creator can cancel this ride.", 403)
        if ride["status"] not in ("ACTIVE", "FULL"):
            return json_error("Ride is already closed.", 409)

        room_id = ride.get("room_id")
        remaining_others = 0
        if room_id:
            remaining_others = conn.execute(
                "SELECT COUNT(*) AS c FROM room_members WHERE room_id = ? AND user_id != ?",
                (room_id, user["id"]),
            ).fetchone()["c"]
        waitlist_count = conn.execute(
            "SELECT COUNT(*) AS c FROM waitlist_entries WHERE ride_id = ?", (ride_id,)
        ).fetchone()["c"]

        window_start = ride["window_start"]

        if room_id and remaining_others > 0:
            conn.execute("DELETE FROM room_members WHERE room_id = ? AND user_id = ?", (room_id, user["id"]))
            next_creator = conn.execute(
                "SELECT user_id FROM room_members WHERE room_id = ? ORDER BY joined_at ASC LIMIT 1",
                (room_id,),
            ).fetchone()
            rem_seats = conn.execute(
                "SELECT COALESCE(SUM(party_size), 0) AS s FROM room_members WHERE room_id = ?",
                (room_id,),
            ).fetchone()["s"]
            if next_creator:
                conn.execute(
                    "UPDATE room_members SET role = 'CREATOR' WHERE room_id = ? AND user_id = ?",
                    (room_id, next_creator["user_id"]),
                )
                conn.execute(
                    "UPDATE rides SET creator_id = ?, seats_taken = ?, status = 'ACTIVE' WHERE id = ?",
                    (next_creator["user_id"], rem_seats, ride_id),
                )
            room_row = conn.execute("SELECT expires_at FROM ride_rooms WHERE id = ?", (room_id,)).fetchone()
            if room_row:
                insert_system_message(
                    conn,
                    room_id,
                    user["id"],
                    user["alias"],
                    f"{user['alias']} stepped out quietly. Seat reopened.",
                    room_row["expires_at"],
                )
            broadcast_room_id = room_id
            broadcast_payload = {
                "room_id": room_id,
                "user_id": user["id"],
                "alias": user["alias"],
                "graceful": True,
                "room_closed": False,
            }
        else:
            conn.execute("UPDATE rides SET status = 'CANCELLED' WHERE id = ?", (ride_id,))
            conn.execute(
                "UPDATE join_requests SET status = 'CANCELLED' WHERE ride_id = ? AND status = 'PENDING'",
                (ride_id,),
            )
            if room_id:
                conn.execute("UPDATE ride_rooms SET status = 'CLOSED' WHERE id = ?", (room_id,))
                conn.execute("DELETE FROM room_members WHERE room_id = ?", (room_id,))

    cancel_result = antispam.record_ride_cancellation(
        db,
        user["id"],
        window_start,
        waitlist_refilled=waitlist_count > 0,
        has_co_riders=remaining_others > 0,
    )

    if broadcast_room_id and broadcast_payload:
        broadcast_payload["graceful"] = cancel_result["graceful"]
        await hub.broadcast(broadcast_room_id, "member_left", broadcast_payload)

    db.record_user_action(
        user["id"],
        "RIDE_CANCELLED",
        cancel_result["message"],
        ride_id,
        status="IDLE",
    )

    return JSONResponse(
        {
            "ok": True,
            "graceful": cancel_result["graceful"],
            "strike_applied": cancel_result["strike_applied"],
            "message": cancel_result["message"],
        }
    )


async def create_join_request(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    geo_err = require_geofence(user)
    if geo_err:
        return geo_err

    ride_id = request.path_params["ride_id"]
    db = get_db(request)
    antispam.ensure_not_in_account_cooldown(user, db)
    antispam.check_pending_join_request_limit(db, user["id"], ride_id=ride_id)

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    request_type = str(body.get("request_type") or "JOIN").strip().upper()
    if request_type not in VALID_REQUEST_TYPES:
        return json_error("Invalid request_type. Choose JOIN, BEACON_PING, or GROUP_MERGE.", 400)

    now_iso = iso_now()

    with db.connection() as conn:
        target_raw = conn.execute(
            "SELECT * FROM rides WHERE id = ? AND status = 'ACTIVE' AND expires_at > ?",
            (ride_id, now_iso),
        ).fetchone()
        if not target_raw:
            return json_error("Ride not found or no longer accepting requests.", 404)
        target = dict(target_raw)

        if target["creator_id"] == user["id"]:
            return json_error("You cannot request to join your own ride.", 400)

        my_ride_raw = conn.execute(
            """
            SELECT * FROM rides
            WHERE creator_id = ? AND status = 'ACTIVE' AND expires_at > ?
            ORDER BY created_at DESC LIMIT 1
            """,
            (user["id"], now_iso),
        ).fetchone()
        my_ride = dict(my_ride_raw) if my_ride_raw else None

        active_room = check_user_active_room(conn, user["id"])
        if active_room and request_type != "GROUP_MERGE":
            return json_error("You are already in an active Ride Room. Complete or step out first.", 409)

        if target["visibility"] == "PRIVATE_BEACON":
            if not my_ride:
                return json_error("Ride not found or not reachable.", 404)
            matched, _ = matching.is_beacon_mutual_match(my_ride, target)
            if not matched:
                return json_error("Ride not found or not reachable.", 404)

        if request_type == "GROUP_MERGE":
            if not my_ride:
                return json_error("You need an active partial group ride to request a Group Merge.", 400)
            my_seats = int(my_ride["seats_taken"])
            target_seats = int(target["seats_taken"])
            if my_seats < 2 or target_seats < 2:
                return json_error("Group Merge requires two groups of 2+ riders.", 400)
            if my_seats + target_seats > 4:
                return json_error("Combined group exceeds 4-seat cab capacity.", 409)
            if my_ride["spot_code"] != target["spot_code"]:
                return json_error("Group Merge requires the same destination spot.", 400)
            if not matching._gender_compatible(my_ride["gender_pref"], target["gender_pref"]):
                return json_error("Cannot merge rides with incompatible Women-Only settings.", 400)
            party_size = my_seats
            luggage_size = my_ride["luggage_size"]
            drop_spot = my_ride["spot_code"]
            requester_ride_id = my_ride["id"]
        else:
            default_party = int(my_ride["seats_taken"]) if my_ride else 1
            try:
                party_size = int(body.get("party_size", default_party))
            except (TypeError, ValueError):
                return json_error("party_size must be an integer.", 400)
            if not (1 <= party_size <= 3):
                return json_error("party_size must be between 1 and 3.", 400)

            seats_open = int(target["total_seats"]) - int(target["seats_taken"])
            if party_size > seats_open:
                return json_error(f"Only {seats_open} seat(s) open on this ride.", 409)

            if my_ride and not matching._gender_compatible(my_ride["gender_pref"], target["gender_pref"]):
                return json_error("Gender preference is incompatible with this ride.", 400)

            luggage_size = str(
                body.get("luggage_size") or (my_ride["luggage_size"] if my_ride else "SMALL")
            ).strip().upper()
            if luggage_size not in VALID_LUGGAGE:
                return json_error("Invalid luggage_size.", 400)

            if request_type == "JOIN":
                drop_spot = str(body.get("drop_spot_code") or target["spot_code"]).strip()
            else:
                drop_spot = str(
                    body.get("drop_spot_code") or (my_ride["spot_code"] if my_ride else target["spot_code"])
                ).strip()
            if not is_custom_spot_code(drop_spot):
                drop_spot = drop_spot.upper()
            if drop_spot != target["spot_code"]:
                if is_custom_spot_code(drop_spot) or drop_spot not in SPOTS_BY_CODE:
                    return json_error("Drop destination must match this ride's destination.", 400)
                if not (bool(target["allow_enroute"]) and spots_enroute_compatible(drop_spot, target["spot_code"])):
                    return json_error("This ride does not accept en-route stops for that spot.", 400)

            requester_ride_id = my_ride["id"] if my_ride else None

        req_id = generate_id("req")
        conn.execute(
            """
            INSERT INTO join_requests (
                id, ride_id, requester_id, requester_ride_id, requester_party_size,
                requester_luggage, requester_drop_spot, request_type, status, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
            """,
            (
                req_id,
                ride_id,
                user["id"],
                requester_ride_id,
                party_size,
                luggage_size,
                drop_spot,
                request_type,
                now_iso,
            ),
        )
        view = fetch_join_request_view(conn, req_id)

    db.record_user_action(
        user["id"],
        "REQUEST_SENT",
        f"Sent {request_type.replace('_', ' ').title()} request",
        req_id,
        status="REQUEST_PENDING",
    )
    spot_label = view.get("target_ride", {}).get("spot_short") or "your ride"
    await push.send_push_async(
        db,
        [view["host_id"]],
        "New seat request",
        f"{user['alias']} wants to join your ride to {spot_label}.",
        url="/?tab=radar",
        tag=f"req-{req_id}",
    )
    return JSONResponse({"request": view}, status_code=201)


async def get_request_dm(request: Request) -> JSONResponse:
    """Fetch 1-on-1 pre-join negotiation DM between host and requester (no phone numbers shared)."""
    user, err = require_user(request)
    if err:
        return err

    req_id = request.path_params["req_id"]
    with get_db(request).connection() as conn:
        view = fetch_join_request_view(conn, req_id)
        if not view:
            return json_error("Request not found.", 404)
        if user["id"] not in (view["host_id"], view["requester_id"]):
            return json_error("Access denied.", 403)
        ride = conn.execute("SELECT room_id FROM rides WHERE id = ?", (view["ride_id"],)).fetchone()
        msgs = conn.execute(
            """
            SELECT id, request_id, sender_id, sender_alias, body, is_system, created_at
            FROM dm_messages
            WHERE request_id = ?
            ORDER BY created_at ASC
            LIMIT 100
            """,
            (req_id,),
        ).fetchall()

    my_role = "HOST" if user["id"] == view["host_id"] else "REQUESTER"
    return JSONResponse(
        {
            "request": view,
            "my_role": my_role,
            "my_confirmed": view["host_confirmed"] if my_role == "HOST" else view["requester_confirmed"],
            "other_confirmed": view["requester_confirmed"] if my_role == "HOST" else view["host_confirmed"],
            "room_id": ride["room_id"] if (ride and view["status"] == "ACCEPTED") else None,
            "messages": [
                {
                    "id": m["id"],
                    "request_id": m["request_id"],
                    "sender_id": m["sender_id"],
                    "sender_alias": m["sender_alias"],
                    "body": m["body"],
                    "is_system": bool(m["is_system"]),
                    "created_at": m["created_at"],
                }
                for m in msgs
            ],
        }
    )


async def post_request_dm(request: Request) -> JSONResponse:
    """Send a pre-join DM message (links, emails & phone numbers blocked until mutual join)."""
    user, err = require_user(request)
    if err:
        return err

    db = get_db(request)
    antispam.ensure_not_in_account_cooldown(user, db)

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    req_id = request.path_params["req_id"]
    now_iso = iso_now()

    with db.connection() as conn:
        row = conn.execute(
            """
            SELECT jr.id, jr.requester_id, jr.status, r.creator_id AS host_id, r.status AS ride_status, r.expires_at AS ride_expires
            FROM join_requests jr JOIN rides r ON r.id = jr.ride_id
            WHERE jr.id = ?
            """,
            (req_id,),
        ).fetchone()
        if not row:
            return json_error("Request not found.", 404)
        if user["id"] not in (row["host_id"], row["requester_id"]):
            return json_error("Access denied.", 403)
        if row["status"] != "PENDING" or row["ride_status"] != "ACTIVE" or row["ride_expires"] <= now_iso:
            return json_error("This negotiation DM is closed.", 409)

        cleaned = antispam.validate_chat_message(user["id"], str(body.get("body") or ""))
        msg_id = generate_id("dm")
        conn.execute(
            """
            INSERT INTO dm_messages (id, request_id, sender_id, sender_alias, body, is_system, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            """,
            (msg_id, req_id, user["id"], user["alias"], cleaned, now_iso),
        )
        other_user_id = row["requester_id"] if user["id"] == row["host_id"] else row["host_id"]

    await push.send_push_async(
        db,
        [other_user_id],
        f"DM from {user['alias']}",
        cleaned,
        url="/?tab=radar",
        tag=f"dm-{req_id}",
    )

    return JSONResponse(
        {
            "message": {
                "id": msg_id,
                "request_id": req_id,
                "sender_id": user["id"],
                "sender_alias": user["alias"],
                "body": cleaned,
                "is_system": False,
                "created_at": now_iso,
            }
        },
        status_code=201,
    )


async def confirm_join_request(request: Request) -> JSONResponse:
    """2-sided mutual confirmation inside pre-join DM.

    Both host and requester must confirm before the requester joins the Ride Group
    and phone numbers are unlocked.
    """
    user, err = require_user(request)
    if err:
        return err

    req_id = request.path_params["req_id"]
    db = get_db(request)
    antispam.ensure_not_in_account_cooldown(user, db)
    now_iso = iso_now()

    both_confirmed = False
    host_conf = False
    req_conf = False

    with db.connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT jr.*, r.creator_id AS host_id, r.status AS ride_status, r.expires_at AS ride_expires
            FROM join_requests jr JOIN rides r ON r.id = jr.ride_id
            WHERE jr.id = ?
            """,
            (req_id,),
        ).fetchone()
        if not row:
            return json_error("Request not found.", 404)
        if user["id"] not in (row["host_id"], row["requester_id"]):
            return json_error("Access denied.", 403)
        if row["status"] != "PENDING":
            return json_error("This request is already processed.", 409)
        if row["ride_status"] != "ACTIVE" or row["ride_expires"] <= now_iso:
            return json_error("This ride is no longer accepting seats.", 409)

        is_host = user["id"] == row["host_id"]
        host_conf = True if is_host else bool(row["host_confirmed"])
        req_conf = True if not is_host else bool(row["requester_confirmed"])

        col = "host_confirmed" if is_host else "requester_confirmed"
        already = bool(row[col])
        conn.execute(f"UPDATE join_requests SET {col} = 1 WHERE id = ?", (req_id,))
        if not already:
            conn.execute(
                """
                INSERT INTO dm_messages (id, request_id, sender_id, sender_alias, body, is_system, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    generate_id("dm"),
                    req_id,
                    user["id"],
                    user["alias"],
                    f"{user['alias']} confirmed to join the ride.",
                    now_iso,
                ),
            )
        both_confirmed = host_conf and req_conf
        other_user_id = row["requester_id"] if is_host else row["host_id"]

    if not both_confirmed:
        await push.send_push_async(
            db,
            [other_user_id],
            f"{user['alias']} confirmed!",
            "Tap Confirm & Join to unlock the Ride Group.",
            url="/?tab=radar",
            tag=f"confirm-{req_id}",
        )
        return JSONResponse(
            {
                "ok": True,
                "status": "WAITING_OTHER",
                "host_confirmed": host_conf,
                "requester_confirmed": req_conf,
                "room_id": None,
            }
        )

    # Both host & requester confirmed -> finalize Ride Group join!
    return await _finalize_accept_request(request, req_id, bypass_host_check=True)


async def respond_join_request(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    action = str(body.get("action") or "").strip().upper()
    if action not in ("ACCEPT", "DECLINE"):
        return json_error("action must be ACCEPT or DECLINE.", 400)

    req_id = request.path_params["req_id"]
    if action == "DECLINE":
        db = get_db(request)
        with db.connection() as conn:
            req_raw = conn.execute(
                """
                SELECT jr.*, u.alias AS requester_alias, r.creator_id AS host_id
                FROM join_requests jr
                JOIN anon_users u ON u.id = jr.requester_id
                JOIN rides r ON r.id = jr.ride_id
                WHERE jr.id = ?
                """,
                (req_id,),
            ).fetchone()
            if not req_raw:
                return json_error("Request not found.", 404)
            if req_raw["host_id"] != user["id"]:
                return json_error("Only the ride creator can respond to this request.", 403)
            if req_raw["status"] != "PENDING":
                return json_error("This request has already been processed.", 409)
            conn.execute("UPDATE join_requests SET status = 'DECLINED' WHERE id = ?", (req_id,))
            declined_alias = req_raw["requester_alias"]
        db.record_user_action(
            user["id"], "REQUEST_DECLINED", f"Declined request from {declined_alias}", req_id
        )
        await push.send_push_async(
            db,
            [req_raw["requester_id"]],
            "Request declined",
            "Your seat request was declined. Try another open ride.",
            url="/?tab=browse",
            tag=f"req-{req_id}",
        )
        return JSONResponse({"ok": True, "status": "DECLINED", "room_id": None})

    return await _finalize_accept_request(request, req_id, bypass_host_check=False)


async def _finalize_accept_request(request: Request, req_id: str, *, bypass_host_check: bool) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    db = get_db(request)
    hub = get_hub(request)
    now_iso = utcnow().isoformat()

    ws_event: tuple[str, str, dict[str, Any]] | None = None
    ws_sys_msg: tuple[str, dict[str, Any]] | None = None

    with db.connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        req_raw = conn.execute(
            """
            SELECT jr.*, u.alias AS requester_alias
            FROM join_requests jr JOIN anon_users u ON u.id = jr.requester_id
            WHERE jr.id = ?
            """,
            (req_id,),
        ).fetchone()
        if not req_raw:
            return json_error("Request not found.", 404)
        req = dict(req_raw)

        ride_raw = conn.execute("SELECT * FROM rides WHERE id = ?", (req["ride_id"],)).fetchone()
        if not ride_raw:
            return json_error("Target ride not found.", 404)
        ride = dict(ride_raw)

        if not bypass_host_check and ride["creator_id"] != user["id"]:
            return json_error("Only the ride creator can respond to this request.", 403)
        if req["status"] != "PENDING":
            return json_error("This request has already been processed.", 409)

        if ride["status"] != "ACTIVE" or ride["expires_at"] <= now_iso:
            return json_error("This ride is no longer accepting seats.", 409)

        req_party = int(req["requester_party_size"])
        target_seats = int(ride["seats_taken"])
        target_total = int(ride["total_seats"])
        effective_total = max(target_total, 4) if req["request_type"] == "GROUP_MERGE" else target_total
        if target_seats + req_party > effective_total:
            return json_error("Not enough open seats remaining on this ride.", 409)

        room_id = ride.get("room_id")
        room_expires_at: str
        if room_id:
            existing_room = conn.execute(
                "SELECT id, status, expires_at FROM ride_rooms WHERE id = ? AND status = 'OPEN'",
                (room_id,),
            ).fetchone()
            if existing_room:
                room_expires_at = existing_room["expires_at"]
            else:
                room_id = None

        if not room_id:
            room_id = generate_id("rm")
            h_code, h_color = generate_handshake()
            room_expires_at = compute_room_expires_at(ride["window_end"])
            conn.execute(
                """
                INSERT INTO ride_rooms (
                    id, primary_ride_id, spot_code, custom_spot_label, pickup_zone, preferred_app,
                    handshake_code, handshake_color, cab_plate, status, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', 'OPEN', ?, ?)
                """,
                (
                    room_id,
                    ride["id"],
                    ride["spot_code"],
                    ride.get("custom_spot_label"),
                    DEFAULT_PICKUP_ZONE,
                    ride.get("preferred_app") or "ANY",
                    h_code,
                    h_color,
                    now_iso,
                    room_expires_at,
                ),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO room_members (
                    room_id, user_id, ride_id, role, party_size, luggage_size,
                    drop_spot_code, roll_call, delay_minutes, checked_in, joined_at
                )
                VALUES (?, ?, ?, 'CREATOR', ?, ?, ?, 'HEADING', 0, 0, ?)
                """,
                (
                    room_id,
                    ride["creator_id"],
                    ride["id"],
                    int(ride["party_size"]),
                    ride["luggage_size"],
                    ride["spot_code"],
                    now_iso,
                ),
            )

        req_ride_id = req.get("requester_ride_id")
        merged_from_ride: str | None = None
        if req_ride_id:
            req_ride_raw = conn.execute("SELECT * FROM rides WHERE id = ?", (req_ride_id,)).fetchone()
            if req_ride_raw:
                req_ride = dict(req_ride_raw)
                old_room_id = req_ride.get("room_id")
                if old_room_id and old_room_id != room_id:
                    old_members = conn.execute(
                        "SELECT * FROM room_members WHERE room_id = ?", (old_room_id,)
                    ).fetchall()
                    for om in old_members:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO room_members (
                                room_id, user_id, ride_id, role, party_size, luggage_size,
                                drop_spot_code, roll_call, delay_minutes, checked_in, joined_at
                            )
                            VALUES (?, ?, ?, 'MEMBER', ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                room_id,
                                om["user_id"],
                                req_ride_id,
                                int(om["party_size"]),
                                om["luggage_size"],
                                om["drop_spot_code"],
                                om["roll_call"],
                                int(om["delay_minutes"]),
                                int(om["checked_in"] if "checked_in" in om.keys() else 0),
                                now_iso,
                            ),
                        )
                    conn.execute("UPDATE ride_rooms SET status = 'CLOSED' WHERE id = ?", (old_room_id,))
                    conn.execute("DELETE FROM room_members WHERE room_id = ?", (old_room_id,))
                else:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO room_members (
                            room_id, user_id, ride_id, role, party_size, luggage_size,
                            drop_spot_code, roll_call, delay_minutes, checked_in, joined_at
                        )
                        VALUES (?, ?, ?, 'MEMBER', ?, ?, ?, 'HEADING', 0, 0, ?)
                        """,
                        (
                            room_id,
                            req["requester_id"],
                            req_ride_id,
                            req_party,
                            req["requester_luggage"],
                            req["requester_drop_spot"],
                            now_iso,
                        ),
                    )
                conn.execute("UPDATE rides SET status = 'MERGED', room_id = ? WHERE id = ?", (room_id, req_ride_id))
                conn.execute(
                    "UPDATE join_requests SET status = 'CANCELLED' WHERE ride_id = ? AND status = 'PENDING'",
                    (req_ride_id,),
                )
                merged_from_ride = req_ride_id
        else:
            conn.execute(
                """
                INSERT OR IGNORE INTO room_members (
                    room_id, user_id, ride_id, role, party_size, luggage_size,
                    drop_spot_code, roll_call, delay_minutes, checked_in, joined_at
                )
                VALUES (?, ?, NULL, 'MEMBER', ?, ?, ?, 'HEADING', 0, 0, ?)
                """,
                (
                    room_id,
                    req["requester_id"],
                    req_party,
                    req["requester_luggage"],
                    req["requester_drop_spot"],
                    now_iso,
                ),
            )

        total_riders = int(
            conn.execute(
                "SELECT COALESCE(SUM(party_size), 0) AS s FROM room_members WHERE room_id = ?",
                (room_id,),
            ).fetchone()["s"]
        )
        new_status = "FULL" if total_riders >= effective_total else "ACTIVE"
        conn.execute(
            "UPDATE rides SET seats_taken = ?, total_seats = ?, status = ?, room_id = ? WHERE id = ?",
            (total_riders, effective_total, new_status, room_id, ride["id"]),
        )
        conn.execute(
            "UPDATE join_requests SET status = 'ACCEPTED', host_confirmed = 1, requester_confirmed = 1 WHERE id = ?",
            (req_id,),
        )
        conn.execute(
            "UPDATE join_requests SET status = 'CANCELLED' WHERE requester_id = ? AND status = 'PENDING' AND id != ?",
            (req["requester_id"], req_id),
        )
        if new_status == "FULL":
            # Auto-close remaining open DMs on this ride now that it's full
            other_pending = conn.execute(
                "SELECT id FROM join_requests WHERE ride_id = ? AND status = 'PENDING' AND id != ?",
                (ride["id"], req_id),
            ).fetchall()
            for op in other_pending:
                conn.execute(
                    """
                    INSERT INTO dm_messages (id, request_id, sender_id, sender_alias, body, is_system, created_at)
                    VALUES (?, ?, ?, 'RideSync', 'This ride is now full.', 1, ?)
                    """,
                    (generate_id("dm"), op["id"], ride["creator_id"], now_iso),
                )
            conn.execute(
                "UPDATE join_requests SET status = 'CANCELLED' WHERE ride_id = ? AND status = 'PENDING' AND id != ?",
                (ride["id"], req_id),
            )
        conn.execute(
            "DELETE FROM waitlist_entries WHERE ride_id = ? AND user_id = ?",
            (ride["id"], req["requester_id"]),
        )

        if req["request_type"] == "GROUP_MERGE":
            sys_body = f"Groups merged! Now {total_riders} riders in this room."
            ws_event = (
                room_id,
                "group_merged",
                {"room_id": room_id, "merged_from_ride_id": merged_from_ride, "total_riders": total_riders},
            )
        else:
            sys_body = f"{req['requester_alias']} joined the ride group."
            ws_event = (
                room_id,
                "member_joined",
                {"room_id": room_id, "user_id": req["requester_id"], "alias": req["requester_alias"], "party_size": req_party},
            )

        sys_msg = insert_system_message(
            conn, room_id, req["requester_id"], req["requester_alias"], sys_body, room_expires_at
        )
        ws_sys_msg = (room_id, sys_msg)

    if ws_event:
        await hub.broadcast(ws_event[0], ws_event[1], ws_event[2])
    if ws_sys_msg:
        await hub.broadcast(ws_sys_msg[0], "chat_message", ws_sys_msg[1])

    db.record_user_action(
        user["id"],
        "REQUEST_ACCEPTED",
        f"Accepted {req['requester_alias']} into Ride Room",
        room_id,
        status="IN_RIDE_ROOM",
        last_active_tab="room",
    )
    db.record_user_action(
        req["requester_id"],
        "JOINED_ROOM",
        "Joined active Ride Room",
        room_id,
        status="IN_RIDE_ROOM",
        last_active_tab="room",
    )
    notify_target = req["requester_id"] if user["id"] == ride["creator_id"] else ride["creator_id"]
    await push.send_push_async(
        db,
        [notify_target],
        "Ride Group unlocked!",
        f"{user['alias']} joined — phone numbers are now available in Group.",
        url="/?tab=room",
        tag=f"room-{room_id}",
    )

    return JSONResponse({"ok": True, "status": "ACCEPTED", "room_id": room_id})


async def cancel_join_request(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    req_id = request.path_params["req_id"]
    with get_db(request).connection() as conn:
        req = conn.execute(
            "SELECT id, requester_id, status FROM join_requests WHERE id = ?", (req_id,)
        ).fetchone()
        if not req:
            return json_error("Request not found.", 404)
        if req["requester_id"] != user["id"]:
            return json_error("Only the requester can cancel this request.", 403)
        if req["status"] != "PENDING":
            return json_error("Only pending requests can be cancelled.", 409)
        conn.execute("UPDATE join_requests SET status = 'CANCELLED' WHERE id = ?", (req_id,))

    return JSONResponse({"ok": True})


async def join_waitlist(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    geo_err = require_geofence(user)
    if geo_err:
        return geo_err

    ride_id = request.path_params["ride_id"]
    now_iso = iso_now()

    with get_db(request).connection() as conn:
        ride = conn.execute(
            "SELECT id, creator_id, visibility, status FROM rides WHERE id = ? AND status IN ('ACTIVE', 'FULL') AND expires_at > ?",
            (ride_id, now_iso),
        ).fetchone()
        if not ride or ride["visibility"] != "PUBLIC_BOARD":
            return json_error("Ride not found or not available for waitlist.", 404)
        if ride["creator_id"] == user["id"]:
            return json_error("You cannot join the waitlist for your own ride.", 400)

        conn.execute(
            "INSERT OR IGNORE INTO waitlist_entries (ride_id, user_id, created_at) VALUES (?, ?, ?)",
            (ride_id, user["id"], now_iso),
        )

    return JSONResponse({"ok": True, "ride_id": ride_id, "on_waitlist": True}, status_code=201)


async def leave_waitlist(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    ride_id = request.path_params["ride_id"]
    with get_db(request).connection() as conn:
        conn.execute(
            "DELETE FROM waitlist_entries WHERE ride_id = ? AND user_id = ?",
            (ride_id, user["id"]),
        )

    return JSONResponse({"ok": True, "ride_id": ride_id, "on_waitlist": False})
