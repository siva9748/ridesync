"""Dual Discovery Matching Engine (Leaving SSN/SNUC Campus Only):
1. Public Ride Board (opt-in open cards with zero PII, supports preset & custom spots)
2. Blind Mutual-Intent Radar (private beacons visible ONLY on exact same spot + time overlap,
   or same corridor when BOTH preset spots opt into `allow_enroute`)
3. Automatic Group Merge Detector (2 + 2 -> 4 cab consolidation)
4. k-Anonymous Demand Pulse (only reveals hotspots when >= 3 distinct posters)
"""

from __future__ import annotations

from datetime import timedelta

from . import config
from .database import Database, iso_now, parse_iso
from .spots import (
    DEFAULT_PICKUP_ZONE,
    PICKUP_BY_CODE,
    PREFERRED_APP_LABELS,
    SPOTS_BY_CODE,
    format_spot_names,
    is_custom_spot_code,
    recommend_vehicle,
    spots_enroute_compatible,
)


def _time_windows_overlap(start_a: str, end_a: str, start_b: str, end_b: str, buffer_min: int = 15) -> bool:
    sa, ea = parse_iso(start_a), parse_iso(end_a)
    sb, eb = parse_iso(start_b), parse_iso(end_b)
    if not (sa and ea and sb and eb):
        return False
    buf = timedelta(minutes=buffer_min)
    return (sa - buf) <= eb and (sb - buf) <= ea


def _gender_compatible(pref_a: str, pref_b: str) -> bool:
    if pref_a == "WOMEN_ONLY" or pref_b == "WOMEN_ONLY":
        return pref_a == pref_b
    return True


def enrich_ride_card(row: dict, viewer_id: str | None = None, waitlist_ids: set[str] | None = None) -> dict:
    """Serialize a Ride/Beacon row into a clean, zero-PII frontend card (no fares/charges)."""
    spot_code = row["spot_code"]
    spot = SPOTS_BY_CODE.get(spot_code)
    custom_label = row.get("custom_spot_label")
    spot_name, spot_short = format_spot_names(spot_code, custom_label)
    seats_open = max(0, int(row["total_seats"]) - int(row["seats_taken"]))
    luggage_list = [row["luggage_size"]] * max(1, int(row["seats_taken"]))
    vehicle_rec = recommend_vehicle(int(row["seats_taken"]), luggage_list)
    pickup_zone = row.get("pickup_zone") or DEFAULT_PICKUP_ZONE
    pref_app = (row.get("preferred_app") or "ANY").upper()

    return {
        "id": row["id"],
        "is_mine": viewer_id is not None and row["creator_id"] == viewer_id,
        "visibility": row["visibility"],
        "spot_code": spot_code,
        "spot_name": spot_name,
        "spot_short": spot_short,
        "is_custom_spot": is_custom_spot_code(spot_code),
        "custom_spot_label": custom_label,
        "corridor": row["corridor"],
        "is_quick_hop": spot.is_quick_hop if spot else False,
        "allow_enroute": bool(row["allow_enroute"]) and not is_custom_spot_code(spot_code),
        "pickup_zone": pickup_zone,
        "pickup_label": PICKUP_BY_CODE.get(pickup_zone, "SSN Main Gate"),
        "preferred_app": pref_app,
        "preferred_app_label": PREFERRED_APP_LABELS.get(pref_app, "Any"),
        "party_size": int(row["party_size"]),
        "total_seats": int(row["total_seats"]),
        "seats_taken": int(row["seats_taken"]),
        "seats_open": seats_open,
        "gender_pref": row["gender_pref"],
        "luggage_size": row["luggage_size"],
        "timing_flex": row["timing_flex"],
        "is_sprint_now": bool(row["is_sprint_now"]),
        "round_trip_return": row["round_trip_return"],
        "note": row["note"],
        "window_start": row["window_start"],
        "window_end": row["window_end"],
        "status": row["status"],
        "room_id": row["room_id"],
        "last_heartbeat_at": row["last_heartbeat_at"],
        "expires_at": row["expires_at"],
        "creator_campus": row["campus"],
        "creator_verified_rides": int(row["completed_rides"]),
        "vehicle_fit": vehicle_rec,
        "on_waitlist": bool(waitlist_ids and row["id"] in waitlist_ids),
    }


def is_beacon_mutual_match(my_ride: dict, target_ride: dict) -> tuple[bool, str | None]:
    """Check whether two rides satisfy Blind Mutual-Intent matching rules.

    Custom destinations match ONLY on exact normalized slug (`CUSTOM:<slug>`).
    """
    if my_ride["creator_id"] == target_ride["creator_id"]:
        return False, None
    if not _gender_compatible(my_ride["gender_pref"], target_ride["gender_pref"]):
        return False, None

    same_spot = target_ride["spot_code"] == my_ride["spot_code"]
    if not same_spot:
        if is_custom_spot_code(my_ride["spot_code"]) or is_custom_spot_code(target_ride["spot_code"]):
            return False, None
        both_enroute = bool(my_ride["allow_enroute"]) and bool(target_ride["allow_enroute"])
        if not (both_enroute and spots_enroute_compatible(my_ride["spot_code"], target_ride["spot_code"])):
            return False, None

    buffer_min = (
        25
        if (my_ride["timing_flex"] == "FLEXIBLE" and target_ride["timing_flex"] == "FLEXIBLE")
        else 10
    )
    if not _time_windows_overlap(
        my_ride["window_start"],
        my_ride["window_end"],
        target_ride["window_start"],
        target_ride["window_end"],
        buffer_min,
    ):
        return False, None

    return True, ("EXACT_SPOT" if same_spot else "EN_ROUTE_CORRIDOR")


def list_public_rides(
    db: Database,
    viewer_id: str | None = None,
    spot_code: str | None = None,
    quick_hop_only: bool = False,
    women_only: bool = False,
    ride_id: str | None = None,
) -> list[dict]:
    """Return strictly opt-in PUBLIC_BOARD rides (never leaks PRIVATE_BEACON rows)."""
    if spot_code and spot_code not in SPOTS_BY_CODE and not is_custom_spot_code(spot_code):
        return []

    now_iso = iso_now()
    clauses = [
        "r.visibility = 'PUBLIC_BOARD'",
        "r.status IN ('ACTIVE', 'FULL')",
        "r.expires_at > ?",
    ]
    params: list = [now_iso]

    if spot_code:
        clauses.append("r.spot_code = ?")
        params.append(spot_code)
    if ride_id:
        clauses.append("r.id = ?")
        params.append(ride_id)
    if women_only:
        clauses.append("r.gender_pref = 'WOMEN_ONLY'")

    sql = f"""
        SELECT r.*, u.campus, u.completed_rides
        FROM rides r
        JOIN anon_users u ON u.id = r.creator_id
        WHERE {' AND '.join(clauses)}
        ORDER BY r.is_sprint_now DESC, r.window_start ASC
    """
    with db.connection() as conn:
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        waitlist_ids: set[str] = set()
        if viewer_id:
            wl = conn.execute(
                "SELECT ride_id FROM waitlist_entries WHERE user_id = ?", (viewer_id,)
            ).fetchall()
            waitlist_ids = {r["ride_id"] for r in wl}

    cards = [enrich_ride_card(row, viewer_id=viewer_id, waitlist_ids=waitlist_ids) for row in rows]
    if quick_hop_only:
        cards = [c for c in cards if c["is_quick_hop"]]
    return cards


def list_active_custom_spots(db: Database) -> list[dict]:
    """Return active PUBLIC_BOARD custom destinations so Browse can render clean filter chips."""
    now_iso = iso_now()
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT spot_code, MAX(custom_spot_label) AS label, COUNT(*) AS ride_count
            FROM rides
            WHERE visibility = 'PUBLIC_BOARD'
              AND status IN ('ACTIVE', 'FULL')
              AND expires_at > ?
              AND spot_code LIKE 'CUSTOM:%'
            GROUP BY spot_code
            ORDER BY ride_count DESC, label ASC
            LIMIT 8
            """,
            (now_iso,),
        ).fetchall()
    return [
        {"code": r["spot_code"], "short_name": format_spot_names(r["spot_code"], r["label"])[1]}
        for r in rows
    ]


def find_blind_radar_matches(db: Database, my_ride: dict) -> list[dict]:
    """Mutual-Intent Blind Radar: exact same spot + overlap, or same corridor if both preset & opted in."""
    if not my_ride or my_ride["status"] != "ACTIVE":
        return []

    now_iso = iso_now()
    with db.connection() as conn:
        candidates = conn.execute(
            """
            SELECT r.*, u.campus, u.completed_rides
            FROM rides r
            JOIN anon_users u ON u.id = r.creator_id
            WHERE r.status = 'ACTIVE'
              AND r.expires_at > ?
              AND r.creator_id != ?
              AND (r.room_id IS NULL OR r.room_id != COALESCE(?, '__none__'))
            ORDER BY r.window_start ASC
            """,
            (now_iso, my_ride["creator_id"], my_ride.get("room_id")),
        ).fetchall()

    my_needed = int(my_ride["seats_taken"])
    matches: list[dict] = []
    for raw in candidates:
        cand = dict(raw)
        matched, match_type = is_beacon_mutual_match(my_ride, cand)
        if not matched:
            continue

        seats_open = int(cand["total_seats"]) - int(cand["seats_taken"])
        if seats_open < my_needed:
            continue

        card = enrich_ride_card(cand, viewer_id=my_ride["creator_id"])
        card["match_type"] = match_type
        matches.append(card)

    return matches


def find_group_merge_suggestions(db: Database, my_ride: dict) -> list[dict]:
    """Detect compatible partial groups (e.g., 2 + 2 -> 4) heading to the exact same spot within ±20m."""
    if not my_ride or my_ride["status"] != "ACTIVE":
        return []
    my_seats = int(my_ride["seats_taken"])
    if my_seats < 2 or my_seats >= 4:
        return []

    now_iso = iso_now()
    with db.connection() as conn:
        candidates = conn.execute(
            """
            SELECT r.*, u.campus, u.completed_rides
            FROM rides r
            JOIN anon_users u ON u.id = r.creator_id
            WHERE r.status = 'ACTIVE'
              AND r.expires_at > ?
              AND r.creator_id != ?
              AND r.spot_code = ?
              AND r.seats_taken >= 2
              AND (r.seats_taken + ?) <= 4
              AND (r.room_id IS NULL OR r.room_id != COALESCE(?, '__none__'))
            ORDER BY r.window_start ASC
            """,
            (
                now_iso,
                my_ride["creator_id"],
                my_ride["spot_code"],
                my_seats,
                my_ride.get("room_id"),
            ),
        ).fetchall()

    suggestions: list[dict] = []
    for raw in candidates:
        cand = dict(raw)
        if not _gender_compatible(my_ride["gender_pref"], cand["gender_pref"]):
            continue
        if not _time_windows_overlap(
            my_ride["window_start"], my_ride["window_end"], cand["window_start"], cand["window_end"], buffer_min=20
        ):
            continue
        combined = my_seats + int(cand["seats_taken"])
        card = enrich_ride_card(cand, viewer_id=my_ride["creator_id"])
        card["merge_preview"] = {"combined_riders": combined}
        suggestions.append(card)

    return suggestions


def get_k_anonymous_demand_pulse(db: Database) -> list[dict]:
    """Privacy-safe aggregate pulse: ONLY shows spots with >= K_ANONYMITY_THRESHOLD distinct posters."""
    now_iso = iso_now()
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT spot_code, MAX(custom_spot_label) AS label,
                   COUNT(DISTINCT creator_id) AS poster_count,
                   SUM(seats_taken) AS total_riders
            FROM rides
            WHERE status IN ('ACTIVE', 'FULL')
              AND expires_at > ?
            GROUP BY spot_code
            HAVING COUNT(DISTINCT creator_id) >= ?
            ORDER BY total_riders DESC
            LIMIT 4
            """,
            (now_iso, config.K_ANONYMITY_THRESHOLD),
        ).fetchall()

    return [
        {
            "spot_code": row["spot_code"],
            "spot_short": format_spot_names(row["spot_code"], row["label"])[1],
            "rider_band": f"{row['total_riders']}+ students active",
        }
        for row in rows
    ]
