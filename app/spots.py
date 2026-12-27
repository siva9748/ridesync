"""SSN / SNUC Kalavakkam campus pickup gate, Chennai corridor spots, and luggage helpers.

Edit SPOTS, PICKUP_ZONES, or PREFERRED_APPS here to customize options without touching
any backend route logic or frontend templates.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Spot:
    code: str
    name: str
    short_name: str
    corridor: str  # "OMR", "GST_WEST", or "CUSTOM"
    corridor_order: int
    distance_km: float
    is_quick_hop: bool = False


CAMPUS_COORDS = {"lat": 12.7520, "lng": 80.1973, "name": "SSN / SNUC Campus, Kalavakkam"}

# Intentionally trimmed to SSN Main Gate only; add entries here anytime to expand.
PICKUP_ZONES: tuple[dict[str, str], ...] = (
    {"code": "SSN_MAIN_GATE", "label": "SSN Main Gate"},
)

DEFAULT_PICKUP_ZONE = PICKUP_ZONES[0]["code"]

PREFERRED_APPS: tuple[dict[str, str], ...] = (
    {"code": "ANY", "label": "Any"},
    {"code": "UBER", "label": "Uber"},
    {"code": "OLA", "label": "Ola"},
    {"code": "RAPIDO", "label": "Rapido"},
    {"code": "AUTO", "label": "Auto"},
)
PREFERRED_APP_LABELS: dict[str, str] = {p["code"]: p["label"] for p in PREFERRED_APPS}

SPOTS: tuple[Spot, ...] = (
    # Quick Hops (< 10 km) — everyday weekday trips
    Spot("KELAMBAKKAM", "Kelambakkam Junction", "Kelambakkam", "OMR", 1, 4.0, True),
    Spot("CHETTINAD", "Chettinad Hospital / Padur", "Chettinad / Padur", "OMR", 2, 6.5, True),
    Spot("MARINA_MALL", "Marina Mall / Egattur", "Marina Mall", "OMR", 3, 9.0, True),
    Spot("SIRUSERI", "Siruseri IT Park / Navalur", "Siruseri / Navalur", "OMR", 4, 10.5, True),
    # OMR North Corridor
    Spot("SHOLINGANALLUR", "Sholinganallur Junction", "Sholinganallur", "OMR", 5, 17.5, False),
    Spot("VELACHERY", "Velachery / Phoenix Mall", "Velachery", "OMR", 6, 28.0, False),
    Spot("ADYAR", "Adyar / Madhya Kailash", "Adyar / TIDEL", "OMR", 7, 30.0, False),
    Spot("GUINDY", "Guindy / Kathipara", "Guindy", "OMR", 8, 33.0, False),
    Spot("EGMORE", "Chennai Egmore (MS)", "Egmore (MS)", "OMR", 9, 40.0, False),
    Spot("CENTRAL", "Chennai Central (MAS)", "Central (MAS)", "OMR", 10, 42.0, False),
    # West / GST Corridor (Kelambakkam -> Vandalur -> KCBT -> Tambaram -> Airport)
    Spot("KILAMBAKKAM", "Kilambakkam Bus Terminus (KCBT)", "Kilambakkam (KCBT)", "GST_WEST", 1, 21.0, False),
    Spot("TAMBARAM", "Tambaram Railway Station", "Tambaram", "GST_WEST", 2, 26.5, False),
    Spot("AIRPORT", "Chennai Airport (MAA)", "Airport (MAA)", "GST_WEST", 3, 35.5, False),
)

SPOTS_BY_CODE: dict[str, Spot] = {s.code: s for s in SPOTS}
PICKUP_BY_CODE: dict[str, str] = {p["code"]: p["label"] for p in PICKUP_ZONES}

LUGGAGE_WEIGHTS = {
    "SMALL": 1,   # Backpack only
    "CABIN": 2,   # Cabin trolley + backpack
    "LARGE": 4,   # Large suitcase(s)
}

LUGGAGE_LABELS = {
    "SMALL": "Small (Backpack)",
    "CABIN": "Cabin Bag",
    "LARGE": "Large Suitcase",
}

CAMPUS_BELL_PRESETS: tuple[dict, ...] = (
    {"code": "SPRINT_NOW", "label": "Now (15m)", "kind": "sprint", "offset_minutes": 0, "window_minutes": 15, "is_sprint_now": True},
    {"code": "BELL_1330", "label": "1:30 PM", "kind": "bell", "hour": 13, "minute": 30},
    {"code": "BELL_1530", "label": "3:30 PM", "kind": "bell", "hour": 15, "minute": 30},
    {"code": "BELL_1630", "label": "4:30 PM", "kind": "bell", "hour": 16, "minute": 30},
    {"code": "BELL_1800", "label": "6:00 PM", "kind": "bell", "hour": 18, "minute": 0},
    {"code": "TOMORROW_DAWN", "label": "Dawn 5:30 AM", "kind": "bell", "hour": 5, "minute": 30, "next_day": True},
)


def is_custom_spot_code(spot_code: str | None) -> bool:
    return bool(spot_code and str(spot_code).upper().startswith("CUSTOM:"))


def custom_code_to_label(spot_code: str) -> str:
    slug = spot_code.split(":", 1)[1] if ":" in spot_code else spot_code
    words = re.sub(r"[-_]+", " ", slug).strip()
    return words.title() if words else "Custom Destination"


def format_spot_names(spot_code: str, custom_label: str | None = None) -> tuple[str, str]:
    """Return `(full_name, short_name)` for either a preset spot or a CUSTOM: destination."""
    spot = SPOTS_BY_CODE.get(spot_code)
    if spot:
        return spot.name, spot.short_name
    label = (custom_label or "").strip() or custom_code_to_label(spot_code)
    return label, label


def serialize_catalog() -> dict:
    return {
        "campus": CAMPUS_COORDS,
        "pickup_zones": list(PICKUP_ZONES),
        "default_pickup_zone": DEFAULT_PICKUP_ZONE,
        "preferred_apps": list(PREFERRED_APPS),
        "spots": [asdict(s) for s in SPOTS],
        "luggage_options": [
            {"code": "SMALL", "label": "Small", "hint": "Backpack only"},
            {"code": "CABIN", "label": "Cabin", "hint": "1 trolley / duffle"},
            {"code": "LARGE", "label": "Large", "hint": "Big suitcase"},
        ],
        "bell_presets": list(CAMPUS_BELL_PRESETS),
    }


def spots_enroute_compatible(spot_a_code: str, spot_b_code: str) -> bool:
    """Return True if two different preset spots lie along the same OMR or GST corridor.

    Custom destinations never participate in en-route corridor matching.
    """
    if spot_a_code == spot_b_code:
        return True
    if is_custom_spot_code(spot_a_code) or is_custom_spot_code(spot_b_code):
        return False
    a = SPOTS_BY_CODE.get(spot_a_code)
    b = SPOTS_BY_CODE.get(spot_b_code)
    if not a or not b:
        return False
    if "KELAMBAKKAM" in (a.code, b.code):
        return True
    return a.corridor == b.corridor


def recommend_vehicle(total_riders: int, luggage_items: list[str]) -> dict:
    """Recommend Auto/Mini, Sedan, or SUV based on total riders + luggage load."""
    load_points = sum(LUGGAGE_WEIGHTS.get(item, 1) for item in luggage_items)
    large_count = sum(1 for item in luggage_items if item == "LARGE")

    if total_riders <= 3 and load_points <= 3 and large_count == 0:
        return {
            "vehicle": "Auto / Mini",
            "boot_summary": f"{total_riders} riders · light bags",
            "severity": "ok",
        }
    if total_riders <= 4 and load_points <= 10 and large_count <= 2:
        return {
            "vehicle": "Sedan",
            "boot_summary": f"{total_riders} riders · {large_count} large bag(s)",
            "severity": "ok",
        }
    return {
        "vehicle": "SUV / XL",
        "boot_summary": f"{total_riders} riders · heavy luggage ({large_count} large)",
        "severity": "warn",
    }
