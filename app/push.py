"""Optional Web Push (VAPID) delivery for RideSync.

Enables OS notification-bar alerts on Android, Desktop, and installed iOS 16.4+
PWAs even when the RideSync tab or browser is completely closed.
Gracefully no-ops if VAPID keys are unset or `pywebpush` is not installed.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from typing import Iterable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import config
from .database import Database, generate_id, iso_now

try:
    from pywebpush import WebPushException, webpush  # type: ignore[import-untyped]
except Exception:  # pragma: no cover - optional runtime dependency
    webpush = None  # type: ignore[assignment]
    WebPushException = Exception  # type: ignore[assignment,misc]

logger = logging.getLogger("ridesync.push")


def generate_vapid_keys() -> tuple[str, str]:
    """Generate a URL-safe base64 VAPID P-256 (public_key, private_key) pair."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    raw_priv = private_key.private_numbers().private_value.to_bytes(32, "big")
    raw_pub = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    pub_b64 = base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii")
    priv_b64 = base64.urlsafe_b64encode(raw_priv).rstrip(b"=").decode("ascii")
    return pub_b64, priv_b64


def is_configured() -> bool:
    """True when both VAPID keys are configured and pywebpush is available."""
    return bool(config.VAPID_PUBLIC_KEY and config.VAPID_PRIVATE_KEY and webpush is not None)


def public_key() -> str:
    return config.VAPID_PUBLIC_KEY if is_configured() else ""


def save_subscription(db: Database, user_id: str, sub: dict) -> dict | None:
    """Validate and upsert a browser PushSubscription JSON object."""
    endpoint = str(sub.get("endpoint") or "").strip()
    keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
    p256dh = str(keys.get("p256dh") or "").strip()
    auth_key = str(keys.get("auth") or "").strip()

    if not endpoint.startswith("https://") or len(endpoint) > 2048:
        return None
    if not p256dh or not auth_key or len(p256dh) > 512 or len(auth_key) > 256:
        return None

    sub_id = generate_id("psh")
    now = iso_now()
    with db.connection() as conn:
        # Upsert by endpoint so a shared device always delivers only to the active signed-in user.
        conn.execute(
            """
            INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(endpoint) DO UPDATE SET
                user_id = excluded.user_id,
                p256dh = excluded.p256dh,
                auth = excluded.auth,
                created_at = excluded.created_at
            """,
            (sub_id, user_id, endpoint, p256dh, auth_key, now),
        )
    return {"ok": True}


def delete_subscription(db: Database, user_id: str, endpoint: str) -> None:
    ep = str(endpoint or "").strip()
    if not ep:
        return
    with db.connection() as conn:
        conn.execute(
            "DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?",
            (ep, user_id),
        )


def _send_push_sync(
    db: Database,
    user_ids: list[str],
    title: str,
    body: str,
    url: str = "/",
    tag: str = "ridesync",
) -> int:
    if not is_configured() or not user_ids:
        return 0

    placeholders = ",".join("?" for _ in user_ids)
    with db.connection() as conn:
        rows = conn.execute(
            f"SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE user_id IN ({placeholders})",
            tuple(user_ids),
        ).fetchall()
    if not rows:
        return 0

    payload = json.dumps(
        {
            "title": title[:80],
            "body": body[:160],
            "url": url if url.startswith("/") else "/",
            "tag": tag[:48],
        }
    )
    vapid_claims = {"sub": config.VAPID_SUBJECT}
    sent = 0
    dead_ids: list[str] = []

    for row in rows:
        sub_info = {
            "endpoint": row["endpoint"],
            "keys": {"p256dh": row["p256dh"], "auth": row["auth"]},
        }
        try:
            webpush(  # type: ignore[misc]
                subscription_info=sub_info,
                data=payload,
                vapid_private_key=config.VAPID_PRIVATE_KEY,
                vapid_claims=vapid_claims,
                ttl=3600,
            )
            sent += 1
        except WebPushException as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in (404, 410):
                dead_ids.append(row["id"])
            else:
                logger.debug("Web push failed (status=%s): %s", status, exc)
        except Exception as exc:
            logger.debug("Web push error: %s", exc)

    if dead_ids:
        dp = ",".join("?" for _ in dead_ids)
        with db.connection() as conn:
            conn.execute(f"DELETE FROM push_subscriptions WHERE id IN ({dp})", tuple(dead_ids))
    return sent


async def send_push_async(
    db: Database,
    user_ids: Iterable[str],
    title: str,
    body: str,
    url: str = "/",
    tag: str = "ridesync",
) -> None:
    """Fire-and-forget async push delivery in a worker thread."""
    unique_ids = [uid for uid in dict.fromkeys(user_ids) if uid]
    if not is_configured() or not unique_ids:
        return
    try:
        await asyncio.to_thread(_send_push_sync, db, unique_ids, title, body, url, tag)
    except Exception:
        logger.debug("Async push task failed", exc_info=True)
