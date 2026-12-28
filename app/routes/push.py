"""Web Push Subscription Routes (VAPID)."""

from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import push
from .common import get_db, json_error, read_json, require_user


async def push_public_key(request: Request) -> JSONResponse:
    return JSONResponse(
        {
            "enabled": push.is_configured(),
            "public_key": push.public_key(),
        }
    )


async def subscribe_push(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    saved = push.save_subscription(get_db(request), user["id"], body)
    if not saved:
        return json_error("Invalid push subscription.", 400)
    return JSONResponse({"ok": True}, status_code=201)


async def unsubscribe_push(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    push.delete_subscription(get_db(request), user["id"], str(body.get("endpoint") or ""))
    return JSONResponse({"ok": True})
