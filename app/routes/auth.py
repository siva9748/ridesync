"""Auth, One-Time Campus Geofence, Data Audit & Account Deletion Routes."""

from __future__ import annotations

import urllib.parse

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from .. import antispam, auth, config
from .common import (
    get_db,
    get_hub,
    json_error,
    read_json,
    require_user,
    user_summary,
    validate_alias,
)


async def auth_config(request: Request) -> JSONResponse:
    user = auth.get_current_user(request, get_db(request))
    return JSONResponse(
        {
            "microsoft_auth_configured": config.MICROSOFT_AUTH_CONFIGURED,
            "dev_auth_enabled": config.ENABLE_DEV_AUTH,
            "allowed_domains": list(config.ALLOWED_DOMAINS),
            "geofence": {
                "enabled": config.ENFORCE_GEOFENCE,
                "radius_m": config.CAMPUS_GEOFENCE_RADIUS_M,
                "max_accuracy_m": config.CAMPUS_GEOFENCE_MAX_ACCURACY_M,
                "valid_hours": config.GEOFENCE_VALID_HOURS,
                "campus_lat": config.CAMPUS_GEOFENCE_LAT,
                "campus_lng": config.CAMPUS_GEOFENCE_LNG,
            },
            "authenticated": user is not None,
            "user": user_summary(user) if user else None,
        }
    )


async def verify_location(request: Request) -> JSONResponse:
    """One-time campus geofence check with anti-probing per-user rate limit."""
    user, err = require_user(request)
    if err:
        return err

    antispam.check_geofence_rate_limit(user["id"])

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    try:
        lat = float(body.get("lat"))
        lng = float(body.get("lng"))
    except (TypeError, ValueError):
        return json_error("Valid numeric lat and lng are required.", 400)

    raw_acc = body.get("accuracy")
    accuracy_m: float | None = None
    if raw_acc is not None and raw_acc != "":
        try:
            accuracy_m = float(raw_acc)
        except (TypeError, ValueError):
            return json_error("Invalid accuracy value.", 400)

    try:
        updated_user, _ = auth.verify_campus_geofence(
            get_db(request), user["id"], lat, lng, accuracy_m=accuracy_m
        )
    except auth.AuthError as exc:
        msg = str(exc)
        status = 403 if msg.startswith("Outside ") else 400
        return json_error(msg, status)
    finally:
        del lat, lng, accuracy_m

    return JSONResponse(
        {
            "verified": True,
            "valid_hours": config.GEOFENCE_VALID_HOURS,
            "user": user_summary(updated_user),
        }
    )


async def microsoft_login(request: Request) -> Response:
    if not config.MICROSOFT_AUTH_CONFIGURED:
        return json_error("Microsoft Entra ID is not configured on this server.", 503)

    auth_url, signed_cookie = auth.create_microsoft_login_url()
    resp = RedirectResponse(url=auth_url, status_code=302)
    auth.set_oauth_state_cookie(resp, signed_cookie)
    return resp


async def microsoft_callback(request: Request) -> Response:
    if not config.MICROSOFT_AUTH_CONFIGURED:
        return RedirectResponse(url="/?auth_error=Microsoft+login+is+not+configured", status_code=302)

    if request.query_params.get("error"):
        err_desc = request.query_params.get("error_description") or request.query_params.get("error")
        resp = RedirectResponse(
            url=f"/?auth_error={urllib.parse.quote(str(err_desc)[:160])}", status_code=302
        )
        auth.clear_oauth_state_cookie(resp)
        return resp

    code = request.query_params.get("code", "")
    state = request.query_params.get("state", "")
    oauth_cookie = request.cookies.get(config.OAUTH_STATE_COOKIE, "")

    if not code or not state or not oauth_cookie:
        resp = RedirectResponse(url="/?auth_error=Missing+OAuth+login+parameters", status_code=302)
        auth.clear_oauth_state_cookie(resp)
        return resp

    try:
        subject_hmac, campus = await auth.exchange_microsoft_code(code, oauth_cookie, state)
    except Exception as exc:
        msg = str(exc) or "Microsoft authentication failed."
        resp = RedirectResponse(url=f"/?auth_error={urllib.parse.quote(msg[:160])}", status_code=302)
        auth.clear_oauth_state_cookie(resp)
        return resp

    user = auth.upsert_anon_user(get_db(request), subject_hmac, campus)
    resp = RedirectResponse(url="/", status_code=302)
    auth.clear_oauth_state_cookie(resp)
    auth.set_session_cookie(resp, user["id"])
    return resp


async def dev_login(request: Request) -> JSONResponse:
    if not config.ENABLE_DEV_AUTH:
        return json_error("Dev sandbox authentication is disabled.", 403)

    body, err = await read_json(request)
    if err:
        return err

    raw_email = str(body.get("email") or "").strip().lower()
    try:
        subject_hmac, campus = auth.resolve_dev_login(raw_email)
    except auth.AuthError as exc:
        return json_error(str(exc), 400)
    finally:
        del raw_email

    raw_alias = body.get("alias")
    clean_alias: str | None = None
    if raw_alias is not None and str(raw_alias).strip():
        try:
            clean_alias = validate_alias(str(raw_alias))
        except ValueError as exc:
            return json_error(str(exc), 400)

    user = auth.upsert_anon_user(get_db(request), subject_hmac, campus, custom_alias=clean_alias)
    resp = JSONResponse({"user": user_summary(user)}, status_code=200)
    auth.set_session_cookie(resp, user["id"])
    return resp


async def logout(request: Request) -> JSONResponse:
    resp = JSONResponse({"ok": True})
    auth.clear_session_cookie(resp)
    return resp


async def get_me(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err
    return JSONResponse({"user": user_summary(user)})


async def update_alias(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    try:
        clean_alias = validate_alias(str(body.get("alias") or ""))
    except ValueError as exc:
        return json_error(str(exc), 400)

    db = get_db(request)
    with db.connection() as conn:
        conn.execute("UPDATE anon_users SET alias = ? WHERE id = ?", (clean_alias, user["id"]))
        updated = dict(conn.execute("SELECT * FROM anon_users WHERE id = ?", (user["id"],)).fetchone())

    return JSONResponse({"user": user_summary(updated)})


async def data_audit(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err
    return JSONResponse(auth.build_data_audit_payload(get_db(request), user))


async def delete_me(request: Request) -> JSONResponse:
    """Erase the user's anonymous record & cascade all rides/requests/memberships immediately."""
    user, err = require_user(request)
    if err:
        return err

    affected_rooms = get_db(request).delete_user_account(user["id"])
    hub = get_hub(request)
    for room_id in affected_rooms:
        await hub.broadcast(room_id, "member_left", {"room_id": room_id, "user_id": user["id"], "room_closed": False})

    resp = JSONResponse({"ok": True, "deleted": True})
    auth.clear_session_cookie(resp)
    return resp
