"""Auth, One-Time Campus Geofence, Data Audit & Account Deletion Routes."""

from __future__ import annotations

import urllib.parse

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from .. import antispam, auth, config, push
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
    db = get_db(request)
    user = auth.get_current_user(request, db)
    return JSONResponse(
        {
            "regex_login_enabled": True,
            "require_snuc_email": config.REQUIRE_SNUC_EMAIL,
            "snuc_email_hint": "Official SNUC college mail",
            "announcement": db.get_setting("announcement", ""),
            "microsoft_auth_configured": config.MICROSOFT_AUTH_CONFIGURED,
            "dev_auth_enabled": config.ENABLE_DEV_AUTH,
            "push_enabled": push.is_configured(),
            "vapid_public_key": push.public_key(),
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


def _client_key(request: Request, prefix: str) -> str:
    ip = (
        request.headers.get("x-real-ip")
        or (request.client.host if request.client else "local")
    )
    return f"{prefix}:{ip}"


async def check_phone(request: Request) -> JSONResponse:
    """Smart login step 1: check if phone is already registered."""
    body, err = await read_json(request)
    if err:
        return err
    raw_phone = str(body.get("phone") or "").strip()
    try:
        auth.check_auth_endpoint_rate_limit(_client_key(request, "chk"), max_hits=25, window_seconds=600.0)
        info = auth.check_phone_status(get_db(request), raw_phone)
    except auth.AuthError as exc:
        return json_error(str(exc), exc.status_code)
    return JSONResponse(info)


async def forgot_passcode_request(request: Request) -> JSONResponse:
    """Submit a passcode reset request to the Admin Portal queue."""
    body, err = await read_json(request)
    if err:
        return err
    raw_phone = str(body.get("phone") or "").strip()
    note = str(body.get("note") or "").strip()
    try:
        auth.check_auth_endpoint_rate_limit(_client_key(request, "fgr"), max_hits=5, window_seconds=600.0)
        res = auth.request_passcode_reset(get_db(request), raw_phone, note=note)
    except auth.AuthError as exc:
        return json_error(str(exc), exc.status_code)
    return JSONResponse(res)


async def forgot_passcode_self_reset(request: Request) -> JSONResponse:
    """Reset/wipe a forgotten account's data on the user's end so they can register a new 4-digit passcode."""
    body, err = await read_json(request)
    if err:
        return err
    raw_phone = str(body.get("phone") or "").strip()
    try:
        auth.check_auth_endpoint_rate_limit(_client_key(request, "fgs"), max_hits=5, window_seconds=600.0)
        affected_rooms = auth.self_reset_account_by_phone(get_db(request), raw_phone)
    except auth.AuthError as exc:
        return json_error(str(exc), exc.status_code)

    hub = get_hub(request)
    for room_id in affected_rooms:
        await hub.broadcast(room_id, "member_left", {"room_id": room_id, "room_closed": False})

    resp = JSONResponse({"ok": True, "reset": True})
    auth.clear_session_cookie(resp)
    return resp


async def snuc_login(request: Request) -> JSONResponse:
    """Primary login: unique 10-digit mobile + 4-digit passcode (+ optional SNUC email)."""
    body, err = await read_json(request)
    if err:
        return err

    raw_email = str(body.get("email") or "").strip()
    raw_phone = str(body.get("phone") or "").strip()
    raw_passcode = body.get("passcode")
    raw_alias = body.get("alias")
    clean_alias: str | None = None
    if raw_alias is not None and str(raw_alias).strip():
        try:
            clean_alias = validate_alias(str(raw_alias))
        except ValueError as exc:
            return json_error(str(exc), 400)

    db = get_db(request)
    try:
        user = auth.resolve_snuc_regex_login(
            db,
            raw_email,
            raw_phone,
            custom_alias=clean_alias,
            passcode=raw_passcode,
        )
    except auth.AuthError as exc:
        return json_error(str(exc), exc.status_code)
    finally:
        del raw_email

    db.record_user_action(user["id"], "SIGN_IN", "Signed in")
    with db.connection() as conn:
        fresh = conn.execute("SELECT * FROM anon_users WHERE id = ?", (user["id"],)).fetchone()
        if fresh:
            user = dict(fresh)

    resp = JSONResponse({"user": user_summary(user)}, status_code=200)
    auth.set_session_cookie(resp, user["id"])
    return resp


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

    get_db(request).record_user_action(
        user["id"], "GEOFENCE_VERIFIED", "Verified on SSN/SNUC campus geofence"
    )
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


async def update_phone_route(request: Request) -> JSONResponse:
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    db = get_db(request)
    try:
        updated = auth.update_phone(db, user["id"], str(body.get("phone") or ""))
    except auth.AuthError as exc:
        return json_error(str(exc), exc.status_code)

    db.record_user_action(user["id"], "PHONE_UPDATED", "Updated mobile number")
    return JSONResponse({"user": user_summary(updated)})


async def update_cloud_state(request: Request) -> JSONResponse:
    """Save the user's current active tab / live status to EC2 SQLite."""
    user, err = require_user(request)
    if err:
        return err

    body, json_err = await read_json(request)
    if json_err:
        return json_err

    tab = body.get("last_active_tab")
    if tab is not None:
        tab = str(tab).strip().lower()
        if tab not in config.VALID_TABS:
            return json_error(f"Invalid last_active_tab. Choose one of {', '.join(config.VALID_TABS)}.", 400)

    status = body.get("current_status")
    if status is not None:
        status = str(status).strip().upper()[:32]

    state = get_db(request).update_user_cloud_state(user["id"], status=status, last_active_tab=tab)
    return JSONResponse({"state": state})


async def get_my_activity(request: Request) -> JSONResponse:
    """Return the user's cloud-saved status and recent action timeline."""
    user, err = require_user(request)
    if err:
        return err

    try:
        limit = int(request.query_params.get("limit") or config.ACTION_LOG_MAX_RETURN)
    except ValueError:
        limit = config.ACTION_LOG_MAX_RETURN

    actions = get_db(request).list_user_actions(user["id"], limit=limit)
    return JSONResponse(
        {
            "current_status": user.get("current_status") or "IDLE",
            "last_active_tab": user.get("last_active_tab") or "browse",
            "last_seen_at": user.get("last_seen_at"),
            "actions": actions,
        }
    )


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
