"""Per-user monitoring API with verified email login and Telegram notifications."""
from __future__ import annotations

import hmac
import json
import os
import secrets
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from app import billing
from app import user_monitoring as service
from app.config import settings
from app.ratelimit import client_ip, enforce, enforce_rate_limit

router = APIRouter(prefix="/api/user-monitoring", tags=["user-monitoring"])

OAUTH_COOKIE_PATH = "/api/user-monitoring/auth/google"


class EmailIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class MagicVerifyIn(BaseModel):
    token: str = Field(min_length=1, max_length=500)


class PasswordIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=200)


class PasswordResetIn(BaseModel):
    token: str = Field(min_length=1, max_length=500)
    password: str = Field(min_length=1, max_length=200)


class TwoFactorIn(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class TwoFactorChallengeIn(BaseModel):
    challenge: str = Field(min_length=10, max_length=500)
    code: str = Field(min_length=6, max_length=32)


class PreferencesIn(BaseModel):
    notification_channel: str = Field(pattern="^(telegram|email|both|off)$")


class MonitorIn(BaseModel):
    name: str = Field(default="", max_length=120)
    target: str = Field(min_length=4, max_length=1000)
    checks: list[str] = Field(min_length=1, max_length=20)
    interval_minutes: int = Field(default=40, ge=1, le=1440)
    scan_interval_hours: int = Field(default=168, ge=1, le=720)
    response_threshold_ms: int = Field(default=3000, ge=100, le=60000)
    confirmed_authorised: bool = False


class TelegramWebhookIn(BaseModel):
    update_id: int | None = None
    message: dict[str, Any] | None = None
    edited_message: dict[str, Any] | None = None


class DomainEmailIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class DomainCodeIn(BaseModel):
    code: str = Field(min_length=4, max_length=10)


class DeviceCodeIn(BaseModel):
    device_code: str = Field(min_length=10, max_length=500)


class DeviceApproveIn(BaseModel):
    user_code: str = Field(min_length=4, max_length=20)


class DeviceSessionIn(BaseModel):
    session_token: str = Field(min_length=10, max_length=500)


def current_user(request: Request) -> dict:
    user = service.user_from_session(request.cookies.get(service.SESSION_COOKIE, ""))
    if not user:
        raise HTTPException(401, "Login required.")
    return user


def _set_session_cookie(response: Response, token: str):
    response.set_cookie(
        service.SESSION_COOKIE,
        token,
        max_age=service.SESSION_DAYS * 86400,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="lax",
        path="/",
    )


def _safe_return_path(value: str) -> str:
    """Allow only same-site absolute paths, never a scheme, host or fragment."""
    value = (value or "").strip()
    if not value.startswith("/") or value.startswith("//"):
        return ""
    if any(ch in value for ch in ("\\", "#", "\r", "\n")):
        return ""
    return value


def _clear_oauth_cookies(response: Response):
    response.delete_cookie(service.OAUTH_STATE_COOKIE, path=OAUTH_COOKIE_PATH)
    response.delete_cookie(service.OAUTH_NEXT_COOKIE, path=OAUTH_COOKIE_PATH)


def _bad_value(exc: ValueError) -> HTTPException:
    return HTTPException(400, str(exc))


def _challenge_answer(exc: service.SecondFactorRequired) -> dict:
    """The first factor was right: ask for the code without setting a cookie."""
    return {
        "ok": False,
        "two_factor_required": True,
        "challenge": exc.challenge,
        "user": exc.user,
    }


@router.get("/status")
def status(user: dict | None = None):
    return {
        "available": True,
        "scheduler": service.scheduler_state(),
        "persistent_storage_required": not service.durable_storage(),
        "email_login_configured": service.email_configured(),
        "google_login_configured": service.google_configured(),
        "guest_login_enabled": service.guest_access_enabled(),
        "guest_session_minutes": settings.guest_session_minutes,
        "telegram_configured": service.telegram_configured(),
        "email_notifications_configured": service.email_configured(),
        "checks": sorted(service.CHECKS),
        "ssl_reminder_days": list(service.SSL_REMINDER_DAYS),
        "max_monitors_per_user": service.MAX_MONITORS_PER_USER,
    }


@router.post("/auth/request-link")
def request_link(payload: EmailIn, request: Request):
    enforce_rate_limit(client_ip(request))
    try:
        return service.request_magic_link(payload.email)
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.post("/auth/verify")
def verify_link(payload: MagicVerifyIn, response: Response, request: Request):
    enforce_rate_limit(client_ip(request))
    try:
        user, session_token = service.verify_magic_link(payload.token)
    except service.SecondFactorRequired as exc:
        return _challenge_answer(exc)
    except ValueError as exc:
        raise _bad_value(exc) from exc
    _set_session_cookie(response, session_token)
    return {"ok": True, "user": user}


@router.post("/auth/password")
def password_sign_in(payload: PasswordIn, response: Response, request: Request):
    """Sign in with an email and a password that an admin set for the account."""
    enforce_rate_limit(client_ip(request))
    try:
        user, session_token = service.password_login(payload.email, payload.password)
    except service.SecondFactorRequired as exc:
        return _challenge_answer(exc)
    except ValueError as exc:
        raise _bad_value(exc) from exc
    _set_session_cookie(response, session_token)
    return {"ok": True, "user": user}


@router.post("/auth/forgot-password")
def forgot_password(payload: EmailIn, request: Request):
    """Email a one-time reset link. The answer is the same for unknown emails."""
    enforce_rate_limit(client_ip(request))
    try:
        result = service.request_password_reset(payload.email)
    except ValueError as exc:
        raise _bad_value(exc) from exc
    answer = {"ok": True, "message": "If that email has an account, a reset link was sent."}
    if result.get("development_link"):
        answer["development_link"] = result["development_link"]
    return answer


@router.post("/auth/reset-password")
def reset_password(payload: PasswordResetIn, response: Response, request: Request):
    """Set a new password with a reset token and sign the user in."""
    enforce_rate_limit(client_ip(request))
    try:
        user, session_token = service.reset_password(payload.token, payload.password)
    except service.SecondFactorRequired as exc:
        return _challenge_answer(exc)
    except ValueError as exc:
        raise _bad_value(exc) from exc
    _set_session_cookie(response, session_token)
    return {"ok": True, "user": user}


@router.post("/auth/2fa")
def two_factor_sign_in(payload: TwoFactorChallengeIn, response: Response, request: Request):
    """Finish sign-in with an authenticator code or a recovery code."""
    enforce_rate_limit(client_ip(request))
    try:
        user, session_token = service.complete_two_factor(payload.challenge, payload.code)
    except ValueError as exc:
        raise _bad_value(exc) from exc
    _set_session_cookie(response, session_token)
    return {"ok": True, "user": user}


@router.get("/auth/2fa/status")
def two_factor_status(user: dict = Depends(current_user)):
    return service.two_factor_status(user["id"])


@router.post("/auth/2fa/setup")
def two_factor_setup(user: dict = Depends(current_user)):
    try:
        return service.start_two_factor_setup(user["id"])
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.post("/auth/2fa/enable")
def two_factor_enable(payload: TwoFactorIn, request: Request, user: dict = Depends(current_user)):
    try:
        result = service.enable_two_factor(user["id"], payload.code)
    except ValueError as exc:
        raise _bad_value(exc) from exc
    # A stolen older session must not outlive the moment 2FA is turned on.
    service.destroy_other_sessions(user["id"], request.cookies.get(service.SESSION_COOKIE, ""))
    return result


@router.post("/auth/2fa/disable")
def two_factor_disable(payload: TwoFactorIn, user: dict = Depends(current_user)):
    try:
        return service.disable_two_factor(user["id"], payload.code)
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.post("/auth/guest/device")
def guest_device_sign_in(request: Request):
    """Temporary full-access guest session for the desktop app. Expires on its own."""
    if not service.guest_access_enabled():
        raise HTTPException(403, "Guest access is not available.")
    ip = client_ip(request)
    enforce_rate_limit(ip)
    enforce(
        f"guest:{ip}",
        5,
        3600,
        "Too many guest sessions from this network. Try again later, or sign in with Google.",
    )
    try:
        user, session_token = service.create_guest_account()
    except ValueError as exc:
        raise _bad_value(exc) from exc
    return {
        "ok": True,
        "session_token": session_token,
        "user": user,
        "expires_in_minutes": settings.guest_session_minutes,
        "note": "Temporary guest session with full access. It expires automatically.",
    }


@router.get("/auth/me")
def me(user: dict = Depends(current_user)):
    return {"user": user}


@router.get("/auth/google/start")
def google_start(next_path: str = Query("", alias="next")):
    if not service.google_configured():
        raise HTTPException(400, "Google sign-in is not configured.")
    state = secrets.token_urlsafe(24)
    response = RedirectResponse(service.google_authorization_url(state), status_code=302)
    cookie = dict(
        max_age=service.OAUTH_STATE_MINUTES * 60,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="lax",
        path=OAUTH_COOKIE_PATH,
    )
    response.set_cookie(service.OAUTH_STATE_COOKIE, state, **cookie)
    target = _safe_return_path(next_path)
    if target:
        response.set_cookie(service.OAUTH_NEXT_COOKIE, target, **cookie)
    return response


@router.get("/auth/google/callback")
def google_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    origin = (settings.frontend_origin or "").rstrip("/")
    expected = request.cookies.get(service.OAUTH_STATE_COOKIE, "")
    return_path = _safe_return_path(request.cookies.get(service.OAUTH_NEXT_COOKIE, "")) or "/monitor.html"
    separator = "&" if "?" in return_path else "?"
    if code and not error:
        try:
            _, session_token = service.sign_in_with_google(code, state, expected)
        except service.SecondFactorRequired as exc:
            response = RedirectResponse(
                f"{origin}{return_path}{separator}twofactor={exc.challenge}", status_code=303
            )
            _clear_oauth_cookies(response)
            return response
        except ValueError:
            pass
        else:
            response = RedirectResponse(f"{origin}{return_path}{separator}google=success", status_code=303)
            _set_session_cookie(response, session_token)
            _clear_oauth_cookies(response)
            return response
    response = RedirectResponse(
        f"{origin}{return_path}{separator}google={'cancelled' if error else 'failed'}", status_code=303
    )
    _clear_oauth_cookies(response)
    return response


@router.post("/auth/device/start")
def device_start():
    if not service.google_configured():
        raise HTTPException(400, "Google sign-in is not configured.")
    return service.start_device_code()


@router.post("/auth/device/poll")
def device_poll(payload: DeviceCodeIn):
    try:
        return service.poll_device_code(payload.device_code)
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.post("/auth/device/approve")
def device_approve(payload: DeviceApproveIn, user: dict = Depends(current_user)):
    try:
        return service.approve_device_code(payload.user_code, user["id"])
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.post("/auth/device/session")
def device_session(payload: DeviceSessionIn):
    user = service.user_from_session(payload.session_token)
    if not user:
        raise HTTPException(401, "Session expired. Sign in again.")
    return {"user": user}


@router.post("/auth/device/signout")
def device_signout(payload: DeviceSessionIn):
    service.destroy_session(payload.session_token)
    return {"ok": True}


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    service.destroy_session(request.cookies.get(service.SESSION_COOKIE, ""))
    response.delete_cookie(service.SESSION_COOKIE, path="/")
    return {"ok": True}


@router.delete("/auth/me")
def delete_account(request: Request, response: Response, user: dict = Depends(current_user)):
    service.delete_account(user["id"])
    response.delete_cookie(service.SESSION_COOKIE, path="/")
    return {"ok": True}


@router.put("/preferences")
def preferences(payload: PreferencesIn, user: dict = Depends(current_user)):
    try:
        return {"user": service.set_notification_channel(user["id"], payload.notification_channel)}
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.get("/monitors")
def monitors(user: dict = Depends(current_user)):
    return {"monitors": service.list_monitors(user["id"])}


@router.post("/monitors")
def add_monitor(payload: MonitorIn, user: dict = Depends(current_user)):
    try:
        monitor = service.create_monitor(
            user_id=user["id"],
            name=payload.name,
            target=payload.target,
            checks=payload.checks,
            interval_minutes=payload.interval_minutes,
            scan_interval_hours=payload.scan_interval_hours,
            response_threshold_ms=payload.response_threshold_ms,
            confirmed_authorised=payload.confirmed_authorised,
        )
    except ValueError as exc:
        raise _bad_value(exc) from exc
    return {"monitor": monitor}


@router.post("/monitors/{monitor_id}/run")
def run_monitor(monitor_id: str, user: dict = Depends(current_user)):
    try:
        if not service.run_monitor_now(monitor_id, user["id"]):
            raise HTTPException(404, "Monitor not found.")
    except ValueError as exc:
        raise _bad_value(exc) from exc
    return {"ok": True, "status": "check finished"}


@router.get("/monitors/{monitor_id}/verification")
def verification(monitor_id: str, user: dict = Depends(current_user)):
    monitor = service.get_monitor(monitor_id, user["id"])
    if not monitor:
        raise HTTPException(404, "Monitor not found.")
    return {"monitor": service._monitor_out(monitor)}


@router.post("/monitors/{monitor_id}/verify/dns")
def verify_dns(monitor_id: str, user: dict = Depends(current_user)):
    try:
        return {"monitor": service.verify_monitor_dns(monitor_id, user["id"])}
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.post("/monitors/{monitor_id}/verify/email")
def verify_email(payload: DomainEmailIn, monitor_id: str, user: dict = Depends(current_user)):
    try:
        return service.send_domain_verification_email(monitor_id, user["id"], payload.email)
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.post("/monitors/{monitor_id}/verify/email/confirm")
def verify_email_confirm(payload: DomainCodeIn, monitor_id: str, user: dict = Depends(current_user)):
    try:
        return {"monitor": service.confirm_domain_verification_email(monitor_id, user["id"], payload.code)}
    except ValueError as exc:
        raise _bad_value(exc) from exc


@router.get("/billing")
def billing_status(user: dict = Depends(current_user)):
    return {"plan": service.user_plan(user["id"]), "configured": billing.stripe_configured()}


@router.post("/billing/checkout")
def billing_checkout(user: dict = Depends(current_user)):
    try:
        return billing.create_checkout_session(user)
    except ValueError as exc:
        raise _bad_value(exc) from exc
    except RuntimeError as exc:
        raise HTTPException(502, str(exc)) from exc


@router.post("/billing/webhook")
async def billing_webhook(
    request: Request,
    stripe_signature: str = Header(default="", alias="Stripe-Signature"),
):
    payload = await request.body()
    secret = settings.stripe_webhook_secret.strip()
    if not billing.verify_webhook_signature(payload, stripe_signature, secret):
        raise HTTPException(400, "Invalid webhook signature.")
    try:
        event = json.loads(payload)
    except (TypeError, ValueError):
        raise HTTPException(400, "Invalid webhook payload.")
    return billing.apply_event(event)


@router.post("/monitors/{monitor_id}/pause")
def pause_monitor(monitor_id: str, user: dict = Depends(current_user)):
    if not service.set_monitor_enabled(monitor_id, user["id"], False):
        raise HTTPException(404, "Monitor not found.")
    return {"id": monitor_id, "enabled": False}


@router.post("/monitors/{monitor_id}/resume")
def resume_monitor(monitor_id: str, user: dict = Depends(current_user)):
    if not service.set_monitor_enabled(monitor_id, user["id"], True):
        raise HTTPException(404, "Monitor not found.")
    return {"id": monitor_id, "enabled": True}


@router.delete("/monitors/{monitor_id}")
def remove_monitor(monitor_id: str, user: dict = Depends(current_user)):
    if not service.delete_monitor(monitor_id, user["id"]):
        raise HTTPException(404, "Monitor not found.")
    return {"ok": True}


@router.get("/incidents")
def incidents(user: dict = Depends(current_user), monitor_id: str | None = None, limit: int = 100):
    return {"incidents": service.list_incidents(user["id"], monitor_id=monitor_id, limit=max(1, min(limit, 250)))}


@router.get("/monitors/{monitor_id}/incidents")
def monitor_incidents(monitor_id: str, user: dict = Depends(current_user)):
    if not service.get_monitor(monitor_id, user["id"]):
        raise HTTPException(404, "Monitor not found.")
    return {"incidents": service.list_incidents(user["id"], monitor_id=monitor_id, limit=250)}


@router.post("/incidents/{incident_id}/resolve")
def resolve(incident_id: str, user: dict = Depends(current_user)):
    if not service.resolve_incident(user["id"], incident_id):
        raise HTTPException(404, "Open incident not found.")
    return {"ok": True}


@router.post("/telegram/link")
def telegram_link(user: dict = Depends(current_user)):
    return service.create_telegram_link(user["id"])


@router.delete("/telegram/link")
def telegram_disconnect(user: dict = Depends(current_user)):
    service.disconnect_telegram(user["id"])
    return {"ok": True}


@router.post("/telegram/setup-webhook")
def telegram_setup_webhook(user: dict = Depends(current_user)):
    if not service.telegram_configured():
        raise HTTPException(400, "TELEGRAM_BOT_TOKEN is not configured on the server.")
    if not service.register_telegram_webhook():
        raise HTTPException(502, "Telegram webhook could not be registered. Check bot token and HTTPS site address.")
    return {"ok": True}


@router.post("/telegram/test")
def telegram_test(user: dict = Depends(current_user)):
    # Reload the verified user's chat id without exposing it to the browser.
    with service._connect() as con:
        row = con.execute("SELECT telegram_chat_id FROM user_monitoring_users WHERE id=?", (user["id"],)).fetchone()
    chat_id = row["telegram_chat_id"] if row else None
    if not chat_id:
        raise HTTPException(400, "Connect Telegram first.")
    sent = service.send_telegram(chat_id, "Website monitoring test message. No website incident was created.")
    return {"sent": sent}


@router.post("/telegram/webhook")
def telegram_webhook(
    update: TelegramWebhookIn,
    x_telegram_bot_api_secret_token: str = Header(default=""),
):
    if not service.verify_telegram_webhook_secret(x_telegram_bot_api_secret_token):
        raise HTTPException(403, "Invalid webhook secret.")
    return {"ok": True, "linked": service.handle_telegram_update(update.model_dump(exclude_none=True))}


def scheduler_guard(x_cybershield_token: str = Header(default=""),
                    authorization: str = Header(default="")):
    expected = settings.monitoring_scheduler_token.strip() or settings.automation_token.strip()
    if expected and x_cybershield_token and hmac.compare_digest(x_cybershield_token, expected):
        return
    # Vercel Cron sends "Authorization: Bearer $CRON_SECRET" on its scheduled GET.
    cron_secret = os.environ.get("CRON_SECRET", "").strip()
    scheme, _, supplied = authorization.partition(" ")
    if cron_secret and scheme.lower() == "bearer" and hmac.compare_digest(supplied.strip(), cron_secret):
        return
    raise HTTPException(403, "Scheduler token missing or invalid.")


@router.api_route("/scheduler/run", methods=["GET", "POST"], dependencies=[Depends(scheduler_guard)])
def scheduler_run():
    service.run_due_once()
    return {"ok": True}
