"""Admin panel API: full read access plus management actions.

Only a signed-in account whose email is listed in ADMIN_EMAILS can use it.
Guests never qualify, no secret values are exposed, and every action is
recorded in the admin audit trail.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from app import user_monitoring as service
from app import licensing

router = APIRouter(prefix="/api/admin", tags=["admin"])


def require_admin(request: Request) -> dict:
    user = service.user_from_session(request.cookies.get(service.SESSION_COOKIE, ""))
    if not user:
        raise HTTPException(401, "Sign in first.")
    if not service.is_admin(user):
        raise HTTPException(403, "Admin access only.")
    return user


def _run(action, *args) -> dict:
    try:
        return action(*args)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


class UserIn(BaseModel):
    user_id: str


class DisableIn(BaseModel):
    user_id: str
    disabled: bool = True


class RoleIn(BaseModel):
    user_id: str
    role: str = "user"


class CreateAccountIn(BaseModel):
    email: str
    password: str = ""
    guest_minutes: int = 0


class PasswordSetIn(BaseModel):
    user_id: str
    password: str


class ScansIn(BaseModel):
    user_id: str
    scans: int = 0


class MonitorEnabledIn(BaseModel):
    monitor_id: str
    enabled: bool


class MonitorIn(BaseModel):
    monitor_id: str


class IncidentIn(BaseModel):
    incident_id: str


class RequestIn(BaseModel):
    request_id: str


class SessionIn(BaseModel):
    session_id: str


@router.get("/me")
def admin_me(user: dict = Depends(require_admin)):
    return {"admin": True, "email": user["email"], "is_guest": False}


@router.get("/snapshot")
def snapshot(limit: int = Query(100, ge=1, le=250), user: dict = Depends(require_admin)):
    data = service.admin_snapshot(limit)
    data["admin"] = {"email": user["email"]}
    return data


@router.get("/desktop")
def desktop_overview(limit: int = Query(100, ge=1, le=250), user: dict = Depends(require_admin)):
    return licensing.admin_overview(limit)


@router.post("/users/scans")
def set_user_scans(body: ScansIn, user: dict = Depends(require_admin)):
    return _run(service.admin_set_scans, user["email"], body.user_id, body.scans)


@router.post("/users/sign-out")
def sign_out_user(body: UserIn, user: dict = Depends(require_admin)):
    return _run(service.admin_sign_out_user, user["email"], body.user_id)


@router.post("/users/delete")
def delete_user(body: UserIn, user: dict = Depends(require_admin)):
    return _run(service.admin_delete_user, user["email"], body.user_id)


@router.post("/users/disabled")
def set_user_disabled(body: DisableIn, user: dict = Depends(require_admin)):
    return _run(service.admin_set_user_disabled, user["email"], body.user_id, body.disabled)


@router.post("/users/role")
def set_user_role(body: RoleIn, user: dict = Depends(require_admin)):
    return _run(service.admin_set_user_role, user["email"], body.user_id, body.role)


@router.post("/users/create")
def create_account(body: CreateAccountIn, user: dict = Depends(require_admin)):
    return _run(service.admin_create_account, user["email"], body.email, body.password, body.guest_minutes)


@router.post("/users/password")
def set_password(body: PasswordSetIn, user: dict = Depends(require_admin)):
    return _run(service.admin_set_password, user["email"], body.user_id, body.password)


@router.post("/users/password/clear")
def clear_password(body: UserIn, user: dict = Depends(require_admin)):
    return _run(service.admin_clear_password, user["email"], body.user_id)


@router.post("/users/2fa/reset")
def reset_two_factor(body: UserIn, user: dict = Depends(require_admin)):
    """Turn off two-factor for an account that lost its authenticator."""
    return _run(service.admin_reset_two_factor, user["email"], body.user_id)


@router.post("/monitors/enabled")
def set_monitor_enabled(body: MonitorEnabledIn, user: dict = Depends(require_admin)):
    return _run(service.admin_set_monitor_enabled, user["email"], body.monitor_id, body.enabled)


@router.post("/monitors/delete")
def delete_monitor(body: MonitorIn, user: dict = Depends(require_admin)):
    return _run(service.admin_delete_monitor, user["email"], body.monitor_id)


@router.post("/incidents/resolve")
def resolve_incident(body: IncidentIn, user: dict = Depends(require_admin)):
    return _run(service.admin_resolve_incident, user["email"], body.incident_id)


@router.post("/requests/delete")
def delete_access_request(body: RequestIn, user: dict = Depends(require_admin)):
    return _run(service.admin_delete_access_request, user["email"], body.request_id)


@router.post("/sessions/revoke")
def revoke_session(body: SessionIn, user: dict = Depends(require_admin)):
    return _run(service.admin_revoke_session, user["email"], body.session_id)


@router.post("/maintenance/guests")
def cleanup_guests(user: dict = Depends(require_admin)):
    return _run(service.admin_cleanup_guests, user["email"])


@router.post("/maintenance/login-links")
def clear_login_links(user: dict = Depends(require_admin)):
    return _run(service.admin_clear_login_links, user["email"])
