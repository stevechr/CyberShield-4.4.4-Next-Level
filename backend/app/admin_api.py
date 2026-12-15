"""Read-only admin panel API.

Only a signed-in account whose email is listed in ADMIN_EMAILS can read it.
Guests never qualify, and the panel exposes no secrets and changes no data.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app import user_monitoring as service

router = APIRouter(prefix="/api/admin", tags=["admin"])


def require_admin(request: Request) -> dict:
    user = service.user_from_session(request.cookies.get(service.SESSION_COOKIE, ""))
    if not user:
        raise HTTPException(401, "Sign in first.")
    if not service.is_admin(user):
        raise HTTPException(403, "Admin access only.")
    return user


@router.get("/me")
def admin_me(user: dict = Depends(require_admin)):
    return {"admin": True, "email": user["email"], "is_guest": False}


@router.get("/snapshot")
def snapshot(limit: int = Query(100, ge=1, le=250), user: dict = Depends(require_admin)):
    data = service.admin_snapshot(limit)
    data["admin"] = {"email": user["email"]}
    return data
