"""Access requests for deeper scans and source audits.

A visitor asks for access with their own email address. The request is stored
and mailed to the operator address from server settings, which is never shown
to the requester.
"""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app import user_monitoring as service
from app.ratelimit import client_ip, enforce, enforce_rate_limit

router = APIRouter(prefix="/api/access-requests", tags=["access-requests"])


class AccessRequestIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    feature: str = Field(default="standard-scan", max_length=60)
    note: str = Field(default="", max_length=1000)


@router.get("/options")
def options():
    return {"features": service.ACCESS_REQUEST_FEATURES}


@router.post("")
def create(payload: AccessRequestIn, request: Request):
    ip = client_ip(request)
    enforce_rate_limit(ip)
    enforce(f"access-request:{ip}", 5, 3600, "Too many access requests. Try again later.")
    try:
        return service.create_access_request(payload.email, payload.feature, payload.note)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
