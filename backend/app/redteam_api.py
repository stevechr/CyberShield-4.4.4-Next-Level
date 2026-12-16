"""Bounded red-team playbook API.

Runs CyberShield-native playbooks over the existing read-only scanners. The
same access gates as a free scan apply: authorization confirmation, optional
sign-in, per-IP and heavy-scan limits, a memory-aware scan slot and the free
scan allowance. Nothing here exploits, brute-forces or modifies the target.
"""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app import user_monitoring as accounts
from app.config import settings
from app.free_scan_api import SIGN_IN_MESSAGE, sign_in_required
from app.ratelimit import client_ip, enforce, enforce_rate_limit
from app.redteam_agent import RedTeamError, playbook_catalog, run_playbook
from app.resource_budget import acquire_scan_slot, release_scan_slot
from app.scanner import UnsafeTarget, extract_hostname_from_target

router = APIRouter(prefix="/api/redteam", tags=["red-team"])


class RedTeamIn(BaseModel):
    hostname: str = Field(min_length=4, max_length=500)
    playbook: str = Field(default="red_team_agent", min_length=2, max_length=40)
    confirmed_authorised: bool = False


def _signed_in_user(request: Request) -> dict | None:
    return accounts.user_from_session(request.cookies.get(accounts.SESSION_COOKIE, ""))


def _email_allowed(user: dict) -> bool:
    domains = {d.strip().lower() for d in settings.scan_allowed_email_domains.split(",") if d.strip()}
    if not domains:
        return True
    return any(str(user.get("email") or "").lower().endswith("@" + domain) for domain in domains)


def _scans_remaining(user: dict | None) -> int | None:
    allowance = settings.scan_free_allowance
    if not user or allowance <= 0:
        return None
    return max(allowance - accounts.scans_used(user["id"]), 0)


@router.get("/playbooks")
def list_playbooks():
    return {
        "playbooks": playbook_catalog(),
        "mode": "safe_validation_only",
        "note": "Native CyberShield profiles inspired by public red-team projects; no third-party agent code is bundled or executed.",
        "safety": "Authorized targets only. No exploitation, brute force, persistence, evasion or data exfiltration.",
    }


@router.post("/run")
def run_redteam(payload: RedTeamIn, request: Request):
    user = _signed_in_user(request)
    if sign_in_required() and not user:
        raise HTTPException(401, SIGN_IN_MESSAGE)
    if user and not _email_allowed(user):
        raise HTTPException(403, "This account is not allowed to run scans. Sign in with an allowed Google account.")
    if not payload.confirmed_authorised:
        raise HTTPException(400, "You must confirm you are authorised to test this hostname (confirmed_authorised=true).")
    try:
        host = extract_hostname_from_target(payload.hostname)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    ip = client_ip(request)
    enforce_rate_limit(ip)
    enforce(f"heavy:{ip}", settings.heavy_scan_per_hour, 3600,
            "Red-team runs are limited per hour. Try again later.")
    if not acquire_scan_slot():
        raise HTTPException(503, "The scanner is at its memory-aware concurrency limit. Please retry shortly.")

    allowance = settings.scan_free_allowance
    reserved = False
    completed = False
    try:
        if user and allowance > 0:
            if not accounts.reserve_scan(user["id"], allowance):
                raise HTTPException(429, "Your free scan is used. The desktop app is free and unlimited.")
            reserved = True
        result = run_playbook(host, payload.playbook)
        completed = True
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    except RedTeamError as exc:
        raise HTTPException(422, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, f"Red-team run failed ({type(exc).__name__}).")
    finally:
        if reserved and not completed:
            accounts.refund_scan(user["id"])
        release_scan_slot()

    return {
        "hostname": host,
        "playbook": payload.playbook,
        "scans_remaining": _scans_remaining(user),
        "result": result,
    }
