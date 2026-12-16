"""Bounded red-team playbook API with saved run history.

Runs CyberShield-native playbooks over the existing read-only scanners. The
same access gates as a free scan apply: authorization confirmation, optional
sign-in, per-IP and heavy-scan limits, a memory-aware scan slot and the free
scan allowance. Nothing here exploits, brute-forces or modifies the target.

Signed-in runs are saved to the account's history, where the owner can reopen
them, export an HTML or PDF report, or retest the same target and compare the
evidence. History is private to its owner and may reset with ephemeral storage.
"""
from __future__ import annotations

import logging
import re

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from app import redteam_history as history
from app import user_monitoring as accounts
from app.config import settings
from app.free_scan_api import SIGN_IN_MESSAGE, sign_in_required
from app.ratelimit import client_ip, enforce, enforce_rate_limit
from app.redteam_agent import (RedTeamError, build_trend, compare_playbook_runs,
                               playbook_catalog, run_playbook)
from app.redteam_report import render_report_html, render_report_pdf
from app.resource_budget import acquire_scan_slot, release_scan_slot
from app.scanner import UnsafeTarget, extract_hostname_from_target

router = APIRouter(prefix="/api/redteam", tags=["red-team"])
logger = logging.getLogger(__name__)


class RedTeamIn(BaseModel):
    hostname: str = Field(min_length=4, max_length=500)
    playbook: str = Field(default="red_team_agent", min_length=2, max_length=40)
    confirmed_authorised: bool = False
    advanced: bool = False
    thorough: bool = False


class RetestIn(BaseModel):
    confirmed_authorised: bool = False


def _signed_in_user(request: Request) -> dict | None:
    return accounts.user_from_session(request.cookies.get(accounts.SESSION_COOKIE, ""))


def _require_user(request: Request) -> dict:
    user = _signed_in_user(request)
    if not user:
        raise HTTPException(401, SIGN_IN_MESSAGE)
    return user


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


def _run_with_gates(host: str, playbook_id: str, user: dict | None, request: Request,
                    consume_allowance: bool = True, advanced: bool = False,
                    thorough: bool = False) -> dict:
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
        if consume_allowance and user and allowance > 0:
            if not accounts.reserve_scan(user["id"], allowance):
                raise HTTPException(429, "Your free scan is used. The desktop app is free and unlimited.")
            reserved = True
        result = run_playbook(host, playbook_id, force_advanced=advanced, thorough=thorough)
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
    return result


def _save(user: dict | None, host: str, result: dict, parent_run_id: str | None = None,
          retest: dict | None = None) -> dict | None:
    """Save a run for its owner. A storage failure never loses the scan result."""
    if not user:
        return None
    playbook = result.get("playbook") or {}
    try:
        return history.save_run(user["id"], host, playbook.get("id") or "", playbook.get("name") or "",
                                result, parent_run_id=parent_run_id, retest=retest)
    except Exception:
        logger.exception("redteam_history_save_failed")
        return None


def _filename(run: dict, extension: str) -> str:
    host = re.sub(r"[^A-Za-z0-9.-]+", "-", str(run.get("hostname") or "target"))[:60].strip("-.") or "target"
    return f"redteam-{host}-{str(run.get('id') or '')[:8]}.{extension}"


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

    result = _run_with_gates(host, payload.playbook, user, request,
                             advanced=payload.advanced, thorough=payload.thorough)
    saved = _save(user, host, result)
    return {
        "hostname": host,
        "playbook": payload.playbook,
        "advanced": bool(payload.advanced),
        "thorough": bool(payload.thorough),
        "run_id": result.get("run_id"),
        "saved": saved is not None,
        "scans_remaining": _scans_remaining(user),
        "result": result,
    }


@router.get("/history")
def list_history(request: Request, limit: int = 30):
    user = _require_user(request)
    return {"runs": history.list_runs(user["id"], limit=limit)}


@router.get("/history/trend")
def history_trend(request: Request, hostname: str = "", limit: int = 50):
    """Risk and finding trend for one asset across its saved runs."""
    user = _require_user(request)
    runs = history.list_runs(user["id"], limit=limit)
    wanted = hostname.strip().lower()
    if wanted:
        runs = [run for run in runs if str(run.get("hostname") or "").lower() == wanted]
    trend = build_trend(runs)
    if wanted:
        trend["hostname"] = wanted
    return trend


@router.get("/history/{run_id}")
def get_history_run(run_id: str, request: Request):
    user = _require_user(request)
    run = history.get_run(user["id"], run_id)
    if run is None:
        raise HTTPException(404, "Saved run not found.")
    return run


@router.delete("/history/{run_id}")
def delete_history_run(run_id: str, request: Request):
    user = _require_user(request)
    if not history.delete_run(user["id"], run_id):
        raise HTTPException(404, "Saved run not found.")
    return {"deleted": True, "id": run_id}


@router.get("/history/{run_id}/report.html", response_class=HTMLResponse)
def history_report_html(run_id: str, request: Request):
    user = _require_user(request)
    run = history.get_run(user["id"], run_id)
    if run is None:
        raise HTTPException(404, "Saved run not found.")
    return HTMLResponse(render_report_html(run),
                        headers={"Content-Disposition": f'inline; filename="{_filename(run, "html")}"'})


@router.get("/history/{run_id}/report.pdf")
def history_report_pdf(run_id: str, request: Request):
    user = _require_user(request)
    run = history.get_run(user["id"], run_id)
    if run is None:
        raise HTTPException(404, "Saved run not found.")
    return Response(content=render_report_pdf(run), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{_filename(run, "pdf")}"'})


@router.post("/history/{run_id}/retest")
def retest_history_run(run_id: str, payload: RetestIn, request: Request):
    """Re-run the saved playbook against the same target and compare the evidence."""
    user = _require_user(request)
    if not _email_allowed(user):
        raise HTTPException(403, "This account is not allowed to run scans. Sign in with an allowed Google account.")
    original = history.get_run(user["id"], run_id)
    if original is None:
        raise HTTPException(404, "Saved run not found.")
    if not payload.confirmed_authorised:
        raise HTTPException(400, "You must confirm you are authorised to retest this hostname (confirmed_authorised=true).")
    try:
        host = extract_hostname_from_target(original["hostname"])
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    # A retest validates an assessment already made, so it does not spend the
    # free scan allowance; the per-hour cap and the scan slot still apply. It
    # keeps the depth of the original run so the comparison is like for like.
    was_advanced = ((original.get("result") or {}).get("playbook") or {}).get("tier") == "advanced-scan"
    was_thorough = bool(((original.get("result") or {}).get("playbook") or {}).get("thorough"))
    result = _run_with_gates(host, original["playbook"], user, request,
                             consume_allowance=False, advanced=was_advanced,
                             thorough=was_thorough)
    comparison = compare_playbook_runs(original["result"], result)
    saved = _save(user, host, result, parent_run_id=run_id, retest=comparison)
    if saved is None:
        raise HTTPException(503, "The retest finished but its history could not be saved.")
    return {
        "hostname": host,
        "run_id": result.get("run_id"),
        "saved": True,
        "parent_run_id": run_id,
        "scans_remaining": _scans_remaining(user),
        "retest": comparison,
        "result": result,
    }
