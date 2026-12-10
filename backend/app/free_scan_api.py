"""
Free scan API: public, no account, no payment, nothing stored.

Scopes
  baseline  web + TLS baseline (HTTP/HTTPS reachability, TLS certificate, security headers, redirect)
  deep      baseline + cookie/CORS audit, SPF/DMARC/CAA, HTTP methods, sensitive paths, HTML checks
  full      deep + TLS protocol/cipher audit and a bounded TCP port/banner inventory

The caller must confirm they are authorised to test the target. Deep and full scopes send many more
requests to the target, so they have a stricter per-IP limit and a global concurrency cap.
"""
from threading import BoundedSemaphore
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, SecretStr
from app.config import settings
from app.ratelimit import client_ip, enforce, enforce_rate_limit
from app.authenticated_scan import run_authenticated_page_check
from app.scanner import UnsafeTarget, extract_hostname_from_target, run_safe_assessment
from app.va_deep import run_deep_va

router = APIRouter(prefix="/api/free-scan", tags=["free-scan"])

SCOPES = {
    "baseline": {"name": "Baseline", "deep_tier": None,
                 "summary": "IP/CMS detection, TLS certificate, HTTP security headers, HTTPS redirect."},
    "deep": {"name": "Deep", "deep_tier": "standard-scan",
             "summary": "Baseline plus cookie/CORS audit, SPF/DMARC/CAA, HTTP methods, sensitive path exposure."},
    "full": {"name": "Full", "deep_tier": "advanced-scan",
             "summary": "Deep plus TLS protocol/cipher audit and a bounded TCP port/banner inventory."},
}

_HEAVY_SLOTS = BoundedSemaphore(4)  # at most 4 deep/full scans running at once per process


class LoginScanIn(BaseModel):
    login_url: str = Field(min_length=1, max_length=2000)
    username: str = Field(min_length=1, max_length=256)
    password: SecretStr
    protected_path: str = Field(default="/", max_length=2000)
    username_field: str = Field(default="", max_length=200)
    password_field: str = Field(default="", max_length=200)
    success_text: str = Field(default="", max_length=120)


class FreeScanIn(BaseModel):
    hostname: str = Field(min_length=4, max_length=500)
    scope: str = Field(default="baseline", pattern="^(baseline|deep|full)$")
    confirmed_authorised: bool = Field(default=False)
    login: LoginScanIn | None = None


def _sort_findings(result: dict) -> dict:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = result.get("findings") or []
    result["findings"] = sorted(findings, key=lambda f: order.get((f.get("severity") or "").lower(), 99))
    return result


@router.get("/status")
def free_scan_status():
    return {
        "available": True,
        "free": True,
        "scopes": {k: {"name": v["name"], "summary": v["summary"]} for k, v in SCOPES.items()},
        "scope": "All scopes are free and need no account. Scan only systems you own or are authorised to test.",
    }


@router.post("")
def run_free_scan(payload: FreeScanIn, request: Request):
    if not payload.confirmed_authorised:
        raise HTTPException(400, "You must confirm you are authorised to test this hostname (confirmed_authorised=true).")
    try:
        host = extract_hostname_from_target(payload.hostname)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    ip = client_ip(request)
    enforce_rate_limit(ip)
    if payload.login:
        enforce(f"authenticated:{ip}", 3, 60,
                "Login-aware scans are limited to three per minute to protect the target and its credentials.")
        if len(payload.login.password.get_secret_value()) > 1024:
            raise HTTPException(422, "Password must be at most 1,024 characters.")
    tier = SCOPES[payload.scope]["deep_tier"]
    if tier:
        enforce(f"heavy:{ip}", settings.heavy_scan_per_hour, 3600,
                "Deep and full scans are limited per hour. Try again later, or use the free desktop app for unlimited local scans.")
        if not _HEAVY_SLOTS.acquire(blocking=False):
            raise HTTPException(503, "The scanner is busy. Please retry in a minute.")
    try:
        result = run_safe_assessment(host)
        if tier:
            result = run_deep_va(host, tier, result)
        if payload.login:
            auth_result = run_authenticated_page_check(
                host, result.get("primary_ip", ""), payload.login.login_url,
                payload.login.username, payload.login.password.get_secret_value(),
                protected_path=payload.login.protected_path,
                username_field=payload.login.username_field,
                password_field=payload.login.password_field,
                success_text=payload.login.success_text,
            )
            result["authenticated_page"] = auth_result
            result.setdefault("findings", []).extend(auth_result.get("findings", []))
        result = _sort_findings(result)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, f"Assessment failed ({type(exc).__name__}).")
    finally:
        if tier:
            _HEAVY_SLOTS.release()

    return {"hostname": host, "scope": payload.scope, "result": result}
