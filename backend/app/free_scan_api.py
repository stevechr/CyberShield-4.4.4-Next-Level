"""
Free scan API: public, no account, no payment, nothing stored.

Scopes
  basic     web + TLS baseline (HTTP/HTTPS reachability, TLS certificate, security headers, redirect)
  standard  basic + cookie/CORS audit, SPF/DMARC/CAA, HTTP methods, sensitive paths, HTML checks
  advanced  standard + TLS protocol/cipher audit and a bounded TCP port/banner inventory

The old names (baseline, deep, full) are still accepted as aliases for compatibility.

The caller must confirm they are authorised to test the target. Standard and advanced scopes send many more
requests to the target, so they have a stricter per-IP limit and a global concurrency cap.
"""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, SecretStr
from app import user_monitoring as accounts
from app.config import settings
from app.ratelimit import client_ip, enforce, enforce_rate_limit
from app.authenticated_scan import run_authenticated_page_check
from app.scanner import UnsafeTarget, extract_hostname_from_target, run_safe_assessment
from app.va_deep import run_deep_va
from app.resource_budget import acquire_scan_slot, release_scan_slot
from app.compliance import compliance_summary, map_findings
from app.finding_correlation import correlate_findings

router = APIRouter(prefix="/api/free-scan", tags=["free-scan"])

SCOPES = {
    "basic": {"name": "Basic", "deep_tier": None,
              "summary": "IP/CMS detection, TLS certificate, HTTP security headers, HTTPS redirect."},
    "standard": {"name": "Standard", "deep_tier": "standard-scan",
                 "summary": "Basic plus cookie/CORS audit, SPF/DMARC/CAA, HTTP methods, sensitive path exposure."},
    "advanced": {"name": "Advanced", "deep_tier": "advanced-scan",
                 "summary": "Standard plus TLS protocol/cipher audit and a bounded TCP port/banner inventory."},
}

SCOPE_ALIASES = {"baseline": "basic", "deep": "standard", "full": "advanced"}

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
    scope: str = Field(default="basic", pattern="^(basic|standard|advanced|baseline|deep|full)$")
    confirmed_authorised: bool = Field(default=False)
    login: LoginScanIn | None = None


def _sort_findings(result: dict) -> dict:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = result.get("findings") or []
    result["findings"] = sorted(findings, key=lambda f: order.get((f.get("severity") or "").lower(), 99))
    return result


SIGN_IN_MESSAGE = "Sign in to run a scan. Use Continue with Google on the free scan page."


def sign_in_required() -> bool:
    """Scans need a signed-in visitor once at least one sign-in method is configured."""
    return bool(
        settings.scan_require_login
        and (accounts.google_configured() or accounts.email_configured())
    )


def _signed_in_user(request: Request) -> dict | None:
    return accounts.user_from_session(request.cookies.get(accounts.SESSION_COOKIE, ""))


@router.get("/status")
def free_scan_status():
    required = sign_in_required()
    return {
        "available": True,
        "free": True,
        "sign_in_required": required,
        "google_login_configured": accounts.google_configured(),
        "email_login_configured": accounts.email_configured(),
        "scopes": {k: {"name": v["name"], "summary": v["summary"]} for k, v in SCOPES.items()},
        "scope": (
            "All scopes are free. Sign in with Google first, then scan only systems you own or are authorised to test."
            if required else
            "All scopes are free and need no account. Scan only systems you own or are authorised to test."
        ),
    }


@router.post("")
def run_free_scan(payload: FreeScanIn, request: Request):
    if sign_in_required() and not _signed_in_user(request):
        raise HTTPException(401, SIGN_IN_MESSAGE)
    if not payload.confirmed_authorised:
        raise HTTPException(400, "You must confirm you are authorised to test this hostname (confirmed_authorised=true).")
    try:
        host = extract_hostname_from_target(payload.hostname)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    ip = client_ip(request)
    enforce_rate_limit(ip)
    scope = SCOPE_ALIASES.get(payload.scope, payload.scope)
    if payload.login:
        enforce(f"authenticated:{ip}", 3, 60,
                "Login-aware scans are limited to three per minute to protect the target and its credentials.")
        if len(payload.login.password.get_secret_value()) > 1024:
            raise HTTPException(422, "Password must be at most 1,024 characters.")
    tier = SCOPES[scope]["deep_tier"]
    if tier:
        enforce(f"heavy:{ip}", settings.heavy_scan_per_hour, 3600,
                "Standard and advanced scans are limited per hour. Try again later, or use the free desktop app for unlimited local scans.")
        if not acquire_scan_slot():
            raise HTTPException(503, "The scanner is at its memory-aware concurrency limit. Please retry shortly.")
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
        correlation = correlate_findings(result.get("findings") or [])
        result["findings"] = correlation["findings"]
        result["finding_correlation"] = correlation["stats"]
        mapping = map_findings(result.get("findings") or [])
        result["compliance"] = {
            "summary": compliance_summary(mapping),
            "controls": {name: {control: len(refs) for control, refs in rows.items()}
                         for name, rows in mapping["frameworks"].items()},
            "unmapped": len(mapping["unmapped"]),
            "note": "Indicative control mapping for triage, not an audit or a certification.",
        }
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
            release_scan_slot()

    return {"hostname": host, "scope": scope, "result": result}
