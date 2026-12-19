"""
Free scan API: public, no account, no payment, nothing stored.

Scopes
  basic     web + TLS baseline (HTTP/HTTPS reachability, TLS certificate, security headers, redirect)
  standard  request-only: arranged by the team as a VA engagement (email request)
  advanced  request-only: arranged by the team as a VA/VAPT engagement (email request)

Only Basic runs self-service here. Standard and Deep scopes are requested through
/api/access-requests so scope and turnaround time (TAT) can be agreed first; the
desktop app runs every engine locally for free.

The old names (baseline, deep, full) are still accepted as aliases for compatibility.

The caller must confirm they are authorised to test the target.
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
    "standard": {"name": "Standard", "deep_tier": "standard-scan", "request_only": True,
                 "summary": "Basic plus cookie/CORS audit, SPF/DMARC/CAA, HTTP methods, sensitive path exposure."},
    "advanced": {"name": "Advanced", "deep_tier": "advanced-scan", "request_only": True,
                 "summary": "Standard plus TLS protocol/cipher audit and a bounded TCP port/banner inventory."},
}

REQUEST_ONLY_MESSAGE = (
    "Standard and Deep scans are arranged by our team. Request a VA or VAPT engagement at "
    "https://cybersoftshield.com/scan-scopes.html and we will confirm scope and turnaround time (TAT). "
    "The Basic scan runs instantly, and the desktop app runs every engine locally for free."
)
TURNAROUND_NOTE = "We reply with scope and an estimated turnaround time (TAT) after you request an engagement."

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
ALLOWANCE_MESSAGE = (
    "Your free scan is used. The desktop app is free and unlimited, "
    "or sign in with another account."
)


def sign_in_required() -> bool:
    """Scans need a signed-in visitor once at least one sign-in method is configured."""
    return bool(
        settings.scan_require_login
        and (accounts.google_configured() or accounts.email_configured())
    )


def _signed_in_user(request: Request) -> dict | None:
    return accounts.user_from_session(request.cookies.get(accounts.SESSION_COOKIE, ""))


def _email_allowed(user: dict) -> bool:
    domains = {d.strip().lower() for d in settings.scan_allowed_email_domains.split(",") if d.strip()}
    if not domains:
        return True
    email = str(user.get("email") or "").lower()
    return any(email.endswith("@" + domain) for domain in domains)


def _scans_remaining(user: dict | None) -> int | None:
    allowance = settings.scan_free_allowance
    if not user or allowance <= 0:
        return None
    return max(allowance - accounts.scans_used(user["id"]), 0)


@router.get("/status")
def free_scan_status(request: Request):
    required = sign_in_required()
    user = _signed_in_user(request)
    return {
        "available": True,
        "free": True,
        "sign_in_required": required,
        "google_login_configured": accounts.google_configured(),
        "email_login_configured": accounts.email_configured(),
        "free_scans_per_account": settings.scan_free_allowance,
        "scans_remaining": _scans_remaining(user),
        "scopes": {k: {"name": v["name"], "summary": v["summary"],
                       "request_only": bool(v.get("request_only"))} for k, v in SCOPES.items()},
        "request_only_note": TURNAROUND_NOTE,
        "scope": (
            "All scopes are free. Sign in with Google, then scan only systems you own or are authorised to test."
            if required else
            "All scopes are free and need no account. Scan only systems you own or are authorised to test."
        ),
    }


@router.post("")
def run_free_scan(payload: FreeScanIn, request: Request):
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
    scope = SCOPE_ALIASES.get(payload.scope, payload.scope)
    # Standard and Deep scopes are engagements, not self-service scans: they are
    # requested by email so our team can agree scope and a turnaround time.
    if SCOPES[scope].get("request_only"):
        raise HTTPException(403, REQUEST_ONLY_MESSAGE)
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
    allowance = settings.scan_free_allowance
    reserved = False
    completed = False
    try:
        if user and allowance > 0:
            if not accounts.reserve_scan(user["id"], allowance):
                raise HTTPException(429, ALLOWANCE_MESSAGE)
            reserved = True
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
        completed = True
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, f"Assessment failed ({type(exc).__name__}).")
    finally:
        if reserved and not completed:
            accounts.refund_scan(user["id"])
        if tier:
            release_scan_slot()

    return {
        "hostname": host,
        "scope": scope,
        "scans_remaining": _scans_remaining(user),
        "result": result,
    }
