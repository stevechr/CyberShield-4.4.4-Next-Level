"""Optional AI-assisted defensive assessment API. No accounts or persistence."""
from threading import BoundedSemaphore
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from app.ai_orchestrator import run_agentic_analysis
from app.ai_providers import provider_catalog, get_provider_config
from app.config import settings
from app.ratelimit import client_ip, enforce, enforce_rate_limit
from app.scanner import UnsafeTarget, extract_hostname_from_target, run_safe_assessment
from app.va_deep import run_deep_va

router = APIRouter(prefix="/api/ai", tags=["ai-security-assessment"])
_SLOTS = BoundedSemaphore(2)


class AIAssessmentIn(BaseModel):
    hostname: str = Field(min_length=4, max_length=500)
    scope: str = Field(default="baseline", pattern="^(baseline|deep|full)$")
    confirmed_authorised: bool = False


@router.get("/status")
def ai_status():
    import os
    provider_config = get_provider_config()
    configured = bool(provider_config)
    return {
        "available": True,
        "ai_configured": configured,
        "analysis_mode": "multi_agent_llm_plus_deterministic_agents" if configured else "deterministic_agents",
        "provider": provider_config["provider"] if provider_config else None,
        "provider_label": provider_config["label"] if provider_config else None,
        "model": provider_config["model"] if provider_config else None,
        "agent_mode": "multi" if provider_config and provider_config["multi_agent"] else "single_or_rules_only",
        "accounts_required": False,
        "persistence": {"one_off_assessments": False, "scheduled_monitoring": "SQLite jobs and run history when enabled"},
        "agent_execution": "deterministic evidence agents plus up to three bounded LLM specialist agents; local inference is serial",
        "privacy": "When an external AI endpoint is configured, bounded findings and the hostname are sent to that endpoint. Use a local model endpoint for local-only inference.",
        "safety": "Evidence analysis only; no autonomous exploitation, credential attacks, shell execution, or target modification.",
    }


@router.get("/providers")
def ai_providers():
    """Public, non-secret provider catalogue; credentials remain server-side."""
    return {"providers": provider_catalog(), "configuration": "server_environment_only",
            "supported_protocol": "OpenAI-compatible chat completions",
            "note": "Free-tier availability, model access and rate limits are controlled by each provider and may change."}


@router.post("/assessment")
def ai_assessment(payload: AIAssessmentIn, request: Request):
    if not payload.confirmed_authorised:
        raise HTTPException(400, "You must confirm you are authorised to assess this hostname.")
    try:
        host = extract_hostname_from_target(payload.hostname)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    ip = client_ip(request)
    enforce_rate_limit(ip, limit=5, window_sec=60)
    tier = payload.scope in {"deep", "full"}
    if tier:
        enforce(f"ai-heavy:{ip}", settings.heavy_scan_per_hour, 3600, "AI deep/full assessments are rate-limited. Try again later.")
        if not _SLOTS.acquire(blocking=False):
            raise HTTPException(503, "AI assessment capacity is busy. Retry shortly.")
    try:
        scan = run_safe_assessment(host)
        if payload.scope == "deep":
            scan = run_deep_va(host, "standard-scan", scan)
        elif payload.scope == "full":
            scan = run_deep_va(host, "advanced-scan", scan)
        return {"hostname": host, "scope": payload.scope, "scan": scan, "agentic_assessment": run_agentic_analysis(host, payload.scope, scan)}
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"AI assessment failed ({type(exc).__name__}).")
    finally:
        if tier:
            _SLOTS.release()
