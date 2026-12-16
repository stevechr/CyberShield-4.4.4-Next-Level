"""Owner-token protected automation API. No user accounts or admin identities."""
import hmac
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from app import automation_service as service
from app.scanner import UnsafeTarget, extract_hostname_from_target
from app.config import settings

router = APIRouter(prefix="/api/automation", tags=["automated-monitoring"])


def owner_guard(x_cybershield_token: str = Header(default="")):
    expected = settings.automation_token
    if not expected or not hmac.compare_digest(x_cybershield_token, expected):
        raise HTTPException(403, "Automation owner token is missing or invalid.")


class JobIn(BaseModel):
    hostname: str = Field(min_length=4, max_length=500)
    scope: str = Field(default="baseline", pattern="^(baseline|deep|redteam)$")
    interval_hours: int = Field(default=24, ge=6, le=168)
    uptime_interval_minutes: int = Field(default=5, ge=1, le=60)
    confirmed_authorised: bool = False
    run_now: bool = False


@router.get("/status")
def automation_status():
    return {"available": service.enabled(), "scheduler": "running" if service.enabled() else "disabled",
            "requires_owner_token": True, "allowlist_configured": bool(service._ALLOWED),
            "max_active_jobs": 25, "minimum_interval_hours": 6,
            "default_uptime_interval_minutes": 5, "minimum_uptime_interval_minutes": 1,
            "notifications": bool(settings.smtp_host and settings.alert_email),
            "safety": "Only configured allowlisted domains; public targets only; baseline/deep checks; no exploitation or auto-remediation."}


@router.post("/jobs", dependencies=[Depends(owner_guard)])
def add_job(payload: JobIn):
    if not service.enabled():
        raise HTTPException(503, "Configure automation token and allowed domains first.")
    if not payload.confirmed_authorised:
        raise HTTPException(400, "Confirm that you own or are authorised to monitor this target.")
    try:
        host = extract_hostname_from_target(payload.hostname)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    if not service.allowed_target(host):
        raise HTTPException(403, "Target is not within CYBERSHIELD_AUTOMATION_ALLOWED_DOMAINS.")
    try:
        return service.create_job(host, payload.scope, payload.interval_hours, payload.run_now,
                                  payload.uptime_interval_minutes)
    except ValueError as exc:
        raise HTTPException(409, str(exc))


@router.get("/jobs", dependencies=[Depends(owner_guard)])
def jobs():
    return {"jobs": service.list_jobs()}


@router.post("/jobs/{job_id}/pause", dependencies=[Depends(owner_guard)])
def pause_job(job_id: str):
    if not service.set_job_enabled(job_id, False):
        raise HTTPException(404, "Monitoring job not found.")
    return {"id": job_id, "enabled": False}


@router.post("/jobs/{job_id}/resume", dependencies=[Depends(owner_guard)])
def resume_job(job_id: str):
    try:
        if not service.set_job_enabled(job_id, True):
            raise HTTPException(404, "Monitoring job not found.")
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return {"id": job_id, "enabled": True}


@router.post("/jobs/{job_id}/run", dependencies=[Depends(owner_guard)])
def run_job(job_id: str):
    if not service.get_job(job_id):
        raise HTTPException(404, "Monitoring job not found.")
    return service.execute_job(job_id)


@router.get("/jobs/{job_id}/runs", dependencies=[Depends(owner_guard)])
def job_runs(job_id: str):
    if not service.get_job(job_id):
        raise HTTPException(404, "Monitoring job not found.")
    return {"runs": service.list_runs(job_id)}


@router.get("/jobs/{job_id}/runs/{run_id}", dependencies=[Depends(owner_guard)])
def job_run_detail(job_id: str, run_id: int):
    if not service.get_job(job_id):
        raise HTTPException(404, "Monitoring job not found.")
    from app.config import settings
    import sqlite3
    with sqlite3.connect(settings.automation_db, timeout=10) as con:
        row = con.execute("SELECT result_json FROM runs WHERE id=? AND job_id=?", (run_id, job_id)).fetchone()
    if not row:
        raise HTTPException(404, "Scan run not found.")
    import json
    return json.loads(row[0])


@router.get("/incidents", dependencies=[Depends(owner_guard)])
def incidents(limit: int = 100):
    return {"incidents": service.list_incidents(limit=max(1, min(limit, 250)))}


@router.get("/jobs/{job_id}/uptime", dependencies=[Depends(owner_guard)])
def job_uptime(job_id: str, limit: int = 100):
    if not service.get_job(job_id):
        raise HTTPException(404, "Monitoring job not found.")
    return {"checks": service.uptime_history(job_id, max(1, min(limit, 500)))}


@router.get("/jobs/{job_id}/incidents", dependencies=[Depends(owner_guard)])
def job_incidents(job_id: str, limit: int = 100):
    if not service.get_job(job_id):
        raise HTTPException(404, "Monitoring job not found.")
    return {"incidents": service.list_incidents(job_id, max(1, min(limit, 250)))}
