"""Public upload endpoint for bounded offline source ZIP audits."""
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from app.ratelimit import client_ip, enforce_rate_limit
from app.resource_budget import acquire_scan_slot, release_scan_slot
from app.source_audit import scan_source_zip
from starlette.concurrency import run_in_threadpool

router = APIRouter(prefix="/api/source-scan", tags=["source-code-audit"])
MAX_UPLOAD = 25 * 1024 * 1024


@router.post("")
async def scan_uploaded_source_zip(
    request: Request,
    file: UploadFile = File(...),
    profile: str = Form("deep"),
):
    """Scan an uploaded ZIP in memory. No extraction or persistent storage."""
    enforce_rate_limit(client_ip(request), limit=5, window_sec=60)
    name = (file.filename or "").replace("\\", "/").split("/")[-1][:255]
    if not name.lower().endswith(".zip"):
        raise HTTPException(422, "Choose a .zip archive of source code.")
    if not acquire_scan_slot():
        await file.close()
        raise HTTPException(503, "The scanner is busy on this memory-limited instance. Please retry shortly.")
    try:
        data = await file.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            raise HTTPException(413, "Maximum source ZIP size is 25 MB.")
        if not data:
            raise HTTPException(422, "The uploaded ZIP is empty.")
        try:
            report = await run_in_threadpool(scan_source_zip, data, archive_name=name, profile=profile)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        # Keep responses and browser rendering bounded for archives with many repeated indicators.
        if len(report["findings"]) > 500:
            report["findings_truncated"] = len(report["findings"]) - 500
            report["findings"] = report["findings"][:500]
        report["privacy_note"] = "Scanned in memory; this application does not save the uploaded archive. Hosting infrastructure may temporarily buffer uploads."
        return report
    finally:
        release_scan_slot()
        await file.close()
