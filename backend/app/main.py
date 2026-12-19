import logging
import time
import uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from app.config import settings
from app.ai_api import router as ai_router
from app.desktop_api import router as desktop_router
from app.desktop_api import downloads_router as downloads_router
from app.free_scan_api import router as free_scan_router
from app.tools_api import router as tools_router
from app.source_scan_api import router as source_scan_router
from app.automation_api import router as automation_router
from app.automation_service import start_worker, stop_worker
from app.user_monitoring_api import router as user_monitoring_router
from app.access_request_api import router as access_request_router
from app.admin_api import router as admin_router
from app.redteam_api import router as redteam_router
from app import user_monitoring

@asynccontextmanager
async def lifespan(_app):
    # Settings validation runs at import; keep startup fail-closed for production.
    start_worker()
    user_monitoring.start_worker()
    try:
        yield
    finally:
        stop_worker()
        user_monitoring.stop_worker()


app = FastAPI(
    title="Cybersoft Shield",
    version="4.14.0-free",
    description="Free security scans, scheduled monitoring, AI analysis and desktop tools. Public scans need no account; monitoring uses verified email.",
    docs_url="/api/docs" if settings.app_env != "production" else None,
    redoc_url=None,
    lifespan=lifespan,
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_host_set))

_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; script-src-attr 'none'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; frame-src 'none'; worker-src 'self'; manifest-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    request_id = request.headers.get("x-request-id", "")
    if not request_id or len(request_id) > 80 or not all(c.isalnum() or c in "-_" for c in request_id):
        request_id = uuid.uuid4().hex
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > settings.max_request_body_bytes:
                return JSONResponse(status_code=413, content={"detail": "Request body too large.", "request_id": request_id})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length.", "request_id": request_id})
    started = time.monotonic()
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Content-Security-Policy"] = _CSP
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    if settings.app_env == "production":
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    logging.getLogger("cybersoft.access").info(
        "request_complete", extra={"request_id": request_id, "method": request.method, "path": request.url.path,
                                   "status_code": response.status_code,
                                   "duration_ms": round((time.monotonic() - started) * 1000, 2)})
    return response


@app.get("/health/live")
def live():
    return {"status": "alive"}


@app.get("/health/ready")
def ready():
    # Readiness is intentionally separate from liveness. If persistent monitoring is
    # configured, verify that its database can actually be opened and queried.
    from app import automation_service
    if automation_service.enabled():
        try:
            with automation_service._connect() as con:
                con.execute("SELECT 1").fetchone()
        except Exception:
            return JSONResponse(status_code=503, content={"status": "not_ready", "checks": {"automation_db": "failed"}})
    return {"status": "ready", "checks": {"automation_db": "ok" if automation_service.enabled() else "disabled"}}


for _router in (
    free_scan_router, tools_router, source_scan_router, desktop_router, downloads_router, ai_router, automation_router, user_monitoring_router, access_request_router, admin_router, redteam_router,
):
    app.include_router(_router)

