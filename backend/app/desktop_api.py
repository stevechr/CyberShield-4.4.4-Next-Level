"""
Desktop app downloads, update check and device-bound license activation.
"""
import hmac
import pathlib
import re
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel, Field

from app import licensing
from app import user_monitoring as accounts
from app.config import settings

router = APIRouter(prefix="/api/desktop", tags=["desktop-va-tool"])
downloads_router = APIRouter(tags=["desktop-va-tool"])


def signed_in_user(request: Request) -> dict:
    """Downloads are tied to the same signed-in session as scans on the website."""
    user = accounts.user_from_session(request.cookies.get(accounts.SESSION_COOKIE, ""))
    if not user:
        raise HTTPException(401, "Sign in with Google to download the desktop app.")
    return user


class LicenseIssueIn(BaseModel):
    plan: str = Field(default="pro", max_length=40)
    seats: int = Field(default=1, ge=1, le=50)
    period_days: int = Field(default=365, ge=1, le=3650)
    note: str = Field(default="", max_length=200)


class LicenseActivateIn(BaseModel):
    key: str = Field(min_length=8, max_length=80)
    device_id: str = Field(min_length=8, max_length=200)
    device_name: str = Field(default="", max_length=120)
    platform: str = Field(default="", max_length=120)


class LicenseTokenIn(BaseModel):
    token: str = Field(min_length=8, max_length=200)
    device_id: str = Field(min_length=8, max_length=200)


def _issue_guard(x_cybershield_token: str = Header(default="")):
    expected = settings.automation_token.strip()
    if not expected:
        raise HTTPException(503, "License issuing is not configured on this server.")
    if not hmac.compare_digest(x_cybershield_token, expected):
        raise HTTPException(403, "Invalid issuing token.")


@router.post("/licenses/issue", dependencies=[Depends(_issue_guard)])
def issue_license(payload: LicenseIssueIn):
    try:
        return licensing.issue_license(payload.plan, payload.seats, payload.period_days, payload.note)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/licenses/activate")
def activate_license(payload: LicenseActivateIn):
    try:
        return licensing.activate_license(payload.key, payload.device_id, payload.device_name, payload.platform)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/licenses/heartbeat")
def license_heartbeat(payload: LicenseTokenIn):
    try:
        return licensing.heartbeat(payload.token, payload.device_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/licenses/deactivate")
def license_deactivate(payload: LicenseTokenIn):
    if not licensing.deactivate(payload.token, payload.device_id):
        raise HTTPException(404, "Activation not found.")
    return {"ok": True}


@router.get("/licenses/status")
def license_status(token: str, device_id: str):
    try:
        return licensing.license_status(token, device_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc

DESKTOP_SCRIPT_PATH_NAME = "shield_va_desktop.py"
DESKTOP_DIR = pathlib.Path(__file__).resolve().parents[2] / "desktop"
DESKTOP_SCRIPT_PATH = DESKTOP_DIR / DESKTOP_SCRIPT_PATH_NAME
DESKTOP_DIST_DIR = DESKTOP_DIR / "dist"
LINUX_ARCHIVE_PATH = DESKTOP_DIR.parent / "frontend" / "downloads" / "CybersoftShield-Linux.tar.gz"
LINUX_CHECKSUM_PATH = DESKTOP_DIR.parent / "frontend" / "downloads" / "SHA256SUMS-linux.txt"
LINUX_VA_MEMBER = "CybersoftShieldVA-linux"


def _desktop_version() -> str:
    """Single source of truth: APP_VERSION inside the desktop script."""
    try:
        m = re.search(r'^APP_VERSION\s*=\s*"([^"]+)"', DESKTOP_SCRIPT_PATH.read_text(encoding="utf-8"), re.M)
        return m.group(1) if m else "0.0.0"
    except OSError:
        return "0.0.0"


DESKTOP_VERSION = _desktop_version()
DESKTOP_SETUP_PATH = DESKTOP_DIST_DIR / "CybersoftShield-Setup.exe"
WINDOWS_CHECKSUM_PATH = DESKTOP_DIR.parent / "frontend" / "downloads" / "SHA256SUMS-windows.txt"
# Native builds are published as release assets: GitHub's browser uploader
# rejects the larger binaries, while releases accept them and stay versioned.
RELEASE_ASSET_BASE = ("https://github.com/stevechr/CyberShield-4.4.4-Next-Level"
                      "/releases/latest/download")
SETUP_RELEASE_URL = f"{RELEASE_ASSET_BASE}/CybersoftShield-Setup.exe"
VA_LINUX_RELEASE_URL = f"{RELEASE_ASSET_BASE}/CybersoftShieldVA-linux"


def _sha256_from_manifest(path: pathlib.Path, filename: str) -> str | None:
    """Read a checksum for a packaged release without expanding the archive in RAM."""
    try:
        for line in path.read_text(encoding="ascii").splitlines():
            match = re.match(r"([a-fA-F0-9]{64})\s+\*?(.+?)\s*$", line)
            if match and match.group(2) == filename:
                return match.group(1).lower()
    except OSError:
        pass
    return None


@router.get("/version")
def desktop_version():
    """Return the latest desktop VA version and binary checksums for the in-app updater."""
    setup_sha = _sha256_from_manifest(WINDOWS_CHECKSUM_PATH, "CybersoftShield-Setup.exe")
    return {
        "version": DESKTOP_VERSION,
        "setup_sha256": setup_sha,
        "linux_build_sha256": _sha256_from_manifest(LINUX_CHECKSUM_PATH, LINUX_VA_MEMBER),
        "download_urls": {
            "windows_setup": "/api/desktop/setup",
            "linux": "/api/desktop/download/linux",
        },
        "notes": f"v{DESKTOP_VERSION}: free for everyone, all scan modes unlocked, no license or account needed.",
        "free": True,
        "platforms": ["windows", "linux"],
    }


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    return (forwarded.split(",")[0].strip() if forwarded else
            (request.client.host if request.client else ""))


@router.get("/setup")
def download_windows_setup(request: Request, user: dict = Depends(signed_in_user)):
    """Redirect to the current Windows setup wizard published as a release asset."""
    accounts.record_download(user, "windows", "CybersoftShield-Setup.exe",
                            _client_ip(request), request.headers.get("user-agent", ""))
    return RedirectResponse(SETUP_RELEASE_URL, status_code=307)


@router.get("/download/{platform_name}")
def download_desktop_tool(platform_name: str, request: Request, user: dict = Depends(signed_in_user)):
    """Redirect to the Linux desktop VA package (Windows uses the setup installer)."""
    plat = platform_name.lower().strip()
    if plat == "linux":
        accounts.record_download(user, "linux", LINUX_VA_MEMBER,
                                _client_ip(request), request.headers.get("user-agent", ""))
        return RedirectResponse(VA_LINUX_RELEASE_URL, status_code=307)
    raise HTTPException(404, "Supported platform: linux. Windows uses /api/desktop/setup.")


DOWNLOADS_DIR = DESKTOP_DIR.parent / "frontend" / "downloads"


@downloads_router.get("/downloads/{file_path:path}")
def download_file(file_path: str, request: Request):
    """Serve packaged downloads only to signed-in visitors (EULA and checksums stay public)."""
    target = (DOWNLOADS_DIR / file_path).resolve()
    if DOWNLOADS_DIR.resolve() not in target.parents or not target.is_file():
        raise HTTPException(404, "File not found.")
    public = target.name == "EULA.txt" or target.name.startswith("SHA256SUMS")
    user = accounts.user_from_session(request.cookies.get(accounts.SESSION_COOKIE, ""))
    if not public and not user:
        raise HTTPException(401, "Sign in with Google to download the desktop app.")
    if not public:
        accounts.record_download(user, target.suffix.lstrip(".") or "file", target.name,
                                _client_ip(request), request.headers.get("user-agent", ""))
    return FileResponse(target)
