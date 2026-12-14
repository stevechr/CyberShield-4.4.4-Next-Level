"""
Desktop app downloads, update check and device-bound license activation.
"""
import hmac
import pathlib
import re
from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from app import licensing
from app.config import settings

router = APIRouter(prefix="/api/desktop", tags=["desktop-va-tool"])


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
GUARD_SCRIPT_PATH = DESKTOP_DIR / "shield_guard_desktop.py"
DESKTOP_DIST_DIR = DESKTOP_DIR / "dist"
LINUX_ARCHIVE_PATH = DESKTOP_DIR.parent / "frontend" / "downloads" / "CybersoftShield-Linux.tar.gz"
LINUX_CHECKSUM_PATH = DESKTOP_DIR.parent / "frontend" / "downloads" / "SHA256SUMS-linux.txt"
LINUX_VA_MEMBER = "CybersoftShieldVA-linux"
LINUX_GUARD_MEMBER = "CybersoftShieldGuard-linux"


def _guard_version() -> str:
    try:
        match = re.search(r'^APP_VERSION\s*=\s*"([^"]+)"', GUARD_SCRIPT_PATH.read_text(encoding="utf-8"), re.M)
        return match.group(1) if match else "0.0.0"
    except OSError:
        return "0.0.0"


def _desktop_version() -> str:
    """Single source of truth: APP_VERSION inside the desktop script."""
    try:
        m = re.search(r'^APP_VERSION\s*=\s*"([^"]+)"', DESKTOP_SCRIPT_PATH.read_text(encoding="utf-8"), re.M)
        return m.group(1) if m else "0.0.0"
    except OSError:
        return "0.0.0"


DESKTOP_VERSION = _desktop_version()
DESKTOP_WIN_EXE_PATH = DESKTOP_DIST_DIR / "CybersoftShieldVA-windows.exe"
DESKTOP_LINUX_BIN_PATH = DESKTOP_DIR / "dist" / "CybersoftShieldVA-linux"
GUARD_WIN_EXE_PATH = DESKTOP_DIST_DIR / "CybersoftShieldGuard-windows.exe"
GUARD_LINUX_BIN_PATH = DESKTOP_DIST_DIR / "CybersoftShieldGuard-linux"
DESKTOP_SETUP_PATH = DESKTOP_DIST_DIR / "CybersoftShield-Setup.exe"
WINDOWS_CHECKSUM_PATH = DESKTOP_DIR.parent / "frontend" / "downloads" / "SHA256SUMS-windows.txt"
# Native builds are published as release assets: GitHub's browser uploader
# rejects the larger binaries, while releases accept them and stay versioned.
RELEASE_ASSET_BASE = ("https://github.com/stevechr/CyberShield-4.4.4-Next-Level"
                      "/releases/latest/download")
SETUP_RELEASE_URL = f"{RELEASE_ASSET_BASE}/CybersoftShield-Setup.exe"
VA_WINDOWS_RELEASE_URL = f"{RELEASE_ASSET_BASE}/CybersoftShieldVA-windows.exe"
VA_LINUX_RELEASE_URL = f"{RELEASE_ASSET_BASE}/CybersoftShieldVA-linux"
GUARD_WINDOWS_RELEASE_URL = f"{RELEASE_ASSET_BASE}/CybersoftShieldGuard-windows.exe"
GUARD_LINUX_RELEASE_URL = f"{RELEASE_ASSET_BASE}/CybersoftShieldGuard-linux"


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
    exe_sha = _sha256_from_manifest(WINDOWS_CHECKSUM_PATH, "CybersoftShieldVA-windows.exe")
    setup_sha = _sha256_from_manifest(WINDOWS_CHECKSUM_PATH, "CybersoftShield-Setup.exe")
    guard_sha = _sha256_from_manifest(WINDOWS_CHECKSUM_PATH, "CybersoftShieldGuard-windows.exe")
    return {
        "version": DESKTOP_VERSION,
        "build_sha256": exe_sha,
        "setup_sha256": setup_sha,
        "linux_build_sha256": _sha256_from_manifest(LINUX_CHECKSUM_PATH, LINUX_VA_MEMBER),
        "download_urls": {
            "windows": "/api/desktop/download/windows",
            "windows_setup": "/api/desktop/setup",
            "linux": "/api/desktop/download/linux",
        },
        "notes": f"v{DESKTOP_VERSION}: free for everyone, all scan modes unlocked, no license or account needed.",
        "free": True,
        "platforms": ["windows", "linux"],
        "guard": {"version": _guard_version(), "windows_sha256": guard_sha, "linux_sha256": _sha256_from_manifest(LINUX_CHECKSUM_PATH, LINUX_GUARD_MEMBER), "download_urls": {"windows": "/api/desktop/guard/windows", "linux": "/api/desktop/guard/linux"}},
    }


@router.get("/setup")
def download_windows_setup():
    """Redirect to the current Windows setup wizard published as a release asset."""
    return RedirectResponse(SETUP_RELEASE_URL, status_code=307)


@router.get("/guard/{platform_name}")
def download_guard_desktop(platform_name: str):
    """Download the native Webroot Guard GUI for Windows or Linux."""
    plat = platform_name.lower().strip()
    if plat == "windows":
        return RedirectResponse(GUARD_WINDOWS_RELEASE_URL, status_code=307)
    if plat == "linux":
        return RedirectResponse(GUARD_LINUX_RELEASE_URL, status_code=307)
    raise HTTPException(404, "Supported platforms: windows, linux.")


@router.get("/download/{platform_name}")
def download_desktop_tool(platform_name: str):
    """Stream the standalone Windows or Linux desktop VA package."""
    plat = platform_name.lower().strip()
    if plat == "windows":
        return RedirectResponse(VA_WINDOWS_RELEASE_URL, status_code=307)
    if plat == "linux":
        return RedirectResponse(VA_LINUX_RELEASE_URL, status_code=307)
    raise HTTPException(404, "Supported platforms: windows, linux.")
