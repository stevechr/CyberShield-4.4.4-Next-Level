"""
Desktop app downloads, update check and device-bound license activation.
"""
import hashlib
import hmac
import io
import pathlib
import re
import tarfile
import zipfile
from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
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
AGENT_SCRIPT_PATH = DESKTOP_DIR / "agent" / "cybersoft_shield_agent.py"
GUARD_SCRIPT_PATH = DESKTOP_DIR / "shield_guard_desktop.py"
DESKTOP_DIST_DIR = DESKTOP_DIR / "dist"
LINUX_ARCHIVE_PATH = DESKTOP_DIR.parent / "frontend" / "downloads" / "CybersoftShield-Linux.tar.gz"
LINUX_CHECKSUM_PATH = DESKTOP_DIR.parent / "frontend" / "downloads" / "SHA256SUMS-linux.txt"
LINUX_VA_MEMBER = "CybersoftShieldVA-linux"
LINUX_GUARD_MEMBER = "CybersoftShieldGuard-linux"


def _agent_version() -> str:
    """Single source of truth: AGENT_VERSION inside the local agent script."""
    try:
        match = re.search(r'^AGENT_VERSION\s*=\s*"([^"]+)"', AGENT_SCRIPT_PATH.read_text(encoding="utf-8"), re.M)
        return match.group(1) if match else "0.0.0"
    except OSError:
        return "0.0.0"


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


def _sha256_file(path: pathlib.Path) -> str | None:
    """Hash large release artifacts in bounded memory."""
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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


def _stream_tar_member(path: pathlib.Path, member_name: str):
    """Yield one archived executable in bounded chunks, keeping the API memory-light."""
    with tarfile.open(path, mode="r:gz") as archive:
        source = archive.extractfile(member_name)
        if source is None:
            raise FileNotFoundError(member_name)
        with source:
            while chunk := source.read(1024 * 1024):
                yield chunk


@router.get("/version")
def desktop_version():
    """Return latest desktop VA tool version & build hash for the in-app 'Check for Updates' button."""
    exe_sha = _sha256_from_manifest(WINDOWS_CHECKSUM_PATH, "CybersoftShieldVA-windows.exe")
    setup_sha = _sha256_from_manifest(WINDOWS_CHECKSUM_PATH, "CybersoftShield-Setup.exe")
    script_sha = _sha256_file(DESKTOP_SCRIPT_PATH)
    agent_sha = _sha256_file(AGENT_SCRIPT_PATH)
    guard_sha = _sha256_file(GUARD_SCRIPT_PATH)
    return {
        "version": DESKTOP_VERSION,
        "build_sha256": exe_sha,
        "setup_sha256": setup_sha,
        "linux_build_sha256": _sha256_from_manifest(LINUX_CHECKSUM_PATH, LINUX_VA_MEMBER),
        "script_sha256": script_sha,
        "agent_sha256": agent_sha,
        "download_urls": {
            "windows": "/api/desktop/download/windows",
            "windows_setup": "/api/desktop/setup",
            "linux": "/api/desktop/download/linux",
            "script": "/api/desktop/download/script",
            "all_desktop_apps": "/api/desktop/download/all",
        },
        "notes": f"v{DESKTOP_VERSION}: free for everyone, all scan modes unlocked, no license or account needed.",
        "free": True,
        "platforms": ["windows", "linux"],
        "agent": {"version": _agent_version(), "download_url": "/api/desktop/agent", "sha256": agent_sha},
        "guard": {"version": _guard_version(), "script_sha256": guard_sha, "windows_sha256": _sha256_from_manifest(WINDOWS_CHECKSUM_PATH, "CybersoftShieldGuard-windows.exe"), "linux_sha256": _sha256_from_manifest(LINUX_CHECKSUM_PATH, LINUX_GUARD_MEMBER), "download_urls": {"windows": "/api/desktop/guard/windows", "linux": "/api/desktop/guard/linux"}},
    }


@router.get("/agent")
def download_webroot_agent():
    """Download the local-only webroot malware-indicator and integrity agent."""
    if not AGENT_SCRIPT_PATH.is_file():
        raise HTTPException(404, "Webroot agent package not found.")
    return FileResponse(AGENT_SCRIPT_PATH, media_type="text/x-python", filename="cybersoft_shield_agent.py")


@router.get("/setup")
def download_windows_setup():
    """Redirect to the current Windows setup wizard published as a release asset."""
    return RedirectResponse(SETUP_RELEASE_URL, status_code=307)


@router.get("/guard/{platform_name}")
def download_guard_desktop(platform_name: str):
    """Download the native Webroot Guard GUI or a portable source bundle."""
    plat = platform_name.lower().strip()
    if plat not in ("windows", "linux", "source"):
        raise HTTPException(404, "Supported platforms: windows, linux, source.")
    if plat == "windows":
        return RedirectResponse(GUARD_WINDOWS_RELEASE_URL, status_code=307)
    if plat == "linux":
        return RedirectResponse(GUARD_LINUX_RELEASE_URL, status_code=307)
    if plat == "linux" and LINUX_ARCHIVE_PATH.is_file():
        return StreamingResponse(
            _stream_tar_member(LINUX_ARCHIVE_PATH, LINUX_GUARD_MEMBER),
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="CybersoftShieldGuard-{_guard_version()}-linux"'},
        )
    if not GUARD_SCRIPT_PATH.is_file() or not AGENT_SCRIPT_PATH.is_file():
        raise HTTPException(500, "Webroot Guard source package not found.")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(GUARD_SCRIPT_PATH, "shield_guard_desktop.py")
        if (DESKTOP_DIR / "updater.py").is_file():
            zf.write(DESKTOP_DIR / "updater.py", "updater.py")
        zf.write(AGENT_SCRIPT_PATH, "agent/cybersoft_shield_agent.py")
        zf.writestr("agent/__init__.py", '"""Cybersoft Shield agent."""\n')
        logo = DESKTOP_DIR / "assets" / "cyber-soft-shield-logo.png"
        if logo.is_file():
            zf.write(logo, "assets/cyber-soft-shield-logo.png")
        emblem = DESKTOP_DIR / "assets" / "cybersoft-shield-emblem.png"
        if emblem.is_file():
            zf.write(emblem, "assets/cybersoft-shield-emblem.png")
        zf.writestr("README.txt", "Run with Python 3.12+ and Tk support: python shield_guard_desktop.py\n")
    buf.seek(0)
    return StreamingResponse(buf, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="CybersoftShieldGuard-{_guard_version()}-{plat}-source.zip"'})


@router.get("/download/all")
def download_all_desktop_apps():
    """Download both desktop apps, agent, launchers, logo assets and setup notes."""
    required = [DESKTOP_SCRIPT_PATH, GUARD_SCRIPT_PATH, AGENT_SCRIPT_PATH]
    if not all(path.is_file() for path in required):
        raise HTTPException(500, "Complete desktop source package is not available.")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        files = {
            DESKTOP_SCRIPT_PATH: "desktop/shield_va_desktop.py",
            GUARD_SCRIPT_PATH: "desktop/shield_guard_desktop.py",
            AGENT_SCRIPT_PATH: "desktop/agent/cybersoft_shield_agent.py",
            DESKTOP_DIR / "updater.py": "desktop/updater.py",
            DESKTOP_DIR / "agent" / "__init__.py": "desktop/agent/__init__.py",
            DESKTOP_DIR / "README-DESKTOP.md": "README-DESKTOP.md",
            DESKTOP_DIR / "launch-va-windows.bat": "launch-va-windows.bat",
            DESKTOP_DIR / "launch-guard-windows.bat": "launch-guard-windows.bat",
            DESKTOP_DIR / "launch-va-unix.sh": "launch-va-unix.sh",
            DESKTOP_DIR / "launch-guard-unix.sh": "launch-guard-unix.sh",
            DESKTOP_DIR / "build-desktop.ps1": "build-desktop.ps1",
            DESKTOP_DIR / "build-desktop.sh": "build-desktop.sh",
            DESKTOP_DIR / "assets" / "cyber-soft-shield-logo.png": "assets/cyber-soft-shield-logo.png",
            DESKTOP_DIR / "assets" / "cybersoft-shield-emblem.png": "assets/cybersoft-shield-emblem.png",
            DESKTOP_DIR / "assets" / "cybersoft-shield.ico": "assets/cybersoft-shield.ico",
            DESKTOP_DIR.parent / "backend" / "app" / "__init__.py": "backend/app/__init__.py",
            DESKTOP_DIR.parent / "backend" / "app" / "source_audit.py": "backend/app/source_audit.py",
            DESKTOP_DIR.parent / "backend" / "app" / "resource_budget.py": "backend/app/resource_budget.py",
            DESKTOP_DIR.parent / "backend" / "app" / "active_engine.py": "backend/app/active_engine.py",
            DESKTOP_DIR.parent / "backend" / "app" / "coverage.py": "backend/app/coverage.py",
            DESKTOP_DIR.parent / "backend" / "app" / "retest.py": "backend/app/retest.py",
        }
        for source, dest in files.items():
            if source.is_file():
                zf.write(source, dest)
        project_root = DESKTOP_DIR.parent
        for rel in ("docs/RELEASE-NOTES-4.10.0.md",):
            source = project_root / rel
            if source.is_file():
                zf.write(source, rel)
    buf.seek(0)
    return StreamingResponse(buf, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="CyberSoftShield-Desktop-Apps-{DESKTOP_VERSION}-source.zip"'
    })


@router.get("/download/{platform_name}")
def download_desktop_tool(platform_name: str):
    """Stream standalone Windows/Linux packages or source for the Desktop VA tool."""
    plat = platform_name.lower().strip()
    if plat not in ("windows", "linux", "script"):
        raise HTTPException(404, "Supported platforms: windows, linux, script.")
    if plat == "script":
        if not DESKTOP_SCRIPT_PATH.exists():
            raise HTTPException(500, "Desktop package source not found.")
        return FileResponse(DESKTOP_SCRIPT_PATH, media_type="text/x-python", filename="shield_va_desktop.py")
    if plat == "windows":
        return RedirectResponse(VA_WINDOWS_RELEASE_URL, status_code=307)
    if plat == "linux":
        return RedirectResponse(VA_LINUX_RELEASE_URL, status_code=307)
    if plat == "linux" and LINUX_ARCHIVE_PATH.is_file():
        expected = _sha256_from_manifest(LINUX_CHECKSUM_PATH, LINUX_VA_MEMBER)
        if expected:
            return StreamingResponse(
                _stream_tar_member(LINUX_ARCHIVE_PATH, LINUX_VA_MEMBER),
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": f'attachment; filename="CybersoftShieldVA-{DESKTOP_VERSION}-linux"',
                    "X-Checksum-SHA256": expected,
                },
            )
    if not DESKTOP_SCRIPT_PATH.exists():
        raise HTTPException(500, "Desktop package source not found.")

    script_bytes = DESKTOP_SCRIPT_PATH.read_bytes()
    embedded = (
        b"#!/usr/bin/env bash\n"
        b"set -e\n"
        b"exec python3 - \"$@\" <<'__CYBERSOFT_SHIELD_PY__'\n"
        + script_bytes
        + b"\n__CYBERSOFT_SHIELD_PY__\n"
    )
    if plat == "linux":
        filename = f"CybersoftShieldVA-{DESKTOP_VERSION}.sh"
        return StreamingResponse(
            io.BytesIO(embedded),
            media_type="application/x-sh",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("shield_va_desktop.py", script_bytes)
        if (DESKTOP_DIR / "updater.py").is_file():
            zf.write(DESKTOP_DIR / "updater.py", "updater.py")
        zf.writestr("CybersoftShieldVA.bat", "@echo off\r\npython \"%~dp0shield_va_desktop.py\"\r\nif errorlevel 1 pause\r\n")
        zf.write(DESKTOP_DIR.parent / "backend" / "app" / "__init__.py", "backend/app/__init__.py")
        zf.write(DESKTOP_DIR.parent / "backend" / "app" / "source_audit.py", "backend/app/source_audit.py")
        zf.write(DESKTOP_DIR.parent / "backend" / "app" / "resource_budget.py", "backend/app/resource_budget.py")
        zf.write(DESKTOP_DIR.parent / "backend" / "app" / "active_engine.py", "backend/app/active_engine.py")
        logo = DESKTOP_DIR / "assets" / "cyber-soft-shield-logo.png"
        if logo.is_file():
            zf.write(logo, "assets/cyber-soft-shield-logo.png")
        emblem = DESKTOP_DIR / "assets" / "cybersoft-shield-emblem.png"
        if emblem.is_file():
            zf.write(emblem, "assets/cybersoft-shield-emblem.png")
    buf.seek(0)
    filename = f"cybersoft-shield-va-{plat}-{DESKTOP_VERSION}.zip"
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
