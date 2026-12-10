"""
Desktop app downloads and update check. Free, no license or account.
"""
import hashlib
import io
import pathlib
import re
import zipfile
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, StreamingResponse

router = APIRouter(prefix="/api/desktop", tags=["desktop-va-tool"])

DESKTOP_SCRIPT_PATH_NAME = "shield_va_desktop.py"
DESKTOP_DIR = pathlib.Path(__file__).resolve().parents[2] / "desktop"
DESKTOP_SCRIPT_PATH = DESKTOP_DIR / DESKTOP_SCRIPT_PATH_NAME
AGENT_SCRIPT_PATH = DESKTOP_DIR / "agent" / "cybersoft_shield_agent.py"
GUARD_SCRIPT_PATH = DESKTOP_DIR / "shield_guard_desktop.py"
DESKTOP_DIST_DIR = DESKTOP_DIR / "dist"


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
DESKTOP_MAC_ZIP_PATH = DESKTOP_DIST_DIR / "CybersoftShieldVA-macos.zip"
GUARD_WIN_EXE_PATH = DESKTOP_DIST_DIR / "CybersoftShieldGuard-windows.exe"
GUARD_LINUX_BIN_PATH = DESKTOP_DIST_DIR / "CybersoftShieldGuard-linux"
GUARD_MAC_ZIP_PATH = DESKTOP_DIST_DIR / "CybersoftShieldGuard-macos.zip"
DESKTOP_SETUP_PATH = DESKTOP_DIST_DIR / "CybersoftShield-Setup.exe"


def _sha256_file(path: pathlib.Path) -> str | None:
    """Hash large release artifacts in bounded memory."""
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@router.get("/version")
def desktop_version():
    """Return latest desktop VA tool version & build hash for the in-app 'Check for Updates' button."""
    exe_sha = _sha256_file(DESKTOP_WIN_EXE_PATH)
    script_sha = _sha256_file(DESKTOP_SCRIPT_PATH)
    agent_sha = _sha256_file(AGENT_SCRIPT_PATH)
    guard_sha = _sha256_file(GUARD_SCRIPT_PATH)
    return {
        "version": DESKTOP_VERSION,
        "build_sha256": exe_sha,
        "script_sha256": script_sha,
        "agent_sha256": agent_sha,
        "download_urls": {
            "windows": "/api/desktop/download/windows",
            "windows_setup": "/api/desktop/setup",
            "macos": "/api/desktop/download/macos",
            "linux": "/api/desktop/download/linux",
            "script": "/api/desktop/download/script",
            "all_desktop_apps": "/api/desktop/download/all",
        },
        "notes": f"v{DESKTOP_VERSION}: free for everyone, all scan modes unlocked, no license or account needed.",
        "free": True,
        "platforms": ["windows", "macos", "linux"],
        "agent": {"version": _agent_version(), "download_url": "/api/desktop/agent", "sha256": agent_sha},
        "guard": {"version": _guard_version(), "script_sha256": guard_sha, "download_urls": {"windows": "/api/desktop/guard/windows", "macos": "/api/desktop/guard/macos", "linux": "/api/desktop/guard/linux"}},
    }


@router.get("/agent")
def download_webroot_agent():
    """Download the local-only webroot malware-indicator and integrity agent."""
    if not AGENT_SCRIPT_PATH.is_file():
        raise HTTPException(404, "Webroot agent package not found.")
    return FileResponse(AGENT_SCRIPT_PATH, media_type="text/x-python", filename="cybersoft_shield_agent.py")


@router.get("/setup")
def download_windows_setup():
    """Download the current Windows setup wizard and its license agreement."""
    if not DESKTOP_SETUP_PATH.is_file():
        raise HTTPException(404, "Windows setup package is not available in this deployment.")
    return FileResponse(
        DESKTOP_SETUP_PATH,
        media_type="application/vnd.microsoft.portable-executable",
        filename="CybersoftShield-Setup.exe",
    )


@router.get("/guard/{platform_name}")
def download_guard_desktop(platform_name: str):
    """Download the native Webroot Guard GUI or a portable source bundle."""
    plat = platform_name.lower().strip()
    if plat not in ("windows", "macos", "linux", "source"):
        raise HTTPException(404, "Supported platforms: windows, macos, linux, source.")
    if plat == "windows" and GUARD_WIN_EXE_PATH.is_file():
        return FileResponse(GUARD_WIN_EXE_PATH, media_type="application/vnd.microsoft.portable-executable", filename=f"CybersoftShieldGuard-{_guard_version()}-windows.exe")
    if plat == "linux" and GUARD_LINUX_BIN_PATH.is_file():
        return FileResponse(GUARD_LINUX_BIN_PATH, media_type="application/octet-stream", filename=f"CybersoftShieldGuard-{_guard_version()}-linux")
    if plat == "macos" and GUARD_MAC_ZIP_PATH.is_file():
        return FileResponse(GUARD_MAC_ZIP_PATH, media_type="application/zip", filename=f"CybersoftShieldGuard-{_guard_version()}-macos.zip")
    if not GUARD_SCRIPT_PATH.is_file() or not AGENT_SCRIPT_PATH.is_file():
        raise HTTPException(500, "Webroot Guard source package not found.")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(GUARD_SCRIPT_PATH, "shield_guard_desktop.py")
        zf.write(AGENT_SCRIPT_PATH, "agent/cybersoft_shield_agent.py")
        zf.writestr("agent/__init__.py", '"""Cybersoft Shield agent."""\n')
        logo = DESKTOP_DIR / "assets" / "cyber-soft-shield-logo.png"
        if logo.is_file():
            zf.write(logo, "assets/cyber-soft-shield-logo.png")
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
            DESKTOP_DIR / "agent" / "__init__.py": "desktop/agent/__init__.py",
            DESKTOP_DIR / "README-DESKTOP.md": "README-DESKTOP.md",
            DESKTOP_DIR / "launch-va-windows.bat": "launch-va-windows.bat",
            DESKTOP_DIR / "launch-guard-windows.bat": "launch-guard-windows.bat",
            DESKTOP_DIR / "launch-va-unix.sh": "launch-va-unix.sh",
            DESKTOP_DIR / "launch-guard-unix.sh": "launch-guard-unix.sh",
            DESKTOP_DIR / "build-desktop.ps1": "build-desktop.ps1",
            DESKTOP_DIR / "build-desktop.sh": "build-desktop.sh",
            DESKTOP_DIR / "assets" / "cyber-soft-shield-logo.png": "assets/cyber-soft-shield-logo.png",
            DESKTOP_DIR / "assets" / "cybersoft-shield.ico": "assets/cybersoft-shield.ico",
        }
        for source, dest in files.items():
            if source.is_file():
                zf.write(source, dest)
        project_root = DESKTOP_DIR.parent
        for rel in ("docs/VAPT-REPORT-4.4.4.md", "docs/RELEASE-NOTES-4.4.4.md"):
            source = project_root / rel
            if source.is_file():
                zf.write(source, rel)
        # Include the ready-to-extract portable source bundles for each OS.
        downloads_dir = DESKTOP_DIR / "downloads"
        if downloads_dir.is_dir():
            for source in sorted(downloads_dir.glob("*.zip")):
                zf.write(source, f"downloads/{source.name}")
            manifest = downloads_dir / "SHA256SUMS-4.4.4.txt"
            if manifest.is_file():
                zf.write(manifest, "downloads/SHA256SUMS-4.4.4.txt")
    buf.seek(0)
    return StreamingResponse(buf, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="CyberSoftShield-Desktop-Apps-{DESKTOP_VERSION}-source.zip"'
    })


@router.get("/download/{platform_name}")
def download_desktop_tool(platform_name: str):
    """Stream standalone Windows .exe, raw Python script, or macOS/Linux package for the Desktop VA tool."""
    plat = platform_name.lower().strip()
    if plat not in ("windows", "macos", "linux", "script"):
        raise HTTPException(404, "Supported platforms: windows, macos, linux, script.")
    if plat == "script":
        if not DESKTOP_SCRIPT_PATH.exists():
            raise HTTPException(500, "Desktop package source not found.")
        return FileResponse(DESKTOP_SCRIPT_PATH, media_type="text/x-python", filename="shield_va_desktop.py")
    if plat == "windows" and DESKTOP_WIN_EXE_PATH.exists():
        return FileResponse(
            DESKTOP_WIN_EXE_PATH,
            media_type="application/vnd.microsoft.portable-executable",
            filename=f"CybersoftShieldVA-{DESKTOP_VERSION}.exe",
        )
    if plat == "linux" and DESKTOP_LINUX_BIN_PATH.exists():
        return FileResponse(
            DESKTOP_LINUX_BIN_PATH,
            media_type="application/octet-stream",
            filename=f"CybersoftShieldVA-{DESKTOP_VERSION}-linux",
        )
    if plat == "macos" and DESKTOP_MAC_ZIP_PATH.exists():
        return FileResponse(
            DESKTOP_MAC_ZIP_PATH,
            media_type="application/zip",
            filename=f"CybersoftShieldVA-{DESKTOP_VERSION}-macos.zip",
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
    if plat == "macos":
        filename = f"CybersoftShieldVA-{DESKTOP_VERSION}.command"
        return StreamingResponse(
            io.BytesIO(embedded),
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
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
        zf.writestr("CybersoftShieldVA.bat", "@echo off\r\npython \"%~dp0shield_va_desktop.py\"\r\nif errorlevel 1 pause\r\n")
        logo = DESKTOP_DIR / "assets" / "cyber-soft-shield-logo.png"
        if logo.is_file():
            zf.write(logo, "assets/cyber-soft-shield-logo.png")
    buf.seek(0)
    filename = f"cybersoft-shield-va-{plat}-{DESKTOP_VERSION}.zip"
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
