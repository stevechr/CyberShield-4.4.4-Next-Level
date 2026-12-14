"""Shared in-app update support for the Cybersoft Shield desktop apps.

The update server is the public Cybersoft Shield API. Every download is
checked against the SHA-256 hash published by ``/api/desktop/version`` before
anything is executed or replaced, and plain-HTTP servers are refused (except
loopback for local development).

This module has no third-party dependencies so it works inside the frozen
PyInstaller builds and from a plain Python install.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

DEFAULT_UPDATE_BASE = os.environ.get("CS_SHIELD_URL", "https://cybersoftshield.com").rstrip("/")
USER_AGENT = "CybersoftShield-Desktop-Updater"
CHUNK = 256 * 1024
GITHUB_REPO = "stevechr/CyberShield-4.4.4-Next-Level"
GITHUB_LATEST_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"


def version_key(value: str) -> tuple[int, ...]:
    """Turn '4.6.0' or 'v4.6' into a comparable tuple."""
    parts = [int(part) for part in re.findall(r"\d+", str(value or ""))[:4]]
    return tuple(parts + [0] * (4 - len(parts)))


def is_newer(latest: str, current: str) -> bool:
    """True only when latest is strictly newer, never for a downgrade."""
    return version_key(latest) > version_key(current)


def require_secure_url(base_url: str) -> str:
    """Updates replace the running program, so refuse plain-HTTP servers."""
    base = (base_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme == "https":
        return base
    if parsed.scheme == "http" and (parsed.hostname or "") in ("127.0.0.1", "localhost", "::1"):
        return base
    raise ValueError("Update server must use https:// (http:// is allowed only for localhost).")


def _read_json(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("The update server returned an unexpected response.")
    return data


def _fetch_api_version(base: str, timeout: float) -> dict:
    info = _read_json(base + "/api/desktop/version", timeout)
    if not info.get("version"):
        raise ValueError("The update server returned an unexpected response.")
    return info


def _read_checksums(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        text = response.read().decode("ascii", "replace")
    sums = {}
    for line in text.splitlines():
        match = re.match(r"([a-fA-F0-9]{64})\s+\*?(.+?)\s*$", line)
        if match:
            sums[match.group(2)] = match.group(1).lower()
    return sums


def _github_version_info(timeout: float = 8.0) -> dict:
    """Same version payload, built from the public GitHub release.

    Used when cybersoftshield.com cannot be reached (for example a broken
    local DNS resolver). Checksums still come from the release manifest, so
    every download stays verified.
    """
    release = _read_json(GITHUB_LATEST_API, timeout)
    tag = str(release.get("tag_name") or "").strip().lstrip("vV")
    if not tag:
        raise ValueError("GitHub returned a release without a version tag.")
    assets = {a.get("name"): a.get("browser_download_url")
              for a in release.get("assets") or [] if a.get("name")}
    sums: dict = {}
    for name in ("SHA256SUMS-windows.txt", "SHA256SUMS-linux.txt"):
        if assets.get(name):
            try:
                sums.update(_read_checksums(assets[name], timeout))
            except Exception:
                pass  # missing checksums make download() refuse, never install unverified

    def asset(name: str) -> str | None:
        return assets.get(name)

    return {
        "version": tag,
        "build_sha256": sums.get("CybersoftShieldVA-windows.exe"),
        "setup_sha256": sums.get("CybersoftShield-Setup.exe"),
        "linux_build_sha256": sums.get("CybersoftShieldVA-linux"),
        "download_urls": {
            "windows": asset("CybersoftShieldVA-windows.exe"),
            "windows_setup": asset("CybersoftShield-Setup.exe"),
            "linux": asset("CybersoftShieldVA-linux"),
        },
        "notes": f"v{tag}: free for everyone, all scan modes unlocked, no license or account needed.",
        "free": True,
        "platforms": ["windows", "linux"],
        "guard": {
            "version": tag,
            "windows_sha256": sums.get("CybersoftShieldGuard-windows.exe"),
            "linux_sha256": sums.get("CybersoftShieldGuard-linux"),
            "download_urls": {
                "windows": asset("CybersoftShieldGuard-windows.exe"),
                "linux": asset("CybersoftShieldGuard-linux"),
            },
        },
        "source": "github",
    }


def fetch_version_info(base_url: str, timeout: float = 8.0) -> dict:
    """Read the published version, hashes and download paths.

    Tries the configured server, then the official one, then the GitHub
    release, so a stale setting or a broken resolver does not block updates.
    """
    base = require_secure_url(base_url)
    candidates = [base]
    if DEFAULT_UPDATE_BASE not in candidates:
        candidates.append(DEFAULT_UPDATE_BASE)
    errors = []
    for candidate in candidates:
        try:
            return _fetch_api_version(candidate, timeout)
        except Exception as exc:
            errors.append(f"{candidate}: {exc}")
    try:
        return _github_version_info(timeout)
    except Exception as exc:
        errors.append(f"GitHub releases: {exc}")
    raise ValueError("Could not reach any update source. " + " | ".join(errors))


def app_version(info: dict, app: str) -> str:
    """Version of the requested app in a /api/desktop/version response."""
    if app == "guard":
        return str((info.get("guard") or {}).get("version") or info.get("version") or "0")
    return str(info.get("version") or "0")


def asset_for(info: dict, app: str) -> tuple[str, str, str] | None:
    """Pick the download path, expected SHA-256 and file name for this platform.

    On Windows the guided setup installer is preferred because it can replace
    files in Program Files with the user's consent. It updates both apps.
    """
    system = platform.system()
    frozen = bool(getattr(sys, "frozen", False))
    urls = info.get("download_urls") or {}

    if system == "Windows" and frozen:
        setup_sha = info.get("setup_sha256")
        setup_url = urls.get("windows_setup")
        if setup_sha and setup_url:
            return setup_url, setup_sha, "CybersoftShield-Setup.exe"
        if app == "guard":
            guard = info.get("guard") or {}
            return (guard.get("download_urls") or {}).get("windows"), guard.get("windows_sha256"), "CybersoftShieldGuard-windows.exe"
        return urls.get("windows"), info.get("build_sha256"), "CybersoftShieldVA-windows.exe"

    if system == "Linux" and frozen:
        if app == "guard":
            guard = info.get("guard") or {}
            return (guard.get("download_urls") or {}).get("linux"), guard.get("linux_sha256"), "CybersoftShieldGuard-linux"
        return urls.get("linux"), info.get("linux_build_sha256"), "CybersoftShieldVA-linux"

    # Source installs are no longer distributed, so only packaged builds update.
    return None


def download(base_url: str, path: str, expected_sha: str | None, progress=None, timeout: float = 60.0) -> pathlib.Path:
    """Stream one update to a temp file and verify its SHA-256.

    ``progress(done, total)`` is called from the worker thread; total may be 0
    when the server sends no Content-Length.
    """
    base = require_secure_url(base_url)
    if not path:
        raise ValueError("The update server did not publish a download for this app.")
    if not expected_sha:
        raise ValueError("The update server did not publish a checksum for this build, so the update was refused.")
    url = path if urllib.parse.urlparse(path).scheme in ("http", "https") else base + path
    require_secure_url(url)
    suffix = pathlib.Path(urllib.parse.urlparse(path).path).suffix or ".bin"
    handle, temp_name = tempfile.mkstemp(prefix="cs_shield_update_", suffix=suffix)
    temp_path = pathlib.Path(temp_name)
    digest = hashlib.sha256()
    try:
        with os.fdopen(handle, "wb") as out:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                total = int(response.headers.get("Content-Length") or 0)
                done = 0
                while True:
                    chunk = response.read(CHUNK)
                    if not chunk:
                        break
                    out.write(chunk)
                    digest.update(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total)
        if digest.hexdigest().lower() != str(expected_sha).lower():
            raise ValueError("Downloaded update failed its SHA-256 integrity check; update aborted.")
        return temp_path
    except Exception:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _start_windows_helper(lines: list[str]) -> pathlib.Path:
    """Run a detached batch after this process exits, then clean it up."""
    helper = pathlib.Path(tempfile.gettempdir()) / f"cs_shield_update_{os.getpid()}.bat"
    helper.write_text("\r\n".join(["@echo off", "chcp 65001 >nul", "timeout /t 2 /nobreak >nul", *lines, 'del "%~f0"']) + "\r\n", encoding="utf-8")
    subprocess.Popen(["cmd", "/c", str(helper)], creationflags=0x08000000)
    return helper


def install(downloaded: pathlib.Path, info: dict, app: str, filename: str) -> str:
    """Install a verified download. Returns a short message for the UI.

    The caller must close its window after this returns for Windows/Linux
    binary updates; the helper waits for the process to exit.
    """
    frozen = bool(getattr(sys, "frozen", False))
    system = platform.system()

    if system == "Windows" and frozen:
        if filename == "CybersoftShield-Setup.exe":
            exe = pathlib.Path(sys.executable).resolve()
            all_users = "program files" in str(exe).lower()
            flags = "/ALLUSERS" if all_users else "/CURRENTUSER"
            _start_windows_helper([
                f'start /wait "" "{downloaded}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS {flags}',
                f'start "" "{exe}"',
            ])
            return "The installer will finish the update and reopen the app."
        exe = pathlib.Path(sys.executable).resolve()
        staged = exe.with_name(exe.name + ".new")
        try:
            shutil.copyfile(downloaded, staged)
        except OSError as exc:
            raise RuntimeError(
                "Windows did not allow writing next to the app. Close other copies, "
                "or install the update with the setup installer."
            ) from exc
        _start_windows_helper([f'move /y "{staged}" "{exe}" >nul', f'start "" "{exe}"'])
        return "The app will restart with the new version."

    if system == "Linux" and frozen:
        exe = pathlib.Path(sys.executable).resolve()
        staged = exe.with_name(exe.name + ".new")
        shutil.copyfile(downloaded, staged)
        staged.chmod(0o755)
        helper = pathlib.Path(tempfile.gettempdir()) / f"cs_shield_update_{os.getpid()}.sh"
        helper.write_text(
            "#!/bin/sh\n"
            "sleep 2\n"
            f"mv -f -- {shlex_quote(str(staged))} {shlex_quote(str(exe))}\n"
            f"chmod 755 {shlex_quote(str(exe))}\n"
            f"nohup {shlex_quote(str(exe))} >/dev/null 2>&1 &\n"
            'rm -f -- "$0"\n',
            encoding="utf-8",
        )
        helper.chmod(0o755)
        subprocess.Popen(["/bin/sh", str(helper)], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return "The app will restart with the new version."

    # Source checkout: replace this script and restart it.
    script = pathlib.Path(__file__).resolve().parent / "shield_va_desktop.py"
    if not script.is_file():
        raise RuntimeError("Source update is only available from the desktop source folder.")
    backup = script.with_suffix(".py.bak")
    shutil.copyfile(script, backup)
    shutil.copyfile(downloaded, script)
    subprocess.Popen([sys.executable, str(script)])
    return "Restarting with the updated script. A backup was kept as shield_va_desktop.py.bak."


def shlex_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def state_path(app: str) -> pathlib.Path:
    folder = pathlib.Path.home() / ".cybersoft-shield"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / f"update-{app}.json"


def load_state(app: str) -> dict:
    try:
        return json.loads(state_path(app).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(app: str, **changes) -> dict:
    state = load_state(app)
    state.update(changes)
    try:
        state_path(app).write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError:
        pass
    return state
