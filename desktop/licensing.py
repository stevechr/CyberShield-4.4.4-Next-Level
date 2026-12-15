"""Device-bound desktop license client.

The device identity combines a random install id with stable machine hints
(machine GUID and system volume serial), so it survives IP and MAC changes but
differs after a copy to another machine. License state is stored with Windows
DPAPI where available and only contains an opaque activation token.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import pathlib
import platform
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from ctypes import wintypes

APP_NAME = "Cybersoft Shield Desktop"
GRACE_DAYS = 7
REQUEST_TIMEOUT = 15
CONFIG_DIR = pathlib.Path(os.environ.get("CS_SHIELD_CONFIG_DIR") or (pathlib.Path.home() / ".cybersoft-shield"))
DEVICE_FILE = CONFIG_DIR / "device.json"
LICENSE_FILE = CONFIG_DIR / "license.json"


class LicenseError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------- device identity

def _machine_guid() -> str:
    if os.name != "nt":
        return ""
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            return str(winreg.QueryValueEx(key, "MachineGuid")[0])
    except Exception:
        return ""


def _volume_serial() -> str:
    if os.name != "nt":
        return ""
    try:
        root = (os.environ.get("SystemDrive") or "C:") + "\\"
        serial = wintypes.DWORD()
        kernel32 = ctypes.windll.kernel32
        kernel32.GetVolumeInformationW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
        ]
        kernel32.GetVolumeInformationW.restype = wintypes.BOOL
        ok = kernel32.GetVolumeInformationW(root, None, 0, ctypes.byref(serial), None, None, None, 0)
        return f"{serial.value:08X}" if ok else ""
    except Exception:
        return ""


def _posix_machine_hints() -> str:
    parts = []
    for path in ("/etc/machine-id", "/sys/class/dmi/id/product_uuid", "/var/lib/dbus/machine-id"):
        try:
            value = pathlib.Path(path).read_text(encoding="utf-8").strip()
        except Exception:
            continue
        if value:
            parts.append(value)
    return "|".join(parts)


def machine_hint() -> str:
    if os.name == "nt":
        return f"{_machine_guid()}|{_volume_serial()}"
    return _posix_machine_hints()


def _load_or_create_install_id() -> str:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(DEVICE_FILE.read_text(encoding="utf-8"))
        install_id = str(data.get("install_id") or "")
    except Exception:
        install_id = ""
    if not install_id:
        install_id = uuid.uuid4().hex
        DEVICE_FILE.write_text(json.dumps({"install_id": install_id, "created_at": int(time.time())}), encoding="utf-8")
        try:
            os.chmod(DEVICE_FILE, 0o600)
        except OSError:
            pass
    return install_id


def device_id() -> str:
    raw = f"cs-device-v1|{_load_or_create_install_id()}|{machine_hint()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def device_name() -> str:
    try:
        return socket.gethostname()[:120]
    except Exception:
        return ""


def platform_label() -> str:
    return f"{platform.system()} {platform.release()}".strip()


# ---------------------------------------------------------------- protected storage

class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes | None:
    if os.name != "nt":
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        fn.argtypes = [
            ctypes.POINTER(_DataBlob), wintypes.LPCWSTR, ctypes.POINTER(_DataBlob),
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
        ]
        fn.restype = wintypes.BOOL
        buffer = ctypes.create_string_buffer(data, len(data))
        blob_in = _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DataBlob()
        ok = fn(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out))
        if not ok:
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32 = ctypes.windll.kernel32
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p
            kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return None


def load_state() -> dict:
    try:
        envelope = json.loads(LICENSE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(envelope, dict):
        return {}
    if envelope.get("protected"):
        raw = _dpapi(base64.b64decode(envelope.get("data") or ""), protect=False)
        if raw is None:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}
    return envelope.get("state") if isinstance(envelope.get("state"), dict) else {}


def save_state(state: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(state, sort_keys=True).encode("utf-8")
    protected = _dpapi(raw, protect=True)
    if protected is not None:
        envelope = {"protected": True, "data": base64.b64encode(protected).decode("ascii")}
    else:
        envelope = {"protected": False, "state": state}
    LICENSE_FILE.write_text(json.dumps(envelope), encoding="utf-8")
    try:
        os.chmod(LICENSE_FILE, 0o600)
    except OSError:
        pass


def clear_state() -> None:
    try:
        LICENSE_FILE.unlink()
    except OSError:
        pass


# ---------------------------------------------------------------- server calls

def _validate_server(server_url: str) -> str:
    base = (server_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    local = parsed.hostname in ("localhost", "127.0.0.1")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        raise LicenseError("The license server must use https:// (localhost is allowed for development).")
    if not parsed.netloc:
        raise LicenseError("Enter a valid license server URL.")
    return base


def _request(server_url: str, path: str, payload: dict) -> dict:
    base = _validate_server(server_url)
    request = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"CybersoftShieldDesktop/{platform_label() or 'unknown'}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            return json.loads(response.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        detail = "License server rejected the request."
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("detail") or detail
        except Exception:
            pass
        raise LicenseError(str(detail), status=exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LicenseError(f"Cannot reach the license server: {type(exc).__name__}.") from exc


# ---------------------------------------------------------------- public actions

def cached_summary(now: float | None = None) -> dict:
    now = time.time() if now is None else now
    state = load_state()
    license_info = state.get("license") or {}
    token = state.get("activation_token") or ""
    checked_at = float(state.get("checked_at") or 0)
    period_end = float(license_info.get("period_end") or 0)
    fresh = checked_at and (now - checked_at) <= GRACE_DAYS * 86400
    not_expired = period_end > now
    active = bool(token) and fresh and not_expired
    if not token:
        reason = "Not activated"
    elif not not_expired:
        reason = "License expired"
    elif not fresh:
        reason = "Online check required"
    else:
        reason = "Active"
    return {
        "activated": bool(token),
        "active": active,
        "plan": license_info.get("plan") or "free",
        "seats": license_info.get("seats"),
        "period_end": period_end or None,
        "checked_at": checked_at or None,
        "needs_check": bool(token) and not fresh,
        "reason": reason,
        "device_id": device_id(),
        "server_url": state.get("server_url") or "",
    }


def activate(server_url: str, key: str) -> dict:
    key = (key or "").strip()
    if len(key) < 8:
        raise LicenseError("Enter the license key you received after purchase.")
    result = _request(server_url, "/api/desktop/licenses/activate", {
        "key": key,
        "device_id": device_id(),
        "device_name": device_name(),
        "platform": platform_label(),
    })
    if not result.get("activation_token"):
        raise LicenseError("The license server returned an incomplete activation.")
    save_state({
        "activation_token": result["activation_token"],
        "license": result.get("license") or {},
        "activation": result.get("activation") or {},
        "server_url": _validate_server(server_url),
        "checked_at": time.time(),
    })
    return cached_summary()


def refresh(server_url: str | None = None) -> dict:
    state = load_state()
    token = state.get("activation_token") or ""
    if not token:
        raise LicenseError("This installation is not activated.")
    base = server_url or state.get("server_url") or ""
    try:
        result = _request(base, "/api/desktop/licenses/heartbeat", {
            "token": token,
            "device_id": device_id(),
        })
    except LicenseError as exc:
        if exc.status in (400, 404):
            # The server refused this activation: revoked, moved, or expired.
            clear_state()
            raise
        summary = cached_summary()
        summary["offline"] = True
        return summary
    state["license"] = result.get("license") or {}
    state["checked_at"] = time.time()
    state["server_url"] = _validate_server(base)
    save_state(state)
    return cached_summary()


def deactivate(server_url: str | None = None) -> bool:
    state = load_state()
    token = state.get("activation_token") or ""
    if not token:
        return False
    base = server_url or state.get("server_url") or ""
    try:
        _request(base, "/api/desktop/licenses/deactivate", {"token": token, "device_id": device_id()})
    except LicenseError as exc:
        if exc.status not in (400, 404):
            raise
    for key in ("activation_token", "license", "activation", "checked_at"):
        state.pop(key, None)
    if state:
        save_state(state)
    else:
        clear_state()
    return True


# ---------------------------------------------------------------- Google account

def account_summary() -> dict:
    """The account signed in on this device, if any."""
    state = load_state()
    account = state.get("account") or {}
    guest_expires_at = float(account.get("guest_expires_at") or 0)
    guest_expired = bool(account.get("is_guest")) and guest_expires_at > 0 and guest_expires_at <= time.time()
    return {
        "signed_in": bool(account.get("session_token")) and not guest_expired,
        "email": account.get("email") or "",
        "signed_in_at": account.get("signed_in_at"),
        "is_guest": bool(account.get("is_guest")),
        "guest_expires_at": guest_expires_at or None,
        "guest_expired": guest_expired,
        "server_url": state.get("server_url") or "",
    }


def start_guest_signin(server_url: str) -> dict:
    """Create a temporary guest account on the server and save its session on this device."""
    result = _request(server_url, "/api/user-monitoring/auth/guest/device", {})
    token = result.get("session_token") or ""
    if not token:
        raise LicenseError("The server did not return a guest session.")
    user = result.get("user") or {}
    state = load_state()
    state["account"] = {
        "session_token": token,
        "email": user.get("email") or "guest",
        "signed_in_at": time.time(),
        "is_guest": True,
        "guest_expires_at": user.get("guest_expires_at"),
    }
    state["server_url"] = _validate_server(server_url)
    save_state(state)
    return result


def start_device_signin(server_url: str) -> dict:
    """Ask the server for a short code that the user approves on the website."""
    return _request(server_url, "/api/user-monitoring/auth/device/start", {})


def poll_device_signin(server_url: str, device_code: str) -> dict:
    """Check once whether the website approved the sign-in, and save it when it did."""
    result = _request(server_url, "/api/user-monitoring/auth/device/poll", {"device_code": device_code})
    if result.get("status") == "approved":
        state = load_state()
        user = result.get("user") or {}
        state["account"] = {
            "session_token": result.get("session_token") or "",
            "email": user.get("email") or "",
            "signed_in_at": time.time(),
        }
        state["server_url"] = _validate_server(server_url)
        save_state(state)
    return result


def request_access(server_url: str, email: str, feature: str, note: str = "") -> dict:
    """Ask the operator for access to a deeper scan. Only your own address is sent."""
    return _request(server_url, "/api/access-requests", {"email": email, "feature": feature, "note": note})


def account_sign_out(server_url: str | None = None) -> bool:
    state = load_state()
    account = state.get("account") or {}
    token = account.get("session_token") or ""
    if not token:
        return False
    base = server_url or state.get("server_url") or ""
    try:
        _request(base, "/api/user-monitoring/auth/device/signout", {"session_token": token})
    except LicenseError:
        pass
    state.pop("account", None)
    save_state(state)
    return True
