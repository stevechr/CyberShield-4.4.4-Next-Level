import pathlib
import sys
import time

import pytest

DESKTOP_DIR = pathlib.Path(__file__).resolve().parents[2] / "desktop"
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

import licensing  # noqa: E402


def setup_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(licensing, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(licensing, "DEVICE_FILE", tmp_path / "device.json")
    monkeypatch.setattr(licensing, "LICENSE_FILE", tmp_path / "license.json")


def test_device_id_is_stable_and_survives_ip_or_mac_changes(tmp_path, monkeypatch):
    setup_paths(tmp_path, monkeypatch)
    monkeypatch.setattr(licensing, "machine_hint", lambda: "machine-guid|volume-serial")
    first = licensing.device_id()
    assert first == licensing.device_id()
    assert len(first) == 32

    # A different machine (copied install id) gets a different device id.
    monkeypatch.setattr(licensing, "machine_hint", lambda: "other-machine|other-disk")
    assert licensing.device_id() != first


def test_state_roundtrip_is_protected_where_available(tmp_path, monkeypatch):
    setup_paths(tmp_path, monkeypatch)
    state = {"activation_token": "cs_act_secret", "license": {"plan": "pro", "period_end": time.time() + 3600}}
    licensing.save_state(state)
    assert licensing.load_state() == state
    raw = licensing.LICENSE_FILE.read_text(encoding="utf-8")
    if licensing.os.name == "nt":
        assert "cs_act_secret" not in raw
    licensing.clear_state()
    assert licensing.load_state() == {}


def test_cached_summary_honours_grace_period_and_expiry(tmp_path, monkeypatch):
    setup_paths(tmp_path, monkeypatch)
    now = time.time()
    monkeypatch.setattr(licensing, "device_id", lambda: "d" * 32)

    assert licensing.cached_summary(now)["active"] is False

    licensing.save_state({
        "activation_token": "cs_act_x",
        "license": {"plan": "pro", "period_end": now + 30 * 86400},
        "checked_at": now - 3600,
        "server_url": "https://example.test",
    })
    assert licensing.cached_summary(now)["active"] is True

    stale = licensing.cached_summary(now + (licensing.GRACE_DAYS + 1) * 86400)
    assert stale["active"] is False
    assert stale["needs_check"] is True
    assert "Online check" in stale["reason"]

    licensing.save_state({
        "activation_token": "cs_act_x",
        "license": {"plan": "pro", "period_end": now - 10},
        "checked_at": now,
        "server_url": "https://example.test",
    })
    expired = licensing.cached_summary(now)
    assert expired["active"] is False
    assert "expired" in expired["reason"].lower()


def test_activate_and_refresh_store_server_state(tmp_path, monkeypatch):
    setup_paths(tmp_path, monkeypatch)
    monkeypatch.setattr(licensing, "device_id", lambda: "d" * 32)
    calls = []
    period_end = time.time() + 86400

    def fake_request(server, path, payload):
        calls.append((server, path, payload))
        return {
            "activation_token": "cs_act_token",
            "license": {"plan": "pro", "seats": 2, "period_end": period_end, "active": True},
            "activation": {"id": "act-1", "device_id": "d" * 32},
        }

    monkeypatch.setattr(licensing, "_request", fake_request)
    summary = licensing.activate("https://shield.example", "CS-ABCD-EFGH-JKLM-NPQR")
    assert summary["active"] is True
    assert calls[0][1] == "/api/desktop/licenses/activate"
    assert calls[0][2]["device_id"] == "d" * 32

    summary = licensing.refresh()
    assert summary["active"] is True
    assert calls[1][1] == "/api/desktop/licenses/heartbeat"

    assert licensing.deactivate() is True
    remaining = licensing.load_state()
    assert "activation_token" not in remaining and "license" not in remaining


def test_device_signin_saves_and_clears_google_account(tmp_path, monkeypatch):
    setup_paths(tmp_path, monkeypatch)
    calls = []

    def fake_request(server, path, payload):
        calls.append(path)
        if path.endswith("/auth/device/start"):
            return {
                "device_code": "d" * 32, "user_code": "ABCD-1234",
                "verification_url": "https://shield.example/monitor.html?device=ABCD-1234",
                "expires_in": 600, "interval": 3,
            }
        if path.endswith("/auth/device/poll"):
            return {"status": "approved", "session_token": "s" * 32, "user": {"email": "person@example.com"}}
        return {"ok": True}

    monkeypatch.setattr(licensing, "_request", fake_request)
    start = licensing.start_device_signin("https://shield.example")
    assert start["user_code"] == "ABCD-1234"
    assert licensing.account_summary()["signed_in"] is False

    result = licensing.poll_device_signin("https://shield.example", start["device_code"])
    assert result["status"] == "approved"
    summary = licensing.account_summary()
    assert summary["signed_in"] is True and summary["email"] == "person@example.com"

    # Signing out keeps the license state but drops the account.
    licensing.save_state({**licensing.load_state(), "activation_token": "cs_act_x", "license": {"plan": "pro"}})
    assert licensing.account_sign_out("https://shield.example") is True
    assert licensing.account_summary()["signed_in"] is False
    assert licensing.load_state()["activation_token"] == "cs_act_x"
    assert calls[-1].endswith("/auth/device/signout")


def test_guest_signin_is_temporary_and_expires_locally(tmp_path, monkeypatch):
    setup_paths(tmp_path, monkeypatch)
    calls = []

    def fake_request(server, path, payload):
        calls.append(path)
        return {
            "ok": True,
            "session_token": "g" * 32,
            "user": {
                "email": "guest-abc@guest.cybersoftshield.com",
                "is_guest": True,
                "guest_expires_at": time.time() + 3600,
            },
            "expires_in_minutes": 60,
        }

    monkeypatch.setattr(licensing, "_request", fake_request)
    result = licensing.start_guest_signin("https://shield.example")
    assert calls == ["/api/user-monitoring/auth/guest/device"]
    assert result["expires_in_minutes"] == 60

    summary = licensing.account_summary()
    assert summary["signed_in"] is True
    assert summary["is_guest"] is True
    assert summary["guest_expired"] is False

    # Once the guest window passes, the app treats it as signed out.
    state = licensing.load_state()
    state["account"]["guest_expires_at"] = time.time() - 1
    licensing.save_state(state)
    expired = licensing.account_summary()
    assert expired["signed_in"] is False
    assert expired["guest_expired"] is True


def test_network_failure_keeps_grace_but_server_rejection_clears(tmp_path, monkeypatch):
    setup_paths(tmp_path, monkeypatch)
    monkeypatch.setattr(licensing, "device_id", lambda: "d" * 32)
    licensing.save_state({
        "activation_token": "cs_act_x",
        "license": {"plan": "pro", "period_end": time.time() + 86400},
        "checked_at": time.time(),
        "server_url": "https://shield.example",
    })

    monkeypatch.setattr(
        licensing, "_request",
        lambda *a, **k: (_ for _ in ()).throw(licensing.LicenseError("offline")),
    )
    summary = licensing.refresh()
    assert summary["offline"] is True
    assert summary["active"] is True

    monkeypatch.setattr(
        licensing, "_request",
        lambda *a, **k: (_ for _ in ()).throw(licensing.LicenseError("revoked", status=400)),
    )
    with pytest.raises(licensing.LicenseError):
        licensing.refresh()
    assert licensing.load_state() == {}


def test_plain_http_is_only_allowed_for_localhost():
    with pytest.raises(licensing.LicenseError):
        licensing._validate_server("http://shield.example")
    assert licensing._validate_server("http://localhost:8000") == "http://localhost:8000"
    assert licensing._validate_server("https://shield.example/") == "https://shield.example"
