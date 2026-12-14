import time

import pytest

from app import licensing


def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(licensing, "_DB", str(tmp_path / "licenses.sqlite3"))
    licensing.init_db()


def test_issue_activate_seat_limit_heartbeat_and_deactivate(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    issued = licensing.issue_license(seats=1, period_days=30, note="test")
    assert issued["key"].startswith("CS-")
    assert len(issued["key"]) == 22
    assert set(issued["key"][3:].replace("-", "")) <= set(licensing.KEY_ALPHABET)

    first = licensing.activate_license(issued["key"], "device-aaaaaaaa", "Laptop", "Windows")
    assert first["activation_token"].startswith(licensing.TOKEN_PREFIX)
    assert first["license"]["active"] is True

    again = licensing.activate_license(issued["key"].lower(), "device-aaaaaaaa")
    assert again["activation"]["id"] == first["activation"]["id"]
    assert len(licensing.list_activations(issued["license_id"])) == 1

    with pytest.raises(ValueError, match="seats"):
        licensing.activate_license(issued["key"], "device-bbbbbbbb")

    heartbeat = licensing.heartbeat(again["activation_token"], "device-aaaaaaaa")
    assert heartbeat["license"]["active"] is True
    with pytest.raises(ValueError, match="another device"):
        licensing.heartbeat(again["activation_token"], "device-bbbbbbbb")

    assert licensing.deactivate(again["activation_token"], "device-aaaaaaaa") is True
    assert licensing.deactivate(again["activation_token"], "device-aaaaaaaa") is False
    second = licensing.activate_license(issued["key"], "device-bbbbbbbb")
    assert second["activation"]["device_id"] == "device-bbbbbbbb"


def test_stale_seat_is_reclaimed_but_fresh_seat_is_not(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    issued = licensing.issue_license(seats=1, period_days=30)
    licensing.activate_license(issued["key"], "device-aaaaaaaa")

    with pytest.raises(ValueError, match="seats"):
        licensing.activate_license(issued["key"], "device-bbbbbbbb")

    with licensing._connect() as con:
        con.execute(
            "UPDATE desktop_activations SET last_seen_at=? WHERE device_id='device-aaaaaaaa'",
            (time.time() - (licensing.STALE_ACTIVATION_DAYS + 1) * 86400,),
        )
    replacement = licensing.activate_license(issued["key"], "device-bbbbbbbb")
    assert replacement["activation"]["device_id"] == "device-bbbbbbbb"


def test_expired_and_unknown_keys_are_refused(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    issued = licensing.issue_license(seats=2, period_days=1)
    with licensing._connect() as con:
        con.execute("UPDATE desktop_licenses SET period_end=? WHERE id=?", (time.time() - 60, issued["license_id"]))
    with pytest.raises(ValueError, match="expired"):
        licensing.activate_license(issued["key"], "device-aaaaaaaa")

    with pytest.raises(ValueError, match="not found"):
        licensing.activate_license("CS-AAAA-BBBB-CCCC-DDDD", "device-aaaaaaaa")
    with pytest.raises(ValueError, match="format"):
        licensing.normalize_key("nonsense")


def test_issue_endpoint_requires_the_server_token(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from fastapi.testclient import TestClient
    from app.main import app
    from app.config import settings

    monkeypatch.setattr(settings, "automation_token", "t" * 32)
    client = TestClient(app)
    assert client.post("/api/desktop/licenses/issue", json={}).status_code == 403
    response = client.post(
        "/api/desktop/licenses/issue",
        json={"seats": 1, "period_days": 30},
        headers={"X-Cybershield-Token": "t" * 32},
    )
    assert response.status_code == 200, response.text
    assert response.json()["key"].startswith("CS-")


def test_issue_endpoint_is_unavailable_without_configuration(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from fastapi.testclient import TestClient
    from app.main import app
    from app.config import settings

    monkeypatch.setattr(settings, "automation_token", "")
    client = TestClient(app)
    assert client.post("/api/desktop/licenses/issue", json={}).status_code == 503
