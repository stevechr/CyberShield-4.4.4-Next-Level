import time

import app.user_monitoring as service
from app.config import settings


def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "_DB", str(tmp_path / "guest.sqlite3"))
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", False)
    monkeypatch.setattr(service.settings, "guest_access_enabled", True)
    service.init_db()


def test_guest_account_is_temporary_and_fully_usable(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user, token = service.create_guest_account(ttl_minutes=30)

    assert user["is_guest"] is True
    assert user["guest_expires_at"] > time.time()
    assert user["email"].endswith("@" + service.GUEST_EMAIL_DOMAIN)

    current = service.user_from_session(token)
    assert current["id"] == user["id"]
    assert current["is_guest"] is True

    # Full access: the scan allowance and monitoring work for a guest too.
    assert service.reserve_scan(user["id"], 1) is True
    assert service.reserve_scan(user["id"], 1) is False
    monitor = service.create_monitor(
        user_id=user["id"], name="Demo", target="https://example.com", checks=["up_down"], confirmed_authorised=True
    )
    assert monitor["hostname"] == "example.com"


def test_guest_session_expires_on_its_own(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    now = time.time()
    _, token = service.create_guest_account(ttl_minutes=1)

    monkeypatch.setattr(service.time, "time", lambda: now + 120)
    assert service.user_from_session(token) is None


def test_expired_guest_is_deleted_with_its_data(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    now = time.time()
    user, token = service.create_guest_account(ttl_minutes=1)
    service.create_monitor(
        user_id=user["id"], name="Demo", target="https://example.com", checks=["up_down"], confirmed_authorised=True
    )

    monkeypatch.setattr(service.time, "time", lambda: now + 120)
    assert service.cleanup_expired_guests() == 1
    assert service.user_from_session(token) is None
    assert service.list_monitors(user["id"]) == []


def test_guest_sign_in_endpoint_creates_a_session(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.post("/api/user-monitoring/auth/guest/device")
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["is_guest"] is True
    assert body["expires_in_minutes"] == settings.guest_session_minutes

    token = body["session_token"]
    assert service.user_from_session(token)["id"] == body["user"]["id"]
    # The desktop endpoint returns the token in the body and sets no browser cookie.
    assert service.SESSION_COOKIE not in client.cookies

    status = client.get("/api/user-monitoring/status")
    assert status.json()["guest_login_enabled"] is True


def test_guest_sign_in_can_be_disabled(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "guest_access_enabled", False)
    from app.main import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    assert client.post("/api/user-monitoring/auth/guest/device").status_code == 403
