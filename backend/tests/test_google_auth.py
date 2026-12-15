import re

import app.user_monitoring as service
from app.config import settings


def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "_DB", str(tmp_path / "monitoring.sqlite3"))
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    service.init_db()
    monkeypatch.setattr(settings, "google_client_id", "client-id.apps.googleusercontent.com")
    monkeypatch.setattr(settings, "google_client_secret", "client-secret")
    monkeypatch.setattr(settings, "frontend_origin", "https://shield.example")


class FakeResponse:
    def __init__(self, body):
        self.body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self.body


def _start(client):
    response = client.get("/api/user-monitoring/auth/google/start", follow_redirects=False)
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    return location, re.search(r"state=([A-Za-z0-9_-]+)", location).group(1)


def test_google_start_and_callback_create_session(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app

    calls = []

    def fake_post(url, data, timeout):
        calls.append(("POST", url, data))
        return FakeResponse({"access_token": "token-123"})

    def fake_get(url, headers, timeout):
        calls.append(("GET", url, headers))
        return FakeResponse({"email": "Person@Company.com", "email_verified": True})

    monkeypatch.setattr(service.httpx, "post", fake_post)
    monkeypatch.setattr(service.httpx, "get", fake_get)
    from fastapi.testclient import TestClient
    client = TestClient(app)

    location, state = _start(client)
    assert "client_id=client-id.apps.googleusercontent.com" in location
    assert "redirect_uri=https%3A%2F%2Fshield.example%2Fapi%2Fuser-monitoring%2Fauth%2Fgoogle%2Fcallback" in location

    callback = client.get(
        f"/api/user-monitoring/auth/google/callback?code=abc&state={state}", follow_redirects=False
    )
    assert callback.status_code == 303
    assert callback.headers["location"] == "https://shield.example/monitor.html?google=success"
    assert service.SESSION_COOKIE in client.cookies

    me = client.get("/api/user-monitoring/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "person@company.com"
    assert calls[0][2]["redirect_uri"] == "https://shield.example/api/user-monitoring/auth/google/callback"
    assert calls[0][2]["grant_type"] == "authorization_code"


def test_google_callback_rejects_state_mismatch(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    _start(client)
    called = []
    monkeypatch.setattr(service.httpx, "post", lambda *a, **k: called.append(1) or FakeResponse({}))

    response = client.get(
        "/api/user-monitoring/auth/google/callback?code=abc&state=forged", follow_redirects=False
    )
    assert response.status_code == 303
    assert "google=failed" in response.headers["location"]
    assert service.SESSION_COOKIE not in client.cookies
    assert called == []


def test_google_callback_rejects_unverified_email(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient

    monkeypatch.setattr(service.httpx, "post", lambda *a, **k: FakeResponse({"access_token": "token-123"}))
    monkeypatch.setattr(
        service.httpx, "get", lambda *a, **k: FakeResponse({"email": "person@company.com", "email_verified": False})
    )
    client = TestClient(app)
    _, state = _start(client)

    response = client.get(
        f"/api/user-monitoring/auth/google/callback?code=abc&state={state}", follow_redirects=False
    )
    assert response.status_code == 303
    assert "google=failed" in response.headers["location"]
    assert service.SESSION_COOKIE not in client.cookies


def test_google_sign_in_returns_to_the_scan_page(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient

    monkeypatch.setattr(service.httpx, "post", lambda *a, **k: FakeResponse({"access_token": "token-123"}))
    monkeypatch.setattr(
        service.httpx, "get", lambda *a, **k: FakeResponse({"email": "person@gmail.com", "email_verified": True})
    )
    client = TestClient(app)
    started = client.get(
        "/api/user-monitoring/auth/google/start?next=/free-scan.html", follow_redirects=False
    )
    assert started.status_code == 302
    state = re.search(r"state=([A-Za-z0-9_-]+)", started.headers["location"]).group(1)

    callback = client.get(
        f"/api/user-monitoring/auth/google/callback?code=abc&state={state}", follow_redirects=False
    )
    assert callback.status_code == 303
    assert callback.headers["location"] == "https://shield.example/free-scan.html?google=success"


def test_google_return_path_rejects_other_sites():
    from app.user_monitoring_api import _safe_return_path

    assert _safe_return_path("/free-scan.html") == "/free-scan.html"
    assert _safe_return_path("/monitor.html?device=ABCD-1234") == "/monitor.html?device=ABCD-1234"
    for value in ("https://evil.example/", "//evil.example/", "/\\evil.example", "/x#frag", ""):
        assert _safe_return_path(value) == ""


def test_google_start_requires_configuration(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient

    monkeypatch.setattr(settings, "google_client_id", "")
    monkeypatch.setattr(settings, "google_client_secret", "")
    client = TestClient(app)
    assert client.get("/api/user-monitoring/auth/google/start", follow_redirects=False).status_code == 400


def test_desktop_device_signin_flow(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient
    client = TestClient(app)

    start = client.post("/api/user-monitoring/auth/device/start")
    assert start.status_code == 200
    body = start.json()
    assert body["user_code"].count("-") == 1
    assert "device=" in body["verification_url"]
    assert body["interval"] >= 1

    poll = client.post("/api/user-monitoring/auth/device/poll", json={"device_code": body["device_code"]})
    assert poll.status_code == 200 and poll.json()["status"] == "pending"

    # Approving the code needs a signed-in web session.
    unauthenticated = client.post("/api/user-monitoring/auth/device/approve", json={"user_code": body["user_code"]})
    assert unauthenticated.status_code == 401

    link = service.request_magic_link("person@example.com")["development_link"]
    _, session = service.verify_magic_link(link.split("magic=")[1])
    client.cookies.set(service.SESSION_COOKIE, session)
    approve = client.post("/api/user-monitoring/auth/device/approve", json={"user_code": body["user_code"].lower()})
    assert approve.status_code == 200 and approve.json()["email"] == "person@example.com"

    done = client.post("/api/user-monitoring/auth/device/poll", json={"device_code": body["device_code"]})
    assert done.status_code == 200
    assert done.json()["status"] == "approved"
    assert done.json()["user"]["email"] == "person@example.com"
    session_token = done.json()["session_token"]
    check = client.post("/api/user-monitoring/auth/device/session", json={"session_token": session_token})
    assert check.status_code == 200 and check.json()["user"]["email"] == "person@example.com"

    # A device code can be redeemed only once.
    again = client.post("/api/user-monitoring/auth/device/poll", json={"device_code": body["device_code"]})
    assert again.status_code == 400
