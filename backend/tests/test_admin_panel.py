import json

import app.user_monitoring as service


ADMIN = "steve@cybersoftshield.com"


def setup_db(tmp_path, monkeypatch, admins=ADMIN):
    monkeypatch.setattr(service, "_DB", str(tmp_path / "admin.sqlite3"))
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", False)
    monkeypatch.setattr(service.settings, "admin_emails", admins)
    monkeypatch.setattr(service.settings, "smtp_from", "")
    monkeypatch.setattr(service.settings, "alert_email", "")
    service.init_db()


def make_session(email):
    service.request_magic_link(email)
    with service._connect() as con:
        row = con.execute("SELECT id FROM user_monitoring_users WHERE email=?", (email.lower(),)).fetchone()
    return service._create_session(row["id"])


def test_admin_endpoints_require_sign_in(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    assert client.get("/api/admin/me").status_code == 401
    assert client.get("/api/admin/snapshot").status_code == 401


def test_non_admin_account_is_forbidden(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient

    _, token = make_session("visitor@example.com")
    client = TestClient(app)
    client.cookies.set(service.SESSION_COOKIE, token)
    response = client.get("/api/admin/snapshot")
    assert response.status_code == 403
    assert "Admin access only" in response.json()["detail"]


def test_guest_is_never_admin(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    guest = {"email": ADMIN, "is_guest": True}
    assert service.is_admin(guest) is False
    assert service.is_admin({"email": "someone@example.com", "is_guest": False}) is False
    assert service.is_admin({"email": ADMIN.upper(), "is_guest": False}) is True


def test_admin_snapshot_shows_everything_without_secrets(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "smtp_password", "super-secret-smtp-password")
    monkeypatch.setattr(service.settings, "telegram_bot_token", "super-secret-bot-token")

    admin_user, admin_token = make_session(ADMIN)
    other, _ = make_session("customer@example.com")
    monitor = service.create_monitor(
        user_id=other["id"], name="Shop", target="https://shop.example.com",
        checks=["up_down", "ssl_expiry"], confirmed_authorised=True,
    )
    with service._connect() as con:
        con.execute(
            """INSERT INTO user_monitoring_incidents
               (id,monitor_id,user_id,kind,severity,summary,opened_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("inc-1", monitor["id"], other["id"], "up_down", "high", "Site is down", service._now_iso()),
        )
    assert service.reserve_scan(other["id"], 5) is True
    service.create_access_request("requester@example.com", "standard-scan", "Need a deeper scan")

    from app.main import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    client.cookies.set(service.SESSION_COOKIE, admin_token)
    response = client.get("/api/admin/snapshot")
    assert response.status_code == 200
    body = response.json()

    assert body["admin"]["email"] == ADMIN
    assert body["totals"]["accounts"] == 2
    assert body["totals"]["monitors"] == 1
    assert body["totals"]["incidents_open"] == 1
    assert body["totals"]["access_requests"] == 1
    assert body["totals"]["scans_used"] == 1
    assert body["totals"]["active_sessions"] >= 2

    emails = {row["email"] for row in body["users"]}
    assert {ADMIN, "customer@example.com"} <= emails
    assert body["monitors"][0]["owner"] == "customer@example.com"
    assert body["incidents"][0]["hostname"] == "shop.example.com"
    assert body["access_requests"][0]["feature"] == "Standard web scan"
    assert body["access_requests"][0]["email"] == "requester@example.com"
    assert body["sessions"]

    dumped = json.dumps(body)
    assert "super-secret-smtp-password" not in dumped
    assert "super-secret-bot-token" not in dumped
    assert "smtp_password" not in dumped
    assert admin_user["email"] == ADMIN


def test_admin_list_accepts_several_emails(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch, admins=f"{ADMIN}, second@example.com")
    assert service.is_admin({"email": "second@example.com", "is_guest": False}) is True
    assert service.is_admin({"email": "third@example.com", "is_guest": False}) is False
