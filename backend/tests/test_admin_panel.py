import json

import app.user_monitoring as service
from app import licensing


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


def client_for(token):
    from app.main import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    client.cookies.set(service.SESSION_COOKIE, token)
    return client


def test_admin_actions_require_admin(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _, token = make_session("visitor@example.com")
    client = client_for(token)
    assert client.post("/api/admin/users/delete", json={"user_id": "x"}).status_code == 403
    assert client.post("/api/admin/maintenance/guests").status_code == 403
    assert client.post("/api/admin/users/scans", json={"user_id": "x"}).status_code == 403
    assert client.post("/api/admin/users/create", json={"email": "x@example.com"}).status_code == 403
    assert client.get("/api/admin/desktop").status_code == 403


def test_admin_can_manage_records(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _, admin_token = make_session(ADMIN)
    other, _ = make_session("customer@example.com")
    monitor = service.create_monitor(
        user_id=other["id"], name="Shop", target="https://shop.example.com",
        checks=["up_down"], confirmed_authorised=True,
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

    client = client_for(admin_token)
    snapshot = client.get("/api/admin/snapshot").json()
    user_row = next(r for r in snapshot["users"] if r["email"] == "customer@example.com")
    monitor_row = snapshot["monitors"][0]
    incident_row = snapshot["incidents"][0]
    request_row = snapshot["access_requests"][0]
    session_row = next(s for s in snapshot["sessions"] if s["email"] == "customer@example.com")

    r = client.post("/api/admin/users/scans", json={"user_id": user_row["id"], "scans": 0})
    assert r.status_code == 200 and r.json()["scans"] == 0
    r = client.post("/api/admin/monitors/enabled", json={"monitor_id": monitor_row["id"], "enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False
    r = client.post("/api/admin/incidents/resolve", json={"incident_id": incident_row["id"]})
    assert r.status_code == 200 and r.json()["resolved"] is True
    assert client.post("/api/admin/requests/delete", json={"request_id": request_row["id"]}).status_code == 200
    assert client.post("/api/admin/sessions/revoke", json={"session_id": session_row["id"]}).status_code == 200
    assert client.post("/api/admin/monitors/delete", json={"monitor_id": monitor_row["id"]}).status_code == 200
    assert client.post("/api/admin/users/sign-out", json={"user_id": user_row["id"]}).status_code == 200

    snapshot = client.get("/api/admin/snapshot").json()
    actions = {row["action"] for row in snapshot["audit"]}
    assert {"set_scans", "monitor_pause", "resolve_incident", "delete_access_request",
            "revoke_session", "delete_monitor", "sign_out_user"} <= actions

    assert client.post("/api/admin/users/delete", json={"user_id": user_row["id"]}).status_code == 200
    assert client.post("/api/admin/users/delete", json={"user_id": user_row["id"]}).status_code == 400


def test_admin_account_cannot_be_deleted(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    admin_user, admin_token = make_session(ADMIN)
    client = client_for(admin_token)
    response = client.post("/api/admin/users/delete", json={"user_id": admin_user["id"]})
    assert response.status_code == 400
    assert "admin account" in response.json()["detail"].lower()


def test_admin_cleanup_guests_and_login_links(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _, admin_token = make_session(ADMIN)
    guest, _ = service.create_guest_account(ttl_minutes=1)
    with service._connect() as con:
        con.execute("UPDATE user_monitoring_users SET guest_expires_at=? WHERE id=?", (0, guest["id"]))
    service.request_magic_link("pending@example.com")

    client = client_for(admin_token)
    removed = client.post("/api/admin/maintenance/guests")
    assert removed.status_code == 200 and removed.json()["removed"] >= 1
    cleared = client.post("/api/admin/maintenance/login-links")
    assert cleared.status_code == 200 and cleared.json()["cleared"] >= 1


def test_desktop_downloads_are_counted(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _, admin_token = make_session(ADMIN)
    client = client_for(admin_token)

    from app.main import app
    from fastapi.testclient import TestClient

    anonymous = TestClient(app)
    assert anonymous.get("/api/desktop/setup", follow_redirects=False).status_code in (307, 302)

    response = client.get("/api/desktop/setup", follow_redirects=False)
    assert response.status_code in (307, 302)
    snapshot = client.get("/api/admin/snapshot").json()
    assert snapshot["totals"]["downloads"] == 1
    assert snapshot["totals"]["downloads_unique"] == 1
    assert snapshot["downloads"][0]["email"] == ADMIN
    assert snapshot["downloads"][0]["platform"] == "windows"


def test_admin_desktop_overview_lists_computer_names(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(licensing, "_DB", str(tmp_path / "licensing.sqlite3"))
    _, admin_token = make_session(ADMIN)
    issued = licensing.issue_license("pro", 1, 30, "test license")
    licensing.activate_license(issued["key"], "device-12345678", "STEVE-PC (Windows)", "Windows-11")

    client = client_for(admin_token)
    body = client.get("/api/admin/desktop").json()
    assert body["licenses"] == 1
    assert body["activations"] == 1
    assert body["devices"][0]["device_name"] == "STEVE-PC (Windows)"
    assert body["devices"][0]["platform"] == "Windows-11"


def test_admin_creates_account_with_password(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _, admin_token = make_session(ADMIN)
    client = client_for(admin_token)

    response = client.post(
        "/api/admin/users/create",
        json={"email": "guest@example.com", "password": "strong-password-1", "guest_minutes": 60},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["has_password"] is True and body["is_guest"] is True

    assert client.post("/api/admin/users/create", json={"email": "guest@example.com"}).status_code == 400
    assert client.post(
        "/api/admin/users/create", json={"email": "other@example.com", "password": "short"}
    ).status_code == 400
    assert client.post("/api/admin/users/create", json={"email": "not-an-email"}).status_code == 400


def test_password_sign_in(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _, admin_token = make_session(ADMIN)
    client_for(admin_token).post(
        "/api/admin/users/create", json={"email": "guest@example.com", "password": "strong-password-1"}
    )
    from app.main import app
    from fastapi.testclient import TestClient

    anon = TestClient(app)
    wrong = anon.post(
        "/api/user-monitoring/auth/password",
        json={"email": "guest@example.com", "password": "wrong-pass"},
    )
    assert wrong.status_code == 400
    ok = anon.post(
        "/api/user-monitoring/auth/password",
        json={"email": "guest@example.com", "password": "strong-password-1"},
    )
    assert ok.status_code == 200
    assert ok.json()["user"]["email"] == "guest@example.com"

    service.request_magic_link("nopass@example.com")
    no_password = TestClient(app).post(
        "/api/user-monitoring/auth/password",
        json={"email": "nopass@example.com", "password": "whatever1"},
    )
    assert no_password.status_code == 400


def test_set_and_clear_password_revokes_other_sessions(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _, admin_token = make_session(ADMIN)
    _, other_token = make_session("customer@example.com")
    client = client_for(admin_token)
    snapshot = client.get("/api/admin/snapshot").json()
    user_row = next(r for r in snapshot["users"] if r["email"] == "customer@example.com")
    admin_row = next(r for r in snapshot["users"] if r["email"] == ADMIN)

    response = client.post(
        "/api/admin/users/password", json={"user_id": user_row["id"], "password": "strong-password-1"}
    )
    assert response.status_code == 200 and response.json()["revoked"] >= 1
    assert service.user_from_session(other_token) is None

    response = client.post(
        "/api/admin/users/password", json={"user_id": admin_row["id"], "password": "admin-password-1"}
    )
    assert response.status_code == 200 and response.json()["revoked"] == 0
    assert service.user_from_session(admin_token) is not None

    assert client.post("/api/admin/users/password/clear", json={"user_id": user_row["id"]}).status_code == 200
    snapshot = client.get("/api/admin/snapshot").json()
    assert next(r for r in snapshot["users"] if r["email"] == "customer@example.com")["has_password"] is False
    assert "pbkdf2" not in json.dumps(snapshot)

def test_admin_can_disable_and_enable_an_account(tmp_path, monkeypatch):
    import pytest
    setup_db(tmp_path, monkeypatch)
    member, token = make_session("member@example.com")
    result = service.admin_set_user_disabled(ADMIN, member["id"], True)
    assert result["disabled"] is True
    assert result["revoked"] >= 1
    assert service.user_from_session(token) is None
    with pytest.raises(ValueError, match="disabled"):
        service._create_session(member["id"])
    restored = service.admin_set_user_disabled(ADMIN, member["id"], False)
    assert restored["disabled"] is False
    assert service._create_session(member["id"])[1]


def test_admin_cannot_disable_self_or_an_env_admin(tmp_path, monkeypatch):
    import pytest
    setup_db(tmp_path, monkeypatch, admins=ADMIN + ",second@example.com")
    admin_user, _ = make_session(ADMIN)
    with pytest.raises(ValueError, match="your own"):
        service.admin_set_user_disabled(ADMIN, admin_user["id"], True)
    second, _ = make_session("second@example.com")
    with pytest.raises(ValueError, match="ADMIN_EMAILS"):
        service.admin_set_user_disabled(ADMIN, second["id"], True)


def test_role_management_promotes_and_demotes(tmp_path, monkeypatch):
    import pytest
    setup_db(tmp_path, monkeypatch)
    admin_user, _ = make_session(ADMIN)
    member, token = make_session("member@example.com")
    assert service.is_admin(service.user_from_session(token)) is False
    promoted = service.admin_set_user_role(ADMIN, member["id"], "admin")
    assert promoted["role"] == "admin"
    assert service.is_admin(service.user_from_session(token)) is True
    demoted = service.admin_set_user_role(ADMIN, member["id"], "user")
    assert demoted["role"] == "user"
    assert service.is_admin(service.user_from_session(token)) is False
    with pytest.raises(ValueError, match="your own"):
        service.admin_set_user_role(ADMIN, admin_user["id"], "user")


def test_admin_api_disables_and_promotes(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _, admin_token = make_session(ADMIN)
    member, _ = make_session("member@example.com")
    from app.main import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    client.cookies.set(service.SESSION_COOKIE, admin_token)
    disabled = client.post("/api/admin/users/disabled", json={"user_id": member["id"], "disabled": True})
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["disabled"] is True
    client.post("/api/admin/users/disabled", json={"user_id": member["id"], "disabled": False})
    promoted = client.post("/api/admin/users/role", json={"user_id": member["id"], "role": "admin"})
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["role"] == "admin"
    snapshot = client.get("/api/admin/snapshot").json()
    row = next(u for u in snapshot["users"] if u["id"] == member["id"])
    assert row["role"] == "admin" and row["disabled"] is False
    assert "redteam_runs" in row and "disabled_accounts" in snapshot["totals"]
