import json
import re

import app.user_monitoring as service


def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "_DB", str(tmp_path / "user-monitoring.sqlite3"))
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    # Older tests exercise checks directly; ownership verification has its own tests.
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", False)
    service.init_db()


def test_email_is_not_configured_without_a_password(monkeypatch):
    monkeypatch.setattr(service.settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(service.settings, "smtp_from", "sender@example.com")
    monkeypatch.setattr(service.settings, "smtp_user", "sender@example.com")
    monkeypatch.setattr(service.settings, "smtp_password", "")
    assert service.email_configured() is False
    assert service._send_email("person@example.com", "Subject", "Body") is False
    monkeypatch.setattr(service.settings, "smtp_password", "app-password")
    assert service.email_configured() is True


def test_scan_allowance_reserves_and_refunds(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    assert service.reserve_scan("user-1", 1) is True
    assert service.reserve_scan("user-1", 1) is False
    assert service.scans_used("user-1") == 1
    service.refund_scan("user-1")
    assert service.scans_used("user-1") == 0
    assert service.reserve_scan("user-1", 1) is True


def test_business_domain_email_magic_login_and_per_user_isolation(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append((recipient, subject, body)) or True)

    email = "person@business-domain.example"
    result = service.request_magic_link(email.upper())
    assert result["email_sent"] is True
    assert sent[0][0] == email
    match = re.search(r"magic=([A-Za-z0-9_-]+)", sent[0][2])
    assert match, sent[0][2]

    user, session_token = service.verify_magic_link(match.group(1))
    assert user["email"] == email
    assert service.user_from_session(session_token)["id"] == user["id"]
    assert user["notification_channel"] == "email"
    service.set_notification_channel(user["id"], "telegram")

    monitor = service.create_monitor(
        user_id=user["id"],
        name="Company",
        target="https://www.business-domain.example/site?x=1",
        checks=sorted(service.CHECKS),
        confirmed_authorised=True,
    )
    assert monitor["hostname"] == "www.business-domain.example"
    assert monitor["check_path"] == "/site?x=1"
    assert service.list_monitors(user["id"])[0]["id"] == monitor["id"]
    assert service.list_monitors("someone-else") == []

    with service._connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
            ("other-user", "other@business-domain.example", service._now_iso(), "telegram"),
        )
    assert service.list_monitors("other-user") == []


def test_api_accepts_business_domain_email_and_saves_per_user_monitor(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from fastapi.testclient import TestClient
    from app.main import app

    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append(body) or True)
    client = TestClient(app)
    response = client.post("/api/user-monitoring/auth/request-link", json={"email": "person@company.co.uk"})
    assert response.status_code == 200, response.text
    token = re.search(r"magic=([A-Za-z0-9_-]+)", sent[0]).group(1)

    verified = client.post("/api/user-monitoring/auth/verify", json={"token": token})
    assert verified.status_code == 200, verified.text
    assert verified.json()["user"]["email"] == "person@company.co.uk"
    assert service.SESSION_COOKIE in client.cookies

    created = client.post("/api/user-monitoring/monitors", json={
        "name": "Company",
        "target": "https://company.co.uk",
        "checks": ["up_down", "ssl_expiry", "content_changed"],
        "confirmed_authorised": True,
    })
    assert created.status_code == 200, created.text
    listed = client.get("/api/user-monitoring/monitors")
    assert listed.status_code == 200
    assert len(listed.json()["monitors"]) == 1


def test_magic_link_is_one_time_and_expired_links_fail(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append(body) or True)
    service.request_magic_link("person@business-domain.example")
    token = re.search(r"magic=([A-Za-z0-9_-]+)", sent[0]).group(1)
    service.verify_magic_link(token)
    try:
        service.verify_magic_link(token)
    except ValueError as exc:
        assert "already used" in str(exc) or "invalid" in str(exc)
    else:
        raise AssertionError("Magic link can only be used once")

    service.request_magic_link("expired@business-domain.example")
    token2 = re.search(r"magic=([A-Za-z0-9_-]+)", sent[1]).group(1)
    with service._connect() as con:
        con.execute("UPDATE user_monitoring_magic_links SET expires_at=0 WHERE token_hash=?", (service._sha(token2),))
    try:
        service.verify_magic_link(token2)
    except ValueError:
        pass
    else:
        raise AssertionError("Expired magic link should fail")


def test_password_reset_email_is_one_time_and_signs_in(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append((recipient, subject, body)) or True)
    user_id = service.admin_create_account("bootstrap@local", "person@business-domain.example", "old-password-123")["id"]
    _, old_session = service.password_login("person@business-domain.example", "old-password-123")

    result = service.request_password_reset("person@business-domain.example")
    assert result["email_sent"] is True
    token = re.search(r"reset=([A-Za-z0-9_-]+)", sent[0][2]).group(1)

    user, session = service.reset_password(token, "new-password-456")
    assert user["email"] == "person@business-domain.example"
    assert service.user_from_session(session)["id"] == user_id
    assert service.user_from_session(old_session) is None

    service.password_login("person@business-domain.example", "new-password-456")
    try:
        service.password_login("person@business-domain.example", "old-password-123")
    except ValueError:
        pass
    else:
        raise AssertionError("The old password should stop working after a reset")

    try:
        service.reset_password(token, "another-password-789")
    except ValueError as exc:
        assert "already used" in str(exc) or "invalid" in str(exc)
    else:
        raise AssertionError("A reset token can only be used once")


def test_password_reset_does_not_reveal_unknown_accounts(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append(recipient) or True)
    result = service.request_password_reset("nobody@business-domain.example")
    assert result["ok"] is True
    assert result["email_sent"] is False
    assert sent == []


def test_password_reset_api_sets_password_and_session(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from fastapi.testclient import TestClient
    from app.main import app

    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append(body) or True)
    service.admin_create_account("bootstrap@local", "person@company.co.uk", "old-password-123")
    client = TestClient(app)
    response = client.post("/api/user-monitoring/auth/forgot-password", json={"email": "person@company.co.uk"})
    assert response.status_code == 200, response.text
    token = re.search(r"reset=([A-Za-z0-9_-]+)", sent[0]).group(1)
    reset = client.post("/api/user-monitoring/auth/reset-password", json={"token": token, "password": "new-password-456"})
    assert reset.status_code == 200, reset.text
    assert service.SESSION_COOKIE in client.cookies
    assert reset.json()["user"]["email"] == "person@company.co.uk"


def test_forgot_password_api_answer_is_the_same_for_known_and_unknown(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from fastapi.testclient import TestClient
    from app.main import app

    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append(recipient) or True)
    service.admin_create_account("bootstrap@local", "person@company.co.uk", "old-password-123")
    client = TestClient(app)
    known = client.post("/api/user-monitoring/auth/forgot-password", json={"email": "person@company.co.uk"})
    unknown = client.post("/api/user-monitoring/auth/forgot-password", json={"email": "nobody@company.co.uk"})
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json()
    assert "email_sent" not in known.json()
    assert sent == ["person@company.co.uk"]


def test_login_limit_survives_a_fresh_instance(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    service.admin_create_account("bootstrap@local", "person@company.co.uk", "correct-password-1")
    for _ in range(3):
        try:
            service.password_login("person@company.co.uk", "wrong-password-1")
        except ValueError:
            pass
        else:
            raise AssertionError("A wrong password must fail")
    # A new server instance has empty memory, but the shared database still counts.
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    try:
        service.password_login("person@company.co.uk", "correct-password-1")
    except ValueError as exc:
        assert "Too many" in str(exc)
    else:
        raise AssertionError("The shared attempt counter should block the fourth try")


def test_reset_rejects_a_short_password(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append(body) or True)
    service.admin_create_account("bootstrap@local", "person@company.co.uk", "old-password-123")
    service.request_password_reset("person@company.co.uk")
    token = re.search(r"reset=([A-Za-z0-9_-]+)", sent[0]).group(1)
    try:
        service.reset_password(token, "short1")
    except ValueError as exc:
        assert "12 characters" in str(exc)
    else:
        raise AssertionError("Short passwords must be rejected")


def test_delete_account_cleans_password_resets(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: True)
    user_id = service.admin_create_account("bootstrap@local", "person@company.co.uk", "old-password-123")["id"]
    service.request_password_reset("person@company.co.uk")
    service.delete_account(user_id)
    with service._connect() as con:
        left = con.execute("SELECT COUNT(*) AS n FROM user_monitoring_password_resets").fetchone()["n"]
    assert left == 0


def test_ssl_three_month_and_staged_expiry_reminders_are_not_duplicated(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service, "_notify", lambda *a, **k: None)
    with service._connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
            ("user", "person@business-domain.example", service._now_iso(), "telegram"),
        )
    monitor = service.create_monitor("user", "Site", "example.com", ["ssl_expiry"], confirmed_authorised=True)
    raw = service.get_monitor(monitor["id"], "user")
    expires_at = "2027-03-11 00:00 UTC"

    assert 90 in service.SSL_REMINDER_DAYS
    service._process_ssl_expiry(raw, 90, expires_at)
    service._process_ssl_expiry(raw, 90, expires_at)
    incidents = [x for x in service.list_incidents("user") if x["kind"] == "ssl_expiry"]
    assert len(incidents) == 1
    assert incidents[0]["evidence"]["stage"] == 90
    assert incidents[0]["evidence"]["expires_at"] == expires_at

    for days, stage in ((30, 30), (14, 14), (7, 7), (1, 1)):
        service._process_ssl_expiry(raw, days, expires_at)
        matching = [x for x in service.list_incidents("user", limit=250)
                    if x["kind"] == "ssl_expiry" and x["evidence"].get("stage") == stage]
        assert len(matching) == 1

    service._process_ssl_expiry(raw, -1, expires_at)
    expired = [x for x in service.list_incidents("user", limit=250) if x["kind"] == "ssl_expired"]
    assert len(expired) == 1
    assert expired[0]["severity"] == "critical"


def test_page_content_change_is_detected_and_volatile_content_is_ignored(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service, "_notify", lambda *a, **k: None)
    monkeypatch.setattr(service, "resolve_public", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(service, "_probe_availability", lambda *a: (True, 200, 25))
    with service._connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
            ("user", "person@business-domain.example", service._now_iso(), "telegram"),
        )
    monitor = service.create_monitor("user", "Site", "example.com", ["content_changed"], confirmed_authorised=True)

    page = "<html><head><script>let nonce=1;</script></head><body>Hello</body></html>"
    monkeypatch.setattr(service, "_fetch_page_content", lambda *a: page)
    service._check_monitor(monitor["id"])
    assert not [x for x in service.list_incidents("user") if x["kind"] == "content_changed"]

    page_changed = "<html><head><script>let nonce=2;</script></head><body>Hello</body></html>"
    monkeypatch.setattr(service, "_fetch_page_content", lambda *a: page_changed)
    service._check_monitor(monitor["id"])
    assert not [x for x in service.list_incidents("user") if x["kind"] == "content_changed"], "script-only change is normalized"

    page_changed = "<html><head><script>let nonce=3;</script></head><body>Hello world</body></html>"
    monkeypatch.setattr(service, "_fetch_page_content", lambda *a: page_changed)
    service._check_monitor(monitor["id"])
    incidents = [x for x in service.list_incidents("user") if x["kind"] == "content_changed"]
    assert len(incidents) == 1
    assert incidents[0]["evidence"]["check_path"] == "/"


def test_up_down_recovery_and_response_slow_checks(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service, "_notify", lambda *a, **k: None)
    monkeypatch.setattr(service, "resolve_public", lambda host: ["93.184.216.34"])
    with service._connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
            ("user", "person@business-domain.example", service._now_iso(), "telegram"),
        )
    monitor = service.create_monitor(
        "user", "Site", "example.com", ["up_down", "response_slow"],
        response_threshold_ms=500, confirmed_authorised=True,
    )

    monkeypatch.setattr(service, "_probe_availability", lambda *a: (True, 200, 100))
    service._check_monitor(monitor["id"])
    monkeypatch.setattr(service, "_probe_availability", lambda *a: (False, None, None))
    service._check_monitor(monitor["id"])
    kinds = {x["kind"] for x in service.list_incidents("user") if not x["resolved_at"]}
    assert "availability" in kinds

    monkeypatch.setattr(service, "_probe_availability", lambda *a: (True, 200, 1000))
    service._check_monitor(monitor["id"])
    incidents = service.list_incidents("user", limit=250)
    assert any(x["kind"] == "response_slow" and not x["resolved_at"] for x in incidents)
    availability = [x for x in incidents if x["kind"] == "availability"]
    assert availability[0]["resolved_at"] or any(x["kind"] == "availability" and x["resolved_at"] for x in incidents)


def test_scheduled_scan_reports_new_findings(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service, "_notify", lambda *a, **k: None)
    monkeypatch.setattr(service, "run_safe_assessment", lambda hostname: {
        "findings": [
            {"fingerprint": "f1", "title": "Missing security header", "severity": "high", "recommendation": "Add header."},
            {"fingerprint": "f2", "title": "TLS issue", "severity": "medium", "recommendation": "Review TLS."},
        ]
    })
    with service._connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
            ("user", "person@business-domain.example", service._now_iso(), "telegram"),
        )
    monitor = service.create_monitor("user", "Site", "example.com", ["scheduled_scan"], confirmed_authorised=True)
    service._run_scheduled_scan(monitor["id"])
    service._run_scheduled_scan(monitor["id"])
    incidents = [x for x in service.list_incidents("user") if x["kind"] == "scheduled_scan"]
    assert len(incidents) == 1
    assert incidents[0]["severity"] == "high"
    assert incidents[0]["evidence"]["total_findings"] == 2
    assert len(incidents[0]["evidence"]["findings"]) == 2


def test_telegram_notification_and_webhook_chat_linking(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.config import settings

    monkeypatch.setattr(settings, "telegram_bot_token", "test-secret-token")
    monkeypatch.setattr(settings, "telegram_webhook_secret", "webhook-secret")
    calls = []

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"ok": True}

    def fake_post(url, json, timeout):
        calls.append((url, json, timeout))
        return FakeResponse()

    monkeypatch.setattr(service.httpx, "post", fake_post)
    assert service.send_telegram("12345", "Website down") is True
    assert calls[0][1]["chat_id"] == "12345"
    assert calls[0][1]["text"] == "Website down"
    assert service.verify_telegram_webhook_secret("webhook-secret") is True
    assert service.verify_telegram_webhook_secret("wrong") is False

    with service._connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
            ("user", "person@business-domain.example", service._now_iso(), "telegram"),
        )
    link = service.create_telegram_link("user")
    update = {"message": {"chat": {"id": 987654}, "text": f"/start {link['code']}"}}
    assert service.handle_telegram_update(update) is True
    with service._connect() as con:
        row = con.execute("SELECT telegram_chat_id FROM user_monitoring_users WHERE id='user'").fetchone()
    assert row["telegram_chat_id"] == "987654"


def test_telegram_is_used_for_new_incidents(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    with service._connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
            ("user", "person@business-domain.example", service._now_iso(), "telegram"),
        )
        con.execute("UPDATE user_monitoring_users SET telegram_chat_id='12345' WHERE id='user'")
    monitor = service.create_monitor("user", "Site", "example.com", ["up_down"], confirmed_authorised=True)
    raw = service.get_monitor(monitor["id"], "user")
    sent = []
    monkeypatch.setattr(service, "send_telegram", lambda chat_id, text: sent.append((chat_id, text)) or True)

    service._create_incident(raw, "availability", "high", "example.com is down.", {})
    assert sent and sent[0][0] == "12345"
    incident = service.list_incidents("user")[0]
    assert incident["notification_status"] == "sent"
    details = incident["notification_detail"]
    assert details[0]["channel"] == "telegram" and details[0]["sent"] is True


def test_admin_links_open_the_admin_dashboard(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "admin_emails", "boss@company.example")
    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append((recipient, subject, body)) or True)

    service.request_magic_link("boss@company.example")
    assert "/admin.html?magic=" in sent[0][2]
    user, _ = service.verify_magic_link(re.search(r"magic=([A-Za-z0-9_-]+)", sent[0][2]).group(1))
    assert user["is_admin"] is True
    service.request_password_reset("boss@company.example")
    assert "/admin.html?reset=" in sent[1][2]

    service.request_magic_link("person@company.example")
    assert "/monitor.html?magic=" in sent[2][2]
    user, _ = service.verify_magic_link(re.search(r"magic=([A-Za-z0-9_-]+)", sent[2][2]).group(1))
    assert user["is_admin"] is False


def test_scheduler_guard_accepts_vercel_cron_secret(monkeypatch):
    from fastapi import HTTPException
    from app.user_monitoring_api import scheduler_guard

    monkeypatch.setenv("CRON_SECRET", "cron-secret-for-tests")
    assert scheduler_guard(x_cybershield_token="",
                           authorization="Bearer cron-secret-for-tests") is None
    for header in ("", "Bearer wrong", "Basic cron-secret-for-tests"):
        try:
            scheduler_guard(x_cybershield_token="", authorization=header)
        except HTTPException as exc:
            assert exc.status_code == 403
        else:
            raise AssertionError(f"accepted {header!r}")


def test_scheduler_state_reports_vercel_cron(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.delenv("CRON_SECRET", raising=False)
    assert service.scheduler_state() == "disabled_on_vercel"
    monkeypatch.setenv("CRON_SECRET", "x")
    assert service.scheduler_state() == "vercel_cron"
