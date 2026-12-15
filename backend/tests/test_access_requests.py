import app.user_monitoring as service


def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "_DB", str(tmp_path / "requests.sqlite3"))
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    service.init_db()


def test_request_is_stored_and_mailed_to_the_operator(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr(service.settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(service.settings, "smtp_from", "operator@example.com")
    monkeypatch.setattr(service.settings, "smtp_user", "operator@example.com")
    monkeypatch.setattr(service.settings, "smtp_password", "secret")
    monkeypatch.setattr(service.settings, "alert_email", "owner@example.com")
    monkeypatch.setattr(service, "_send_email", lambda to, subject, body: sent.append((to, subject, body)) or True)

    result = service.create_access_request("Requester@Example.com", "standard-scan", "scan example.org")
    assert result == {"ok": True, "email_sent": True, "feature": "Standard web scan"}

    # The notice goes to the operator, and the reply names the requester.
    assert sent[0][0] == "owner@example.com"
    assert "requester@example.com" in sent[0][2]
    # The operator address is never echoed back to the requester.
    assert "owner@example.com" not in str(result)

    with service._connect() as con:
        row = con.execute("SELECT * FROM user_monitoring_access_requests").fetchone()
    assert row["email"] == "requester@example.com"
    assert row["feature"] == "standard-scan"
    assert row["note"] == "scan example.org"


def test_request_rejects_bad_input(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    for email, feature in (("not-an-email", "standard-scan"), ("a@b.com", "unknown-feature")):
        try:
            service.create_access_request(email, feature)
        except ValueError:
            pass
        else:
            raise AssertionError((email, feature))


def test_request_endpoint_works_and_hides_operator_address(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "alert_email", "owner@example.com")
    from app.main import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.post(
        "/api/access-requests",
        json={"email": "person@example.com", "feature": "advanced-scan", "note": "demo"},
    )
    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert "owner@example.com" not in response.text

    options = client.get("/api/access-requests/options").json()
    assert "standard-scan" in options["features"]
    assert client.post("/api/access-requests", json={"email": "bad", "feature": "standard-scan"}).status_code == 400
