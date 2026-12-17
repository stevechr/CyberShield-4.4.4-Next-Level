import base64
import time

import pytest

import app.two_factor as two_factor
from app import user_monitoring as service


def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "_DB", str(tmp_path / "user-monitoring.sqlite3"))
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    service.init_db()


def test_hotp_matches_rfc_vectors():
    # RFC 4226 appendix D: the shared secret is the ASCII "12345678901234567890".
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert two_factor.code_at(secret, 0) == "755224"
    assert two_factor.code_at(secret, 1) == "287082"
    assert two_factor.code_at(secret, 2) == "359152"


def test_setup_enable_and_login_challenge(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = service.admin_create_account(
        "bootstrap@local", "person@company.example", "old-password-123"
    )["id"]

    setup = service.start_two_factor_setup(user_id)
    assert setup["secret"]
    assert setup["otpauth_uri"].startswith("otpauth://totp/")
    assert setup["qr"].startswith("data:image/svg+xml;base64,")
    code = two_factor.code_at(setup["secret"], int(time.time() // 30))
    enabled = service.enable_two_factor(user_id, code)
    assert enabled["enabled"] is True
    assert len(enabled["recovery_codes"]) == 10

    with pytest.raises(service.SecondFactorRequired) as caught:
        service.password_login("person@company.example", "old-password-123")
    challenge = caught.value.challenge
    assert caught.value.user["two_factor"] is True

    with pytest.raises(ValueError):
        service.complete_two_factor(challenge, "000000")

    user, session = service.complete_two_factor(challenge, enabled["recovery_codes"][0])
    assert user["id"] == user_id
    assert service.user_from_session(session)["id"] == user_id

    # A recovery code works once: a new challenge refuses the same code.
    with pytest.raises(service.SecondFactorRequired) as again:
        service.password_login("person@company.example", "old-password-123")
    with pytest.raises(ValueError):
        service.complete_two_factor(again.value.challenge, enabled["recovery_codes"][0])


def test_used_time_step_cannot_be_replayed(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = service.admin_create_account(
        "bootstrap@local", "person@company.example", "old-password-123"
    )["id"]
    setup = service.start_two_factor_setup(user_id)
    step = int(time.time() // 30)
    code = two_factor.code_at(setup["secret"], step)
    service.enable_two_factor(user_id, code)
    assert two_factor.verify(setup["secret"], code, last_step=step) is None


def test_challenge_expires(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = service.admin_create_account(
        "bootstrap@local", "person@company.example", "old-password-123"
    )["id"]
    setup = service.start_two_factor_setup(user_id)
    service.enable_two_factor(user_id, two_factor.code_at(setup["secret"], int(time.time() // 30)))
    with pytest.raises(service.SecondFactorRequired) as caught:
        service.password_login("person@company.example", "old-password-123")
    with service._connect() as con:
        con.execute("UPDATE user_monitoring_2fa_challenges SET expires_at=0")
    with pytest.raises(ValueError):
        service.complete_two_factor(caught.value.challenge, "123456")


def test_admin_can_reset_two_factor(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = service.admin_create_account(
        "bootstrap@local", "person@company.example", "old-password-123"
    )["id"]
    setup = service.start_two_factor_setup(user_id)
    service.enable_two_factor(user_id, two_factor.code_at(setup["secret"], int(time.time() // 30)))

    result = service.admin_reset_two_factor("boss@company.example", user_id)
    assert result == {"email": "person@company.example", "two_factor": False}
    user, _ = service.password_login("person@company.example", "old-password-123")
    assert user["two_factor"] is False


def test_disable_requires_a_valid_code(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = service.admin_create_account(
        "bootstrap@local", "person@company.example", "old-password-123"
    )["id"]
    setup = service.start_two_factor_setup(user_id)
    enabled = service.enable_two_factor(user_id, two_factor.code_at(setup["secret"], int(time.time() // 30)))

    with pytest.raises(ValueError):
        service.disable_two_factor(user_id, "000000")
    assert service.disable_two_factor(user_id, enabled["recovery_codes"][1]) == {"enabled": False}
    user, _ = service.password_login("person@company.example", "old-password-123")
    assert user["two_factor"] is False


def test_two_factor_api_challenge_then_session(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from fastapi.testclient import TestClient
    from app.main import app

    user_id = service.admin_create_account(
        "bootstrap@local", "person@company.example", "old-password-123"
    )["id"]
    setup = service.start_two_factor_setup(user_id)
    enabled = service.enable_two_factor(
        user_id, two_factor.code_at(setup["secret"], int(time.time() // 30))
    )

    client = TestClient(app)
    first = client.post(
        "/api/user-monitoring/auth/password",
        json={"email": "person@company.example", "password": "old-password-123"},
    )
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["two_factor_required"] is True
    assert service.SESSION_COOKIE not in client.cookies

    done = client.post(
        "/api/user-monitoring/auth/2fa",
        json={"challenge": body["challenge"], "code": enabled["recovery_codes"][2]},
    )
    assert done.status_code == 200, done.text
    assert done.json()["user"]["email"] == "person@company.example"
    assert service.SESSION_COOKIE in client.cookies


def test_only_the_current_session_survives_enabling(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = service.admin_create_account(
        "bootstrap@local", "person@company.example", "old-password-123"
    )["id"]
    _, older = service.password_login("person@company.example", "old-password-123")
    _, current = service.password_login("person@company.example", "old-password-123")

    service.destroy_other_sessions(user_id, current)

    assert service.user_from_session(older) is None
    assert service.user_from_session(current)["id"] == user_id
