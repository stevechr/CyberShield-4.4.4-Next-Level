import hashlib
import hmac
import json
import re
import time

import pytest

import app.user_monitoring as service
from app import billing


def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "_DB", str(tmp_path / "monitoring.sqlite3"))
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    service.init_db()


def make_user(user_id="user", email="person@example.com", channel="email"):
    with service._connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
            (user_id, email, service._now_iso(), channel),
        )


def test_unverified_monitor_does_not_run_checks(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", True)
    make_user()
    probed = []
    monkeypatch.setattr(service, "resolve_public", lambda host: probed.append(host) or ["93.184.216.34"])
    monitor = service.create_monitor("user", "Site", "example.com", ["up_down"], confirmed_authorised=True)
    assert monitor["verified"] is False
    assert monitor["verification"]["dns_name"] == "_cybershield-challenge.example.com"
    assert monitor["verification"]["dns_value"].startswith("cybershield-verify=")

    service._check_monitor(monitor["id"])
    assert probed == []

    with pytest.raises(ValueError, match="Verify"):
        service.run_monitor_now(monitor["id"], "user")


def test_dns_verification_requires_matching_txt_record(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", True)
    make_user()
    monitor = service.create_monitor("user", "Site", "www.example.com", ["up_down"], confirmed_authorised=True)
    token = service.get_monitor(monitor["id"], "user")["verification_token"]
    looked_up = []

    monkeypatch.setattr(service, "_dns_txt_values", lambda name: looked_up.append(name) or ["cybershield-verify=wrong"])
    with pytest.raises(ValueError, match="TXT record not found"):
        service.verify_monitor_dns(monitor["id"], "user")
    assert looked_up == ["_cybershield-challenge.www.example.com"]

    monkeypatch.setattr(service, "_dns_txt_values", lambda name: [f"cybershield-verify={token}"])
    verified = service.verify_monitor_dns(monitor["id"], "user")
    assert verified["verified"] is True
    assert verified["verification_method"] == "dns"


def test_email_verification_needs_domain_address_and_correct_code(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", True)
    make_user(email="person@example.com")
    monitor = service.create_monitor("user", "Site", "example.com", ["up_down"], confirmed_authorised=True)
    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append((recipient, body)) or True)

    with pytest.raises(ValueError, match="own domain"):
        service.send_domain_verification_email(monitor["id"], "user", "someone@gmail.com")

    result = service.send_domain_verification_email(monitor["id"], "user", "Admin@Example.com")
    assert result["email_sent"] is True
    assert sent[0][0] == "admin@example.com"
    code = re.search(r"code is: (\d{6})", sent[0][1]).group(1)
    wrong = "111111" if code != "111111" else "222222"

    with pytest.raises(ValueError, match="Incorrect"):
        service.confirm_domain_verification_email(monitor["id"], "user", wrong)
    verified = service.confirm_domain_verification_email(monitor["id"], "user", code)
    assert verified["verified"] is True
    assert verified["verification_method"] == "email"


def test_email_is_sent_for_incidents_only_not_healthy_checks(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", False)
    make_user(channel="email")
    monitor = service.create_monitor("user", "Site", "example.com", ["up_down"], confirmed_authorised=True)
    sent = []
    monkeypatch.setattr(service, "_send_email", lambda recipient, subject, body: sent.append(subject) or True)
    monkeypatch.setattr(service, "resolve_public", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(service, "_probe_availability", lambda *args: (True, 200, 20))

    service._check_monitor(monitor["id"])
    service._check_monitor(monitor["id"])
    assert sent == []

    monkeypatch.setattr(service, "_probe_availability", lambda *args: (False, None, None))
    service._check_monitor(monitor["id"])
    assert len(sent) == 1
    assert "availability" in sent[0]

    # A repeated down check does not send the same incident twice.
    service._check_monitor(monitor["id"])
    assert len(sent) == 1


def _signed(secret, payload, timestamp=None):
    timestamp = timestamp or int(time.time())
    digest = hmac.new(secret.encode(), f"{timestamp}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def test_stripe_webhook_signature_and_plan_activation(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    make_user("user", "person@example.com")
    secret = "whsec_test"
    payload = json.dumps({
        "type": "checkout.session.completed",
        "data": {"object": {
            "client_reference_id": "user",
            "customer": "cus_123",
            "subscription": "sub_123",
            "metadata": {"user_id": "user"},
        }},
    }).encode()
    header = _signed(secret, payload)

    assert billing.verify_webhook_signature(payload, header, secret) is True
    assert billing.verify_webhook_signature(payload + b" ", header, secret) is False
    assert billing.verify_webhook_signature(payload, header, "other-secret") is False
    stale = _signed(secret, payload, timestamp=int(time.time()) - 3600)
    assert billing.verify_webhook_signature(payload, stale, secret) is False

    result = billing.apply_event(json.loads(payload))
    assert result["handled"] is True
    assert result["plan"]["active"] is True

    canceled = {
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": "sub_123", "customer": "cus_123", "status": "canceled"}},
    }
    result = billing.apply_event(canceled)
    assert result["handled"] is True
    assert result["plan"]["active"] is False


def test_checks_are_gated_until_plan_is_active(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", False)
    monkeypatch.setattr(service.settings, "monitoring_require_plan", True)
    make_user()
    monitor = service.create_monitor("user", "Site", "example.com", ["up_down"], confirmed_authorised=True)
    probed = []
    monkeypatch.setattr(service, "resolve_public", lambda host: probed.append(host) or ["93.184.216.34"])
    monkeypatch.setattr(service, "_probe_availability", lambda *args: (True, 200, 20))

    service._check_monitor(monitor["id"])
    assert probed == []

    with pytest.raises(ValueError, match="plan"):
        service.run_monitor_now(monitor["id"], "user")

    service.set_user_plan("user", "monitoring", "active", time.time() + 3600)
    service._check_monitor(monitor["id"])
    assert probed == ["example.com"]
