from urllib.parse import parse_qs

import pytest

from app import authenticated_scan as auth
from app import free_scan_api
from fastapi import FastAPI
from fastapi.testclient import TestClient


def test_login_scan_uses_credentials_only_for_request_and_returns_sanitized_result(monkeypatch):
    password = "never-return-this-password"
    username = "test-owner@example.com"
    calls = []

    def fake_request(host, ip, method, url, body, cookies):
        calls.append((method, url, body, dict(cookies)))
        if method == "GET" and url.endswith("/login"):
            return {"status": 200, "headers": [], "truncated": False,
                    "body": '<form method="post" action="/session"><input type="email" name="email">'
                            '<input type="password" name="password"><input type="hidden" name="csrf" value="csrf-value"></form>'}
        if method == "POST":
            values = parse_qs(body.decode())
            assert values["email"] == [username]
            assert values["password"] == [password]
            assert values["csrf"] == ["csrf-value"]
            return {"status": 302, "headers": [("Location", "/account"), ("Set-Cookie", "session=session-secret; Path=/; HttpOnly")], "truncated": False, "body": ""}
        assert method == "GET" and url.endswith("/account")
        assert cookies == {"session": "session-secret"}
        return {"status": 200, "headers": [("Content-Security-Policy", "default-src 'self'")],
                "truncated": False, "body": "Account overview"}

    monkeypatch.setattr(auth, "_request_pinned", fake_request)
    result = auth.run_authenticated_page_check("example.com", "1.1.1.1", "https://example.com/login",
        username, password, "/account", success_text="Account overview")
    serialized = repr(result)
    assert result["status"] == "verified_by_success_text"
    assert result["success_text_matched"] is True
    assert "password" not in serialized.lower()
    assert password not in serialized and username not in serialized and "session-secret" not in serialized
    assert "csrf-value" not in serialized
    assert len(calls) == 4  # login page, form POST, same-host redirect, protected page


def test_authenticated_checks_report_anonymous_and_bola_without_other_users_data(monkeypatch):
    long_page = "Order details " + "x" * 200
    calls = []

    def fake_request(host, ip, method, url, body, cookies):
        calls.append((method, url, dict(cookies)))
        if method == "GET" and url.endswith("/login"):
            return {"status": 200, "headers": [], "truncated": False,
                    "body": '<form method="post" action="/session"><input type="email" name="email">'
                            '<input type="password" name="password"></form>'}
        if method == "POST":
            return {"status": 302, "headers": [("Location", "/account"), ("Set-Cookie", "session=s1; Path=/")],
                    "truncated": False, "body": ""}
        if url.endswith("/account"):
            return {"status": 200, "headers": [("Content-Security-Policy", "default-src 'self'"),
                                               ("X-Content-Type-Options", "nosniff"),
                                               ("Referrer-Policy", "no-referrer")],
                    "truncated": False, "body": '<a href="/orders/123">Your order</a>'}
        if url.endswith("/orders/123"):
            return {"status": 200, "headers": [], "truncated": False, "body": long_page}
        if url.endswith("/orders/987654321012"):
            return {"status": 200, "headers": [], "truncated": False, "body": "Order " + "y" * 100}
        return {"status": 404, "headers": [], "truncated": False, "body": "not found"}

    monkeypatch.setattr(auth, "_request_pinned", fake_request)
    result = auth.run_authenticated_page_check("example.com", "1.1.1.1", "https://example.com/login",
        "owner@example.com", "never-return-this-password", "/account")
    summary = result["authorization_checks"]
    assert summary["candidates_tested"] == 1
    assert summary["anonymous_accessible"] == ["https://example.com/orders/{id}"]
    assert summary["bola_candidates"] == ["https://example.com/orders/{id}"]
    check_ids = {finding["check_id"] for finding in result["findings"]}
    assert {"AUTHZ-ANON-001", "AUTHZ-BOLA-001"} <= check_ids
    serialized = repr(result)
    assert "Order details" not in serialized and "987654321012" not in serialized
    assert "never-return-this-password" not in serialized and "s1" not in serialized
    assert all(method in ("GET", "POST") for method, _, _ in calls)


def test_login_scan_rejects_cross_host_and_malformed_urls_before_credentials(monkeypatch):
    def fail_if_requested(*args, **kwargs):
        pytest.fail("No HTTP request should happen for invalid URL")

    monkeypatch.setattr(auth, "_request_pinned", fail_if_requested)
    with pytest.raises(ValueError, match="exact scanned hostname"):
        auth.run_authenticated_page_check("example.com", "1.1.1.1", "https://evil.example/login", "u", "p")
    with pytest.raises(ValueError):
        auth._validated_page_url("https://example.com:bad/login", "example.com")


def test_scan_api_keeps_login_credentials_out_of_result(monkeypatch):
    username, password = "owner@example.com", "never-return-this-password"
    monkeypatch.setattr(free_scan_api, "client_ip", lambda _request: "192.0.2.10")
    monkeypatch.setattr(free_scan_api, "enforce_rate_limit", lambda _ip: None)
    monkeypatch.setattr(free_scan_api, "enforce", lambda *args, **kwargs: None)
    monkeypatch.setattr(free_scan_api, "run_safe_assessment", lambda _host: {"primary_ip": "1.1.1.1", "findings": []})
    monkeypatch.setattr(free_scan_api, "run_authenticated_page_check", lambda *args, **kwargs: {
        "status": "verified_by_success_text", "protected_path": "/account", "findings": [],
        "success_text_matched": True, "limitations": []})
    app = FastAPI()
    app.include_router(free_scan_api.router)
    with TestClient(app, base_url="http://localhost") as client:
        response = client.post("/api/free-scan", json={
            "hostname": "example.com", "confirmed_authorised": True,
            "login": {"login_url": "https://example.com/login", "username": username,
                      "password": password, "protected_path": "/account"},
        })
    assert response.status_code == 200
    assert response.json()["result"]["authenticated_page"]["status"] == "verified_by_success_text"
    assert username not in response.text and password not in response.text
