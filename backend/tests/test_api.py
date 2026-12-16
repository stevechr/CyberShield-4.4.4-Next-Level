"""API tests for the free, account-less build."""
import io
import zipfile
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.scanner import UnsafeTarget, detect_cms, detect_hosting, extract_hostname_from_target, extract_site_info


def client():
    return TestClient(app, base_url="http://localhost")


def test_source_zip_scan_endpoint_returns_findings_and_coverage():
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("src/app.py", 'API_KEY = "real-secret-value-123456"\nos.system(user_input)\n')
        zf.writestr("package.json", '{"dependencies": {}}')
        zf.writestr("../outside.py", "print('unsafe path')")

    response = client().post(
        "/api/source-scan",
        files={"file": ("source.zip", archive.getvalue(), "application/zip")},
        data={"profile": "deep"},
    )
    assert response.status_code == 200
    report = response.json()
    assert report["files_scanned"] == 2
    assert report["coverage"] == "partial"
    assert "real-secret-value-123456" not in response.text
    assert any(item["check_id"] == "SEC-SECRET-003" for item in report["findings"])
    assert any(item["check_id"] == "SEC-CODE-001" for item in report["findings"])
    assert any(item["check_id"] == "SRC-ARCHIVE-001" for item in report["findings"])


def test_source_zip_scan_rejects_non_zip_upload():
    response = client().post(
        "/api/source-scan",
        files={"file": ("source.txt", b"not a zip", "text/plain")},
        data={"profile": "deep"},
    )
    assert response.status_code == 422


def test_extract_hostname_from_target():
    assert extract_hostname_from_target("https://Example.COM/login?next=/") == "example.com"
    assert extract_hostname_from_target("http://sub.example.com:8443") == "sub.example.com"
    for bad in ("ftp://example.com", "https://user:pass@example.com", "https://127.0.0.1", "http://localhost"):
        with pytest.raises(UnsafeTarget):
            extract_hostname_from_target(bad)


def test_detect_cms_hosting_and_site_info():
    cms = detect_cms({"server": "nginx", "cf-ray": "abc"}, '<link href="/wp-content/themes/x.css"><script src="/wp-includes/a.js"></script>')
    assert cms["name"] == "WordPress" and "Cloudflare" in cms["technologies"]
    assert detect_hosting("1.1.1.1", {"cf-ray": "123"})["provider"] == "Cloudflare"
    info = extract_site_info('<title>Official Site</title><meta name="description" content="Explore the official website for news, operations, careers, events, history, and continuous updates on national programs and services.">')
    assert info["title"] == "Official Site" and len(info["description"]) <= 110


def test_security_headers_present():
    with client() as c:
        r = c.get("/health/live")
        assert r.status_code == 200
        assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
        assert r.headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.parametrize("path", [
    "/api/auth/login", "/api/auth/register", "/api/admin/metrics", "/api/billing/plans",
    "/api/pay-scan", "/api/monitor-247/plans",
    "/api/public/leads", "/api/support/tickets",
])
def test_accounts_admin_billing_and_licensing_are_gone(path):
    with client() as c:
        assert c.get(path).status_code in (404, 405)
        assert c.post(path, json={}).status_code in (404, 405)


def _fake_result():
    return {
        "hostname": "example.com", "primary_ip": "93.184.216.34", "checks": [],
        "findings": [{"title": t, "severity": s, "description": "d", "recommendation": "r"}
                     for t, s in [("i", "info"), ("c", "critical"), ("m", "medium"), ("h", "high"), ("l", "low")]],
    }


def test_free_scan_requires_confirmation_and_sorts_findings(monkeypatch):
    import app.free_scan_api as fsa
    monkeypatch.setattr(fsa, "run_safe_assessment", lambda host: _fake_result())
    with client() as c:
        assert c.post("/api/free-scan", json={"hostname": "example.com"}).status_code == 400
        r = c.post("/api/free-scan", json={"hostname": "https://example.com", "confirmed_authorised": True})
        assert r.status_code == 200
        assert [f["severity"] for f in r.json()["result"]["findings"]] == ["critical", "high", "medium", "low", "info"]
        assert r.json()["scope"] == "basic"


def test_free_scan_scopes_map_to_deep_tiers(monkeypatch):
    import app.free_scan_api as fsa
    seen = []
    monkeypatch.setattr(fsa, "run_safe_assessment", lambda host: _fake_result())
    monkeypatch.setattr(fsa, "run_deep_va", lambda host, tier, res: (seen.append(tier), res)[1])
    with client() as c:
        for scope in ("basic", "standard", "advanced"):
            r = c.post("/api/free-scan", json={"hostname": "example.com", "scope": scope, "confirmed_authorised": True})
            assert r.status_code == 200, r.text
        # The old scope names stay accepted as aliases.
        for scope in ("baseline", "deep", "full"):
            r = c.post("/api/free-scan", json={"hostname": "example.com", "scope": scope, "confirmed_authorised": True})
            assert r.status_code == 200, r.text
        assert c.post("/api/free-scan", json={"hostname": "example.com", "scope": "bogus", "confirmed_authorised": True}).status_code == 422
    assert seen == ["standard-scan", "advanced-scan", "standard-scan", "advanced-scan"]


def test_free_scan_requires_sign_in_once_login_is_configured(monkeypatch):
    import app.free_scan_api as fsa
    from app.config import settings
    monkeypatch.setattr(settings, "google_client_id", "client-id.apps.googleusercontent.com")
    monkeypatch.setattr(settings, "google_client_secret", "client-secret")
    monkeypatch.setattr(fsa.accounts, "user_from_session", lambda token: None)
    monkeypatch.setattr(fsa, "run_safe_assessment", lambda host: _fake_result())
    with client() as c:
        status = c.get("/api/free-scan/status").json()
        assert status["sign_in_required"] is True
        assert status["google_login_configured"] is True
        r = c.post("/api/free-scan", json={"hostname": "example.com", "confirmed_authorised": True})
        assert r.status_code == 401
        assert "Sign in" in r.json()["detail"]


def _fake_scan_allowance(monkeypatch, fsa, used):
    def reserve(user_id, allowance):
        if used["n"] >= allowance:
            return False
        used["n"] += 1
        return True
    monkeypatch.setattr(fsa.accounts, "reserve_scan", reserve)
    monkeypatch.setattr(fsa.accounts, "refund_scan", lambda user_id: used.__setitem__("n", max(used["n"] - 1, 0)))
    monkeypatch.setattr(fsa.accounts, "scans_used", lambda user_id: used["n"])


def test_free_scan_allows_a_signed_in_user(monkeypatch):
    import app.free_scan_api as fsa
    from app.config import settings
    monkeypatch.setattr(settings, "google_client_id", "client-id.apps.googleusercontent.com")
    monkeypatch.setattr(settings, "google_client_secret", "client-secret")
    monkeypatch.setattr(fsa.accounts, "user_from_session",
                        lambda token: {"id": "u1", "email": "person@gmail.com"} if token else None)
    _fake_scan_allowance(monkeypatch, fsa, {"n": 0})
    monkeypatch.setattr(fsa, "run_safe_assessment", lambda host: _fake_result())
    with client() as c:
        c.cookies.set("monitor_session", "session-token")
        r = c.post("/api/free-scan", json={"hostname": "example.com", "confirmed_authorised": True})
        assert r.status_code == 200, r.text


def test_one_free_scan_per_signed_in_account(monkeypatch):
    import app.free_scan_api as fsa
    from app.config import settings
    monkeypatch.setattr(settings, "google_client_id", "client-id.apps.googleusercontent.com")
    monkeypatch.setattr(settings, "google_client_secret", "client-secret")
    monkeypatch.setattr(settings, "scan_free_allowance", 1)
    monkeypatch.setattr(fsa.accounts, "user_from_session",
                        lambda token: {"id": "u1", "email": "person@gmail.com"} if token else None)
    used = {"n": 0}
    _fake_scan_allowance(monkeypatch, fsa, used)
    monkeypatch.setattr(fsa, "run_safe_assessment", lambda host: _fake_result())
    with client() as c:
        c.cookies.set("monitor_session", "session-token")
        first = c.post("/api/free-scan", json={"hostname": "example.com", "confirmed_authorised": True})
        assert first.status_code == 200
        assert first.json()["scans_remaining"] == 0
        assert c.get("/api/free-scan/status").json()["scans_remaining"] == 0
        second = c.post("/api/free-scan", json={"hostname": "example.com", "confirmed_authorised": True})
        assert second.status_code == 429
        assert "free scan is used" in second.json()["detail"]


def test_failed_scan_does_not_use_the_free_scan(monkeypatch):
    import app.free_scan_api as fsa
    from app.config import settings
    monkeypatch.setattr(settings, "google_client_id", "client-id.apps.googleusercontent.com")
    monkeypatch.setattr(settings, "google_client_secret", "client-secret")
    monkeypatch.setattr(settings, "scan_free_allowance", 1)
    monkeypatch.setattr(fsa.accounts, "user_from_session",
                        lambda token: {"id": "u1", "email": "person@gmail.com"} if token else None)
    used = {"n": 0}
    _fake_scan_allowance(monkeypatch, fsa, used)

    def boom(host):
        raise RuntimeError("boom")

    monkeypatch.setattr(fsa, "run_safe_assessment", boom)
    with client() as c:
        c.cookies.set("monitor_session", "session-token")
        assert c.post("/api/free-scan", json={"hostname": "example.com", "confirmed_authorised": True}).status_code == 502
    assert used["n"] == 0


def test_optional_email_domain_restriction(monkeypatch):
    import app.free_scan_api as fsa
    from app.config import settings
    monkeypatch.setattr(settings, "google_client_id", "client-id.apps.googleusercontent.com")
    monkeypatch.setattr(settings, "google_client_secret", "client-secret")
    monkeypatch.setattr(settings, "scan_allowed_email_domains", "gmail.com")
    monkeypatch.setattr(fsa.accounts, "user_from_session",
                        lambda token: {"id": "u1", "email": "person@company.com"} if token else None)
    with client() as c:
        c.cookies.set("monitor_session", "session-token")
        r = c.post("/api/free-scan", json={"hostname": "example.com", "confirmed_authorised": True})
        assert r.status_code == 403


def test_private_targets_are_rejected():
    with client() as c:
        for host in ("localhost", "127.0.0.1", "http://192.168.1.1/"):
            r = c.post("/api/free-scan", json={"hostname": host, "confirmed_authorised": True})
            assert r.status_code == 422


def test_heavy_scans_are_rate_limited(monkeypatch):
    import app.free_scan_api as fsa
    from app.config import settings
    from app import ratelimit
    ratelimit._BUCKETS.clear()
    monkeypatch.setattr(settings, "heavy_scan_per_hour", 2)
    monkeypatch.setattr(fsa, "run_safe_assessment", lambda host: _fake_result())
    monkeypatch.setattr(fsa, "run_deep_va", lambda host, tier, res: res)
    with client() as c:
        codes = [c.post("/api/free-scan", json={"hostname": "example.com", "scope": "full", "confirmed_authorised": True}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    ratelimit._BUCKETS.clear()


def test_spoofed_forwarded_for_cannot_dodge_rate_limit(monkeypatch):
    from starlette.requests import Request
    from app.config import settings
    monkeypatch.setattr(settings, "trusted_proxy_count", 1)
    from app.ratelimit import client_ip
    req = Request({"type": "http", "headers": [(b"x-forwarded-for", b"6.6.6.6, 203.0.113.9")], "client": ("10.0.0.1", 1)})
    assert client_ip(req) == "203.0.113.9"  # entry added by our own proxy, not the client-supplied one


def test_url_checker_file_scanner_and_email_security(monkeypatch):
    import app.tools_api as tools
    with client() as c:
        r_bad = c.post("/api/tools/url-check", json={"url": "http://192.168.1.50/paypal/login/verify"})
        assert r_bad.status_code == 422  # private/internal destinations are rejected, not probed
        monkeypatch.setattr(tools, "resolve_public", lambda h: ["93.184.216.34"])
        assert c.post("/api/tools/url-check", json={"url": "https://example.com"}).json()["hostname"] == "example.com"
        clean_candidate = c.post("/api/tools/file-scan", files={"file": ("n.txt", b"hello", "text/plain")}).json()
        assert clean_candidate["verdict"] == "inconclusive"  # no signature engine: never claim clean
        assert clean_candidate["scan_coverage"] == "heuristic_only"
        eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        assert c.post("/api/tools/file-scan", files={"file": ("e.txt", eicar, "text/plain")}).json()["verdict"] == "malicious"
        assert c.post("/api/tools/file-scan", files={"file": ("invoice.pdf.exe", b"MZ\x90\x00x", "application/octet-stream")}).json()["verdict"] == "malicious"
        r = c.post("/api/tools/email-security", json={"domain": "example.com"})
        assert r.status_code == 200 and "spf" in r.json() and "dmarc" in r.json()


def test_breach_check_reports_breaches_without_echoing_email(monkeypatch):
    import app.tools_api as tools
    from app.ratelimit import _BUCKETS
    _BUCKETS.clear()
    seen = {}

    def fake_json(url):
        seen["url"] = url
        return {"breaches": [["Adobe", "LinkedIn"], ["Adobe"]], "status": "success"}

    monkeypatch.setattr(tools, "_fetch_json", fake_json)
    with client() as c:
        r = c.post("/api/tools/breach-check", json={"email": "User@Example.com"})
    assert r.status_code == 200
    body = r.json()
    assert body["found"] is True and body["breach_count"] == 2
    assert body["breaches"] == ["Adobe", "LinkedIn"]
    assert "user@example.com" not in r.text.lower()
    assert seen["url"].endswith("user%40example.com")
    _BUCKETS.clear()


def test_breach_check_not_found_and_invalid_email(monkeypatch):
    import app.tools_api as tools
    from app.ratelimit import _BUCKETS
    _BUCKETS.clear()
    monkeypatch.setattr(tools, "_fetch_json", lambda url: {"Error": "Not found"})
    with client() as c:
        body = c.post("/api/tools/breach-check", json={"email": "nobody@example.org"}).json()
        assert body["found"] is False and body["breach_count"] == 0 and body["verdict"] == "not_found"
        assert c.post("/api/tools/breach-check", json={"email": "not-an-email"}).status_code == 422
        assert c.post("/api/tools/breach-check", json={"email": "a@b"}).status_code == 422
    _BUCKETS.clear()


def test_breach_check_fails_closed_when_lookup_is_unavailable(monkeypatch):
    import app.tools_api as tools
    from app.ratelimit import _BUCKETS
    _BUCKETS.clear()

    def boom(url):
        raise OSError("no route")

    monkeypatch.setattr(tools, "_fetch_json", boom)
    with client() as c:
        r = c.post("/api/tools/breach-check", json={"email": "user@example.com"})
        assert r.status_code == 502
        assert "example.com" not in r.text
    _BUCKETS.clear()


def test_pwned_password_range_only_accepts_sha1_prefix(monkeypatch):
    import app.tools_api as tools
    from app.ratelimit import _BUCKETS
    _BUCKETS.clear()
    seen = {}

    def fake_text(url):
        seen["url"] = url
        return "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n003D68EB55068C33ACE09247EE4C639306B:42\r\nnot-a-line"

    monkeypatch.setattr(tools, "_fetch_text", fake_text)
    with client() as c:
        r = c.get("/api/tools/pwned-password/21bd1")
        assert r.status_code == 200
        body = r.json()
        assert body["prefix"] == "21BD1"
        assert body["suffixes"]["003D68EB55068C33ACE09247EE4C639306B"] == 42
        assert seen["url"].endswith("/21BD1")
        for bad in ("XY", "GGGGG", "21BD12"):
            assert c.get(f"/api/tools/pwned-password/{bad}").status_code == 422
    _BUCKETS.clear()


def test_desktop_downloads_and_version(tmp_path, monkeypatch):
    import app.user_monitoring as accounts
    from app.config import settings
    from app.desktop_api import (
        LINUX_CHECKSUM_PATH, LINUX_VA_MEMBER, SETUP_RELEASE_URL,
        VA_LINUX_RELEASE_URL, WINDOWS_CHECKSUM_PATH,
        _sha256_from_manifest,
    )
    monkeypatch.setattr(accounts, "_DB", str(tmp_path / "monitoring.sqlite3"))
    monkeypatch.setattr(accounts, "_LOGIN_RATE", {})
    monkeypatch.setattr(settings, "app_env", "development")
    accounts.init_db()
    with client() as c:
        v = c.get("/api/desktop/version").json()
        assert v["free"] is True
        assert "script_sha256" not in v and "agent" not in v
        assert set(v["download_urls"]) == {"windows_setup", "linux"}
        assert "build_sha256" not in v
        assert v["linux_build_sha256"] == _sha256_from_manifest(LINUX_CHECKSUM_PATH, LINUX_VA_MEMBER)
        assert "guard" not in v
        assert c.get("/api/desktop/agent").status_code == 404
        assert c.get("/api/desktop/guard/windows").status_code == 404
        assert "macos" not in v["platforms"]
        # Downloads are open to everyone; signing in only records the download.
        linux = c.get("/api/desktop/download/linux", follow_redirects=False)
        assert linux.status_code == 307 and linux.headers["location"] == VA_LINUX_RELEASE_URL
        setup = c.get("/api/desktop/setup", follow_redirects=False)
        assert setup.status_code == 307 and setup.headers["location"] == SETUP_RELEASE_URL
        link = accounts.request_magic_link("person@example.com")["development_link"]
        _, session = accounts.verify_magic_link(link.split("magic=")[1])
        c.cookies.set(accounts.SESSION_COOKIE, session)
        assert c.get("/api/desktop/setup", follow_redirects=False).status_code == 307
        assert c.get("/api/desktop/download/script").status_code == 404
        assert c.get("/api/desktop/download/all").status_code == 404
        assert c.get("/api/desktop/download/macos").status_code == 404
        assert c.get("/api/desktop/download/windows").status_code == 404
        assert c.get("/api/desktop/download/nope").status_code == 404


def test_download_files_are_public(tmp_path, monkeypatch):
    import app.user_monitoring as accounts
    monkeypatch.setattr(accounts, "_DB", str(tmp_path / "monitoring.sqlite3"))
    accounts.init_db()
    with client() as c:
        # Terms, checksums and the app archive are all readable without sign-in.
        assert c.get("/downloads/EULA.txt").status_code == 200
        assert c.get("/downloads/SHA256SUMS-windows.txt").status_code == 200
        assert c.get("/downloads/CybersoftShield-Linux.tar.gz").status_code == 200
        assert c.get("/downloads/missing-file.zip").status_code == 404


def test_file_scanner_only_returns_clean_when_signature_scan_is_clean(monkeypatch):
    import app.tools_api as tools
    monkeypatch.setattr(tools, "scan_with_clamav", lambda *a, **k: {
        "engine": "ClamAV", "status": "available", "verdict": "clean", "evidence": "stream: OK"
    })
    with client() as c:
        result = c.post("/api/tools/file-scan", files={"file": ("notes.txt", b"hello", "text/plain")}).json()
    assert result["verdict"] == "clean"
    assert result["scan_coverage"] == "signature_and_heuristic"


def test_full_scan_tls_audit_checks_each_protocol_individually(monkeypatch):
    import ssl
    import app.va_deep as deep
    monkeypatch.setattr(deep, "_probe_tls_protocol", lambda host, ip, version: version == ssl.TLSVersion.TLSv1)
    monkeypatch.setattr(deep.socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("closed")))
    findings = []
    result = deep._audit_tls_and_ports("example.com", "93.184.216.34", findings)
    assert result["tls_cipher"]["supported_protocols"] == ["TLSv1"]
    assert any("Legacy TLS protocol supported (TLSv1)" in f["title"] for f in findings)
    assert result["open_ports"] == []


def test_email_security_detects_bare_permissive_spf_and_dmarc_none(monkeypatch):
    import dns.resolver

    class TxtRecord:
        def __init__(self, value):
            self.strings = [value.encode()]

    def fake_resolve(name, record_type, lifetime=4):
        if name == "example.com" and record_type == "TXT":
            return [TxtRecord("v=spf1 all")]
        if name == "_dmarc.example.com" and record_type == "TXT":
            return [TxtRecord("v=DMARC1; p=none; rua=mailto:dmarc@example.com")]
        raise dns.resolver.NoAnswer

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)
    with client() as c:
        result = c.post("/api/tools/email-security", json={"domain": "example.com"}).json()
    labels = [finding["label"] for finding in result["findings"]]
    assert "Permissive SPF (+all)" in labels
    assert "DMARC in monitor-only mode (p=none)" in labels
    assert result["verdict"] == "needs_hardening"


def test_ai_assessment_requires_authorisation_and_exposes_status():
    with client() as c:
        status = c.get("/api/ai/status")
        assert status.status_code == 200
        assert status.json()["accounts_required"] is False
        assert status.json()["persistence"]["one_off_assessments"] is False
        denied = c.post("/api/ai/assessment", json={"hostname": "example.com"})
        assert denied.status_code == 400


def test_ai_assessment_uses_existing_scanner_and_returns_agent_graph(monkeypatch):
    from app import ratelimit
    ratelimit._BUCKETS.clear()
    import app.ai_api as aia
    monkeypatch.setattr(aia, "run_safe_assessment", lambda host: _fake_result())
    with client() as c:
        response = c.post("/api/ai/assessment", json={"hostname": "example.com", "confirmed_authorised": True})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["agentic_assessment"]["mode"] == "evidence_analysis_only"
    assert body["agentic_assessment"]["risk"]["counts"]["critical"] == 1
    assert body["agentic_assessment"]["knowledge_graph"]["nodes"][0]["type"] == "asset"


def test_ai_assessment_requires_authorisation_and_exposes_status():
    with client() as c:
        status = c.get("/api/ai/status")
        assert status.status_code == 200
        assert status.json()["accounts_required"] is False
        assert status.json()["persistence"]["one_off_assessments"] is False
        denied = c.post("/api/ai/assessment", json={"hostname": "example.com"})
        assert denied.status_code == 400


def test_ai_assessment_uses_existing_scanner_and_returns_agent_graph(monkeypatch):
    from app import ratelimit
    ratelimit._BUCKETS.clear()
    import app.ai_api as aia
    monkeypatch.setattr(aia, "run_safe_assessment", lambda host: _fake_result())
    with client() as c:
        response = c.post("/api/ai/assessment", json={"hostname": "example.com", "confirmed_authorised": True})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["agentic_assessment"]["mode"] == "evidence_analysis_only"
    assert body["agentic_assessment"]["risk"]["counts"]["critical"] == 1
    assert body["agentic_assessment"]["knowledge_graph"]["nodes"][0]["type"] == "asset"


def test_automation_owner_auth_allowlist_and_schedule(monkeypatch, tmp_path):
    import app.automation_service as automation
    from app.config import settings
    db = tmp_path / "automation.sqlite3"
    monkeypatch.setattr(automation, "_DB", str(db))
    monkeypatch.setattr(automation, "_TOKEN", "test-owner-secret")
    monkeypatch.setattr(automation, "_ALLOWED", ("example.com",))
    monkeypatch.setattr(settings, "automation_token", "test-owner-secret")
    monkeypatch.setattr(settings, "automation_allowed_domains", "example.com")
    automation.init_db()
    with client() as c:
        assert c.get("/api/automation/status").json()["available"] is True
        assert c.get("/api/automation/jobs").status_code == 403
        headers = {"X-Cybershield-Token": "test-owner-secret"}
        denied = c.post("/api/automation/jobs", headers=headers, json={
            "hostname": "not-example.net", "confirmed_authorised": True})
        assert denied.status_code == 403
        missing_consent = c.post("/api/automation/jobs", headers=headers, json={"hostname": "example.com"})
        assert missing_consent.status_code == 400
        created = c.post("/api/automation/jobs", headers=headers, json={
            "hostname": "https://www.example.com", "scope": "baseline", "interval_hours": 12,
            "confirmed_authorised": True})
        assert created.status_code == 200, created.text
        job = created.json()
        assert job["hostname"] == "www.example.com" and job["interval_hours"] == 12
        assert c.get("/api/automation/jobs", headers=headers).json()["jobs"][0]["id"] == job["id"]
        assert c.post(f"/api/automation/jobs/{job['id']}/pause", headers=headers).json()["enabled"] is False
        assert c.post(f"/api/automation/jobs/{job['id']}/resume", headers=headers).json()["enabled"] is True
        scheduled = c.post("/api/automation/jobs", headers=headers, json={
            "hostname": "example.com", "scope": "redteam", "interval_hours": 24,
            "confirmed_authorised": True})
        assert scheduled.status_code == 200, scheduled.text
        assert scheduled.json()["scope"] == "redteam"
        bad_scope = c.post("/api/automation/jobs", headers=headers, json={
            "hostname": "example.com", "scope": "exploit", "confirmed_authorised": True})
        assert bad_scope.status_code == 422


def test_automation_executes_and_persists_findings(monkeypatch, tmp_path):
    import app.automation_service as automation
    db = tmp_path / "automation.sqlite3"
    monkeypatch.setattr(automation, "_DB", str(db))
    monkeypatch.setattr(automation, "_ALLOWED", ("example.com",))
    monkeypatch.setattr(automation, "run_safe_assessment", lambda host: {
        "hostname": host, "findings": [{"fingerprint": "f1", "title": "TLS issue", "severity": "high"}], "checks": []})
    monkeypatch.setattr(automation, "run_agentic_analysis", lambda *a: {"ai_analysis": {"status": "rules_only"}})
    automation.init_db()
    job = automation.create_job("example.com", "baseline", 24)
    result = automation.execute_job(job["id"])
    assert result["status"] == "completed" and result["high"] == 1
    runs = automation.list_runs(job["id"])
    assert len(runs) == 1 and runs[0]["status"] == "completed"
    assert runs[0]["high_count"] == 1


def test_automation_redteam_scope_runs_the_playbook(monkeypatch, tmp_path):
    import app.automation_service as automation
    import app.redteam_agent as redteam
    db = tmp_path / "automation.sqlite3"
    monkeypatch.setattr(automation, "_DB", str(db))
    monkeypatch.setattr(automation, "_ALLOWED", ("example.com",))
    seen = {}

    def fake_playbook(host, playbook, **kwargs):
        seen.update({"host": host, "playbook": playbook, **kwargs})
        return {"run_id": "rt-123", "risk": {"rating": "high"},
                "attack_paths": [{"id": "path-1"}], "coverage": {"checks_run": 3},
                "findings": [{"fingerprint": "f1", "title": "Exposed service",
                              "severity": "high"}]}

    monkeypatch.setattr(redteam, "run_playbook", fake_playbook)
    automation.init_db()
    job = automation.create_job("example.com", "redteam", 24)
    result = automation.execute_job(job["id"])
    assert result["status"] == "completed"
    assert result["high"] == 1
    assert seen == {"host": "example.com", "playbook": "red_team_agent",
                    "force_advanced": True}
    stored = automation.list_runs(job["id"])[0]
    assert stored["high_count"] == 1


def test_automation_settings_use_documented_environment_names(monkeypatch):
    from app.config import Settings
    monkeypatch.setenv("CYBERSHIELD_AUTOMATION_TOKEN", "env-secret")
    monkeypatch.setenv("CYBERSHIELD_AUTOMATION_ALLOWED_DOMAINS", "example.com")
    monkeypatch.setenv("CYBERSHIELD_AUTOMATION_DB", "/tmp/cybershield-test.sqlite3")
    cfg = Settings(_env_file=None)
    assert cfg.automation_token == "env-secret"
    assert cfg.automation_allowed_domains == "example.com"
    assert cfg.automation_db == "/tmp/cybershield-test.sqlite3"


def test_production_settings_fail_closed():
    from pydantic import ValidationError
    from app.config import Settings
    with pytest.raises(ValidationError):
        Settings(app_env="production", allowed_hosts="*", frontend_origin="http://example.com")
    with pytest.raises(ValidationError):
        Settings(app_env="production", allowed_hosts="api.example.com", frontend_origin="https://example.com",
                 automation_token="short", automation_allowed_domains="example.com")
    valid = Settings(app_env="production", allowed_hosts="api.example.com", frontend_origin="https://example.com")
    assert valid.allowed_host_set == {"api.example.com"}


def test_readiness_reports_automation_database_failure(monkeypatch):
    from app import automation_service
    monkeypatch.setattr(automation_service, "enabled", lambda: True)
    import app.main as main_module
    monkeypatch.setattr(main_module, "start_worker", lambda: None)
    monkeypatch.setattr(main_module, "stop_worker", lambda: None)
    monkeypatch.setattr(automation_service, "_connect", lambda: (_ for _ in ()).throw(OSError("disk unavailable")))
    with client() as c:
        response = c.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["checks"]["automation_db"] == "failed"



def test_ip_info_rejects_private_ip():
    with client() as c:
        response = c.post("/api/tools/ip-info", json={"host": "127.0.0.1"})
    assert response.status_code == 422


def test_ip_info_public_ip(monkeypatch):
    with client() as c:
        response = c.post("/api/tools/ip-info", json={"host": "1.1.1.1"})
    assert response.status_code == 200
    body = response.json()
    assert body["addresses"][0]["ip"] == "1.1.1.1"
    assert body["addresses"][0]["is_global"] is True


def test_host_check_uses_public_dns_and_bounded_probes(monkeypatch):
    import app.scanner as scanner
    monkeypatch.setattr("app.tools_api.resolve_public", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(scanner, "_probe", lambda host, ip, port, verify_tls=True: {
        "status_code": 200, "latency_ms": 25, "tls_days_left": 90
    })
    with client() as c:
        response = c.post("/api/tools/host-check", json={"host": "example.com"})
    assert response.status_code == 200
    assert response.json()["available"] is True
    assert len(response.json()["checks"]) == 2


def test_dns_check_returns_record_groups(monkeypatch):
    import app.scanner as scanner
    import dns.resolver
    monkeypatch.setattr("app.tools_api.resolve_public", lambda host: ["93.184.216.34"])
    class FakeResolver:
        lifetime = 3
        timeout = 2
        def resolve(self, host, record_type, raise_on_no_answer=False):
            return [f"mock-{record_type}"]
    monkeypatch.setattr(dns.resolver, "Resolver", FakeResolver)
    with client() as c:
        response = c.post("/api/tools/dns-check", json={"host": "example.com"})
    assert response.status_code == 200
    assert set(("A", "AAAA", "MX", "NS", "TXT", "CAA", "CNAME")).issubset(response.json()["records"])



def test_url_checker_blocks_non_public_ip_literals():
    with client() as c:
        for url in ("http://127.0.0.1/admin", "http://192.168.1.2/login", "http://169.254.169.254/latest/meta-data"):
            response = c.post("/api/tools/url-check", json={"url": url})
            assert response.status_code == 422


def test_dns_check_does_not_require_public_a_record(monkeypatch):
    import dns.resolver
    import app.tools_api as tools

    class Record:
        def __str__(self):
            return "v=spf1 -all"

    class Answers(list):
        pass

    def fake_resolve(host, record_type, raise_on_no_answer=False):
        if record_type == "TXT":
            return Answers([Record()])
        return Answers()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", lambda self, host, record_type, raise_on_no_answer=False: fake_resolve(host, record_type, raise_on_no_answer))
    with client() as c:
        response = c.post("/api/tools/dns-check", json={"host": "example.com"})
    assert response.status_code == 200
    assert response.json()["records"]["TXT"] == ["v=spf1 -all"]


def test_redirect_check_traces_relative_redirects_and_stops_at_public_targets(monkeypatch):
    import app.tools_api as tools
    seen = []
    responses = [
        {"url": "https://example.com/start", "hostname": "example.com", "ip": "93.184.216.34", "status_code": 301, "location": "/next"},
        {"url": "https://example.com/next", "hostname": "example.com", "ip": "93.184.216.34", "status_code": 200, "location": None},
    ]
    def fake_fetch(url):
        seen.append(url)
        return responses[len(seen)-1]
    monkeypatch.setattr(tools, "_fetch_redirect_head", fake_fetch)
    with client() as c:
        response = c.post("/api/tools/redirect-check", json={"url": "https://example.com/start"})
    assert response.status_code == 200
    body = response.json()
    assert body["complete"] is True and len(body["chain"]) == 2
    assert body["final_url"] == "https://example.com/next"
    assert seen[1] == "https://example.com/next"


def test_redirect_check_blocks_private_redirect_destination(monkeypatch):
    from app import ratelimit
    ratelimit._BUCKETS.clear()
    import app.tools_api as tools
    monkeypatch.setattr(tools, "_fetch_redirect_head", lambda url: (_ for _ in ()).throw(tools.UnsafeTarget("Redirect points to a non-public IP address and is blocked.")))
    with client() as c:
        response = c.post("/api/tools/redirect-check", json={"url": "https://example.com"})
    assert response.status_code == 422


def test_certificate_check_reports_expiry_even_when_certificate_untrusted(monkeypatch):
    import ssl
    import app.tools_api as tools
    from app import scanner
    monkeypatch.setattr(tools, "_validated_host", lambda value: ("example.com", ["93.184.216.34"]))
    monkeypatch.setattr(scanner, "_probe", lambda *a, **k: (_ for _ in ()).throw(ssl.SSLCertVerificationError("expired")))
    monkeypatch.setattr(scanner, "_probe_impl", lambda *a, **k: {
        "tls_days_left": 3, "tls_expires_at": "2026-12-13 00:00 UTC",
        "tls_issuer": "Example CA", "tls_subject": "example.com", "tls_san_count": 1,
        "status_code": 200,
    })
    with client() as c:
        response = c.post("/api/tools/certificate-check", json={"host": "example.com"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "untrusted"
    assert body["days_left"] == 3 and body["verified"] is False


def test_host_check_reports_tls_expiry_on_untrusted_certificate(monkeypatch):
    import ssl
    import app.tools_api as tools
    from app import scanner
    monkeypatch.setattr(tools, "_validated_host", lambda value: ("example.com", ["93.184.216.34"]))
    monkeypatch.setattr(scanner, "_probe", lambda *a, **k: (_ for _ in ()).throw(ssl.SSLCertVerificationError("expired")) if a[2] == 443 else {"status_code": 200, "latency_ms": 12})
    monkeypatch.setattr(scanner, "_probe_impl", lambda *a, **k: {
        "status_code": 200, "latency_ms": 10, "tls_days_left": -2,
        "tls_expires_at": "2026-12-08 00:00 UTC", "tls_issuer": "Example CA", "tls": True,
    })
    with client() as c:
        response = c.post("/api/tools/host-check", json={"host": "example.com"})
    assert response.status_code == 200
    https = next(item for item in response.json()["checks"] if item["port"] == 443)
    assert https["tls_days_left"] == -2 and https["tls_verified"] is False
