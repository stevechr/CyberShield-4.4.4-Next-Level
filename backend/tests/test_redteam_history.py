import app.user_monitoring as service
from app import redteam_history
from app.redteam_agent import compare_playbook_runs, run_playbook
from app.redteam_report import render_report_html, render_report_pdf


FINDINGS = [
    {"fingerprint": "a1", "check_id": "ACT-SQLI", "title": "SQL injection in search parameter",
     "severity": "critical", "description": "A database error signature appeared for a quote value.",
     "evidence": {"path": "/search", "parameter": "q"}, "recommendation": "Use parameterised queries."},
    {"fingerprint": "b2", "check_id": "ACT-EXPOSURE", "title": "Exposed .env file",
     "severity": "high", "description": "A configuration file containing an API key was public.",
     "evidence": {"path": "/.env"}, "recommendation": "Remove the file and rotate the secret."},
    {"fingerprint": "c3", "check_id": "WEB-COOKIE", "title": "Cookies missing protective flags",
     "severity": "medium", "description": "Session cookie without Secure or HttpOnly.",
     "evidence": {}, "recommendation": "Set Secure, HttpOnly and SameSite."},
]


def _scan(findings=None):
    return {"hostname": "example.com", "primary_ip": "93.184.216.34", "findings": findings or [],
            "checks": [{"type": "https_head", "status": "passed", "evidence": {}}],
            "cms": {"name": "WordPress"}, "completed_at": "2026-12-16T00:00:00+00:00"}


def setup_db(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "_DB", str(tmp_path / "redteam.sqlite3"))
    monkeypatch.setattr(service, "_LOGIN_RATE", {})
    monkeypatch.setattr(service.settings, "monitoring_require_domain_verification", False)
    monkeypatch.setattr(service.settings, "smtp_from", "")
    monkeypatch.setattr(service.settings, "alert_email", "")
    service.init_db()
    redteam_history.init_db()


def make_user(email="analyst@example.com") -> str:
    service.request_magic_link(email)
    with service._connect() as con:
        row = con.execute("SELECT id FROM user_monitoring_users WHERE email=?", (email.lower(),)).fetchone()
    return row["id"]


def _save(user_id, findings=None, hostname="example.com", playbook="decepticon"):
    result = run_playbook(hostname, playbook, scan_result=_scan(findings))
    summary = redteam_history.save_run(user_id, hostname, playbook,
                                       result["playbook"]["name"], result)
    return result, summary


def test_save_list_get_delete_own_runs(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = make_user()
    result, summary = _save(user_id, FINDINGS)

    assert summary["id"] == result["run_id"]
    assert summary["findings_count"] == len(result["findings"])
    assert summary["paths_count"] == len(result["attack_paths"])
    assert [row["id"] for row in redteam_history.list_runs(user_id)] == [result["run_id"]]

    stored = redteam_history.get_run(user_id, result["run_id"])
    assert stored["result"]["mitre"]["technique_count"] >= 1
    assert stored["retest"] is None

    assert redteam_history.delete_run(user_id, result["run_id"]) is True
    assert redteam_history.get_run(user_id, result["run_id"]) is None
    assert redteam_history.delete_run(user_id, result["run_id"]) is False


def test_history_is_private_to_its_owner(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    owner = make_user()
    other = make_user("other@example.com")
    result, _ = _save(owner, FINDINGS)

    assert redteam_history.list_runs(other) == []
    assert redteam_history.get_run(other, result["run_id"]) is None
    assert redteam_history.delete_run(other, result["run_id"]) is False
    assert redteam_history.get_run(owner, result["run_id"]) is not None


def test_old_runs_are_pruned_per_user(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(redteam_history, "MAX_RUNS_PER_USER", 2)
    user_id = make_user()
    ids = [_save(user_id, FINDINGS)[0]["run_id"] for _ in range(3)]
    kept = [row["id"] for row in redteam_history.list_runs(user_id)]
    assert len(kept) == 2
    assert ids[-1] in kept and ids[0] not in kept


def test_html_report_carries_evidence_and_sections(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = make_user()
    result, _ = _save(user_id, FINDINGS)
    run = redteam_history.get_run(user_id, result["run_id"])

    page = render_report_html(run)
    assert "Attack-path hypotheses" in page
    assert "SQL injection in search parameter" in page
    assert "Hypothesis" in page
    assert "Not tested" in page
    assert "Supporting evidence" in page
    assert "<script" not in page.lower()


def test_pdf_report_is_a_real_pdf(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    user_id = make_user()
    result, _ = _save(user_id, FINDINGS)
    run = redteam_history.get_run(user_id, result["run_id"])

    pdf = render_report_pdf(run)
    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert b"/Type /Page" in pdf
    assert pdf.count(b"/Type /Page") >= 1


def test_retest_marks_paths_still_supported_and_dropped():
    previous = run_playbook("example.com", "decepticon", scan_result=_scan(FINDINGS))
    current = run_playbook("example.com", "decepticon", scan_result=_scan([FINDINGS[0]]))
    comparison = compare_playbook_runs(previous, current)

    by_id = {row["id"]: row for row in comparison["paths"]}
    assert by_id["AP-PUBLIC-ENTRY"]["status"] == "still_supported"
    assert by_id["AP-CREDS"]["status"] == "no_longer_supported"
    assert all(row["validated"] is False for row in comparison["paths"])
    assert comparison["path_summary"]["still_supported"] >= 1
    assert comparison["path_summary"]["no_longer_supported"] >= 1
    assert comparison["findings"]["summary"]["fixed"] >= 1
    assert "human confirms" in comparison["note"]


def test_no_retest_cannot_confirm_paths():
    previous = run_playbook("example.com", "decepticon", scan_result=_scan(FINDINGS))
    comparison = compare_playbook_runs(previous, None)
    assert comparison["paths"]
    assert all(row["status"] == "cannot_confirm" for row in comparison["paths"])


def _allow_runs(monkeypatch):
    import app.redteam_agent as rta
    import app.redteam_api as rta_api
    monkeypatch.setattr(rta, "run_safe_assessment", lambda host: _scan(FINDINGS))
    monkeypatch.setattr(rta, "run_deep_va", lambda host, tier, result, **kwargs: result)
    monkeypatch.setattr(rta_api, "enforce_rate_limit", lambda ip: None)
    monkeypatch.setattr(rta_api, "enforce", lambda *args, **kwargs: None)
    monkeypatch.setattr(rta_api, "acquire_scan_slot", lambda: True)
    monkeypatch.setattr(rta_api, "release_scan_slot", lambda: None)


def test_history_endpoints_require_sign_in(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    from app.main import app
    from fastapi.testclient import TestClient

    with TestClient(app, base_url="http://localhost") as client:
        assert client.get("/api/redteam/history").status_code == 401
        assert client.get("/api/redteam/history/abc").status_code == 401
        assert client.delete("/api/redteam/history/abc").status_code == 401
        assert client.get("/api/redteam/history/abc/report.pdf").status_code == 401


def test_history_api_roundtrip_export_and_retest(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _allow_runs(monkeypatch)
    user_id = make_user()
    _, token = service._create_session(user_id)

    from app.main import app
    from fastapi.testclient import TestClient

    with TestClient(app, base_url="http://localhost") as client:
        client.cookies.set(service.SESSION_COOKIE, token)

        response = client.post("/api/redteam/run", json={
            "hostname": "https://example.com", "playbook": "decepticon", "confirmed_authorised": True})
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["saved"] is True
        run_id = body["run_id"]

        runs = client.get("/api/redteam/history").json()["runs"]
        assert [row["id"] for row in runs] == [run_id]

        stored = client.get(f"/api/redteam/history/{run_id}")
        assert stored.status_code == 200
        assert stored.json()["result"]["playbook"]["id"] == "decepticon"

        page = client.get(f"/api/redteam/history/{run_id}/report.html")
        assert page.status_code == 200
        assert "Attack-path hypotheses" in page.text
        assert "inline" in page.headers["content-disposition"]

        pdf = client.get(f"/api/redteam/history/{run_id}/report.pdf")
        assert pdf.status_code == 200
        assert pdf.headers["content-type"] == "application/pdf"
        assert pdf.content.startswith(b"%PDF-1.4")

        retest = client.post(f"/api/redteam/history/{run_id}/retest", json={"confirmed_authorised": True})
        assert retest.status_code == 200, retest.text
        retest_body = retest.json()
        assert retest_body["parent_run_id"] == run_id
        assert retest_body["retest"]["previous_run_id"] == run_id
        assert retest_body["retest"]["path_summary"]["previous_total"] >= 1
        assert len(client.get("/api/redteam/history").json()["runs"]) == 2

        assert client.delete(f"/api/redteam/history/{run_id}").status_code == 200
        assert client.get(f"/api/redteam/history/{run_id}").status_code == 404


def test_history_api_hides_another_users_run(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    _allow_runs(monkeypatch)
    owner = make_user()
    _, owner_token = service._create_session(owner)
    result, _ = _save(owner, FINDINGS)

    other = make_user("other@example.com")
    _, other_token = service._create_session(other)

    from app.main import app
    from fastapi.testclient import TestClient

    with TestClient(app, base_url="http://localhost") as client:
        client.cookies.set(service.SESSION_COOKIE, other_token)
        assert client.get(f"/api/redteam/history/{result['run_id']}").status_code == 404
        assert client.get(f"/api/redteam/history/{result['run_id']}/report.pdf").status_code == 404
        assert client.post(f"/api/redteam/history/{result['run_id']}/retest",
                           json={"confirmed_authorised": True}).status_code == 404
        assert client.delete(f"/api/redteam/history/{result['run_id']}").status_code == 404


def test_advanced_flag_is_used_and_kept_on_retest(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    tiers = []
    import app.redteam_agent as rta
    import app.redteam_api as rta_api
    monkeypatch.setattr(rta, "run_safe_assessment", lambda host: _scan(FINDINGS))
    monkeypatch.setattr(rta, "run_deep_va", lambda host, tier, result, **kwargs: (tiers.append(tier), result)[1])
    monkeypatch.setattr(rta_api, "enforce_rate_limit", lambda ip: None)
    monkeypatch.setattr(rta_api, "enforce", lambda *args, **kwargs: None)
    monkeypatch.setattr(rta_api, "acquire_scan_slot", lambda: True)
    monkeypatch.setattr(rta_api, "release_scan_slot", lambda: None)

    user_id = make_user()
    _, token = service._create_session(user_id)
    from app.main import app
    from fastapi.testclient import TestClient

    with TestClient(app, base_url="http://localhost") as client:
        client.cookies.set(service.SESSION_COOKIE, token)
        body = client.post("/api/redteam/run", json={
            "hostname": "example.com", "playbook": "pentest_ai",
            "confirmed_authorised": True, "advanced": True}).json()
        assert body["advanced"] is True
        assert body["result"]["playbook"]["tier"] == "advanced-scan"
        assert body["result"]["coverage"]["tier"] == "advanced-scan"
        retest = client.post(f"/api/redteam/history/{body['run_id']}/retest",
                             json={"confirmed_authorised": True})
        assert retest.status_code == 200, retest.text
        assert retest.json()["result"]["playbook"]["tier"] == "advanced-scan"
    assert tiers == ["advanced-scan", "advanced-scan"]

def test_thorough_flag_is_used_and_kept_on_retest(tmp_path, monkeypatch):
    setup_db(tmp_path, monkeypatch)
    seen = []
    import app.redteam_agent as rta
    import app.redteam_api as rta_api
    monkeypatch.setattr(rta, "run_safe_assessment", lambda host: _scan(FINDINGS))
    monkeypatch.setattr(
        rta, "run_deep_va",
        lambda host, tier, result, thorough=False: (seen.append((tier, thorough)), result)[1])
    monkeypatch.setattr(rta_api, "enforce_rate_limit", lambda ip: None)
    monkeypatch.setattr(rta_api, "enforce", lambda *args, **kwargs: None)
    monkeypatch.setattr(rta_api, "acquire_scan_slot", lambda: True)
    monkeypatch.setattr(rta_api, "release_scan_slot", lambda: None)

    user_id = make_user()
    _, token = service._create_session(user_id)
    from app.main import app
    from fastapi.testclient import TestClient

    with TestClient(app, base_url="http://localhost") as client:
        client.cookies.set(service.SESSION_COOKIE, token)
        body = client.post("/api/redteam/run", json={
            "hostname": "example.com", "playbook": "pentest_ai",
            "confirmed_authorised": True, "thorough": True}).json()
        assert body["thorough"] is True
        assert body["result"]["playbook"]["thorough"] is True
        assert body["result"]["playbook"]["tier"] == "advanced-scan"
        retest = client.post(f"/api/redteam/history/{body['run_id']}/retest",
                             json={"confirmed_authorised": True})
        assert retest.status_code == 200, retest.text
        assert retest.json()["result"]["playbook"]["thorough"] is True
        trend = client.get("/api/redteam/history/trend?hostname=example.com")
        assert trend.status_code == 200, trend.text
        assert trend.json()["runs"] == 2
        assert len(trend.json()["series"]) == 2
    assert seen == [("advanced-scan", True), ("advanced-scan", True)]
