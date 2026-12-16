"""Supplemental web/API check tests, fully offline."""
from app.active_engine import RequestBudget
from app.webtests import (
    XXE_MARKER,
    XXE_TARGET,
    audit_file_uploads,
    audit_forms,
    check_open_redirect,
    check_smuggling_surface,
    check_path_traversal,
    check_reflected_xss,
    check_sql_injection,
    check_ssrf_surface,
    check_xxe,
    inspect_jwt_tokens,
    inventory_idor_surface,
    mask_secret,
    rate_limit_headers,
    run_supplemental_web_tests,
    scan_sensitive_data,
)


def test_mask_secret_never_returns_the_full_value():
    masked = mask_secret("AKIAABCDEFGHIJKLMNOP")
    assert "AKIAABCDEFGHIJKLMNOP" not in masked
    assert masked.startswith("AKIA")
    assert "20 chars" in masked


def test_scan_sensitive_data_masks_and_dedupes():
    secret = "AKIAABCDEFGHIJKLMNOP"
    responses = [{"url": "https://target.test/app.js", "status": 200,
                  "body": f'const key = "{secret}"; const again = "{secret}";'}]
    findings = scan_sensitive_data(responses)
    assert len(findings) == 1
    assert findings[0]["evidence"]["pattern"] == "AWS access key"
    assert secret not in str(findings[0])


def test_scan_sensitive_data_skips_placeholders():
    responses = [{"url": "https://target.test/docs", "status": 200,
                  "body": 'Example: AKIAABCDEFGHIJKLMNOP is a placeholder key.'}]
    assert scan_sensitive_data(responses) == []


def test_scan_mixed_content_flags_http_resources_on_https_pages():
    from app.webtests import scan_mixed_content

    responses = [
        {"url": "https://target.test/page", "status": 200,
         "body": '<script src="http://cdn.example.com/app.js"></script><img src="http://img.example.com/a.png">'},
        {"url": "http://target.test/plain", "status": 200, "body": '<img src="http://img.example.com/a.png">'},
        {"url": "https://target.test/clean", "status": 200, "body": '<script src="https://cdn.example.com/app.js"></script>'},
    ]
    findings = scan_mixed_content(responses)
    assert len(findings) == 1
    assert findings[0]["check_id"] == "WEB-MIXED"
    assert findings[0]["evidence"]["path"] == "/page"
    assert findings[0]["evidence"]["count"] == 2


def test_audit_forms_flags_post_without_token():
    forms = [
        {"action": "/profile", "method": "post", "fields": [{"name": "email"}, {"name": "name"}]},
        {"action": "/safe", "method": "post", "fields": [{"name": "csrf_token"}, {"name": "name"}]},
        {"action": "/search", "method": "get", "fields": [{"name": "q"}]},
    ]
    findings = audit_forms(forms)
    assert len(findings) == 1
    assert findings[0]["evidence"]["action"] == "/profile"
    assert findings[0]["severity"] == "low"


def test_check_open_redirect_reads_location_without_following():
    def fetch(url, method="GET", headers=None, body=None):
        if "cybershield-probe.invalid" in url:
            return {"status": 302, "headers": {"location": "https://cybershield-probe.invalid/open-redirect"},
                    "body": ""}
        return {"status": 200, "headers": {}, "body": "ok"}

    finding = check_open_redirect(fetch, "https://target.test/login?next=/home", "next", RequestBudget(5))
    assert finding["severity"] == "medium"
    assert finding["check_id"] == "WEB-REDIRECT"


def test_check_open_redirect_ignores_safe_behavior():
    def fetch(url, method="GET", headers=None, body=None):
        return {"status": 302, "headers": {"location": "/login"}, "body": ""}

    assert check_open_redirect(fetch, "https://target.test/login?next=/home", "next", RequestBudget(5)) is None


def test_check_path_traversal_detects_new_error_signature():
    def fetch(url, method="GET", headers=None, body=None):
        if "...." in url:
            return {"status": 500, "headers": {}, "body": "Traceback (most recent call last): FileNotFoundError"}
        return {"status": 200, "headers": {}, "body": "ok"}

    finding = check_path_traversal(fetch, "https://target.test/download?file=a.txt", "file", RequestBudget(5))
    assert finding["severity"] == "low"
    assert finding["confidence"] == "low"
    assert finding["evidence"]["error_signatures"]


def test_check_path_traversal_stays_quiet_on_normal_behavior():
    def fetch(url, method="GET", headers=None, body=None):
        return {"status": 200, "headers": {}, "body": "same page"}

    assert check_path_traversal(fetch, "https://target.test/download?file=a.txt", "file", RequestBudget(5)) is None


def test_check_ssrf_surface_needs_a_fetch_error():
    def fetch_error(url, method="GET", headers=None, body=None):
        return {"status": 500, "headers": {},
                "body": "getaddrinfo failed for cybershield-ssrf.invalid"}

    finding = check_ssrf_surface(fetch_error, "https://target.test/fetch?url=x", "url", RequestBudget(5))
    assert finding["check_id"] == "WEB-SSRF"

    def fetch_plain(url, method="GET", headers=None, body=None):
        return {"status": 200, "headers": {}, "body": "cybershield-ssrf.invalid is a reserved name"}

    assert check_ssrf_surface(fetch_plain, "https://target.test/fetch?url=x", "url", RequestBudget(5)) is None


def test_inventory_idor_surface_lists_without_requesting():
    rows = inventory_idor_surface(
        [{"url": "https://target.test/orders?order_id=1", "parameter": "order_id"}],
        ["https://target.test/users/42", "https://target.test/about"],
    )
    targets = {row["target"] for row in rows}
    assert "/orders?order_id" in targets
    assert "/users/42" in targets
    assert all("about" not in row["target"] for row in rows)


def test_rate_limit_headers_reports_only_observed_values():
    observed = rate_limit_headers([{"headers": {"X-RateLimit-Limit": "100", "server": "nginx"}}])
    assert observed == {"X-RateLimit-Limit": "100"}
    assert rate_limit_headers([]) == {}


def test_check_xxe_flags_entity_resolution_with_the_marker_path():
    def fetch(url, method="GET", headers=None, body=None):
        if "DOCTYPE" in url:
            return {"status": 500, "headers": {},
                    "body": f'failed to load external entity "file://{XXE_TARGET}"'}
        return {"status": 200, "headers": {}, "body": "parsed: probe"}

    finding = check_xxe(fetch, "https://target.test/api?xml=%3Cx%3E", "xml", RequestBudget(5))
    assert finding["check_id"] == "WEB-XXE"
    assert finding["confidence"] == "medium"
    assert finding["evidence"]["marker_path_in_error"] is True


def test_check_xxe_flags_generic_parser_error_with_low_confidence():
    def fetch(url, method="GET", headers=None, body=None):
        if "DOCTYPE" in url:
            return {"status": 500, "headers": {}, "body": "failed to load external entity"}
        return {"status": 200, "headers": {}, "body": "ok"}

    finding = check_xxe(fetch, "https://target.test/api?xml=%3Cx%3E", "xml", RequestBudget(5))
    assert finding["check_id"] == "WEB-XXE"
    assert finding["confidence"] == "low"
    assert finding["evidence"]["marker_path_in_error"] is False


def test_check_xxe_ignores_echo_and_rejection():
    from urllib.parse import parse_qs, urlsplit

    def echo(url, method="GET", headers=None, body=None):
        value = parse_qs(urlsplit(url).query).get("xml", [""])[0]
        return {"status": 200, "headers": {}, "body": f"you sent: {value}"}

    assert check_xxe(echo, "https://target.test/api?xml=%3Cx%3E", "xml", RequestBudget(5)) is None

    def reject(url, method="GET", headers=None, body=None):
        return {"status": 400, "headers": {}, "body": "DOCTYPE is disallowed"}

    assert check_xxe(reject, "https://target.test/api?xml=%3Cx%3E", "xml", RequestBudget(5)) is None

    def plain(url, method="GET", headers=None, body=None):
        return {"status": 200, "headers": {}, "body": "ok"}

    assert check_xxe(plain, "https://target.test/api?xml=%3Cx%3E", "xml", RequestBudget(5)) is None


def test_run_supplemental_tests_xml_parameters():
    seen = []

    def fetch(url, method="GET", headers=None, body=None):
        seen.append(url)
        return {"status": 200, "headers": {}, "body": "ok"}

    result = run_supplemental_web_tests(fetch, [{"url": "https://target.test/api?xml=%3Cx%3E", "parameter": "xml"}],
                                        [], [], RequestBudget(10))
    assert result["xxe_tested"] == 1
    assert any("DOCTYPE" in url for url in seen)
    assert XXE_MARKER in XXE_TARGET


def test_audit_file_uploads_flags_missing_token_only():
    forms = [
        {"action": "https://target.test/upload", "method": "post",
         "fields": [{"name": "document", "type": "file"}]},
        {"action": "https://target.test/safe", "method": "post",
         "fields": [{"name": "document", "type": "file"}, {"name": "csrf_token", "type": "hidden"}]},
        {"action": "https://target.test/plain", "method": "post", "fields": [{"name": "q", "type": "text"}]},
    ]
    findings = audit_file_uploads(forms)
    assert len(findings) == 1
    assert findings[0]["check_id"] == "WEB-UPLOAD"
    assert findings[0]["evidence"]["issues"] == ["no anti-CSRF token field"]


def test_check_smuggling_surface_reports_accepted_ambiguity():
    def accepted(url, method="GET", headers=None, body=None):
        return {"status": 200, "headers": {}, "body": "ok"}

    finding = check_smuggling_surface(accepted, "https://target.test/api", RequestBudget(5))
    assert finding["check_id"] == "WEB-SMUGGLING"
    assert finding["confidence"] == "low"

    def rejected(url, method="GET", headers=None, body=None):
        return {"status": 400, "headers": {}, "body": "bad request"}

    assert check_smuggling_surface(rejected, "https://target.test/api", RequestBudget(5)) is None


def test_run_supplemental_still_probes_ssrf_for_a_url_parameter():
    seen = []

    def fetch(url, method="GET", headers=None, body=None):
        seen.append(url)
        return {"status": 200, "headers": {}, "body": "ok"}

    result = run_supplemental_web_tests(
        fetch, [{"url": "https://target.test/fetch?url=x", "parameter": "url"}],
        [], [], RequestBudget(10))
    assert result["redirect_tested"] == 1
    assert result["ssrf_tested"] == 1


def test_run_supplemental_respects_the_budget():
    def fetch(url, method="GET", headers=None, body=None):
        return {"status": 200, "headers": {}, "body": "ok"}

    parameters = [{"url": "https://target.test/?next=/home", "parameter": "next"},
                  {"url": "https://target.test/?file=a.txt", "parameter": "file"}]
    budget = RequestBudget(1)
    result = run_supplemental_web_tests(fetch, parameters, [], [], budget)
    assert result["exhausted"] is True
    assert budget.used <= 1


def test_check_sql_injection_detects_new_error_signature():
    def fetch(url, method="GET", headers=None, body=None):
        if "%27" in url or "'" in url:
            return {"status": 500, "headers": {},
                    "body": "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"}
        return {"status": 200, "headers": {}, "body": "ok"}

    finding = check_sql_injection(fetch, "https://target.test/item?id=1", "id", RequestBudget(5))
    assert finding["check_id"] == "WEB-SQLI"
    assert finding["severity"] == "high"
    assert finding["evidence"]["error_signatures"]


def test_check_sql_injection_ignores_baseline_errors():
    def fetch(url, method="GET", headers=None, body=None):
        return {"status": 500, "headers": {}, "body": "SQL syntax error MySQL"}

    assert check_sql_injection(fetch, "https://target.test/item?id=1", "id", RequestBudget(5)) is None


def test_check_reflected_xss_requires_unencoded_reflection():
    from html import escape
    from urllib.parse import parse_qs, urlsplit

    def page(encode):
        def fetch(url, method="GET", headers=None, body=None):
            value = parse_qs(urlsplit(url).query).get("q", [""])[0]
            shown = escape(value) if encode else value
            return {"status": 200, "headers": {}, "body": f"<div>{shown}</div>"}
        return fetch

    finding = check_reflected_xss(page(False), "https://target.test/search?q=hello", "q", RequestBudget(5))
    assert finding["check_id"] == "WEB-XSS"
    assert finding["evidence"]["context"] == "html"
    assert check_reflected_xss(page(True), "https://target.test/search?q=hello", "q", RequestBudget(5)) is None


def test_inspect_jwt_tokens_flags_alg_none_and_missing_expiry():
    import base64
    import json

    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    token = f"{enc({'alg': 'none', 'typ': 'JWT'})}.{enc({'sub': '42'})}."
    findings = inspect_jwt_tokens([{"url": "https://target.test/app.js", "status": 200,
                                    "body": f"const t='{token}'"}])
    assert findings and findings[0]["check_id"] == "WEB-JWT"
    assert "alg none" in findings[0]["evidence"]["issues"]
    assert token not in str(findings[0])


def test_run_supplemental_counts_sqli_and_xss():
    def fetch(url, method="GET", headers=None, body=None):
        return {"status": 200, "headers": {}, "body": "ok"}

    result = run_supplemental_web_tests(
        fetch, [{"url": "https://target.test/?q=1", "parameter": "q"}],
        [], [], RequestBudget(20))
    assert result["sqli_tested"] == 1
    assert result["xss_tested"] == 1
