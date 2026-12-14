from app.server_hardening import audit_server_hardening


def test_discloses_apache_and_php_without_echoing_versions():
    findings = audit_server_hardening({"server": "Apache/2.4.52 (Ubuntu)",
                                       "x-powered-by": "PHP/8.1.2"})
    assert {finding["evidence"]["product"] for finding in findings} == {"Apache", "PHP"}
    assert all(finding["check_id"] == "SRV-HARDEN" for finding in findings)
    assert "2.4.52" not in str(findings) and "8.1.2" not in str(findings)
    assert any("ServerTokens" in finding["recommendation"] for finding in findings)


def test_no_disclosure_no_findings():
    assert audit_server_hardening({"server": "cloudflare"}) == []
    assert audit_server_hardening({}) == []


def test_express_powered_by():
    findings = audit_server_hardening({"x-powered-by": "Express"})
    assert [finding["evidence"]["product"] for finding in findings] == ["Express"]
