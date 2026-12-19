from app import va_deep


# --- Host header ----------------------------------------------------------- #

def test_host_header_reflection_is_reported():
    findings = []

    def probe(host, ip, port, method, path, body=None, extra_headers=None, host_header=None):
        return {"status_code": 302, "headers": {"location": f"https://{host_header}/login"},
                "body_snippet": ""}

    info = va_deep._audit_host_header("example.com", "93.184.216.34", 443, findings, probe=probe)
    assert info["reflected_in"] == ["location"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["confidence"] == "medium"
    assert findings[0]["evidence"]["canary"] in findings[0]["evidence"]["location_sample"]


def test_host_header_not_reflected_stays_quiet():
    findings = []
    info = va_deep._audit_host_header(
        "example.com", "93.184.216.34", 443, findings,
        probe=lambda *a, **k: {"status_code": 200, "headers": {}, "body_snippet": "welcome"})
    assert info["reflected_in"] == []
    assert findings == []


def test_host_header_probe_failure_is_summarised():
    findings = []

    def boom(*a, **k):
        raise OSError("refused")

    info = va_deep._audit_host_header("example.com", "93.184.216.34", 443, findings, probe=boom)
    assert info["error"] == "OSError"
    assert findings == []


# --- DNSSEC ---------------------------------------------------------------- #

def test_dnssec_missing_is_reported():
    findings = []

    def resolve(name, rtype):
        raise Exception("NXDOMAIN")

    info = va_deep._audit_dnssec("example.com", findings, resolve=resolve)
    assert info["enabled"] is False
    assert findings[0]["title"] == "DNSSEC is not enabled"
    assert findings[0]["evidence"] == {"ds_records": 0, "dnskey_records": 0}


def test_dnssec_present_is_recorded_without_finding():
    findings = []
    info = va_deep._audit_dnssec(
        "example.com", findings,
        resolve=lambda name, rtype: ["2371 13 2 ABCDEF"] if rtype == "DS" else [])
    assert info["enabled"] is True
    assert info["ds"] == ["2371 13 2 ABCDEF"]
    assert findings == []


# --- Zone transfer --------------------------------------------------------- #

def test_open_zone_transfer_is_high():
    findings = []
    info = va_deep._audit_zone_transfer(
        "example.com", findings, nameservers=["ns1.example.com"],
        transfer=lambda ns, zone: {"record_count": 12, "rrset_types": 4})
    assert info["transferred"] is True
    assert findings[0]["severity"] == "high"
    assert findings[0]["evidence"]["record_count"] == 12
    # Only a summary is kept, never the zone contents.
    assert set(findings[0]["evidence"]) == {"nameserver", "record_count", "rrset_types"}


def test_refused_zone_transfer_stays_quiet():
    findings = []

    def refuse(ns, zone):
        raise Exception("Transfer refused")

    info = va_deep._audit_zone_transfer(
        "example.com", findings, nameservers=["ns1.example.com"], transfer=refuse)
    assert info["transferred"] is False
    assert findings == []
    assert info["attempts"] == [{"nameserver": "ns1.example.com", "refused": "Exception"}]


# --- Subdomain takeover ---------------------------------------------------- #

def test_subdomain_takeover_is_flagged_with_evidence():
    findings = []
    subdomains = [{"host": "shop.example.com", "addresses": ["1.2.3.4"]}]

    def probe(host, ip, port, method, path, body=None, extra_headers=None, host_header=None):
        return {"status_code": 404, "headers": {}, "body_snippet": "There's nothing here, yet."}

    rows = va_deep._audit_subdomain_takeover(
        "example.com", subdomains, findings,
        cname_lookup=lambda host: "old-shop.herokuapp.com", probe=probe)
    assert rows == [{"host": "shop.example.com", "cname": "old-shop.herokuapp.com",
                     "provider": "Heroku", "takeover_signal": True}]
    assert findings[0]["severity"] == "high"
    assert findings[0]["confidence"] == "medium"
    assert findings[0]["evidence"]["provider"] == "Heroku"


def test_live_subdomain_is_not_flagged():
    findings = []
    subdomains = [{"host": "shop.example.com", "addresses": ["1.2.3.4"]}]
    rows = va_deep._audit_subdomain_takeover(
        "example.com", subdomains, findings,
        cname_lookup=lambda host: "live-shop.herokuapp.com",
        probe=lambda *a, **k: {"status_code": 200, "headers": {}, "body_snippet": "<h1>Our shop</h1>"})
    assert rows[0]["takeover_signal"] is False
    assert findings == []


def test_ordinary_cname_is_ignored():
    findings = []
    subdomains = [{"host": "www.example.com", "addresses": ["1.2.3.4"]}]
    rows = va_deep._audit_subdomain_takeover(
        "example.com", subdomains, findings,
        cname_lookup=lambda host: "example.com", probe=lambda *a, **k: {})
    assert rows == []
    assert findings == []


# --- CORS reflection ------------------------------------------------------- #

def test_cors_reflection_with_credentials_is_high():
    findings = []
    probe = lambda *a, **k: {"status_code": 200, "body_snippet": "",
                            "headers": {"access-control-allow-origin": va_deep._CORS_PROBE_ORIGIN,
                                        "access-control-allow-credentials": "true"}}
    info = va_deep._audit_cors_reflection("example.com", "93.184.216.34", 443, findings, probe=probe)
    assert info["tested"] is True
    assert info["allow_origin"] == va_deep._CORS_PROBE_ORIGIN
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"


def test_cors_wildcard_is_not_reported_as_reflection():
    findings = []
    probe = lambda *a, **k: {"status_code": 200, "body_snippet": "",
                            "headers": {"access-control-allow-origin": "*"}}
    va_deep._audit_cors_reflection("example.com", "93.184.216.34", 443, findings, probe=probe)
    assert findings == []


def test_cors_probe_failure_is_summarised():
    findings = []

    def boom(*a, **k):
        raise OSError("refused")

    info = va_deep._audit_cors_reflection("example.com", "93.184.216.34", 443, findings, probe=boom)
    assert info == {"tested": False, "error": "OSError"}
    assert findings == []


# --- Open redirect --------------------------------------------------------- #

def test_open_redirect_is_reported():
    findings = []

    def probe(host, ip, port, method, path, **kwargs):
        return {"status_code": 302, "body_snippet": "",
                "headers": {"location": "https://cybershield-probe.example/landing"}}

    info = va_deep._audit_open_redirect("example.com", "93.184.216.34", 443, findings, probe=probe)
    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert "next=" in findings[0]["evidence"]["request"]
    assert len(info["tested"]) == 1


def test_relative_redirect_is_not_reported():
    findings = []

    def probe(host, ip, port, method, path, **kwargs):
        return {"status_code": 302, "body_snippet": "", "headers": {"location": "/login"}}

    va_deep._audit_open_redirect("example.com", "93.184.216.34", 443, findings, probe=probe)
    assert findings == []
