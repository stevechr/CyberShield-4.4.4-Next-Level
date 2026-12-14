"""Email and Exchange infrastructure tests, fully offline."""
import base64

from app.email_surface import (
    audit_dkim,
    audit_email_dns,
    audit_email_infrastructure,
    email_dns_findings,
    exchange_findings,
    parse_dkim_record,
    parse_smtp_response,
    probe_exchange,
    smtp_findings,
    smtp_probe,
)


class FakeRecord:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text


class FakeResolver:
    def __init__(self, table):
        self.table = table
        self.calls = []

    def resolve(self, name, rtype, lifetime=None):
        self.calls.append((name, rtype))
        values = self.table.get((name, rtype))
        if values is None:
            raise RuntimeError("NXDOMAIN")
        return [FakeRecord(value) for value in values]


def fake_key_der(size):
    return base64.b64encode(b"\x30" * size).decode()


def test_parse_dkim_record_reads_tags_without_keeping_the_key():
    record = "v=DKIM1; k=rsa; t=y; p=" + fake_key_der(294)
    parsed = parse_dkim_record(record)
    assert parsed["present"] is True
    assert parsed["revoked"] is False
    assert parsed["has_v"] is True
    assert parsed["estimated_bits"] == 2048
    assert "p" not in parsed  # key material is never returned


def test_parse_dkim_record_detects_revoked_selector():
    parsed = parse_dkim_record("v=DKIM1; k=rsa; p=")
    assert parsed["revoked"] is True


def test_audit_dkim_finds_published_selectors():
    resolver = FakeResolver({
        ("selector1._domainkey.example.test", "TXT"): ['"v=DKIM1; k=rsa; p=' + fake_key_der(294) + '"'],
        ("default._domainkey.example.test", "TXT"): ['"v=DKIM1; k=rsa; p="'],
    })
    rows = audit_dkim("example.test", resolver, max_selectors=4)
    selectors = {row["selector"] for row in rows}
    assert "selector1" in selectors
    assert "default" in selectors
    assert len(resolver.calls) == 4


def test_audit_email_dns_collects_posture():
    resolver = FakeResolver({
        ("_dmarc.example.test", "TXT"): ['"v=DMARC1; p=none"'],
        ("_mta-sts.example.test", "TXT"): ['"v=STSv1; id=20260101"'],
        ("_smtp._tls.example.test", "TXT"): ['"v=TLSRPTv1; rua=mailto:tls@example.test"'],
        ("autodiscover.example.test", "A"): ["203.0.113.5"],
    })
    posture = audit_email_dns("example.test", resolver, timeout=1)
    assert posture["dmarc"] == ["v=DMARC1; p=none"]
    assert posture["mta_sts"] == ["v=STSv1; id=20260101"]
    assert posture["tls_rpt"] == ["v=TLSRPTv1; rua=mailto:tls@example.test"]
    assert posture["autodiscover"] == ["203.0.113.5"]
    assert posture["bimi"] == []


def test_email_dns_findings_flag_weak_policy():
    posture = {"dmarc": ["v=DMARC1; p=none"], "mta_sts": [], "tls_rpt": [], "bimi": [],
               "autodiscover": ["203.0.113.5"],
               "dkim": [{"selector": "default", "revoked": True, "estimated_bits": None},
                        {"selector": "s1", "revoked": False, "estimated_bits": 1024}]}
    findings = email_dns_findings(posture, "example.test")
    titles = {finding["title"] for finding in findings}
    assert "DMARC policy is monitoring-only (p=none)" in titles
    assert "MTA-STS policy is not published" in titles
    assert "TLS reporting (TLS-RPT) is not configured" in titles
    assert "DKIM selector 'default' is revoked" in titles
    assert "DKIM selector 's1' uses a 1024-bit key" in titles


def test_email_dns_findings_quiet_when_policy_is_good():
    posture = {"dmarc": ["v=DMARC1; p=reject"], "mta_sts": ["v=STSv1; id=1"],
               "tls_rpt": ["v=TLSRPTv1; rua=mailto:t@example.test"], "bimi": [],
               "autodiscover": [], "dkim": [{"selector": "s1", "revoked": False, "estimated_bits": 2048}]}
    assert email_dns_findings(posture, "example.test") == []


def test_probe_exchange_detects_ecp_and_version():
    def fetch(url, method="GET", headers=None, body=None):
        if url.endswith("/ecp/"):
            return {"status": 401, "headers": {"Server": "Microsoft-IIS/10.0", "X-OWA-Version": "15.1.2507.6"},
                    "body": ""}
        if url.endswith("/owa/"):
            return {"status": 302, "headers": {"Location": "/owa/auth/logon.aspx"}, "body": ""}
        return {"status": 404, "headers": {"Server": "nginx"}, "body": "not found"}

    result = probe_exchange(fetch, "https://mail.example.test")
    assert result["detected"] is True
    assert result["version"] == "15.1.2507.6"
    paths = {row["path"] for row in result["endpoints"]}
    assert {"/ecp/", "/owa/"} <= paths
    findings = exchange_findings(result, "mail.example.test")
    titles = {finding["title"] for finding in findings}
    assert "Exchange Control Panel is reachable from the internet" in titles
    assert "Outlook Web App is exposed" in titles
    assert "Exchange version disclosed in response headers" in titles


def test_probe_exchange_reports_nothing_on_plain_web_server():
    def fetch(url, method="GET", headers=None, body=None):
        return {"status": 404, "headers": {"Server": "nginx"}, "body": "not found"}

    result = probe_exchange(fetch, "https://example.test")
    assert result["detected"] is False
    assert result["endpoints"] == []
    assert exchange_findings(result, "example.test") == []


def test_parse_smtp_response_reads_capabilities():
    parsed = parse_smtp_response(["250-mail.example.test", "250-STARTTLS", "250 AUTH LOGIN PLAIN"])
    assert parsed["code"] == 250
    assert "STARTTLS" in parsed["capabilities"]
    assert "AUTH" in parsed["capabilities"]


class FakeSocket:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []

    def settimeout(self, _timeout):
        return

    def recv(self, _size):
        return self.replies.pop(0) if self.replies else b""

    def sendall(self, data):
        self.sent.append(data)

    def close(self):
        return


def test_smtp_probe_reads_banner_and_starttls_without_auth():
    sock = FakeSocket([
        b"220 mail.example.test ESMTP Postfix\r\n",
        b"250-mail.example.test\r\n250-STARTTLS\r\n250 PIPELINING\r\n",
        b"220 2.0.0 Ready to start TLS\r\n",
    ])
    result = smtp_probe("mail.example.test", connect=lambda host, port, timeout: sock)
    assert "Postfix" in result["banner"]
    assert result["software"].startswith("Postfix")
    assert result["starttls"] is True
    assert b"AUTH" not in b"".join(sock.sent)
    assert b"MAIL FROM" not in b"".join(sock.sent)


def test_smtp_findings_flag_missing_starttls():
    result = {"host": "mx.example.test", "banner": "220 mx ESMTP", "capabilities": ["PIPELINING"],
              "starttls": False, "tls_protocol": None, "software": None, "error": None}
    findings = smtp_findings(result)
    assert [finding["title"] for finding in findings] == ["SMTP does not offer STARTTLS"]
    assert findings[0]["severity"] == "medium"


def test_smtp_findings_flag_weak_tls():
    result = {"host": "mx.example.test", "banner": "220 mx ESMTP", "capabilities": ["STARTTLS"],
              "starttls": True, "tls_protocol": "TLSv1", "software": None, "error": None}
    assert smtp_findings(result)[0]["title"] == "SMTP STARTTLS negotiated TLSv1"


def test_audit_email_infrastructure_end_to_end_never_tests_open_relay():
    resolver = FakeResolver({("_dmarc.example.test", "TXT"): ['"v=DMARC1; p=none"']})

    def fetch(url, method="GET", headers=None, body=None):
        return {"status": 404, "headers": {}, "body": ""}

    sock = FakeSocket([b"220 mx.example.test ESMTP\r\n", b"250 PIPELINING\r\n"])
    result = audit_email_infrastructure(
        "example.test", resolver, fetch=fetch, base_url="https://example.test",
        mx_hosts=["mx.example.test"], connect=lambda host, port, timeout: sock)
    assert result["open_relay_tested"] is False
    assert result["smtp"][0]["host"] == "mx.example.test"
    assert any(finding["title"] == "SMTP does not offer STARTTLS" for finding in result["findings"])
    assert any(finding["title"].startswith("DMARC policy") for finding in result["findings"])
