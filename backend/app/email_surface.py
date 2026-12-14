"""Email and Exchange infrastructure assessment, non-destructive by design.

What it does: HTTP probes of Exchange endpoints (never authenticates), DNS
posture checks (DKIM selectors, MTA-STS, TLS-RPT, BIMI, autodiscover), and a
read-only SMTP banner/EHLO/STARTTLS inspection.

What it never does: send mail, attempt AUTH, guess credentials, or test for an
open relay (that would require MAIL FROM/RCPT TO and could deliver mail).
"""

from __future__ import annotations

import base64
import re
import socket
import ssl
from urllib.parse import urlsplit

EXCHANGE_PATHS = (
    ("/owa/", "Outlook Web App"),
    ("/ecp/", "Exchange Control Panel"),
    ("/autodiscover/autodiscover.xml", "Autodiscover"),
    ("/mapi/", "MAPI over HTTP"),
    ("/rpc/", "RPC over HTTP"),
    ("/powershell/", "Exchange PowerShell"),
)
EXCHANGE_MARKERS = ("microsoft-iis", "x-owa-version", "x-feserver", "x-beserver",
                    "microsoftexchange", "outlook web app", "exchange")
_REACHABLE_STATUS = {200, 201, 204, 301, 302, 307, 308, 401, 403}

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "s2",
                  "mail", "dkim", "mandrill", "amazonses", "sendgrid")
MAX_DKIM_SELECTORS = 8
MAX_SMTP_HOSTS = 2
SMTP_TIMEOUT = 5.0


def _lower_headers(headers: dict) -> dict:
    return {str(key).lower(): str(value) for key, value in (headers or {}).items()}


def probe_exchange(fetch, base_url: str, max_paths: int = 6) -> dict:
    """Check which Exchange front-end endpoints answer, without any login."""
    base = base_url.rstrip("/") + "/"
    endpoints: list[dict] = []
    detected = False
    version = ""
    for path, label in EXCHANGE_PATHS[:max_paths]:
        try:
            response = fetch(base + path.lstrip("/"), method="GET") or {}
        except Exception:
            continue
        headers = _lower_headers(response.get("headers") or {})
        body = str(response.get("body") or "")[:50_000].lower()
        header_blob = " ".join(f"{key}:{value}" for key, value in headers.items())
        markers = [marker for marker in EXCHANGE_MARKERS if marker in header_blob or marker in body]
        if markers:
            detected = True
            version = headers.get("x-owa-version") or version
        status = response.get("status")
        if status in _REACHABLE_STATUS or markers:
            endpoints.append({
                "path": path,
                "label": label,
                "status": status,
                "auth_required": status in (401, 403),
                "markers": markers[:4],
                "server": headers.get("server", "")[:120],
            })
    return {"detected": detected, "version": version[:40], "endpoints": endpoints}


def exchange_findings(result: dict, host: str) -> list[dict]:
    findings: list[dict] = []
    endpoints = {row["path"]: row for row in result.get("endpoints") or []}
    ecp = endpoints.get("/ecp/")
    if ecp:
        findings.append({
            "fingerprint": "exchange:ecp",
            "check_id": "MAIL-EXCHANGE",
            "category": "Email Infrastructure",
            "severity": "medium",
            "confidence": "high",
            "title": "Exchange Control Panel is reachable from the internet",
            "description": "The ECP endpoint responded publicly. It should normally be limited to the internal network or a VPN, even when it requires authentication.",
            "evidence": {"path": "/ecp/", "status": ecp["status"], "auth_required": ecp["auth_required"],
                         "server": ecp["server"]},
            "recommendation": "Restrict /ecp/ to trusted networks, enforce MFA, and keep Exchange fully patched.",
        })
    owa = endpoints.get("/owa/") or endpoints.get("/owa/auth/logon.aspx")
    if owa:
        findings.append({
            "fingerprint": "exchange:owa",
            "check_id": "MAIL-EXCHANGE",
            "category": "Email Infrastructure",
            "severity": "info",
            "confidence": "high",
            "title": "Outlook Web App is exposed",
            "description": "OWA is reachable from the internet. This is normal for remote mail, but it is a high-value authentication target.",
            "evidence": {"path": owa["path"], "status": owa["status"], "auth_required": owa["auth_required"]},
            "recommendation": "Enforce MFA, conditional access and a lockout policy for OWA; keep the Exchange CU current.",
        })
    if result.get("version"):
        findings.append({
            "fingerprint": "exchange:version",
            "check_id": "MAIL-EXCHANGE",
            "category": "Email Infrastructure",
            "severity": "low",
            "confidence": "high",
            "title": "Exchange version disclosed in response headers",
            "description": "The OWA version header reveals the Exchange build, which helps an attacker choose an exploit.",
            "evidence": {"version": result["version"], "host": host},
            "recommendation": "Strip version headers at the reverse proxy and keep Exchange on the latest supported CU.",
        })
    return findings


def _resolver(timeout: float):
    import dns.resolver
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    return resolver


def _txt_records(resolver, name: str, timeout: float) -> list[str]:
    try:
        answer = resolver.resolve(name, "TXT", lifetime=timeout)
    except Exception:
        return []
    return [record.to_text().strip('"') for record in answer]


def parse_dkim_record(record: str) -> dict:
    """Parse a DKIM TXT record without keeping the public key material."""
    tags: dict[str, str] = {}
    for part in (record or "").split(";"):
        key, _, value = part.partition("=")
        key = key.strip().lower()
        if key:
            tags[key] = value.strip()
    key_b64 = tags.get("p", "")
    revoked = key_b64 == ""
    estimated_bits = None
    if key_b64:
        try:
            der = base64.b64decode(key_b64 + "=" * (-len(key_b64) % 4), validate=False)
            # Rough RSA modulus estimate from SubjectPublicKeyInfo length.
            estimated_bits = 4096 if len(der) > 450 else 2048 if len(der) > 230 else 1024 if len(der) > 130 else None
        except Exception:
            der = b""
        if not der:
            estimated_bits = None
    return {"present": True, "revoked": revoked, "key_type": tags.get("k", "rsa"),
            "estimated_bits": estimated_bits, "has_v": tags.get("v", "").upper() == "DKIM1",
            "flags": tags.get("t", "")}


def audit_dkim(domain: str, resolver=None, selectors: tuple[str, ...] = DKIM_SELECTORS,
               max_selectors: int = MAX_DKIM_SELECTORS, timeout: float = 2.0) -> list[dict]:
    """Find published DKIM selectors from a bounded common-selector list."""
    resolver = resolver or _resolver(timeout)
    rows = []
    for selector in selectors[:max_selectors]:
        records = _txt_records(resolver, f"{selector}._domainkey.{domain}", timeout)
        parsed = [parse_dkim_record(record) for record in records if "p=" in record.lower() or "v=dkim1" in record.lower()]
        for item in parsed:
            rows.append({"selector": selector, **item})
    return rows


def audit_email_dns(domain: str, resolver=None, timeout: float = 2.0) -> dict:
    """Collect DKIM, MTA-STS, TLS-RPT, BIMI and autodiscover posture."""
    resolver = resolver or _resolver(timeout)
    dmarc = _txt_records(resolver, f"_dmarc.{domain}", timeout)
    mta_sts = _txt_records(resolver, f"_mta-sts.{domain}", timeout)
    tls_rpt = _txt_records(resolver, f"_smtp._tls.{domain}", timeout)
    bimi = _txt_records(resolver, f"default._bimi.{domain}", timeout)
    autodiscover = []
    try:
        autodiscover = [record.to_text()[:200] for record in resolver.resolve(f"autodiscover.{domain}", "A", lifetime=timeout)]
    except Exception:
        pass
    return {"dmarc": dmarc, "mta_sts": mta_sts, "tls_rpt": tls_rpt, "bimi": bimi,
            "autodiscover": autodiscover, "dkim": audit_dkim(domain, resolver, timeout=timeout)}


def _policy(records: list[str], prefix: str) -> str:
    for record in records:
        if record.lower().startswith(prefix):
            return record
    return ""


def email_dns_findings(posture: dict, domain: str) -> list[dict]:
    findings: list[dict] = []
    dmarc = _policy(posture.get("dmarc") or [], "v=dmarc1")
    dmarc_policy = ""
    match = re.search(r"\bp\s*=\s*(none|quarantine|reject)", dmarc, re.I)
    if match:
        dmarc_policy = match.group(1).lower()
    if dmarc and dmarc_policy == "none":
        findings.append({
            "fingerprint": "email:dmarc-none", "check_id": "MAIL-DNS", "category": "Email Infrastructure",
            "severity": "medium", "confidence": "high",
            "title": "DMARC policy is monitoring-only (p=none)",
            "description": "DMARC exists but does not block or quarantine spoofed mail.",
            "evidence": {"policy": dmarc_policy, "domain": domain},
            "recommendation": "Move DMARC to p=quarantine, then p=reject, after reviewing the aggregate reports.",
        })
    if not _policy(posture.get("mta_sts") or [], "v=stsv1"):
        findings.append({
            "fingerprint": "email:mta-sts-missing", "check_id": "MAIL-DNS", "category": "Email Infrastructure",
            "severity": "low", "confidence": "high",
            "title": "MTA-STS policy is not published",
            "description": "Inbound mail servers are not told to require TLS, so mail can be downgraded to plaintext in transit.",
            "evidence": {"domain": domain, "record": "_mta-sts TXT"},
            "recommendation": "Publish an MTA-STS TXT record and a policy at https://mta-sts.<domain>/.well-known/mta-sts.txt.",
        })
    if not _policy(posture.get("tls_rpt") or [], "v=tlsrptv1"):
        findings.append({
            "fingerprint": "email:tls-rpt-missing", "check_id": "MAIL-DNS", "category": "Email Infrastructure",
            "severity": "info", "confidence": "high",
            "title": "TLS reporting (TLS-RPT) is not configured",
            "description": "There is no report address for TLS failures in mail delivery.",
            "evidence": {"domain": domain, "record": "_smtp._tls TXT"},
            "recommendation": "Add a TLS-RPT record so TLS downgrade or certificate failures are reported to you.",
        })
    for row in posture.get("dkim") or []:
        if row.get("revoked"):
            findings.append({
                "fingerprint": f"email:dkim-revoked:{row['selector']}", "check_id": "MAIL-DKIM",
                "category": "Email Infrastructure", "severity": "low", "confidence": "high",
                "title": f"DKIM selector '{row['selector']}' is revoked",
                "description": "The selector is published with an empty key (p=), so it provides no signature validation.",
                "evidence": {"selector": row["selector"], "domain": domain},
                "recommendation": "Remove the stale selector record or publish a current key.",
            })
        elif row.get("estimated_bits") == 1024:
            findings.append({
                "fingerprint": f"email:dkim-weak:{row['selector']}", "check_id": "MAIL-DKIM",
                "category": "Email Infrastructure", "severity": "low", "confidence": "medium",
                "title": f"DKIM selector '{row['selector']}' uses a 1024-bit key",
                "description": "Short RSA keys are considered weak for long-term DKIM signing.",
                "evidence": {"selector": row["selector"], "estimated_bits": 1024},
                "recommendation": "Rotate to a 2048-bit DKIM key and publish it with a new selector.",
            })
    if posture.get("autodiscover"):
        findings.append({
            "fingerprint": "email:autodiscover", "check_id": "MAIL-DNS", "category": "Email Infrastructure",
            "severity": "info", "confidence": "high",
            "title": "Autodiscover host is published",
            "description": "Clients can find mailbox settings automatically; confirm the endpoint is patched and requires authentication.",
            "evidence": {"host": f"autodiscover.{domain}", "addresses": posture["autodiscover"][:4]},
            "recommendation": "Keep autodiscover behind a patched Exchange server and enforce authentication.",
        })
    return findings


def parse_smtp_response(lines: list[str]) -> dict:
    """Parse an SMTP greeting or EHLO multiline response."""
    cleaned = [line.strip() for line in lines if line.strip()]
    code = None
    text_parts = []
    capabilities: list[str] = []
    for line in cleaned:
        match = re.match(r"^(\d{3})[ -]?(.*)$", line)
        if not match:
            continue
        code = int(match.group(1))
        text_parts.append(match.group(2))
        if match.group(1)[:1] == "2" and match.group(2):
            capabilities.append(match.group(2).split()[0].upper())
    return {"code": code, "text": " ".join(text_parts)[:300], "capabilities": capabilities}


def smtp_probe(host: str, port: int = 25, timeout: float = SMTP_TIMEOUT,
               connect=None) -> dict:
    """Read the SMTP banner, EHLO capabilities and STARTTLS, then quit."""
    connect = connect or (lambda target, target_port, limit: socket.create_connection((target, target_port), timeout=limit))
    result = {"host": host, "port": port, "banner": "", "capabilities": [], "starttls": False,
              "tls_protocol": None, "error": None, "software": None}
    sock = None
    try:
        sock = connect(host, port, timeout)
        sock.settimeout(timeout)
        greeting = parse_smtp_response([sock.recv(2048).decode("utf-8", "replace")])
        result["banner"] = greeting["text"]
        software = re.search(r"(?:Postfix|Exim|Sendmail|Microsoft ESMTP MAIL Service|MailEnable|hMailServer|Haraka|OpenSMTPD)[^\r\n]{0,60}",
                             greeting["text"], re.I)
        result["software"] = software.group(0)[:100] if software else None
        sock.sendall(b"EHLO cybershield.invalid\r\n")
        chunks = []
        while True:
            chunk = sock.recv(4096).decode("utf-8", "replace")
            if not chunk:
                break
            chunks.append(chunk)
            if re.search(r"^\d{3} ", chunk, re.M):
                break
        ehlo = parse_smtp_response("".join(chunks).splitlines())
        result["capabilities"] = ehlo["capabilities"]
        result["starttls"] = "STARTTLS" in ehlo["capabilities"]
        if result["starttls"]:
            sock.sendall(b"STARTTLS\r\n")
            reply = sock.recv(1024).decode("utf-8", "replace")
            if reply.strip().startswith("220"):
                context = ssl.create_default_context()
                with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                    result["tls_protocol"] = tls_sock.version()
                sock = None
        try:
            if sock is not None:
                sock.sendall(b"QUIT\r\n")
        except Exception:
            pass
    except Exception as exc:
        result["error"] = type(exc).__name__
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return result


def smtp_findings(result: dict) -> list[dict]:
    findings: list[dict] = []
    host = result.get("host") or "MX"
    if result.get("error") and not result.get("banner"):
        return findings
    if result.get("software"):
        findings.append({
            "fingerprint": f"smtp:banner:{host}", "check_id": "MAIL-SMTP", "category": "Email Infrastructure",
            "severity": "info", "confidence": "high",
            "title": "SMTP banner discloses server software",
            "description": "The greeting reveals the mail server product and often its version.",
            "evidence": {"host": host, "banner": result["banner"][:160]},
            "recommendation": "Use a generic SMTP greeting and keep the mail server patched.",
        })
    if result.get("banner") and not result.get("starttls"):
        findings.append({
            "fingerprint": f"smtp:no-starttls:{host}", "check_id": "MAIL-SMTP", "category": "Email Infrastructure",
            "severity": "medium", "confidence": "high",
            "title": "SMTP does not offer STARTTLS",
            "description": "Mail to this server can be sent in plaintext, so content and credentials are exposed on the network.",
            "evidence": {"host": host, "capabilities": result.get("capabilities", [])[:12]},
            "recommendation": "Enable STARTTLS with a valid certificate, or require implicit TLS on the submission ports.",
        })
    if result.get("tls_protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append({
            "fingerprint": f"smtp:weak-tls:{host}", "check_id": "MAIL-SMTP", "category": "Email Infrastructure",
            "severity": "medium", "confidence": "high",
            "title": f"SMTP STARTTLS negotiated {result['tls_protocol']}",
            "description": "A deprecated TLS version is accepted for mail transport.",
            "evidence": {"host": host, "tls_protocol": result["tls_protocol"]},
            "recommendation": "Disable TLS 1.0/1.1 and require TLS 1.2 or newer.",
        })
    return findings


def audit_email_infrastructure(domain: str, resolver=None, fetch=None, base_url: str = "",
                               mx_hosts: list[str] | None = None, smtp=True,
                               connect=None, timeout: float = 2.0) -> dict:
    """Run the DNS, Exchange and SMTP checks and return a report-ready summary."""
    posture = audit_email_dns(domain, resolver, timeout=timeout)
    findings = email_dns_findings(posture, domain)
    exchange = {"detected": False, "version": "", "endpoints": []}
    if fetch and base_url:
        try:
            exchange = probe_exchange(fetch, base_url)
            findings.extend(exchange_findings(exchange, domain))
        except Exception:
            pass
    smtp_rows = []
    if smtp:
        for host in (mx_hosts or [])[:MAX_SMTP_HOSTS]:
            row = smtp_probe(host, connect=connect, timeout=max(timeout, 3.0))
            smtp_rows.append(row)
            findings.extend(smtp_findings(row))
    return {"posture": posture, "exchange": exchange, "smtp": smtp_rows, "findings": findings,
            "open_relay_tested": False}
