"""
Automated deeper VA checks for Basic, Standard, and Advanced pay-per-scan tiers.

All checks are passive/non-destructive configuration and exposure audits
against already-validated public hostnames and IPs.
"""
import hashlib
import re
import socket
import ssl
import dns.resolver
from app.config import settings


def _make_finding(host: str, title: str, severity: str, description: str, evidence: dict, recommendation: str) -> dict:
    fp = hashlib.sha256(f"{host}|{title}".encode()).hexdigest()
    return {
        "fingerprint": fp,
        "title": title,
        "severity": severity,
        "confidence": "high",
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _http_probe_path(host: str, ip: str, port: int, method: str, path: str) -> dict:
    """Send a bounded HTTP/HTTPS request for a single path and return status, headers, and snippet."""
    req = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: CybersoftShield-VA/3.0\r\n"
        f"Accept-Encoding: identity\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    raw = socket.create_connection((ip, port), timeout=min(settings.scan_connect_timeout, 3))
    try:
        raw.settimeout(min(settings.scan_total_timeout, 5))
        sock = raw
        if port == 443:
            ctx = ssl._create_unverified_context()
            sock = ctx.wrap_socket(raw, server_hostname=host)
        sock.sendall(req)
        data = b""
        while len(data) < 16384:
            chunk = sock.recv(min(4096, 16384 - len(data)))
            if not chunk:
                break
            data += chunk
        raw_head, _, raw_body = data.partition(b"\r\n\r\n")
        lines = raw_head.decode("iso-8859-1", "replace").split("\r\n")
        code = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 and lines[0].split()[1].isdigit() else None
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return {"status_code": code, "headers": headers, "body_snippet": raw_body.decode("utf-8", "replace")}
    finally:
        raw.close()


def _audit_headers_and_cookies(host: str, headers: dict, findings: list) -> dict:
    """Inspect server banner disclosure, CORS, and Set-Cookie flags."""
    summary = {}
    server = headers.get("server")
    powered = headers.get("x-powered-by")
    if server or powered:
        summary["server"] = server
        summary["x_powered_by"] = powered
        if any(ch.isdigit() for ch in (server or "") + (powered or "")):
            findings.append(_make_finding(
                host,
                "Server technology version disclosed in HTTP headers",
                "low",
                "Response headers expose software version details that aid attacker fingerprinting.",
                {"server": server, "x_powered_by": powered},
                "Suppress or generalize Server and X-Powered-By version headers at the web server or proxy.",
            ))
    acao = headers.get("access-control-allow-origin")
    acac = headers.get("access-control-allow-credentials")
    if acao == "*":
        sev = "high" if (acac or "").lower() == "true" else "low"
        findings.append(_make_finding(
            host,
            "Wildcard CORS policy (Access-Control-Allow-Origin: *)",
            sev,
            "The endpoint allows cross-origin requests from any origin.",
            {"access_control_allow_origin": acao, "access_control_allow_credentials": acac},
            "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
        ))
    set_cookie = headers.get("set-cookie", "")
    if set_cookie:
        low_cookie = set_cookie.lower()
        missing_flags = [f for f in ("secure", "httponly", "samesite") if f not in low_cookie]
        summary["cookie_flags_missing"] = missing_flags
        if missing_flags:
            findings.append(_make_finding(
                host,
                "Cookie missing security attributes",
                "medium",
                "One or more cookies returned by the root endpoint lack recommended security flags.",
                {"missing_flags": missing_flags, "set_cookie_sample": set_cookie[:160]},
                "Set Secure, HttpOnly, and SameSite=Lax/Strict on all session and sensitive cookies.",
            ))
    return summary


def _audit_http_methods(host: str, ip: str, port: int, findings: list) -> list[str]:
    """Check advertised HTTP methods via OPTIONS /."""
    try:
        res = _http_probe_path(host, ip, port, "OPTIONS", "/")
        allow = res.get("headers", {}).get("allow", "")
        methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
        risky = [m for m in methods if m in ("TRACE", "TRACK", "PUT", "DELETE")]
        if risky:
            findings.append(_make_finding(
                host,
                f"Risky HTTP methods advertised ({', '.join(risky)})",
                "medium" if "TRACE" in risky else "low",
                "The web server advertised potentially unsafe HTTP methods in the Allow header.",
                {"allow": allow, "risky_methods": risky},
                "Disable TRACE/TRACK and unneeded HTTP methods in the web server configuration.",
            ))
        return methods
    except Exception:
        return []


def _audit_dns_security(host: str, findings: list) -> dict:
    """Check A, AAAA, MX, NS, CAA, TXT (SPF) and _dmarc TXT records."""
    records = {}
    for rtype in ("A", "AAAA", "MX", "NS", "CAA", "TXT"):
        try:
            ans = dns.resolver.resolve(host, rtype, lifetime=3)
            records[rtype] = [r.to_text().strip('"') for r in ans][:8]
        except Exception:
            records[rtype] = []
    try:
        dmarc_ans = dns.resolver.resolve(f"_dmarc.{host}", "TXT", lifetime=3)
        records["DMARC"] = [r.to_text().strip('"') for r in dmarc_ans][:4]
    except Exception:
        records["DMARC"] = []

    spf_records = [t for t in records["TXT"] if "v=spf1" in t.lower()]
    if not spf_records:
        findings.append(_make_finding(
            host, "SPF DNS record missing", "low",
            "No v=spf1 TXT record was found for the domain.",
            {"txt_records": records["TXT"]},
            "Publish an SPF TXT record to specify authorized mail senders.",
        ))
    elif any("+all" in t.lower() or "?all" in t.lower() for t in spf_records):
        findings.append(_make_finding(
            host, "Permissive SPF policy detected", "medium",
            "The domain's SPF record uses +all or ?all, which weakens spoofing protection.",
            {"spf": spf_records},
            "Tighten the SPF qualifier to ~all or -all.",
        ))

    if not any("v=dmarc1" in t.lower() for t in records["DMARC"]):
        findings.append(_make_finding(
            host, "DMARC DNS record missing", "medium",
            f"No v=DMARC1 record was found at _dmarc.{host}.",
            {"dmarc_records": records["DMARC"]},
            "Publish a _dmarc TXT record (starting with p=quarantine or p=reject) to prevent domain spoofing.",
        ))
    elif any("p=none" in t.lower() for t in records["DMARC"]):
        findings.append(_make_finding(
            host, "DMARC policy is in monitor-only mode (p=none)", "info",
            "DMARC is configured with p=none, which does not quarantine or reject spoofed mail.",
            {"dmarc": records["DMARC"]},
            "Move DMARC to p=quarantine or p=reject once reporting is verified.",
        ))

    if not records["CAA"]:
        findings.append(_make_finding(
            host, "CAA DNS record missing", "info",
            "No Certification Authority Authorization (CAA) record restricts which CAs may issue certificates.",
            {"caa_records": []},
            "Publish a CAA DNS record specifying authorized Certificate Authorities.",
        ))
    return records


def _audit_sensitive_paths(host: str, ip: str, port: int, findings: list) -> list[dict]:
    """Check common sensitive/config paths passively with content verification."""
    targets = [
        ("/.env", "critical", "Environment configuration file (/.env) accessible", lambda s: "=" in s),
        ("/.git/HEAD", "high", "Git repository metadata (/.git/HEAD) exposed", lambda s: "ref:" in s.lower()),
        ("/.git/config", "high", "Git configuration (/.git/config) exposed", lambda s: "[core]" in s.lower()),
        ("/phpinfo.php", "medium", "PHP diagnostics page (/phpinfo.php) exposed", lambda s: "php version" in s.lower()),
        ("/server-status", "medium", "Server status page (/server-status) exposed", lambda s: "apache" in s.lower() or "scoreboard" in s.lower() or "uptime" in s.lower()),
        ("/actuator/env", "high", "Spring actuator environment endpoint exposed", lambda s: "property" in s.lower() or "activeprofiles" in s.lower()),
        ("/actuator/health", "low", "Spring Boot Actuator endpoint (/actuator/health) exposed", lambda s: "status" in s.lower()),
        ("/swagger.json", "low", "OpenAPI/Swagger specification (/swagger.json) exposed", lambda s: "swagger" in s.lower() or "openapi" in s.lower()),
        ("/wp-json/wp/v2/users", "low", "WordPress user enumeration endpoint exposed", lambda s: "[" in s and "slug" in s.lower()),
        ("/.DS_Store", "medium", "macOS .DS_Store file exposed", lambda s: len(s) > 0),
        ("/backup.zip", "high", "Backup archive exposed (/backup.zip)", lambda s: len(s) > 0),
        ("/.well-known/security.txt", "info", None, lambda s: True),
        ("/robots.txt", "info", None, lambda s: True),
    ]
    checked = []
    for path, sev, finding_title, validator in targets:
        try:
            res = _http_probe_path(host, ip, port, "GET", path)
            code = res.get("status_code")
            snip = res.get("body_snippet", "")
            checked.append({"path": path, "status_code": code})
            if finding_title and code == 200 and validator(snip):
                findings.append(_make_finding(
                    host, finding_title, sev,
                    f"HTTP GET {path} returned status 200 with matching content.",
                    {"path": path, "status_code": code, "content_preview": snip[:140]},
                    f"Block public access to {path} at the web server and rotate any exposed secrets.",
                ))
        except Exception:
            checked.append({"path": path, "status_code": None})
    return checked


def _audit_html_security(host: str, ip: str, port: int, findings: list) -> dict:
    """Inspect root HTML for mixed content and external scripts lacking SRI."""
    try:
        res = _http_probe_path(host, ip, port, "GET", "/")
        body = res.get("body_snippet", "")
    except Exception:
        return {}
    mixed = re.findall(r'''(?:src|href|action)=["'](http://[^"']+)["']''', body, re.IGNORECASE)[:5]
    if port == 443 and mixed:
        findings.append(_make_finding(
            host,
            "Mixed content references detected on HTTPS page",
            "medium",
            "The HTTPS page references insecure http:// resources or form targets.",
            {"http_references": mixed},
            "Update all resource URLs and form actions to https://.",
        ))
    scripts = re.findall(r'<script[^>]+src=["\'](https://[^"\']+)["\'][^>]*>', body, re.IGNORECASE)
    no_sri = [s for s in scripts if "integrity=" not in s.lower()]
    if no_sri:
        findings.append(_make_finding(
            host,
            "External scripts loaded without Subresource Integrity (SRI)",
            "info",
            "One or more external HTTPS <script> tags omit an integrity attribute.",
            {"count": len(no_sri), "sample": no_sri[:3]},
            "Add integrity= and crossorigin= attributes to third-party script tags.",
        ))
    return {"mixed_content_count": len(mixed), "external_scripts_without_sri": len(no_sri)}


def _detect_waf(headers: dict) -> dict:
    """Identify WAF/CDN presence from passive response headers."""
    hdr = {k.lower(): v for k, v in (headers or {}).items()}
    waf_markers = [
        ("Cloudflare", "cf-ray"),
        ("AWS CloudFront / WAF", "x-amz-cf-id"),
        ("Sucuri WAF", "x-sucuri-id"),
        ("Akamai", "x-akamai-transformed"),
        ("Fastly", "x-fastly-request-id"),
    ]
    for name, key in waf_markers:
        if key in hdr:
            return {"detected": True, "provider": name, "evidence_header": f"{key}: {hdr[key][:40]}"}
    return {"detected": False, "provider": None}


def _probe_tls_protocol(host: str, ip: str, version: ssl.TLSVersion) -> bool:
    """Attempt one exact TLS version; a successful handshake proves support."""
    raw = socket.create_connection((ip, 443), timeout=1.5)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            # Older protocol support is being measured, not recommended. Lower
            # OpenSSL's local security level only for this isolated probe.
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            expected = {
                ssl.TLSVersion.TLSv1: "TLSv1",
                ssl.TLSVersion.TLSv1_1: "TLSv1.1",
                ssl.TLSVersion.TLSv1_2: "TLSv1.2",
                ssl.TLSVersion.TLSv1_3: "TLSv1.3",
            }[version]
            return tls.version() == expected
    except (OSError, ssl.SSLError, ValueError):
        return False
    finally:
        try:
            raw.close()
        except OSError:
            pass


def _audit_tls_and_ports(host: str, ip: str, findings: list) -> dict:
    """Probe exact TLS versions and inventory a bounded set of common TCP ports."""
    tls_info = {"negotiated": None, "supported_protocols": [], "tested_protocols": []}
    protocol_versions = [
        ("TLSv1", ssl.TLSVersion.TLSv1),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ]
    for label, version in protocol_versions:
        try:
            supported = _probe_tls_protocol(host, ip, version)
            tls_info["tested_protocols"].append(label)
            if supported:
                tls_info["supported_protocols"].append(label)
                if label in ("TLSv1", "TLSv1.1"):
                    findings.append(_make_finding(
                        host, f"Legacy TLS protocol supported ({label})", "high",
                        f"The server completed a handshake using deprecated {label}.",
                        {"protocol": label, "ip": ip, "port": 443},
                        "Disable TLS 1.0 and TLS 1.1; require TLS 1.2 or TLS 1.3.",
                    ))
        except Exception:
            # One protocol probe must never abort the rest of the assessment.
            continue

    try:
        raw = socket.create_connection((ip, 443), timeout=2)
        try:
            ctx = ssl._create_unverified_context()
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cipher = tls.cipher()
                negotiated = {
                    "protocol": tls.version(),
                    "cipher": cipher[0] if cipher else None,
                    "bits": cipher[2] if cipher else None,
                }
                tls_info["negotiated"] = negotiated
                # Keep the original response keys for existing clients.
                tls_info.update(negotiated)
        finally:
            raw.close()
    except Exception as exc:
        tls_info["negotiated_error"] = type(exc).__name__

    ports = [
        (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (53, "DNS"),
        (80, "HTTP"), (110, "POP3"), (143, "IMAP"), (443, "HTTPS"), (445, "SMB"),
        (1433, "MSSQL"), (3306, "MySQL"), (3389, "RDP"), (5432, "PostgreSQL"),
        (6379, "Redis"), (8080, "HTTP-Alt"), (8443, "HTTPS-Alt"), (27017, "MongoDB"),
    ]
    open_ports = []
    risky_ports = {21, 23, 445, 1433, 3306, 3389, 5432, 6379, 27017}
    for port, service in ports:
        try:
            with socket.create_connection((ip, port), timeout=0.7) as sock:
                banner = ""
                if port in (21, 22, 25, 110, 143):
                    try:
                        sock.settimeout(0.7)
                        banner = sock.recv(128).decode("utf-8", "replace").strip()
                    except (OSError, TimeoutError):
                        pass
                open_ports.append({"port": port, "service": service, "state": "open", "banner": banner})
                if port in risky_ports:
                    findings.append(_make_finding(
                        host,
                        f"Sensitive service port {port} ({service}) exposed on public IP",
                        "high",
                        f"TCP port {port} ({service}) accepted a connection from the internet.",
                        {"ip": ip, "port": port, "service": service, "banner": banner},
                        f"Restrict {service} (port {port}) via firewall/VPC rules to trusted IPs only.",
                    ))
        except (OSError, TimeoutError):
            continue

    return {"tls_cipher": tls_info, "open_ports": open_ports}


def run_deep_va(host: str, tier: str, base_result: dict) -> dict:
    """Enrich base_result with deeper automated VA checks & evidence according to tier."""
    ip = base_result.get("primary_ip")
    findings = list(base_result.get("findings") or [])
    checks = list(base_result.get("checks") or [])

    https_check = next((c for c in checks if c.get("type") == "https_head" and c.get("status") == "passed"), None)
    http_check = next((c for c in checks if c.get("type") == "http_head" and c.get("status") == "passed"), None)
    probe_port = 443 if https_check else (80 if http_check else None)
    headers = (https_check or http_check or {}).get("evidence", {}).get("headers", {})

    # Basic, Standard, Advanced: header/cookie audit + WAF detection
    base_result["header_audit"] = _audit_headers_and_cookies(host, headers, findings)
    base_result["waf"] = _detect_waf(headers)

    # Standard + Advanced: HTTP methods, DNS security (SPF/DMARC/CAA), sensitive paths, HTML mixed-content/SRI
    if tier in ("standard-scan", "advanced-scan"):
        base_result["dns_records"] = _audit_dns_security(host, findings)
        checks.append({"type": "dns_security_audit", "status": "passed", "evidence": {"caa": len(base_result["dns_records"].get("CAA", [])), "dmarc": len(base_result["dns_records"].get("DMARC", []))}})
        if ip and probe_port:
            base_result["http_methods"] = _audit_http_methods(host, ip, probe_port, findings)
            base_result["paths_checked"] = _audit_sensitive_paths(host, ip, probe_port, findings)
            base_result["html_audit"] = _audit_html_security(host, ip, probe_port, findings)
            checks.append({"type": "sensitive_paths_audit", "status": "passed", "evidence": {"paths_tested": len(base_result["paths_checked"])}})

    # Advanced: TLS protocol/cipher audit + 18-port TCP & banner inventory
    if tier == "advanced-scan" and ip:
        infra = _audit_tls_and_ports(host, ip, findings)
        base_result["tls_cipher"] = infra["tls_cipher"]
        base_result["open_ports"] = infra["open_ports"]
        checks.append({"type": "tls_cipher_and_ports", "status": "passed", "evidence": {"open_ports": len(infra["open_ports"]), "tls": infra["tls_cipher"].get("protocol")}})

    base_result["checks"] = checks
    base_result["findings"] = findings
    return base_result
