"""
Automated deeper VA checks for Basic, Standard, and Advanced pay-per-scan tiers.

All checks are passive/non-destructive configuration and exposure audits
against already-validated public hostnames and IPs.
"""
import hashlib
import ipaddress
import re
import socket
import ssl
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlsplit
import dns.resolver
from app.config import settings
from app import scan_depth
from app.active_engine import run_active_assessment
from app.surface import discover_surface
from app.vulnintel import assess_components, assess_products, extract_products
from app.udp_discovery import discover_udp_services
from app.exposure import assess_origin_exposure, discover_virtual_hosts
from app.server_hardening import audit_server_hardening
from app.email_surface import audit_email_infrastructure, exchange_findings, probe_exchange
from app.cms_audit import audit_cms


def _make_finding(host: str, title: str, severity: str, description: str, evidence: dict, recommendation: str,
                  confidence: str = "high") -> dict:
    fp = hashlib.sha256(f"{host}|{title}".encode()).hexdigest()
    return {
        "fingerprint": fp,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _intel_http_get(url: str, headers: dict | None = None) -> str:
    """Short-timeout fetch used by the vulnerability-intelligence lookups."""
    request = urllib.request.Request(
        url, headers={"User-Agent": "CybersoftShield-VA/3.0", **(headers or {})})
    with urllib.request.urlopen(request, timeout=3) as response:
        return response.read(2_000_000).decode("utf-8", "replace")


def _http_probe_path(host: str, ip: str, port: int, method: str, path: str,
                     body: bytes | None = None, extra_headers: dict | None = None,
                     host_header: str | None = None) -> dict:
    """Send a bounded HTTP/HTTPS request for a single path and return status, headers, and snippet."""
    safe_path = (path or "/").replace("\r", "").replace("\n", "")
    default_host = host if port in (80, 443) else f"{host}:{port}"
    request_headers = {
        "Host": host_header or default_host,
        "User-Agent": "CybersoftShield-VA/3.0",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    for key, value in (extra_headers or {}).items():
        clean_key = str(key).replace("\r", "").replace("\n", "").strip()
        clean_value = str(value).replace("\r", "").replace("\n", "").strip()
        if clean_key and clean_key.lower() not in ("host", "content-length"):
            request_headers[clean_key] = clean_value
    if body is not None:
        request_headers["Content-Length"] = str(len(body))
    head = "\r\n".join(f"{key}: {value}" for key, value in request_headers.items())
    req = f"{method} {safe_path} HTTP/1.1\r\n{head}\r\n\r\n".encode("ascii", "replace") + (body or b"")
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
    """Inspect policy quality, server banner disclosure, CORS, and Set-Cookie flags."""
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
        # Browsers reject credentialed CORS responses that use ACAO: *. Do not
        # label this exploitable without a specific sensitive resource/behavior.
        findings.append(_make_finding(
            host,
            "Wildcard CORS policy (Access-Control-Allow-Origin: *)",
            "info",
            "The response permits cross-origin reads of resources that browsers can access without credentials. This alone does not prove sensitive data exposure.",
            {"access_control_allow_origin": acao, "access_control_allow_credentials": acac, "credentialed_wildcard_blocked_by_browsers": (acac or "").lower() == "true"},
            "Keep wildcard CORS only for intentionally public resources; use an explicit origin allowlist for private data.",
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

    # Validate policy strength, not just header presence. Values are summarized
    # as directive names/counts so reports do not echo arbitrary policy text.
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        directives = {}
        for item in hsts.split(";"):
            key, sep, value = item.strip().partition("=")
            if key:
                directives[key.lower()] = value.strip() if sep else ""
        age_raw = directives.get("max-age", "")
        try:
            age = int(age_raw)
        except (TypeError, ValueError):
            age = None
        summary["hsts"] = {
            "max_age_seconds": age,
            "include_subdomains": "includesubdomains" in directives,
            "preload": "preload" in directives,
        }
        if age is None:
            findings.append(_make_finding(
                host, "HSTS max-age is missing or invalid", "low",
                "The Strict-Transport-Security header does not contain a valid max-age value.",
                {"max_age": age_raw or None},
                "Set a valid HSTS max-age after verifying HTTPS works for every intended hostname.",
            ))
        elif age < 15_552_000:
            findings.append(_make_finding(
                host, "HSTS max-age is shorter than six months", "low",
                "The browser's HTTPS-only protection expires sooner than the commonly recommended six-month period.",
                {"max_age_seconds": age},
                "Consider a longer max-age after confirming all affected subdomains support HTTPS.",
            ))

    csp = headers.get("content-security-policy", "")
    if csp:
        directives = {}
        for item in csp.split(";"):
            tokens = item.strip().lower().split()
            if tokens:
                directives[tokens[0]] = tokens[1:]
        summary["csp"] = {
            "directive_count": len(directives),
            "has_default_src": "default-src" in directives,
            "has_frame_ancestors": "frame-ancestors" in directives,
            "has_object_src_none": directives.get("object-src") == ["'none'"],
        }
        script_sources = directives.get("script-src", directives.get("default-src", []))
        risky_script_sources = [v for v in script_sources if v in ("'unsafe-inline'", "'unsafe-eval'", "*")]
        if risky_script_sources:
            findings.append(_make_finding(
                host, "CSP permits risky script sources", "medium",
                "The Content-Security-Policy script source list includes one or more broad or unsafe script allowances.",
                {"directive": "script-src" if "script-src" in directives else "default-src", "risky_sources": risky_script_sources},
                "Remove unsafe-inline/unsafe-eval where possible and replace broad wildcards with explicit trusted sources or nonces/hashes.",
            ))
        if "default-src" not in directives:
            findings.append(_make_finding(
                host, "CSP has no default-src fallback", "info",
                "The policy has no default-src directive, so unspecified resource types are not covered by a default rule.",
                {"directives": sorted(directives)},
                "Add a restrictive default-src directive and explicitly allow required resource types.",
            ))
        if "object-src" not in directives:
            findings.append(_make_finding(
                host, "CSP does not restrict plugin objects", "info",
                "The Content-Security-Policy does not define object-src.",
                {"directive_present": False},
                "Set object-src 'none' unless the application intentionally requires embedded plugin content.",
            ))

    referrer = (headers.get("referrer-policy") or "").lower()
    if any(token in {part.strip() for part in referrer.split(",")} for token in ("unsafe-url", "no-referrer-when-downgrade")):
        findings.append(_make_finding(
            host, "Referrer-Policy may disclose full URLs", "low",
            "The response uses a policy that can send full URL paths or query strings as referrer data.",
            {"referrer_policy": referrer},
            "Use strict-origin-when-cross-origin, same-origin, or a stricter policy that matches product requirements.",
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

    # Correlation checks from data already fetched: no new DNS/network I/O.
    for spf in spf_records[:2]:
        includes = len(re.findall(r"\binclude\s*:", spf, re.I))
        if includes >= 5:
            findings.append(_make_finding(
                host, "SPF include chain is large", "low",
                "The SPF record includes many external domains, which can approach the 10-DNS-lookup limit and weaken validation.",
                {"spf_include_count": includes, "spf_record_count": len(spf_records)},
                "Flatten or simplify the SPF record and keep total DNS lookups below 10.",
            ))
            break
    for dmarc in [t for t in records["DMARC"] if "v=dmarc1" in t.lower()][:2]:
        pct_match = re.search(r"\bpct\s*=\s*(\d{1,3})", dmarc, re.I)
        pct = int(pct_match.group(1)) if pct_match else None
        if pct is not None and pct < 100:
            findings.append(_make_finding(
                host, "DMARC applies to a subset of mail", "low",
                "The DMARC pct tag applies the policy to less than 100 percent of messages.",
                {"pct": pct},
                "Set pct=100 once reporting and alignment are verified.",
            ))
            break
    caa_valid = any("issue " in c.lower() or "issuewild " in c.lower() for c in records["CAA"])
    if records["CAA"] and not caa_valid:
        findings.append(_make_finding(
            host, "CAA record has no issue directive", "info",
            "CAA records exist but none contain an issue or issuewild directive that restricts certificate issuance.",
            {"caa_record_count": len(records["CAA"])},
            "Add an issue directive naming the authorized Certificate Authority.",
        ))
    return records


def _audit_sensitive_paths(host: str, ip: str, port: int, findings: list,
                           extra: bool = False) -> list[dict]:
    """Check common sensitive/config paths passively with content verification."""
    def looks_like_env(body: str) -> bool:
        if "<html" in body[:500].lower() or "<!doctype" in body[:500].lower():
            return False
        assignments = re.findall(r"(?m)^[A-Z_][A-Z0-9_]{1,63}=.{1,}$", body)
        return len(assignments) >= 2

    def looks_like_backup_zip(body: str) -> bool:
        return body.startswith("PK\x03\x04")

    def looks_like_ds_store(body: str) -> bool:
        return body.startswith("Bud1")

    def looks_like_actuator_health(body: str) -> bool:
        return bool(re.search(r'"status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE|UNKNOWN)"', body, re.I))

    targets = [
        ("/.env", "critical", "Environment configuration file (/.env) accessible", looks_like_env),
        ("/.git/HEAD", "high", "Git repository metadata (/.git/HEAD) exposed", lambda s: "ref:" in s.lower()),
        ("/.git/config", "high", "Git configuration (/.git/config) exposed", lambda s: "[core]" in s.lower()),
        ("/phpinfo.php", "medium", "PHP diagnostics page (/phpinfo.php) exposed", lambda s: "php version" in s.lower()),
        ("/server-status", "medium", "Server status page (/server-status) exposed", lambda s: "apache" in s.lower() or "scoreboard" in s.lower() or "uptime" in s.lower()),
        ("/actuator/env", "high", "Spring actuator environment endpoint exposed", lambda s: "property" in s.lower() or "activeprofiles" in s.lower()),
        ("/actuator/health", "low", "Spring Boot Actuator endpoint (/actuator/health) exposed", looks_like_actuator_health),
        ("/swagger.json", "low", "OpenAPI/Swagger specification (/swagger.json) exposed", lambda s: "swagger" in s.lower() or "openapi" in s.lower()),
        ("/wp-json/wp/v2/users", "low", "WordPress user enumeration endpoint exposed", lambda s: "[" in s and "slug" in s.lower()),
        ("/.DS_Store", "medium", "macOS .DS_Store file exposed", looks_like_ds_store),
        ("/backup.zip", "high", "Backup archive exposed (/backup.zip)", looks_like_backup_zip),
        ("/.well-known/security.txt", "info", None, lambda s: True),
        ("/robots.txt", "info", None, lambda s: True),
    ]
    if extra:
        # Thorough mode widens the same passive, content-verified check to more
        # well-known leak locations. A path only counts when its content matches.
        targets.extend([
            ("/.git/logs/HEAD", "high", "Git reflog (/.git/logs/HEAD) exposed",
             lambda s: "ref:" in s.lower() or bool(re.match(r"^[0-9a-f]{40} ", s))),
            ("/.svn/entries", "high", "Subversion metadata (/.svn/entries) exposed",
             lambda s: s.strip().isdigit() or "dir" in s.lower()),
            ("/.aws/credentials", "critical", "AWS credentials file (/.aws/credentials) exposed",
             lambda s: "aws_access_key_id" in s.lower()),
            ("/package.json", "low", "Node package manifest (/package.json) exposed",
             lambda s: '"name"' in s and '"version"' in s),
            ("/composer.json", "low", "PHP composer manifest (/composer.json) exposed",
             lambda s: '"require"' in s or '"name"' in s),
            ("/Dockerfile", "medium", "Dockerfile exposed",
             lambda s: bool(re.search(r"(?m)^FROM\s+\S+", s))),
            ("/docker-compose.yml", "high", "Docker Compose file exposed",
             lambda s: "services:" in s and "image:" in s),
            ("/debug/vars", "medium", "Go debug variables (/debug/vars) exposed",
             lambda s: '"cmdline"' in s or '"memstats"' in s),
            ("/server-info", "low", "Apache server-info page exposed",
             lambda s: "server settings" in s.lower() or "module name" in s.lower()),
        ])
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


_CORS_PROBE_ORIGIN = "https://cybershield-probe.example"
_REDIRECT_PARAMS = ("next", "url", "redirect", "return", "continue")
_REDIRECT_PROBE = "https://cybershield-probe.example/"


def _audit_cors_reflection(host: str, ip: str, port: int, findings: list, probe=None) -> dict:
    """Actively test whether an arbitrary Origin is reflected, with credentials."""
    probe = probe or _http_probe_path
    try:
        res = probe(host, ip, port, "GET", "/", extra_headers={"Origin": _CORS_PROBE_ORIGIN})
    except OSError as exc:
        return {"tested": False, "error": type(exc).__name__}
    headers = res.get("headers") or {}
    acao = (headers.get("access-control-allow-origin") or "").strip()
    acac = (headers.get("access-control-allow-credentials") or "").strip().lower()
    info = {"tested": True, "origin": _CORS_PROBE_ORIGIN, "allow_origin": acao, "allow_credentials": acac}
    if acao == _CORS_PROBE_ORIGIN and acac == "true":
        findings.append(_make_finding(
            host, "CORS reflects any Origin with credentials", "high",
            "The server echoed an arbitrary Origin and allowed credentials, so a malicious page can read responses of signed-in users.",
            {"origin": _CORS_PROBE_ORIGIN, "access_control_allow_origin": acao, "access_control_allow_credentials": acac},
            "Allow only explicit trusted origins and never combine a reflected Origin with credentials."))
    elif acao == _CORS_PROBE_ORIGIN:
        findings.append(_make_finding(
            host, "CORS reflects an arbitrary Origin", "medium",
            "The server echoed an arbitrary Origin. Without credentials the impact is limited, but it becomes serious if credentials are ever enabled.",
            {"origin": _CORS_PROBE_ORIGIN, "access_control_allow_origin": acao, "access_control_allow_credentials": acac},
            "Use an explicit origin allowlist instead of reflecting the request Origin."))
    elif acao.lower() == "null":
        findings.append(_make_finding(
            host, "CORS accepts the null Origin", "medium",
            "The server allows the null Origin, which sandboxed iframes and some local files can send.",
            {"access_control_allow_origin": acao},
            "Do not allow the null Origin; use an explicit allowlist."))
    return info


def _audit_open_redirect(host: str, ip: str, port: int, findings: list, probe=None) -> dict:
    """Probe common redirect parameters for a redirect to an external host."""
    probe = probe or _http_probe_path
    tested = []
    for param in _REDIRECT_PARAMS:
        path = f"/?{param}={quote(_REDIRECT_PROBE, safe='')}"
        try:
            res = probe(host, ip, port, "GET", path)
        except OSError as exc:
            tested.append({"parameter": param, "error": type(exc).__name__})
            continue
        location = ((res.get("headers") or {}).get("location") or "").strip()
        tested.append({"parameter": param, "status": res.get("status_code"), "location": location[:200]})
        if location.startswith(_REDIRECT_PROBE) or location.startswith(_REDIRECT_PROBE.rstrip("/")):
            findings.append(_make_finding(
                host, f"Open redirect via '{param}' parameter", "medium",
                "A request parameter controls the redirect target and the server sends browsers to an external host, which phishing and sign-in flows can abuse.",
                {"parameter": param, "request": path, "location": location[:200]},
                "Ignore user input for redirect targets, or allow only relative paths and an explicit host allowlist."))
            break
    return {"tested": tested}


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


def _scan_tcp_port(ip: str, port: int, service: str, timeout: float) -> dict | None:
    """Connect once to one TCP port. Returns the open service row, else None."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = ""
            if port in (21, 22, 25, 110, 143):
                try:
                    sock.settimeout(timeout)
                    banner = sock.recv(128).decode("utf-8", "replace").strip()
                except (OSError, TimeoutError):
                    pass
            return {"port": port, "service": service, "state": "open", "banner": banner}
    except (OSError, TimeoutError):
        return None


def _audit_tls_and_ports(host: str, ip: str, findings: list, ports=None,
                         timeout: float = 0.7, workers: int = 1,
                         udp_timeout: float = 0.4) -> dict:
    """Probe exact TLS versions and inventory a bounded set of TCP ports."""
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

    ports = ports or scan_depth.STANDARD["tcp_ports"]
    if workers > 1 and len(ports) > 1:
        with ThreadPoolExecutor(max_workers=min(workers, len(ports))) as pool:
            scanned = list(pool.map(
                lambda row: _scan_tcp_port(ip, row[0], row[1], timeout), ports))
    else:
        scanned = [_scan_tcp_port(ip, port, service, timeout)
                   for port, service in ports]
    open_ports = []
    for row in scanned:
        if not row:
            continue
        open_ports.append(row)
        if row["port"] in scan_depth.RISKY_PORTS:
            findings.append(_make_finding(
                host,
                f"Sensitive service port {row['port']} ({row['service']}) exposed on public IP",
                "high",
                f"TCP port {row['port']} ({row['service']}) accepted a connection from the internet.",
                {"ip": ip, "port": row["port"], "service": row["service"],
                 "banner": row["banner"]},
                f"Restrict {row['service']} (port {row['port']}) via firewall/VPC rules to trusted IPs only.",
            ))

    # UDP is stateless: a reply proves the service, silence does not.
    udp = discover_udp_services(ip, timeout=udp_timeout)
    for row in udp["open"]:
        if row["port"] in (161, 1900, 5353):
            findings.append(_make_finding(
                host,
                f"UDP service {row['service']} responds on the public IP",
                "medium",
                f"UDP port {row['port']} ({row['service']}) answered a protocol probe from the internet.",
                {"ip": ip, "port": row["port"], "service": row["service"],
                 "response_bytes": row.get("response_bytes")},
                f"Restrict {row['service']} (UDP {row['port']}) to trusted networks and disable it when unused.",
            ))

    return {"tls_cipher": tls_info, "open_ports": open_ports, "udp_services": udp}


def _audit_dnssec(host: str, findings: list, resolve=None) -> dict:
    """Check whether the zone publishes signed DNS records (DS / DNSKEY)."""
    def default_resolve(name, rtype):
        return [r.to_text() for r in dns.resolver.resolve(name, rtype, lifetime=3)]

    resolve = resolve or default_resolve
    info = {"ds": [], "dnskey": [], "enabled": False}
    for rtype in ("DS", "DNSKEY"):
        try:
            info[rtype.lower()] = [str(r)[:140] for r in resolve(host, rtype)][:4]
        except Exception:
            info[rtype.lower()] = []
    info["enabled"] = bool(info["ds"] or info["dnskey"])
    if not info["enabled"]:
        findings.append(_make_finding(
            host, "DNSSEC is not enabled", "low",
            "No DS or DNSKEY records were found, so DNS answers for this domain are not cryptographically signed.",
            {"ds_records": 0, "dnskey_records": 0},
            "Enable DNSSEC at the registrar and DNS provider, then publish the DS record.",
        ))
    return info


def _try_axfr(nameserver: str, zone: str) -> dict | None:
    """Attempt one zone transfer and return only a summary, never the zone data."""
    import dns.query
    import dns.zone
    transferred = dns.zone.from_xfr(dns.query.xfr(nameserver, zone, timeout=2, lifetime=4))
    names = list(transferred.nodes.keys())
    rtypes = sorted({rd.rdtype for node in transferred.nodes.values()
                     for rdataset in node.rdatasets for rd in rdataset})
    return {"record_count": len(names), "rrset_types": len(rtypes)}


def _audit_zone_transfer(host: str, findings: list, nameservers=None, transfer=None,
                         max_nameservers: int = 2) -> dict:
    """Ask the authoritative servers (up to ``max_nameservers``) for a full AXFR."""
    info = {"nameservers": [], "attempts": [], "transferred": False}
    if nameservers is None:
        try:
            nameservers = [r.to_text().rstrip(".") for r in dns.resolver.resolve(host, "NS", lifetime=3)][:max(1, max_nameservers)]
        except Exception:
            nameservers = []
    transfer = transfer or _try_axfr
    info["nameservers"] = nameservers
    for server in nameservers:
        try:
            summary = transfer(server, host)
        except Exception as exc:
            info["attempts"].append({"nameserver": server, "refused": type(exc).__name__})
            continue
        if summary:
            info["transferred"] = True
            info["attempts"].append({"nameserver": server, "accepted": True})
            findings.append(_make_finding(
                host, f"DNS zone transfer (AXFR) allowed by {server}", "high",
                "A public nameserver returned the full zone, which reveals every record to an attacker.",
                {"nameserver": server, "record_count": summary.get("record_count"),
                 "rrset_types": summary.get("rrset_types")},
                "Restrict AXFR to trusted secondary nameservers (ACL) or disable it.",
            ))
            break
        info["attempts"].append({"nameserver": server, "accepted": False})
    return info


_TAKEOVER_SERVICES = (
    {"provider": "GitHub Pages", "suffixes": (".github.io",),
     "signature": re.compile(r"there isn't a github pages site here", re.I)},
    {"provider": "Heroku", "suffixes": (".herokuapp.com",),
     "signature": re.compile(r"no such app|there's nothing here", re.I)},
    {"provider": "AWS S3", "suffixes": (".s3.amazonaws.com", ".s3-website"),
     "signature": re.compile(r"nosuchbucket|the specified bucket does not exist", re.I)},
    {"provider": "Azure", "suffixes": (".azurewebsites.net", ".cloudapp.net", ".azureedge.net"),
     "signature": re.compile(r"404 web site not found|this site is not configured", re.I)},
    {"provider": "CloudFront", "suffixes": (".cloudfront.net",),
     "signature": re.compile(r"the request could not be satisfied", re.I)},
    {"provider": "Fastly", "suffixes": (".fastly.net",),
     "signature": re.compile(r"fastly error: unknown domain", re.I)},
    {"provider": "Shopify", "suffixes": (".myshopify.com",),
     "signature": re.compile(r"only one step left|this shop is unavailable", re.I)},
    {"provider": "Bitbucket", "suffixes": (".bitbucket.io",),
     "signature": re.compile(r"repository not found", re.I)},
    {"provider": "Netlify", "suffixes": (".netlify.app",),
     "signature": re.compile(r"not found - request id", re.I)},
    {"provider": "Vercel", "suffixes": (".vercel.app",),
     "signature": re.compile(r"deployment not found", re.I)},
)


def _cname_target(host: str) -> str:
    try:
        return str(dns.resolver.resolve(host, "CNAME", lifetime=2)[0].target).rstrip(".")
    except Exception:
        return ""


def _audit_subdomain_takeover(domain: str, subdomains: list, findings: list,
                              probe=None, cname_lookup=None,
                              max_checks: int = 8) -> list[dict]:
    """Flag a subdomain whose CNAME points at a third-party service that no longer serves it."""
    probe = probe or _http_probe_path
    cname_lookup = cname_lookup or _cname_target
    rows = []
    for row in (subdomains or [])[:max(1, int(max_checks))]:
        sub = str((row or {}).get("host") or "")
        if not sub:
            continue
        cname = cname_lookup(sub)
        service = next((s for s in _TAKEOVER_SERVICES
                        if any(cname.endswith(suffix) for suffix in s["suffixes"])), None)
        if not service:
            continue
        addresses = (row or {}).get("addresses") or []
        address = addresses[0] if addresses else ""
        if not address:
            continue
        matched = None
        for port in (443, 80):
            try:
                res = probe(sub, address, port, "GET", "/")
            except Exception:
                continue
            body = str(res.get("body_snippet") or "")[:20000]
            if service["signature"].search(body):
                matched = {"status_code": res.get("status_code"), "signature": body[:160]}
                break
        rows.append({"host": sub, "cname": cname[:120], "provider": service["provider"],
                     "takeover_signal": bool(matched)})
        if matched:
            findings.append(_make_finding(
                domain, f"Possible subdomain takeover: {sub} points at unclaimed {service['provider']}", "high",
                "A subdomain has a CNAME to a third-party service that no longer serves it, so anyone who claims that name could host content under your domain.",
                {"subdomain": sub, "cname": cname[:120], "provider": service["provider"],
                 "http_status": matched["status_code"], "signature": matched["signature"]},
                "Remove the dangling CNAME or claim the name at the provider. Do not repurpose it.",
                confidence="medium",
            ))
    return rows


def _audit_host_header(host: str, ip: str, port: int, findings: list, probe=None) -> dict:
    """Send one request with a canary Host header and check whether it is reflected."""
    probe = probe or _http_probe_path
    canary = f"canary-{uuid.uuid4().hex[:10]}.example"
    info = {"canary": canary, "reflected_in": []}
    try:
        res = probe(host, ip, port, "GET", "/", host_header=canary)
    except Exception as exc:
        info["error"] = type(exc).__name__
        return info
    body = str(res.get("body_snippet") or "")
    location = str((res.get("headers") or {}).get("location") or "")
    if canary in location:
        info["reflected_in"].append("location")
    if canary in body:
        info["reflected_in"].append("body")
    info["status_code"] = res.get("status_code")
    if info["reflected_in"]:
        findings.append(_make_finding(
            host, "Host header is reflected in the response", "medium",
            "The application echoes the client-supplied Host header. That can enable password-reset poisoning, cache poisoning or open redirects when the value is trusted.",
            {"canary": canary, "reflected_in": info["reflected_in"], "status_code": info["status_code"],
             "location_sample": location[:160]},
            "Build absolute URLs from a configured canonical host, validate the Host header against an allowlist, and never email links built from it.",
            confidence="medium",
        ))
    return info


def run_deep_va(host: str, tier: str, base_result: dict, thorough: bool = False,
                serverless: bool | None = None) -> dict:
    """Enrich base_result with deeper automated VA checks & evidence according to tier.

    ``thorough`` widens every safe read-only limit (ports, pages, passive
    sources, intelligence lookups) so the scan can take its time. It never adds
    intrusive behaviour. ``serverless`` selects the hosted ceiling; by default
    it is detected from the environment.
    """
    limits = scan_depth.profile(thorough, serverless)
    ip = base_result.get("primary_ip")
    findings = list(base_result.get("findings") or [])
    checks = list(base_result.get("checks") or [])
    base_result["depth"] = {
        "mode": limits["mode"],
        "tcp_ports": len(limits["tcp_ports"]),
        "port_workers": limits["port_workers"],
        "active_requests": limits["active_requests"],
        "active_pages": limits["active_pages"],
        "subdomain_candidates": limits["subdomains"],
        "passive_limit": limits["passive_limit"],
        "certificate_transparency": limits["include_ct"],
        "vuln_products": limits["vuln_products"],
    }

    https_check = next((c for c in checks if c.get("type") == "https_head" and c.get("status") == "passed"), None)
    http_check = next((c for c in checks if c.get("type") == "http_head" and c.get("status") == "passed"), None)
    probe_port = 443 if https_check else (80 if http_check else None)
    headers = (https_check or http_check or {}).get("evidence", {}).get("headers", {})

    # Basic, Standard, Advanced: header/cookie audit + WAF detection
    base_result["header_audit"] = _audit_headers_and_cookies(host, headers, findings)
    base_result["server_hardening"] = audit_server_hardening(headers)
    findings.extend(base_result["server_hardening"])
    base_result["waf"] = _detect_waf(headers)

    # Every tier: active CORS reflection and open-redirect probes (bounded, read-only).
    if ip and probe_port:
        base_result["cors_audit"] = _audit_cors_reflection(host, ip, probe_port, findings)
        base_result["open_redirect_audit"] = _audit_open_redirect(host, ip, probe_port, findings)
        checks.append({"type": "cors_and_redirect_audit", "status": "passed",
                       "evidence": {"cors_origin_tested": base_result["cors_audit"].get("origin"),
                                    "redirect_params_tested": len(base_result["open_redirect_audit"].get("tested", []))}})

    # Standard + Advanced: HTTP methods, DNS security (SPF/DMARC/CAA), sensitive paths, HTML mixed-content/SRI
    if tier in ("standard-scan", "advanced-scan"):
        base_result["dns_records"] = _audit_dns_security(host, findings)
        checks.append({"type": "dns_security_audit", "status": "passed", "evidence": {"caa": len(base_result["dns_records"].get("CAA", [])), "dmarc": len(base_result["dns_records"].get("DMARC", []))}})
        if ip and probe_port:
            base_result["http_methods"] = _audit_http_methods(host, ip, probe_port, findings)
            base_result["paths_checked"] = _audit_sensitive_paths(
                host, ip, probe_port, findings, extra=limits["extra_sensitive_paths"])
            base_result["html_audit"] = _audit_html_security(host, ip, probe_port, findings)
            checks.append({"type": "sensitive_paths_audit", "status": "passed", "evidence": {"paths_tested": len(base_result["paths_checked"])}})

    # Advanced: TLS protocol/cipher audit + 18-port TCP & banner inventory
    if tier == "advanced-scan" and ip:
        infra = _audit_tls_and_ports(
            host, ip, findings, ports=limits["tcp_ports"],
            timeout=limits["port_timeout"], workers=limits["port_workers"],
            udp_timeout=limits["udp_timeout"])
        base_result["tls_cipher"] = infra["tls_cipher"]
        base_result["open_ports"] = infra["open_ports"]
        base_result["udp_services"] = infra["udp_services"]
        checks.append({"type": "tls_cipher_and_ports", "status": "passed", "evidence": {"open_ports": len(infra["open_ports"]), "tls": infra["tls_cipher"].get("protocol")}})

    # Advanced: DNS integrity (DNSSEC), zone-transfer exposure and Host header handling.
    if tier == "advanced-scan":
        try:
            ipaddress.ip_address(host)
            is_hostname = False
        except ValueError:
            is_hostname = True
        if is_hostname:
            dnssec = _audit_dnssec(host, findings)
            base_result["dnssec"] = dnssec
            checks.append({"type": "dnssec_posture", "status": "passed",
                           "evidence": {"enabled": dnssec["enabled"], "ds": len(dnssec["ds"]),
                                        "dnskey": len(dnssec["dnskey"])}})
            zone = _audit_zone_transfer(host, findings, max_nameservers=limits["axfr_nameservers"])
            base_result["zone_transfer"] = zone
            checks.append({"type": "zone_transfer", "status": "passed",
                           "evidence": {"nameservers": len(zone["nameservers"]),
                                        "transferred": zone["transferred"]}})
        if ip and probe_port:
            try:
                host_header = _audit_host_header(host, ip, probe_port, findings)
                base_result["host_header"] = host_header
                checks.append({"type": "host_header_handling", "status": "passed",
                               "evidence": {"reflected": bool(host_header.get("reflected_in"))}})
            except Exception as exc:
                checks.append({"type": "host_header_handling", "status": "failed",
                               "evidence": {"reason": type(exc).__name__}})

    # Advanced: vulnerability intelligence from banner versions (NVD + EPSS + KEV).
    # One product and short timeouts keep the serverless scan bounded.
    if tier == "advanced-scan" and headers:
        try:
            products = extract_products(headers)
            if products:
                intel = assess_products(products, http_get=_intel_http_get,
                                        max_products=limits["vuln_products"],
                                        min_cvss=limits["vuln_min_cvss"])
                base_result["vuln_intel"] = {"products": intel["products"], "cves": intel["cves"],
                                             "kev_checked": intel["kev_checked"],
                                             "epss_checked": intel["epss_checked"]}
                findings.extend(intel["findings"])
                checks.append({"type": "vulnerability_intelligence", "status": "passed",
                               "evidence": {"products": len(products), "cves": len(intel["cves"]),
                                            "reported": len(intel["findings"])}})
        except Exception as exc:
            checks.append({"type": "vulnerability_intelligence", "status": "failed",
                           "evidence": {"reason": type(exc).__name__}})

    # Advanced: bounded active engine (crawl, templates, API import, GET parameter diffs).
    # The request budget keeps this within a serverless time limit; the desktop app
    # runs the same engine with a much larger budget.
    if tier == "advanced-scan" and ip and probe_port:
        try:
            active_base = f"{'https' if probe_port == 443 else 'http'}://{host}" + ("" if probe_port in (80, 443) else f":{probe_port}")

            def _active_fetch(url: str, method: str = "GET", headers: dict | None = None,
                              body: bytes | None = None) -> dict:
                parts = urlsplit(url)
                path = parts.path or "/"
                if parts.query:
                    path += "?" + parts.query
                res = _http_probe_path(host, ip, probe_port, method, path, body=body, extra_headers=headers)
                return {"status": res.get("status_code"), "headers": res.get("headers", {}),
                        "body": res.get("body_snippet", ""), "error": None}

            active = run_active_assessment(_active_fetch, active_base,
                                           max_pages=limits["active_pages"],
                                           max_params=limits["active_params"],
                                           max_requests=limits["active_requests"],
                                           max_template_probes=limits["active_templates"],
                                           max_discovery_paths=limits["active_discovery_paths"])
            findings.extend(active["findings"])
            base_result["active_scan"] = active["summary"]
            checks.append({"type": "active_web_assessment", "status": "passed",
                           "evidence": {"pages": active["summary"]["pages_crawled"],
                                        "parameters": active["summary"]["parameters_tested"],
                                        "paths": (active["summary"].get("discovery") or {}).get("paths_found", 0),
                                        "requests": active["summary"]["requests_made"]}})
        except Exception as exc:
            checks.append({"type": "active_web_assessment", "status": "failed", "evidence": {"reason": type(exc).__name__}})

    # Advanced: passive external attack surface (DNS inventory, subdomains, ASN).
    # Bounded for serverless: small candidate set, short DNS timeout, no CT lookup.
    if tier == "advanced-scan":
        try:
            try:
                ipaddress.ip_address(host)
                surface = None
            except ValueError:
                surface = discover_surface(host, max_subdomains=limits["subdomains"],
                                           workers=limits["surface_workers"],
                                           timeout=limits["surface_timeout"],
                                           include_passive=True, http_get=_intel_http_get,
                                           passive_limit=limits["passive_limit"],
                                           include_ct=limits["include_ct"])
            if surface is not None:
                base_result["surface"] = surface
                base_result["subdomain_takeover"] = _audit_subdomain_takeover(
                    host, surface["subdomains"], findings,
                    max_checks=limits["takeover_checks"])
                checks.append({"type": "subdomain_takeover", "status": "passed",
                               "evidence": {"checked": len(base_result["subdomain_takeover"]),
                                            "signals": sum(1 for row in base_result["subdomain_takeover"] if row["takeover_signal"])}})
                if surface["subdomains"]:
                    sources = sorted({src for row in surface["subdomains"] for src in (row.get("sources") or [])})
                    findings.append(_make_finding(
                        host,
                        f"External attack surface: {len(surface['subdomains'])} subdomains resolve",
                        "info",
                        "Passive DNS, certificate transparency and a wordlist named additional hosts under the scanned domain.",
                        {"subdomains": [row["host"] for row in surface["subdomains"]][:20],
                         "sources": sources,
                         "addresses": surface["addresses"][:8], "asn": surface["asn"]},
                        "Review each exposed host, retire unused names and monitor DNS for unexpected changes.",
                    ))
                checks.append({"type": "attack_surface_discovery", "status": "passed",
                               "evidence": {"subdomains": len(surface["subdomains"]),
                                            "addresses": len(surface["addresses"]),
                                            "asn": [row["asn"] for row in surface["asn"]]}})
                if ip:
                    port = probe_port or 443

                    def _vhost_probe(vhost: str, address: str, path: str) -> dict:
                        result = _http_probe_path(vhost, address, port, "GET", path)
                        return {"status": result.get("status_code"),
                                "headers": result.get("headers") or {},
                                "body": result.get("body_snippet") or ""}

                    vhosts = discover_virtual_hosts(host, ip, _vhost_probe)
                    base_result["virtual_hosts"] = vhosts
                    if vhosts:
                        findings.append(_make_finding(
                            host,
                            f"Virtual host discovery: {len(vhosts)} distinct vhost(s) on the same IP",
                            "info",
                            "Different Host headers returned different pages from the same address, which usually means a shared front end.",
                            {"hosts": [row["host"] for row in vhosts][:10],
                             "titles": [row["title"] for row in vhosts][:10]},
                            "Confirm each virtual host is intended, authenticated and patched; remove stale ones.",
                        ))
                origins = assess_origin_exposure(
                    host, surface["addresses"], surface["subdomains"],
                    hosting_provider=str((base_result.get("hosting") or {}).get("provider") or ""))
                base_result["origin_candidates"] = origins
                if origins:
                    findings.append(_make_finding(
                        host,
                        f"Possible origin IP exposure: {len(origins)} host(s) resolve away from the CDN",
                        "low",
                        "The main site is served through a CDN or WAF, but these hosts resolve to other addresses, which may bypass it.",
                        {"candidates": [{"host": row["host"], "addresses": row["addresses"]}
                                        for row in origins][:10]},
                        "Firewall the origin so it accepts traffic only from the CDN, or move these services behind it too.",
                    ))
        except Exception as exc:
            checks.append({"type": "attack_surface_discovery", "status": "failed",
                           "evidence": {"reason": type(exc).__name__}})

    # Advanced: email posture (DKIM selectors, MTA-STS, TLS-RPT, BIMI) and
    # Exchange front-end exposure. No mail is sent and no login is attempted.
    if tier == "advanced-scan":
        try:
            try:
                ipaddress.ip_address(host)
                is_hostname = False
            except ValueError:
                is_hostname = True
            if is_hostname:
                email_audit = audit_email_infrastructure(host, timeout=1.5, smtp=False)
                base_result["email"] = {key: value for key, value in email_audit.items() if key != "findings"}
                findings.extend(email_audit["findings"])
                checks.append({"type": "email_infrastructure", "status": "passed",
                               "evidence": {"dkim_selectors": len(email_audit["posture"].get("dkim") or []),
                                            "mta_sts": bool(email_audit["posture"].get("mta_sts")),
                                            "tls_rpt": bool(email_audit["posture"].get("tls_rpt"))}})
            if ip and probe_port:
                def _exchange_fetch(url: str, method: str = "GET", headers: dict | None = None,
                                    body: bytes | None = None) -> dict:
                    parts = urlsplit(url)
                    res = _http_probe_path(host, ip, probe_port, method, parts.path or "/",
                                           body=body, extra_headers=headers)
                    return {"status": res.get("status_code"), "headers": res.get("headers", {}),
                            "body": res.get("body_snippet", ""), "error": None}

                exchange_base = (f"{'https' if probe_port == 443 else 'http'}://{host}"
                                 + ("" if probe_port in (80, 443) else f":{probe_port}"))
                exchange = probe_exchange(_exchange_fetch, exchange_base, max_paths=4)
                base_result.setdefault("email", {})["exchange"] = exchange
                findings.extend(exchange_findings(exchange, host))
                checks.append({"type": "exchange_exposure", "status": "passed",
                               "evidence": {"detected": exchange["detected"],
                                            "endpoints": len(exchange["endpoints"]),
                                            "version_disclosed": bool(exchange["version"])}})
                cms = audit_cms(_exchange_fetch, exchange_base,
                                root_body=_exchange_fetch(exchange_base + "/").get("body", ""),
                                root_headers=headers, max_requests=limits["cms_requests"])
                base_result["cms"] = {key: value for key, value in cms.items() if key != "findings"}
                findings.extend(cms["findings"])
                checks.append({"type": "cms_inventory", "status": "passed",
                               "evidence": {"cms": [row["name"] for row in cms["cms"]],
                                            "dependencies": len(cms["dependencies"]),
                                            "requests": cms["requests"]}})
                components = [{"slug": row["name"], "version": row["version"]}
                              for row in (cms.get("inventory") or {}).get("plugins", [])
                              if row.get("version")][:3]
                if components:
                    component_intel = assess_components(components, http_get=_intel_http_get,
                                                        max_components=3)
                    findings.extend(component_intel["findings"])
                    checks.append({"type": "cms_cve_enrichment", "status": "passed",
                                   "evidence": {"components": len(components),
                                                "cves": component_intel["cves"],
                                                "kev_checked": component_intel["kev_checked"]}})
        except Exception as exc:
            checks.append({"type": "email_infrastructure", "status": "failed",
                           "evidence": {"reason": type(exc).__name__}})

    base_result["checks"] = checks
    base_result["findings"] = findings
    return base_result
