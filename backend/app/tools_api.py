"""
Free Security Tools API — URL Spam/Phishing Checker & File Malware Scanner.
No login required; uploads are not retained by the application. Multipart handling may use temporary buffering.
"""
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import urllib.request
from collections import Counter
from urllib.parse import quote, urljoin, urlparse
from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from app.config import settings
from app.ratelimit import client_ip as _client_ip, enforce_rate_limit as _enforce_rate_limit
from app.malware_engine import scan_with_clamav
from app.resource_budget import acquire_scan_slot, release_scan_slot
from starlette.concurrency import run_in_threadpool
from app.scanner import UnsafeTarget, normalize_hostname, resolve_public

router = APIRouter(prefix="/api/tools", tags=["free-security-tools"])
MAX_UPLOAD = 25 * 1024 * 1024

_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "is.gd", "cutt.ly", "shorturl.at"}
_SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".work", ".zip", ".mov", ".loan", ".win"}
_PHISH_KEYWORDS = (
    "login", "signin", "verify", "update-account", "secure-", "wallet", "suspend",
    "confirm", "banking", "paypal", "apple-id", "microsoft", "claim", "prize", "free-gift", "urgent",
)
_EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class UrlCheckIn(BaseModel):
    url: str = Field(min_length=4, max_length=1000)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:65536]
    counts = Counter(sample)
    total = len(sample)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _detect_magic(data: bytes) -> str:
    if data.startswith(b"MZ"):
        return "Windows Executable (PE/MZ)"
    if data.startswith(b"\x7fELF"):
        return "Linux Executable (ELF)"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macOS Binary (Mach-O)"
    if data.startswith(b"%PDF-"):
        return "PDF Document"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP / Office OpenXML Archive"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "GIF Image"
    if data.lstrip().startswith(b"#!") or b"<script" in data[:2048].lower():
        return "Script / Active Markup"
    return "Data / Text"


@router.post("/url-check")
def check_url_spam(payload: UrlCheckIn, request: Request):
    """Analyze a URL for spam, phishing, and legitimacy signals without executing active payloads."""
    _enforce_rate_limit(_client_ip(request), limit=20, window_sec=60)
    raw = payload.url.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(422, "Enter a valid http:// or https:// URL.")

    signals: list[dict] = []
    score = 0
    host = parsed.hostname.lower().rstrip(".")

    if parsed.username or parsed.password or "@" in parsed.netloc:
        score += 35
        signals.append({"severity": "high", "label": "Embedded credentials / @ in URL", "detail": "Attackers use user@host syntax to obscure the real destination."})

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        parsed_ip = ipaddress.ip_address(host)
        if not parsed_ip.is_global:
            raise HTTPException(422, "Private, loopback, link-local and reserved IP destinations are blocked.")
        score += 30
        signals.append({"severity": "high", "label": "Raw IP address URL", "detail": f"URL points directly to public IP {host} instead of a registered domain."})
    if scheme == "http":
        score += 15
        signals.append({"severity": "medium", "label": "Unencrypted HTTP", "detail": "URL uses plaintext http:// instead of https://."})
    if "xn--" in host:
        score += 25
        signals.append({"severity": "high", "label": "Punycode / IDN domain", "detail": "Domain contains xn-- encoding, sometimes used for homograph spoofing."})
    if any(host == shortener or host.endswith("." + shortener) for shortener in _SHORTENERS):
        score += 20
        signals.append({"severity": "medium", "label": "URL shortener", "detail": f"{host} masks the final destination URL."})
    if any(host.endswith(tld) for tld in _SUSPICIOUS_TLDS):
        score += 20
        signals.append({"severity": "medium", "label": "High-abuse TLD", "detail": "Domain uses a TLD frequently associated with spam or disposable phishing campaigns."})
    if host.count(".") >= 4:
        score += 15
        signals.append({"severity": "medium", "label": "Deep subdomain nesting", "detail": f"Hostname has {host.count('.')} dots, common in phishing subdomains."})
    if len(raw) > 120:
        score += 10
        signals.append({"severity": "low", "label": "Unusually long URL", "detail": f"URL length is {len(raw)} characters."})

    path_and_q = f"{host}{parsed.path}?{parsed.query}".lower()
    kw_hits = [k for k in _PHISH_KEYWORDS if k in path_and_q]
    if kw_hits:
        score += min(25, 10 * len(kw_hits))
        signals.append({"severity": "medium", "label": "Phishing / urgency keywords", "detail": f"Matched terms: {', '.join(kw_hits[:4])}."})

    dns_resolved = False
    tls_valid = False
    tls_issuer = None
    if not is_ip:
        try:
            norm_host = normalize_hostname(host)
            ips = resolve_public(norm_host)
            dns_resolved = bool(ips)
            try:
                with socket.create_connection((ips[0], 443), timeout=4) as sock:
                    sock.settimeout(4)
                    with ssl.create_default_context().wrap_socket(sock, server_hostname=norm_host) as tls:
                        cert = tls.getpeercert()
                        tls_valid = True
                        issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
                        tls_issuer = issuer.get("organizationName") or issuer.get("commonName")
            except Exception:
                if scheme == "https":
                    score += 15
                    signals.append({"severity": "medium", "label": "TLS certificate invalid or unreachable", "detail": "Could not verify a trusted HTTPS certificate on port 443."})
        except UnsafeTarget as exc:
            score += 25
            signals.append({"severity": "high", "label": "DNS / Target check failed", "detail": str(exc)})

    if dns_resolved and tls_valid and not signals:
        signals.append({"severity": "info", "label": "Valid DNS & trusted TLS", "detail": f"Domain resolves publicly and presents a valid TLS certificate ({tls_issuer or 'Trusted CA'})."})

    score = min(100, score)
    verdict = "spam_or_phishing" if score >= 55 else ("suspicious" if score >= 25 else "legitimate")
    return {
        "url": raw,
        "hostname": host,
        "verdict": verdict,
        "risk_score": score,
        "dns_resolved": dns_resolved,
        "tls_valid": tls_valid,
        "tls_issuer": tls_issuer,
        "signals": signals,
    }


@router.post("/file-scan")
async def free_file_malware_scan(request: Request, file: UploadFile = File(...)):
    """Scan an uploaded file with static indicators and ClamAV when available."""
    slot_acquired = False
    try:
        _enforce_rate_limit(_client_ip(request), limit=15, window_sec=60)
        slot_acquired = acquire_scan_slot()
        if not slot_acquired:
            raise HTTPException(503, "The scanner is busy on this memory-limited instance. Please retry shortly.")
        name = (file.filename or "upload.bin").replace("\\", "/").split("/")[-1][:255]
        data = await file.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            raise HTTPException(413, "Maximum file size is 25 MB.")
        if not data:
            raise HTTPException(422, "Uploaded file is empty.")

        sha256 = hashlib.sha256(data).hexdigest()
        md5 = hashlib.md5(data).hexdigest()
        detected_type = _detect_magic(data)
        ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""

        findings: list[dict] = []
        score = 0
        if _EICAR in data:
            score = 100
            findings.append({"severity": "critical", "label": "EICAR Malware Test Signature", "detail": "File contains the standard EICAR antivirus test string."})

        parts = name.lower().split(".")
        exec_exts = {"exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "hta", "msi", "pif", "com"}
        if len(parts) >= 3 and parts[-1] in exec_exts:
            score += 65
            findings.append({"severity": "high", "label": "Double file extension", "detail": f"Filename '{name}' disguises an executable .{parts[-1]} extension."})
        elif ext.lstrip(".") in exec_exts:
            score += 20
            findings.append({"severity": "medium", "label": "Executable / script file type", "detail": f"Extension {ext} can execute code on a host."})

        if detected_type.startswith("Windows Executable") and ext not in (".exe", ".dll", ".sys", ".scr", ".cpl"):
            score += 55
            findings.append({"severity": "critical", "label": "Disguised executable (MZ header)", "detail": f"File claims '{ext or 'no extension'}' but begins with Windows PE/MZ executable bytes."})
        if detected_type.startswith("Linux Executable") and ext in (".pdf", ".jpg", ".png", ".txt", ".docx"):
            score += 55
            findings.append({"severity": "critical", "label": "Disguised Linux ELF binary", "detail": f"File claims '{ext}' but contains ELF executable headers."})

        low = data[:262144].lower()
        suspicious_patterns = [
            (b"powershell", b"-enc", "Obfuscated PowerShell command (-enc)"),
            (b"invoke-expression", b"", "PowerShell Invoke-Expression execution"),
            (b"wscript.shell", b"", "Windows Script Host execution object"),
            (b"eval(atob(", b"", "Base64-obfuscated JavaScript eval(atob)"),
            (b"eval(base64_decode(", b"", "Base64-obfuscated PHP eval(base64_decode)"),
            (b"cmd.exe /c", b"", "Embedded shell command execution (cmd.exe /c)"),
        ]
        for p1, p2, label in suspicious_patterns:
            if p1 in low and (not p2 or p2 in low):
                score += 35
                findings.append({"severity": "high", "label": label, "detail": "Suspicious script execution or obfuscation pattern found in file contents."})

        if detected_type == "PDF Document" and any(x in low for x in (b"/javascript", b"/openaction", b"/launch")):
            score += 30
            findings.append({"severity": "medium", "label": "PDF active action / JavaScript", "detail": "PDF contains /JavaScript, /OpenAction, or /Launch triggers."})

        entropy = _shannon_entropy(data)
        if entropy > 7.4 and detected_type.startswith(("Windows Executable", "Linux Executable")):
            score += 20
            findings.append({"severity": "medium", "label": "High-entropy packed binary", "detail": f"Shannon entropy is {entropy:.2f}/8.0, common in packed or encrypted binaries."})

        clamav = await run_in_threadpool(scan_with_clamav, data, settings.clamd_host, settings.clamd_port, timeout=3)
        if clamav.get("verdict") == "malicious":
            score = 100
            findings.append({"severity": "critical", "label": "ClamAV signature match", "detail": clamav.get("evidence")})

        score = min(100, score)
        if score >= 60:
            verdict = "malicious"
        elif score >= 20:
            verdict = "suspicious"
        elif clamav.get("verdict") == "clean":
            verdict = "clean"
        else:
            # Absence of heuristic matches is not proof that a file is safe.
            verdict = "inconclusive"

        return {
            "filename": name,
            "size_bytes": len(data),
            "sha256": sha256,
            "md5": md5,
            "detected_type": detected_type,
            "entropy": round(entropy, 2),
            "verdict": verdict,
            "risk_score": score,
            "risk_score_type": "heuristic_indicator_score_not_probability",
            "scan_coverage": "signature_and_heuristic" if clamav.get("verdict") in ("clean", "malicious") else "heuristic_only",
            "limitations": [
                "Static script-pattern checks inspect only the first 256 KiB; entropy analysis samples the first 64 KiB.",
                *([] if clamav.get("verdict") in ("clean", "malicious") else ["ClamAV did not complete a clean or malicious signature verdict; no known static indicators is not proof of safety."]),
            ],
            "clamav": clamav,
            "findings": findings,
        }
    finally:
        if slot_acquired:
            release_scan_slot()
        await file.close()


class EmailSecIn(BaseModel):
    domain: str = Field(min_length=3, max_length=255)


@router.post("/email-security")
def check_email_security(payload: EmailSecIn, request: Request):
    """Free DNS SPF & DMARC email-spoofing protection check."""
    import dns.resolver
    from app.scanner import extract_hostname_from_target, UnsafeTarget

    _enforce_rate_limit(_client_ip(request))
    try:
        domain = extract_hostname_from_target(payload.domain)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))

    def _txt(name: str) -> list[str]:
        try:
            ans = dns.resolver.resolve(name, "TXT", lifetime=4)
            return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
        except Exception:
            return []

    root_txt = _txt(domain)
    dmarc_txt = _txt(f"_dmarc.{domain}")
    spf_records = [t for t in root_txt if t.strip().lower().startswith("v=spf1")]
    dmarc_records = [t for t in dmarc_txt if t.strip().lower().startswith("v=dmarc1")]

    findings = []
    score = 0
    if not spf_records:
        score += 40
        findings.append({"severity": "high", "label": "SPF record missing", "detail": f"No v=spf1 TXT record found on {domain}; attackers may spoof emails from your domain."})
    elif len(spf_records) > 1:
        score += 35
        findings.append({"severity": "high", "label": "Multiple SPF records", "detail": "More than one SPF record was published. Multiple SPF records can cause SPF PermError; consolidate senders into one record."})
    else:
        spf_tokens = spf_records[0].lower().split()
        all_terms = [token for token in spf_tokens if token.lstrip("~+-?") == "all"]
        if any(token == "all" or token.startswith("+all") for token in all_terms):
            score += 35
            findings.append({"severity": "high", "label": "Permissive SPF (+all)", "detail": "SPF's all mechanism permits any sender. Review authorised senders and use an appropriate restrictive policy."})

    if not dmarc_records:
        score += 40
        findings.append({"severity": "high", "label": "DMARC record missing", "detail": f"No v=DMARC1 record found at _dmarc.{domain}."})
    elif len(dmarc_records) > 1:
        score += 35
        findings.append({"severity": "high", "label": "Multiple DMARC records", "detail": "More than one DMARC record was published; publish a single valid DMARC policy record."})
    else:
        dmarc_tags = {}
        for item in dmarc_records[0].split(";"):
            if "=" in item:
                key, value = item.split("=", 1)
                dmarc_tags[key.strip().lower()] = value.strip().lower()
        if dmarc_tags.get("p") == "none":
            score += 15
            findings.append({"severity": "medium", "label": "DMARC in monitor-only mode (p=none)", "detail": "Upgrade DMARC policy to p=quarantine or p=reject after validating legitimate mail sources."})
        elif dmarc_tags.get("p") not in ("quarantine", "reject"):
            score += 25
            findings.append({"severity": "high", "label": "DMARC policy missing or invalid", "detail": "A valid DMARC record should include p=none, p=quarantine, or p=reject."})

    verdict = "high_risk" if score >= 60 else ("needs_hardening" if score >= 15 else "configured")
    return {
        "domain": domain,
        "spf": spf_records,
        "dmarc": dmarc_records,
        "verdict": verdict,
        "risk_score": score,
        "risk_score_type": "configuration_indicator_score_not_probability",
        "findings": findings,
    }


class HostIn(BaseModel):
    host: str = Field(min_length=1, max_length=500)


def _validated_host(value: str) -> tuple[str, list[str]]:
    from app.scanner import extract_hostname_from_target
    host = extract_hostname_from_target(value)
    return host, resolve_public(host)


@router.post("/ip-info")
def ip_information(payload: HostIn, request: Request):
    """Return safe public-IP metadata for a public IP literal or a hostname's public DNS answers."""
    _enforce_rate_limit(_client_ip(request), limit=30, window_sec=60)
    raw = payload.host.strip()
    try:
        candidate = ipaddress.ip_address(raw)
        if not candidate.is_global:
            raise HTTPException(422, "Only globally routable public IP addresses are supported.")
        addresses = [str(candidate)]
        hostname = None
    except ValueError:
        try:
            hostname, addresses = _validated_host(raw)
        except UnsafeTarget as exc:
            raise HTTPException(422, str(exc))
    results = []
    for value in addresses:
        ip = ipaddress.ip_address(value)
        try:
            reverse = socket.gethostbyaddr(value)[0]
        except (OSError, socket.herror):
            reverse = None
        results.append({
            "ip": value,
            "version": ip.version,
            "is_global": ip.is_global,
            "is_private": ip.is_private,
            "is_reserved": ip.is_reserved,
            "reverse_dns": reverse,
        })
    return {"input": raw, "hostname": hostname, "addresses": results,
            "note": "Geolocation, ownership and ASN data are not inferred; reverse DNS is not proof of ownership."}


@router.post("/dns-check")
def dns_check(payload: HostIn, request: Request):
    """Look up common public DNS record types with bounded resolver timeouts."""
    import dns.resolver
    _enforce_rate_limit(_client_ip(request), limit=20, window_sec=60)
    try:
        host = normalize_hostname(payload.host)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3
    resolver.timeout = 2
    records = {}
    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "CNAME"):
        try:
            answers = resolver.resolve(host, record_type, raise_on_no_answer=False)
            records[record_type] = [str(item).strip('"') for item in (answers or [])]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            records[record_type] = []
        except Exception as exc:
            records[record_type] = []
            records.setdefault("_errors", {})[record_type] = type(exc).__name__
    return {"hostname": host, "records": records}


class SubdomainIn(BaseModel):
    domain: str = Field(min_length=4, max_length=253)
    passive: bool = True
    certificate_transparency: bool = True
    wordlist: bool = True
    limit: int = Field(default=150, ge=1, le=300)


@router.post("/subdomains")
def subdomains(payload: SubdomainIn, request: Request):
    """Enumerate subdomains from passive sources, certificate transparency and a wordlist."""
    from app.surface import discover_surface
    _enforce_rate_limit(_client_ip(request), limit=10, window_sec=60)
    try:
        domain = normalize_hostname(payload.domain)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    try:
        result = discover_surface(
            domain, max_subdomains=payload.limit, workers=12, timeout=2.5,
            include_ct=payload.certificate_transparency,
            include_passive=payload.passive,
            subdomain_wordlist=None if payload.wordlist else [],
            passive_limit=max(payload.limit, 100),
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    rows = result["subdomains"]
    return {
        "domain": domain,
        "count": len(rows),
        "subdomains": rows,
        "sources": sorted({src for row in rows for src in (row.get("sources") or [])}),
        "addresses": result["addresses"],
        "asn": result["asn"],
        "passive_source_status": result["passive_source_status"],
        "ct_checked": result["ct_checked"],
        "ct_names": result["ct_names"],
        "note": "A name is listed only after it resolves. Absence of a name is not proof that it does not exist.",
    }


@router.post("/host-check")
def host_check(payload: HostIn, request: Request):
    """Check public DNS and HTTP(S) availability; retain TLS expiry evidence for expired certificates."""
    from app.scanner import _probe, _probe_impl
    _enforce_rate_limit(_client_ip(request), limit=15, window_sec=60)
    try:
        host, addresses = _validated_host(payload.host)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    checks = []
    for port in (443, 80):
        scheme = "https" if port == 443 else "http"
        try:
            result = _probe(host, addresses[0], port, verify_tls=True)
            checks.append({
                "scheme": scheme, "port": port, "reachable": result.get("status_code") is not None,
                "status_code": result.get("status_code"), "latency_ms": result.get("latency_ms"),
                "tls_days_left": result.get("tls_days_left"), "tls_expires_at": result.get("tls_expires_at"),
                "tls_issuer": result.get("tls_issuer"), "tls_verified": result.get("tls") if port == 443 else None,
            })
        except ssl.SSLCertVerificationError as exc:
            # A failed trust check must not hide expiry information from the user.
            try:
                result = _probe_impl(host, addresses[0], 443, verify_tls=False, method="HEAD")
                checks.append({
                    "scheme": scheme, "port": port, "reachable": result.get("status_code") is not None,
                    "status_code": result.get("status_code"), "latency_ms": result.get("latency_ms"),
                    "tls_days_left": result.get("tls_days_left"), "tls_expires_at": result.get("tls_expires_at"),
                    "tls_issuer": result.get("tls_issuer"), "tls_verified": False,
                    "tls_verification_error": type(exc).__name__,
                })
            except Exception as fallback_exc:
                checks.append({"scheme": scheme, "port": port, "reachable": False,
                               "error": type(fallback_exc).__name__, "tls_verified": False,
                               "tls_verification_error": type(exc).__name__})
        except Exception as exc:
            checks.append({"scheme": scheme, "port": port, "reachable": False, "error": type(exc).__name__})
    return {"hostname": host, "addresses": addresses, "checks": checks,
            "available": any(item.get("reachable") and (item.get("status_code") or 0) < 500 for item in checks),
            "scope": "Non-invasive DNS and HTTP(S) availability checks only. HTTP 4xx responses still mean the server is reachable."}


@router.post("/certificate-check")
def certificate_check(payload: HostIn, request: Request):
    """Inspect a public HTTPS certificate and report trust and expiry independently."""
    from app.scanner import _probe, _probe_impl
    _enforce_rate_limit(_client_ip(request), limit=15, window_sec=60)
    try:
        host, addresses = _validated_host(payload.host)
    except UnsafeTarget as exc:
        raise HTTPException(422, str(exc))
    verification_error = None
    try:
        result = _probe(host, addresses[0], 443, verify_tls=True)
        verified = True
    except ssl.SSLCertVerificationError as exc:
        verification_error = type(exc).__name__
        try:
            result = _probe_impl(host, addresses[0], 443, verify_tls=False, method="HEAD")
            verified = False
        except Exception as fallback_exc:
            raise HTTPException(502, f"TLS endpoint could not be inspected: {type(fallback_exc).__name__}")
    except Exception as exc:
        raise HTTPException(502, f"HTTPS endpoint could not be inspected: {type(exc).__name__}")
    days = result.get("tls_days_left")
    if not verified:
        verdict = "untrusted"
    elif days is not None and days < 0:
        verdict = "expired"
    elif days is not None and days <= 14:
        verdict = "expiring_soon"
    else:
        verdict = "valid"
    return {
        "hostname": host, "ip": addresses[0], "reachable": True, "verified": verified,
        "verification_error": verification_error, "verdict": verdict,
        "days_left": days, "expires_at": result.get("tls_expires_at"),
        "issuer": result.get("tls_issuer"), "subject": result.get("tls_subject"),
        "san_count": result.get("tls_san_count"),
        "note": "Certificate trust validation and expiry are reported separately. An untrusted certificate is not labelled valid.",
    }


def _fetch_redirect_head(url: str) -> dict:
    """Send a bounded HEAD request to a previously validated public destination, without auto-following."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise UnsafeTarget("Only credential-free HTTP(S) URLs are supported.")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    try:
        ip_obj = ipaddress.ip_address(host)
        if not ip_obj.is_global:
            raise UnsafeTarget("Redirect points to a non-public IP address and is blocked.")
        addresses = [str(ip_obj)]
    except ValueError:
        host = normalize_hostname(host)
        addresses = resolve_public(host)
    port = parsed.port or (443 if scheme == "https" else 80)
    if port not in (80, 443):
        raise UnsafeTarget("Only standard HTTP and HTTPS ports are allowed.")
    if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
        raise UnsafeTarget("Non-standard HTTP(S) port is not allowed.")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    if not path.startswith("/") or any(ord(ch) < 32 for ch in path):
        raise UnsafeTarget("Invalid URL path.")
    raw = socket.create_connection((addresses[0], port), timeout=4)
    try:
        raw.settimeout(4)
        conn_sock = raw
        if scheme == "https":
            conn_sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        request_bytes = (
            f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CyberSoftShield-FreeTools/1.0\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        ).encode("ascii", "strict")
        conn_sock.sendall(request_bytes)
        response = http.client.HTTPResponse(conn_sock)
        response.begin()
        location = response.getheader("Location")
        status = response.status
        response.close()
        return {"url": url, "hostname": host, "ip": addresses[0], "status_code": status, "location": location}
    finally:
        try: raw.close()
        except Exception: pass


class RedirectIn(BaseModel):
    url: str = Field(min_length=4, max_length=2000)


@router.post("/redirect-check")
def redirect_check(payload: RedirectIn, request: Request):
    """Trace up to 8 public HTTP(S) redirects with SSRF protections and no response-body download."""
    _enforce_rate_limit(_client_ip(request), limit=10, window_sec=60)
    raw = payload.url.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise HTTPException(422, "Enter a valid credential-free HTTP(S) URL.")
    chain = []
    current = raw
    seen = set()
    for _ in range(8):
        try:
            result = _fetch_redirect_head(current)
        except (UnsafeTarget, ValueError) as exc:
            raise HTTPException(422, str(exc))
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError) as exc:
            return {"input": raw, "chain": chain, "final_url": current, "complete": False,
                    "error": type(exc).__name__, "note": "Redirect trace stopped at an unreachable or unverifiable hop."}
        chain.append(result)
        if not result.get("location") or result["status_code"] not in (301, 302, 303, 307, 308):
            return {"input": raw, "chain": chain, "final_url": current, "complete": True,
                    "note": "HEAD-only redirect trace. No response body was downloaded."}
        next_url = urljoin(current, result["location"])
        next_parsed = urlparse(next_url)
        if next_parsed.scheme not in ("http", "https") or not next_parsed.hostname:
            raise HTTPException(422, "Redirect attempted an unsupported URL scheme.")
        if next_url in seen:
            return {"input": raw, "chain": chain, "final_url": next_url, "complete": False, "error": "redirect_loop"}
        seen.add(current)
        current = next_url
    return {"input": raw, "chain": chain, "final_url": current, "complete": False,
            "error": "max_redirects", "note": "Stopped after 8 redirects to bound network activity."}


# --- Breach exposure checks (free, no API key) --------------------------------

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_BREACH_LOOKUP = "https://api.xposedornot.com/v1/check-email/"
_PWNED_RANGE = "https://api.pwnedpasswords.com/range/"
_EXTERNAL_TIMEOUT = 6.0
_EXTERNAL_UA = "CybersoftShield-FreeTools/1.0"
_EXTERNAL_MAX_BYTES = 512 * 1024


def _fetch_external(url: str, timeout: float = _EXTERNAL_TIMEOUT) -> bytes:
    """Bounded GET to a fixed public service; never called with user-supplied hosts."""
    request = urllib.request.Request(
        url, headers={"User-Agent": _EXTERNAL_UA, "Accept": "application/json, text/plain"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read(_EXTERNAL_MAX_BYTES)


def _fetch_json(url: str) -> dict:
    data = json.loads(_fetch_external(url).decode("utf-8", "replace"))
    if not isinstance(data, dict):
        raise ValueError("Unexpected breach service response.")
    return data


def _fetch_text(url: str) -> str:
    return _fetch_external(url).decode("utf-8", "replace")


class BreachCheckIn(BaseModel):
    email: str = Field(min_length=5, max_length=254)


@router.post("/breach-check")
def breach_check(payload: BreachCheckIn, request: Request):
    """Check whether an email address appears in known data breaches.

    The address is sent to the public XposedOrNot breach index for the lookup
    and is never stored by this application or echoed in the response.
    """
    _enforce_rate_limit(_client_ip(request), limit=10, window_sec=60)
    email = payload.email.strip().lower()
    if not _EMAIL_RE.match(email) or len(email) > 254:
        raise HTTPException(422, "Enter a valid email address.")
    try:
        data = _fetch_json(_BREACH_LOOKUP + quote(email, safe=""))
    except Exception:
        raise HTTPException(502, "The breach lookup service is unavailable. Please try again shortly.")

    names: set[str] = set()
    groups = data.get("breaches") or []
    if isinstance(groups, list):
        for group in groups:
            if isinstance(group, list):
                names.update(str(item)[:120] for item in group if item)
    breaches = sorted(names, key=str.lower)
    found = bool(breaches)
    return {
        "checked": True,
        "found": found,
        "breach_count": len(breaches),
        "breaches": breaches[:40],
        "breaches_truncated": max(0, len(breaches) - 40),
        "source": "XposedOrNot public breach index",
        "verdict": "exposed" if found else "not_found",
        "risk_note": (
            "Change the password on every account that uses this address, especially where it was reused, and turn on two-step verification."
            if found else
            "No known breach lists this address. That is not proof of safety: recent, private or unindexed breaches may be missing."
        ),
        "privacy_note": "Your email is sent to XposedOrNot for this lookup. Cybersoft Shield does not store it.",
    }


@router.get("/pwned-password/{prefix}")
def pwned_password_range(prefix: str, request: Request):
    """Return the HIBP Pwned Passwords range for a 5-character SHA-1 prefix.

    The browser hashes the password and sends only the first five hex
    characters, so the password itself never leaves the user's computer.
    """
    _enforce_rate_limit(_client_ip(request), limit=30, window_sec=60)
    prefix = prefix.strip().upper()
    if not re.fullmatch(r"[0-9A-F]{5}", prefix):
        raise HTTPException(422, "Provide the first 5 hexadecimal characters of the SHA-1 hash.")
    try:
        text = _fetch_text(_PWNED_RANGE + prefix)
    except Exception:
        raise HTTPException(502, "The password exposure service is unavailable. Please try again shortly.")
    suffixes = {}
    for line in text.splitlines()[:5000]:
        suffix, _, count = line.partition(":")
        suffix = suffix.strip().upper()
        if re.fullmatch(r"[0-9A-F]{35}", suffix) and count.strip().isdigit():
            suffixes[suffix] = int(count.strip())
    return {
        "prefix": prefix,
        "suffixes": suffixes,
        "source": "Have I Been Pwned Pwned Passwords (k-anonymity)",
        "privacy_note": "Only the first 5 characters of the SHA-1 hash are sent. The password never leaves your browser.",
    }

class ReportCompareIn(BaseModel):
    previous: dict = Field(default_factory=dict)
    current: dict = Field(default_factory=dict)


@router.post("/report-compare")
def report_compare(payload: ReportCompareIn):
    """Compare two scan reports and return new, fixed and persisting findings."""
    from app.report_compare import compare_reports, render_comparison_markdown
    comparison = compare_reports(payload.previous, payload.current)
    return {"comparison": comparison, "markdown": render_comparison_markdown(comparison)}


class RetestIn(BaseModel):
    previous: dict = Field(default_factory=dict)
    current: dict | None = None
    # Optional human verdicts: finding key -> still_reproducible, fixed, cannot_confirm.
    verdicts: dict = Field(default_factory=dict)


@router.post("/retest")
def retest(payload: RetestIn):
    """State each earlier finding as still reproducible, fixed, or cannot confirm."""
    from app.retest import build_retest, render_retest_markdown
    result = build_retest(payload.previous, payload.current, payload.verdicts)
    return {"retest": result, "markdown": render_retest_markdown(result)}


class CoverageLedgerIn(BaseModel):
    report: dict = Field(default_factory=dict)


@router.post("/coverage-ledger")
def coverage_ledger(payload: CoverageLedgerIn):
    """State which asset groups a report tested and which it left untested."""
    from app.coverage import build_coverage_ledger, render_coverage_markdown
    ledger = build_coverage_ledger(payload.report)
    return {"ledger": ledger, "markdown": render_coverage_markdown(ledger)}
