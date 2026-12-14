"""Product-specific hardening hints from response headers.

Header values are only inspected, never echoed back in full: evidence keeps the
product name and the header that disclosed it.
"""
from __future__ import annotations

import re

# product name -> (match pattern, [(title, severity, recommendation)])
PRODUCT_RULES: list[tuple[str, re.Pattern, list[tuple[str, str, str]]]] = [
    ("Apache", re.compile(r"apache", re.I), [
        ("Apache version is disclosed in the Server header", "low",
         "Set 'ServerTokens Prod' and 'ServerSignature Off' in the Apache configuration."),
    ]),
    ("Nginx", re.compile(r"nginx", re.I), [
        ("Nginx version is disclosed in the Server header", "low",
         "Set 'server_tokens off;' in the Nginx configuration."),
    ]),
    ("IIS", re.compile(r"microsoft-iis|iis/", re.I), [
        ("IIS version is disclosed in the Server header", "low",
         "Remove the Server header (URL Rewrite outbound rule or a native module) and disable ASP.NET version headers."),
    ]),
    ("PHP", re.compile(r"php", re.I), [
        ("PHP is disclosed in response headers", "low",
         "Set 'expose_php = Off' and remove X-Powered-By in the PHP configuration."),
    ]),
    ("Express", re.compile(r"express", re.I), [
        ("Express is disclosed in X-Powered-By", "low",
         "Call 'app.disable(\"x-powered-by\")' in the Express application."),
    ]),
    ("OpenSSH", re.compile(r"openssh", re.I), [
        ("SSH banner discloses the OpenSSH version", "info",
         "Keep OpenSSH patched and consider a generic banner where policy allows it."),
    ]),
]

_VERSION_IN_HEADER_RE = re.compile(r"/?\d+\.\d+(?:\.\d+)?")


def audit_server_hardening(headers: dict) -> list[dict]:
    """Return one finding per matched product rule, with version values never echoed."""
    findings: list[dict] = []
    normalized = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
    blob = " ".join(f"{key}: {value}" for key, value in normalized.items())
    for product, pattern, rules in PRODUCT_RULES:
        if not pattern.search(blob):
            continue
        disclosed_headers = sorted(key for key, value in normalized.items() if pattern.search(value))
        for title, severity, recommendation in rules:
            findings.append({
                "fingerprint": f"server-hardening:{product}:{title[:40]}",
                "check_id": "SRV-HARDEN",
                "category": "Server Hardening",
                "severity": severity,
                "confidence": "high",
                "title": title,
                "description": f"The response identifies {product}. Version strings help attackers match known exploits.",
                "evidence": {"product": product, "headers": disclosed_headers[:5],
                             "version_like": bool(_VERSION_IN_HEADER_RE.search(blob))},
                "recommendation": recommendation,
            })
    return findings
