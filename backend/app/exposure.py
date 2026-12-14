"""Virtual-host discovery and origin-IP exposure assessment.

Virtual-host discovery sends a bounded set of GET requests to the already
validated target IP with different Host headers. It is active but
non-destructive, and it never connects to an address that the caller did not
resolve and validate. Origin exposure is passive: it compares the addresses
already resolved by surface discovery.
"""
from __future__ import annotations

import re

VHOST_LABELS = ("www", "api", "admin", "dev", "staging", "test", "mail", "vpn", "portal", "dashboard")
MAX_VHOSTS = 10

_CDN_PROVIDERS = ("cloudflare", "akamai", "fastly", "cloudfront", "imperva", "sucuri", "azure", "google")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _signature(response: dict) -> tuple:
    body = str(response.get("body") or "")
    title = ""
    match = _TITLE_RE.search(body)
    if match:
        title = re.sub(r"\s+", " ", match.group(1)).strip()[:80]
    headers = response.get("headers") or {}
    location = ""
    for key, value in headers.items():
        if str(key).lower() == "location":
            location = str(value)[:120]
    return (response.get("status"), title, len(body), location)


def discover_virtual_hosts(domain: str, ip: str, probe, labels: tuple[str, ...] | None = None,
                           limit: int = MAX_VHOSTS) -> list[dict]:
    """probe(host, ip, path) -> {"status", "body", "headers"} for the same target IP."""
    selected = tuple(labels or VHOST_LABELS)[:min(limit, MAX_VHOSTS)]
    try:
        baseline = probe(domain, ip, "/") or {}
    except Exception:
        return []
    baseline_signature = _signature(baseline)
    rows: list[dict] = []
    for label in selected:
        host = f"{label}.{domain}"
        try:
            response = probe(host, ip, "/") or {}
        except Exception:
            continue
        if response.get("status") not in (200, 301, 302, 401, 403):
            continue
        signature = _signature(response)
        if signature == baseline_signature:
            continue
        rows.append({"host": host, "status": response.get("status"), "title": signature[1],
                     "body_length": signature[2], "location": signature[3]})
    return rows


def assess_origin_exposure(domain: str, primary_addresses: list[str], subdomains: list[dict],
                           hosting_provider: str = "") -> list[dict]:
    """Report subdomains that resolve away from a CDN in front of the main site."""
    provider = (hosting_provider or "").lower()
    if not any(name in provider for name in _CDN_PROVIDERS):
        return []
    primary = {str(address) for address in primary_addresses or []}
    rows: list[dict] = []
    for row in subdomains or []:
        host = str(row.get("host") or "")
        direct = [str(address) for address in (row.get("addresses") or []) if str(address) not in primary]
        if host and direct:
            rows.append({"host": host, "addresses": direct[:3], "kind": "possible_origin"})
    return rows[:10]
