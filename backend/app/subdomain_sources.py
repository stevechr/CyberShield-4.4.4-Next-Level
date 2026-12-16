"""Multi-source passive subdomain enumeration.

Aggregates the free, keyless data sources that the most-starred open-source
enumerators use (subfinder, amass, Sublist3r, assetfinder) without bundling or
running any third-party code. Every host keeps the list of sources that named
it, so a result is evidence rather than a guess, and every name is validated
against the requested domain before it is accepted.
"""
from __future__ import annotations

import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor

MAX_HOSTS = 300
MAX_READ = 2_000_000
_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def default_http_get(url: str, timeout: float = 6.0) -> str:
    request = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (compatible; CybersoftShield-SubdomainAudit/1.0)",
        "Accept": "application/json,text/html,text/plain;q=0.9,*/*;q=0.8",
    })
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read(MAX_READ).decode("utf-8", "replace")


def clean_hosts(domain: str, values) -> list[str]:
    """Keep only well-formed names under ``domain``, lower-cased and unique."""
    domain = (domain or "").strip().lower().rstrip(".")
    suffix = "." + domain
    out: list[str] = []
    for value in values or []:
        name = str(value or "").strip().lower().rstrip(".")
        if name.startswith("*."):
            name = name[2:]
        if not name or name == domain or not name.endswith(suffix):
            continue
        if len(name) > 253 or not _LABEL_RE.match(name):
            continue
        if name not in out:
            out.append(name)
    return out


def source_crtsh(domain, http_get, timeout) -> list[str]:
    payload = json.loads(http_get(f"https://crt.sh/?q=%25.{domain}&output=json") or "[]")
    values = []
    for row in payload if isinstance(payload, list) else []:
        if isinstance(row, dict):
            values.extend(str(row.get("name_value") or "").splitlines())
            values.append(str(row.get("common_name") or ""))
    return clean_hosts(domain, values)


def source_alienvault(domain, http_get, timeout) -> list[str]:
    payload = json.loads(http_get(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns") or "{}")
    rows = payload.get("passive_dns") if isinstance(payload, dict) else []
    return clean_hosts(domain, [row.get("hostname") for row in rows or [] if isinstance(row, dict)])


def source_hackertarget(domain, http_get, timeout) -> list[str]:
    text = http_get(f"https://api.hackertarget.com/hostsearch/?q={domain}") or ""
    return clean_hosts(domain, [line.split(",", 1)[0] for line in text.splitlines() if "," in line])


def source_certspotter(domain, http_get, timeout) -> list[str]:
    payload = json.loads(http_get(
        f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names") or "[]")
    values = []
    for row in payload if isinstance(payload, list) else []:
        if isinstance(row, dict):
            values.extend(row.get("dns_names") or [])
    return clean_hosts(domain, values)


def source_urlscan(domain, http_get, timeout) -> list[str]:
    payload = json.loads(http_get(f"https://urlscan.io/api/v1/search/?q=domain:{domain}") or "{}")
    rows = payload.get("results") if isinstance(payload, dict) else []
    return clean_hosts(domain, [((row or {}).get("page") or {}).get("domain") for row in rows or []])


def source_rapiddns(domain, http_get, timeout) -> list[str]:
    text = http_get(f"https://rapiddns.io/subdomain/{domain}?full=1") or ""
    pattern = re.compile(r"<td>\s*([A-Za-z0-9_.-]+\." + re.escape(domain) + r")\s*</td>", re.I)
    return clean_hosts(domain, pattern.findall(text))


# Ordered by reliability; each entry is (source name, parser).
SOURCES = (
    ("crt.sh", source_crtsh),
    ("certspotter", source_certspotter),
    ("alienvault", source_alienvault),
    ("urlscan", source_urlscan),
    ("hackertarget", source_hackertarget),
    ("rapiddns", source_rapiddns),
)


def enumerate_passive(domain: str, http_get=None, timeout: float = 6.0,
                      limit: int = MAX_HOSTS, sources: list[str] | None = None) -> dict:
    """Query the passive sources in parallel and merge the unique hosts."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        raise ValueError("Enter a domain name.")
    http_get = http_get or (lambda url: default_http_get(url, timeout=timeout))
    wanted = set(sources) if sources else None
    selected = [item for item in SOURCES if wanted is None or item[0] in wanted]
    found: dict[str, set[str]] = {}
    status: dict[str, dict] = {}

    def run(item):
        name, parser = item
        try:
            return name, parser(domain, http_get, timeout), None
        except Exception as exc:  # one dead source must not stop the rest
            return name, [], type(exc).__name__

    with ThreadPoolExecutor(max_workers=max(1, min(6, len(selected)))) as pool:
        for name, names, error in pool.map(run, selected):
            if error:
                status[name] = {"status": "error", "error": error, "found": 0}
                continue
            status[name] = {"status": "ok", "found": len(names)}
            for host in names:
                found.setdefault(host, set()).add(name)

    ordered = sorted(found.items())
    return {
        "hosts": [{"host": host, "sources": sorted(rows)} for host, rows in ordered[:limit]],
        "total": len(found),
        "truncated": len(found) > limit,
        "source_status": status,
        "sources": [name for name, _ in selected],
        "note": "Passive sources name hosts; each one is resolved before it is listed as live.",
    }
