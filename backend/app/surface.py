"""External attack-surface discovery.

Passive-first: DNS inventory, resolving subdomains from a wordlist and
certificate transparency, and ASN/network ownership for resolved addresses.
Only DNS queries are made here; subdomains are never probed or connected to.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from app.wordlists import load_subdomain_labels
from app.subdomain_sources import enumerate_passive

DNS_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
MAX_RECORDS_PER_TYPE = 12
DEFAULT_MAX_SUBDOMAINS = 120
DEFAULT_WORKERS = 8
DEFAULT_TIMEOUT = 3.0
CT_LOOKUP_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def _resolver(timeout: float = DEFAULT_TIMEOUT):
    import dns.resolver  # imported lazily so the module stays importable without it
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    return resolver


def _answer_text(answer) -> list[str]:
    values = []
    for record in answer:
        values.append(record.to_text().strip('"')[:300])
    return values


def enumerate_dns(domain: str, resolver=None, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Return the common DNS records for a domain, plus DMARC."""
    resolver = resolver or _resolver(timeout)
    records: dict[str, list[str]] = {}
    for record_type in DNS_TYPES:
        try:
            records[record_type] = _answer_text(resolver.resolve(domain, record_type, lifetime=timeout))[:MAX_RECORDS_PER_TYPE]
        except Exception:
            records[record_type] = []
    try:
        records["DMARC"] = _answer_text(resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=timeout))[:4]
    except Exception:
        records["DMARC"] = []
    return records


def resolve_host(host: str) -> list[str]:
    """Resolve a hostname to unique public or private addresses, never raising."""
    try:
        rows = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    addresses = []
    for row in rows:
        address = str(row[4][0]).split("%", 1)[0]
        if address and address not in addresses:
            addresses.append(address)
    return sorted(addresses)


def is_public_address(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%", 1)[0]).is_global
    except ValueError:
        return False


def discover_subdomains(domain: str, wordlist: list[str] | None = None,
                        max_candidates: int = DEFAULT_MAX_SUBDOMAINS,
                        workers: int = DEFAULT_WORKERS,
                        resolve=resolve_host) -> list[dict]:
    """Resolve ``<label>.<domain>`` candidates in parallel and keep the live ones."""
    labels = (wordlist if wordlist is not None else load_subdomain_labels())[:max_candidates]
    candidates = list(dict.fromkeys(f"{label}.{domain}" for label in labels))
    if not candidates:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(candidates)))) as pool:
        resolved = list(pool.map(resolve, candidates))
    rows = []
    for host, addresses in zip(candidates, resolved):
        if addresses:
            rows.append({"host": host, "addresses": addresses,
                         "public": all(is_public_address(a) for a in addresses)})
    return rows


def certificate_subdomains(domain: str, timeout: float = 8.0, limit: int = 80,
                           http_get=None) -> list[str]:
    """Collect names from certificate transparency logs (crt.sh), best effort."""
    url = CT_LOOKUP_URL.format(domain=domain)
    if http_get is None:
        def http_get(target: str) -> str:
            request = urllib.request.Request(target, headers={"User-Agent": "CybersoftShield-SurfaceAudit/1.0"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read(2_000_000).decode("utf-8", "replace")
    try:
        payload = json.loads(http_get(url) or "[]")
    except Exception:
        return []
    names: list[str] = []
    suffix = "." + domain.lower()
    for row in payload if isinstance(payload, list) else []:
        for name in str((row or {}).get("name_value") or "").splitlines():
            clean = name.strip().lstrip("*.").lower().rstrip(".")
            if clean.endswith(suffix) and clean not in names and len(clean) <= 253:
                names.append(clean)
                if len(names) >= limit:
                    return names
    return names


def _reverse_name(address: str) -> str:
    parsed = ipaddress.ip_address(address.split("%", 1)[0])
    if parsed.version == 4:
        return ".".join(reversed(str(parsed).split("."))) + ".origin.asn.cymru.com"
    nibbles = parsed.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def lookup_asn(address: str, resolver=None, timeout: float = DEFAULT_TIMEOUT) -> dict | None:
    """Look up the announcing ASN and prefix through Team Cymru's DNS service."""
    resolver = resolver or _resolver(timeout)
    try:
        answers = _answer_text(resolver.resolve(_reverse_name(address), "TXT", lifetime=timeout))
    except Exception:
        return None
    if not answers:
        return None
    fields = [part.strip() for part in answers[0].split("|")]
    if not fields or not fields[0]:
        return None
    info = {"ip": address, "asn": fields[0], "prefix": fields[1] if len(fields) > 1 else "",
            "country": fields[2] if len(fields) > 2 else "",
            "registry": fields[3] if len(fields) > 3 else "", "name": ""}
    try:
        names = _answer_text(resolver.resolve(f"AS{fields[0]}.asn.cymru.com", "TXT", lifetime=timeout))
        if names:
            parts = [part.strip() for part in names[0].split("|")]
            info["name"] = parts[-1] if parts else ""
    except Exception:
        pass
    return info


def discover_surface(domain: str, resolver=None, resolve=resolve_host,
                     subdomain_wordlist: list[str] | None = None,
                     max_subdomains: int = DEFAULT_MAX_SUBDOMAINS,
                     workers: int = DEFAULT_WORKERS, timeout: float = DEFAULT_TIMEOUT,
                     include_ct: bool = False, http_get=None,
                     include_passive: bool = False, passive_limit: int = 200) -> dict:
    """Build one passive asset inventory for a domain."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain or " " in domain:
        raise ValueError("Enter a domain name without spaces.")
    resolver = resolver or _resolver(timeout)
    records = enumerate_dns(domain, resolver=resolver, timeout=timeout)
    addresses: list[str] = []
    for value in records.get("A", []) + records.get("AAAA", []):
        address = value.split()[0] if value else ""
        if address and address not in addresses:
            addresses.append(address)
    if not addresses:
        addresses = resolve(domain)

    asn_rows = []
    for address in addresses[:8]:
        row = lookup_asn(address, resolver=resolver, timeout=timeout)
        if row and row["asn"] not in {existing["asn"] for existing in asn_rows}:
            asn_rows.append(row)

    subdomains = discover_subdomains(domain, wordlist=subdomain_wordlist,
                                     max_candidates=max_subdomains,
                                     workers=workers, resolve=resolve)
    for row in subdomains:
        row.setdefault("sources", ["wordlist"])
    known = {row["host"] for row in subdomains}

    named: dict[str, set[str]] = {}
    ct_names: list[str] = []
    if include_ct:
        ct_names = certificate_subdomains(domain, timeout=max(timeout, 5.0), http_get=http_get)
        for host in ct_names:
            named.setdefault(host, set()).add("crt.sh")

    passive_status = None
    if include_passive:
        passive = enumerate_passive(domain, http_get=http_get,
                                    timeout=max(timeout, 4.0), limit=max(passive_limit, 1))
        passive_status = {"source_status": passive["source_status"],
                          "total": passive["total"], "truncated": passive["truncated"]}
        for row in passive["hosts"]:
            named.setdefault(row["host"], set()).update(row["sources"])

    for host, host_sources in named.items():
        existing = next((row for row in subdomains if row["host"] == host), None)
        if existing is not None:
            existing["sources"] = sorted(set(existing.get("sources") or []) | host_sources)

    remaining = max(max_subdomains - len(subdomains), 0)
    candidates = [host for host in named if host not in known][:remaining]
    if candidates:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(candidates)))) as pool:
            resolved = list(pool.map(resolve, candidates))
        for host, host_addresses in zip(candidates, resolved):
            if host_addresses:
                subdomains.append({"host": host, "addresses": host_addresses,
                                   "public": all(is_public_address(a) for a in host_addresses),
                                   "sources": sorted(named[host])})

    return {
        "domain": domain,
        "dns": records,
        "addresses": addresses,
        "asn": asn_rows,
        "subdomains": subdomains,
        "candidates": len(subdomain_wordlist) if subdomain_wordlist is not None else DEFAULT_MAX_SUBDOMAINS,
        "ct_checked": bool(include_ct),
        "ct_names": len(ct_names),
        "passive_checked": bool(include_passive),
        "passive_source_status": passive_status,
    }
