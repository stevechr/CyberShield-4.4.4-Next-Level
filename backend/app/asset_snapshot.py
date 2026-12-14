"""Comparable asset snapshots for continuous external monitoring.

A snapshot is a small JSON document of what the outside world can see for one
target: resolved addresses, mail and name servers, subdomains, open ports and
technology markers. Diffing two snapshots produces incident-ready changes.
"""

from __future__ import annotations

from datetime import datetime, timezone

SNAPSHOT_VERSION = 1
SNAPSHOT_PORTS = (21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
                  3306, 3389, 5432, 8080, 8443)
MAX_SNAPSHOT_ITEMS = 60

_DIMENSIONS = (
    ("addresses", "public IP address", "medium"),
    ("mx", "mail exchanger", "medium"),
    ("ns", "nameserver", "medium"),
    ("subdomains", "subdomain", "medium"),
    ("open_ports", "open port", "high"),
    ("technologies", "technology", "low"),
)


def _sorted_strings(values, limit: int = MAX_SNAPSHOT_ITEMS) -> list[str]:
    cleaned = []
    for value in values or []:
        text = str(value).strip()
        if text and text not in cleaned:
            cleaned.append(text[:200])
    return sorted(cleaned)[:limit]


def build_snapshot(*, addresses=(), mx=(), ns=(), subdomains=(), open_ports=(),
                   technologies=(), taken_at: str | None = None) -> dict:
    """Normalize one observation into a stable, comparable snapshot."""
    ports = []
    for port in open_ports or []:
        try:
            value = int(port)
        except (TypeError, ValueError):
            continue
        if 0 < value < 65536 and value not in ports:
            ports.append(value)
    return {
        "version": SNAPSHOT_VERSION,
        "taken_at": taken_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "addresses": _sorted_strings(addresses),
        "mx": _sorted_strings(mx),
        "ns": _sorted_strings(ns),
        "subdomains": _sorted_strings(subdomains),
        "open_ports": sorted(ports),
        "technologies": _sorted_strings(technologies),
    }


def diff_snapshots(previous: dict | None, current: dict) -> list[dict]:
    """Return one change row per dimension that gained or lost values."""
    if not isinstance(previous, dict) or not previous:
        return []
    changes: list[dict] = []
    for key, label, severity in _DIMENSIONS:
        old = set(previous.get(key) or [])
        new = set(current.get(key) or [])
        added = sorted(new - old, key=str)
        removed = sorted(old - new, key=str)
        if added:
            changes.append({
                "kind": f"asset_new_{key}",
                "severity": severity,
                "summary": f"New {label}(s) detected: {', '.join(map(str, added))[:220]}.",
                "evidence": {"dimension": key, "added": added[:20], "removed": removed[:20]},
            })
        if removed and key in ("addresses", "mx", "ns"):
            changes.append({
                "kind": f"asset_removed_{key}",
                "severity": "info",
                "summary": f"{label.capitalize()}(s) no longer resolve: {', '.join(map(str, removed))[:220]}.",
                "evidence": {"dimension": key, "removed": removed[:20]},
            })
    return changes
