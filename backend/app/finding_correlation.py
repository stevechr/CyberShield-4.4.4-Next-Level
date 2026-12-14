"""Cross-engine finding correlation.

Several engines can describe the same issue (a template match and a wordlist
discovery for one exposed file, a banner CVE and a dependency CVE for one
component). This module groups findings by issue family and location, keeps
the strongest representative, and records which engines reported it.
"""
from __future__ import annotations

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2, "unknown": 3}

# Families whose check ids describe the same class of issue.
_FAMILY_ALIASES = {
    "ACT-DISC": "ACT-EXPOSURE",
    "ACT-TPL": "ACT-EXPOSURE",
    "ACT-API": "ACT-EXPOSURE",
}


def _family(finding: dict) -> str:
    check_id = str(finding.get("check_id") or "")
    if check_id:
        return _FAMILY_ALIASES.get(check_id, check_id)
    return "HEADER:" + str(finding.get("title") or "")


def _location(finding: dict) -> str:
    evidence = finding.get("evidence") or {}
    path = str(evidence.get("path") or evidence.get("url") or "")
    parameter = str(evidence.get("parameter") or "")
    return f"{path}|{parameter}"


def correlation_key(finding: dict) -> str:
    evidence = finding.get("evidence") or {}
    if evidence.get("cve"):
        return f"cve:{evidence['cve']}"
    return f"{_family(finding)}|{_location(finding)}"


def correlate_findings(findings: list[dict]) -> dict:
    """Merge duplicates, keep the strongest row, and report per-group sources."""
    groups: dict[str, list[dict]] = {}
    order: list[str] = []
    for finding in findings or []:
        key = correlation_key(finding)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(finding)

    merged: list[dict] = []
    for key in order:
        rows = groups[key]
        if len(rows) == 1:
            merged.append(rows[0])
            continue
        best = min(rows, key=lambda row: (
            SEVERITY_RANK.get(str(row.get("severity") or "info"), 9),
            CONFIDENCE_RANK.get(str(row.get("confidence") or "unknown"), 9)))
        combined = dict(best)
        sources = sorted({str(row.get("check_id")) for row in rows if row.get("check_id")})
        combined["sources"] = sources
        combined["source_count"] = len(rows)
        combined["merged_fingerprints"] = [row.get("fingerprint") for row in rows if row.get("fingerprint")]
        evidence = dict(best.get("evidence") or {})
        evidence["correlated_check_ids"] = sources
        combined["evidence"] = evidence
        merged.append(combined)

    return {
        "findings": prioritize_findings(merged),
        "stats": {"input": len(findings or []), "output": len(merged),
                  "merged": len(findings or []) - len(merged)},
    }


def prioritize_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings or [], key=lambda row: (
        SEVERITY_RANK.get(str(row.get("severity") or "info"), 9),
        CONFIDENCE_RANK.get(str(row.get("confidence") or "unknown"), 9),
        -int(row.get("source_count") or 1),
        str(row.get("title") or ""),
    ))
