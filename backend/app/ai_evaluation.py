"""Deterministic evaluation of AI remediation text.

The rubric checks what can be checked without another model: the text exists,
stays within the report limit, does not cite a CVE that no scanner evidence
supports, and does not overclaim. It is a guardrail, not a quality judge.
"""
from __future__ import annotations

import re

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_OVERCLAIM_RE = re.compile(
    r"\b(?:guarantee[sd]?|100% secure|completely secure|no risk|bulletproof|unhackable)\b", re.I)
MAX_REMEDIATION_CHARS = 1200


def cve_ids(text: str) -> list[str]:
    return list(dict.fromkeys(match.upper() for match in _CVE_RE.findall(text or "")))


def evaluate_remediation(text: str, context: str = "",
                         max_chars: int = MAX_REMEDIATION_CHARS) -> dict:
    """Score one remediation text against the deterministic rubric."""
    text = (text or "").strip()
    issues: list[str] = []
    if not text:
        issues.append("empty")
    if len(text) > max_chars:
        issues.append("too_long")
    supported = set(cve_ids(context))
    unsupported = [cve for cve in cve_ids(text) if cve not in supported]
    if unsupported:
        issues.append("unsupported_cve")
    if _OVERCLAIM_RE.search(text):
        issues.append("overclaim")
    score = round(max(0.0, 1 - 0.3 * len(issues)), 2)
    return {"score": score, "passed": not issues, "issues": issues,
            "unsupported_cves": unsupported, "length": len(text)}


def strip_unsupported_cves(text: str, cves: list[str]) -> str:
    result = text or ""
    for cve in cves:
        result = re.sub(re.escape(cve), "an unverified CVE", result, flags=re.I)
    return result


def summarise_evaluations(rows: list[dict]) -> dict:
    rows = rows or []
    issue_counts: dict[str, int] = {}
    for row in rows:
        for issue in row.get("issues") or []:
            issue_counts[issue] = issue_counts.get(issue, 0) + 1
    return {
        "evaluated": len(rows),
        "passed": sum(1 for row in rows if row.get("passed")),
        "average_score": round(sum(row.get("score", 0) for row in rows) / len(rows), 2) if rows else None,
        "issue_counts": issue_counts,
    }
