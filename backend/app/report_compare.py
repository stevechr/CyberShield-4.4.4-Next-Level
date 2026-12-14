"""Before/after comparison of two scan reports.

Findings are matched by fingerprint (or by check id plus title when a report
has no fingerprint), so a re-scan shows what is new, what was fixed and what
persists. Only finding metadata is copied; evidence stays in the source report.
"""
from __future__ import annotations

MAX_FINDINGS = 500


def _key(finding: dict) -> str:
    fingerprint = str(finding.get("fingerprint") or "")
    if fingerprint:
        return fingerprint
    return f"{finding.get('check_id') or ''}|{finding.get('title') or ''}|{finding.get('severity') or ''}"


def _ref(finding: dict) -> dict:
    return {"key": _key(finding), "check_id": str(finding.get("check_id") or "")[:40],
            "title": str(finding.get("title") or "")[:180],
            "severity": str(finding.get("severity") or "info")[:20],
            "confidence": str(finding.get("confidence") or "")[:20]}


def compare_reports(previous: dict, current: dict) -> dict:
    previous_rows = {_key(row): row for row in (previous.get("findings") or [])[:MAX_FINDINGS]}
    current_rows = {_key(row): row for row in (current.get("findings") or [])[:MAX_FINDINGS]}
    new = [_ref(current_rows[key]) for key in current_rows if key not in previous_rows]
    fixed = [_ref(previous_rows[key]) for key in previous_rows if key not in current_rows]
    persisting = [_ref(current_rows[key]) for key in current_rows if key in previous_rows]
    severity_changes = [
        {"key": key, "title": _ref(current_rows[key])["title"],
         "from": _ref(previous_rows[key])["severity"], "to": _ref(current_rows[key])["severity"]}
        for key in current_rows if key in previous_rows
        and previous_rows[key].get("severity") != current_rows[key].get("severity")
    ]
    return {
        "new": new, "fixed": fixed, "persisting": persisting,
        "severity_changes": severity_changes,
        "summary": {"new": len(new), "fixed": len(fixed),
                    "persisting": len(persisting), "severity_changes": len(severity_changes),
                    "previous_total": len(previous_rows), "current_total": len(current_rows)},
    }


def render_comparison_markdown(comparison: dict) -> str:
    summary = comparison.get("summary") or {}
    lines = ["# Scan comparison", "",
             f"- New: {summary.get('new', 0)}",
             f"- Fixed: {summary.get('fixed', 0)}",
             f"- Persisting: {summary.get('persisting', 0)}",
             f"- Severity changed: {summary.get('severity_changes', 0)}", ""]
    for section, label in (("new", "New findings"), ("fixed", "Fixed findings"),
                           ("persisting", "Still present")):
        rows = comparison.get(section) or []
        if not rows:
            continue
        lines += [f"## {label}", ""]
        lines += [f"- [{row['severity']}] {row['title']} (`{row['check_id']}`)" for row in rows]
        lines.append("")
    return "\n".join(lines)
