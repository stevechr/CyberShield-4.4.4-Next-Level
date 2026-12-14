"""Per-finding retest loop with preserved original evidence.

A retest takes the report from an earlier scan and the report from a fresh
scan, matches findings by fingerprint (or check id plus title), and assigns
each original finding one of three states:

- ``still_reproducible``: the same finding is present again.
- ``fixed``: the finding is absent from the re-scan.
- ``cannot_confirm``: no re-scan was supplied, the re-scan failed, or a human
  explicitly could not reproduce it.

A human verdict can override the automatic state. Original evidence is copied
verbatim into the retest so a fixed finding keeps its proof.
"""
from __future__ import annotations

MAX_FINDINGS = 500
MAX_EVIDENCE = 2000
STATUSES = ("still_reproducible", "fixed", "cannot_confirm")


def _key(finding: dict) -> str:
    fingerprint = str(finding.get("fingerprint") or "")
    if fingerprint:
        return fingerprint
    return f"{finding.get('check_id') or ''}|{finding.get('title') or ''}|{finding.get('severity') or ''}"


def _text(value, limit: int) -> str:
    return str(value or "")[:limit]


def _evidence(finding: dict) -> str:
    for field in ("evidence", "detail", "description", "output", "proof"):
        value = finding.get(field)
        if value:
            return _text(value, MAX_EVIDENCE)
    return ""


def _ref(finding: dict) -> dict:
    return {
        "key": _key(finding),
        "check_id": _text(finding.get("check_id"), 40),
        "title": _text(finding.get("title"), 180) or "Untitled finding",
        "severity": _text(finding.get("severity") or "info", 20),
        "confidence": _text(finding.get("confidence"), 20),
        "location": _text(finding.get("url") or finding.get("path") or finding.get("host"), 300),
        "original_evidence": _evidence(finding),
    }


def _rows(report: dict | None) -> list[dict]:
    rows = (report or {}).get("findings")
    return [row for row in (rows or [])[:MAX_FINDINGS] if isinstance(row, dict)]


def build_retest(previous: dict, current: dict | None = None,
                 verdicts: dict | None = None) -> dict:
    """Match an earlier report against a re-scan and state each finding's fate."""
    verdicts = verdicts if isinstance(verdicts, dict) else {}
    previous_rows: dict[str, dict] = {}
    for row in _rows(previous):
        previous_rows.setdefault(_key(row), row)
    current_rows: dict[str, dict] | None = None
    if current is not None:
        current_rows = {}
        for row in _rows(current):
            current_rows.setdefault(_key(row), row)
    scan_failed = bool(current and str(current.get("status") or "").lower() in {"error", "failed"})

    entries = []
    for key, row in previous_rows.items():
        ref = _ref(row)
        manual = verdicts.get(key)
        if manual in STATUSES:
            status, reason = manual, "Human verdict."
        elif current is None:
            status, reason = "cannot_confirm", "No re-scan supplied."
        elif scan_failed:
            status, reason = "cannot_confirm", "The re-scan did not complete."
        elif key in current_rows:
            status, reason = "still_reproducible", "The finding appears in the re-scan."
        else:
            status, reason = "fixed", "The finding is absent from the re-scan."
        current_row = (current_rows or {}).get(key)
        entries.append({**ref, "status": status, "reason": reason,
                        "manual_verdict": manual in STATUSES,
                        "current_severity": _text(current_row.get("severity"), 20) if current_row else None,
                        "current_evidence": _evidence(current_row) if current_row else ""})

    new = []
    if current_rows is not None:
        new = [{k: v for k, v in _ref(row).items() if k != "original_evidence"}
               for key, row in current_rows.items() if key not in previous_rows]

    summary = {status: sum(1 for entry in entries if entry["status"] == status) for status in STATUSES}
    summary.update({"previous_total": len(previous_rows), "new_total": len(new),
                    "scanned": current is not None and not scan_failed})
    return {
        "entries": entries,
        "new_findings": new,
        "summary": summary,
        "policy": ("A fixed verdict means the finding was absent from the re-scan. Absence can also "
                   "mean the asset was not covered, so retest with the same or wider scope before "
                   "closing a finding."),
    }


def render_retest_markdown(result: dict) -> str:
    summary = result.get("summary") or {}
    lines = ["# Retest result", "",
             f"- Still reproducible: {summary.get('still_reproducible', 0)}",
             f"- Fixed: {summary.get('fixed', 0)}",
             f"- Cannot confirm: {summary.get('cannot_confirm', 0)}",
             f"- New findings: {summary.get('new_total', 0)}", ""]
    labels = {"still_reproducible": "Still reproducible", "fixed": "Fixed",
              "cannot_confirm": "Cannot confirm"}
    for status in STATUSES:
        rows = [entry for entry in result.get("entries") or [] if entry["status"] == status]
        if not rows:
            continue
        lines += [f"## {labels[status]}", ""]
        for row in rows:
            severity = f"[{row['severity']}] " if row.get("severity") else ""
            lines.append(f"- {severity}{row['title']} (`{row['check_id'] or row['key'][:12]}`)")
        lines.append("")
    if result.get("new_findings"):
        lines += ["## New since the previous report", ""]
        lines += [f"- [{row['severity']}] {row['title']} (`{row['check_id']}`)"
                  for row in result["new_findings"]]
        lines.append("")
    return "\n".join(lines)
