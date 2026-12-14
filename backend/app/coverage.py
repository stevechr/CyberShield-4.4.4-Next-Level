"""Coverage ledger: what was tested, what was discovered but not tested, and why.

A scan already records counters such as pages crawled, parameters discovered
and wordlist entries probed. The ledger groups those counters into asset rows
so a report can answer "X of Y assets were tested, Z were not" without
implying that an untested asset is safe. Every untested count carries a short
reason (request budget, state-changing form, nested archive, ...).

The ledger is derived from a report dict only; it never touches the network.
"""
from __future__ import annotations

MAX_ROWS = 24
MAX_REASON = 220
MAX_LIMITATIONS = 12

STATUS_LABELS = {
    "tested": "Tested",
    "partial": "Partly tested",
    "not_tested": "Not tested",
}


def _int(value) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _text(value, limit: int = MAX_REASON) -> str:
    return " ".join(str(value or "").split())[:limit]


def _row(asset: str, kind: str, tested, untested, reason: str = "") -> dict | None:
    tested, untested = _int(tested), _int(untested)
    if tested == 0 and untested == 0:
        return None
    if untested == 0:
        status = "tested"
    elif tested == 0:
        status = "not_tested"
    else:
        status = "partial"
    return {"asset": asset, "kind": kind, "tested": tested, "untested": untested,
            "status": status, "reason": _text(reason) if untested else ""}


def _is_source_report(report: dict) -> bool:
    return str(report.get("mode") or "").startswith("zip_source_") or "files_scanned" in report


def _source_rows(report: dict) -> list[dict]:
    rows = []
    scanned = _int(report.get("files_scanned"))
    found = _int(report.get("source_files_found"))
    skipped = _int(report.get("files_skipped"))
    warnings = [str(w) for w in (report.get("warnings") or [])][:40]
    limits = report.get("limits") or {}

    reason = "Files beyond the archive or byte limits were not inspected."
    if report.get("coverage") == "partial" and warnings:
        reason = warnings[0]
    rows.append(_row("Source files", "file", scanned, max(0, found - scanned), reason))

    entries = _int(report.get("archive_entries"))
    max_entries = _int(limits.get("max_archive_entries"))
    if entries and max_entries:
        rows.append(_row("Archive entries", "archive entry",
                         min(entries, max_entries), max(0, entries - max_entries),
                         f"Archive entry cap reached ({max_entries:,} entries)."))

    nested = sum(1 for w in warnings if w.lower().startswith("nested archive"))
    rows.append(_row("Nested archives", "archive", 0, nested,
                     "Nested archives are identified but not opened; no code is executed."))

    manifests = len(report.get("dependency_manifests") or [])
    rows.append(_row("Dependency manifests", "manifest", manifests, 0))

    if skipped and scanned:
        rows.append(_row("Ignored or unsupported files", "file", 0, skipped,
                         "Ignored directories, unsupported types or unsafe paths are skipped by policy."))
    return [row for row in rows if row]


def _web_rows(report: dict) -> list[dict]:
    cov = report.get("coverage") if isinstance(report.get("coverage"), dict) else {}
    active = report.get("active_scan") if isinstance(report.get("active_scan"), dict) else {}
    discovery = active.get("discovery") if isinstance(active.get("discovery"), dict) else {}
    surface = report.get("surface") if isinstance(report.get("surface"), dict) else {}
    limitations = [str(x) for x in (active.get("limitations") or [])]

    params_tested = _int(active.get("parameters_tested", cov.get("parameters_tested")))
    params_found = _int(active.get("parameters_discovered", params_tested))
    budget_hit = any("budget" in x.lower() for x in limitations)
    rows = [
        _row("HTTP parameters", "parameter", params_tested, max(0, params_found - params_tested),
             "Per-parameter cap or request budget reached." if budget_hit else "Only a subset of parameters was exercised."),
        _row("Discovery paths", "path", _int(discovery.get("paths_tested")),
             max(0, _int(discovery.get("wordlist_entries")) - _int(discovery.get("paths_tested"))),
             "Wordlist probing stopped at the request budget."),
        _row("Forms (state-changing)", "form", 0, _int(active.get("forms_discovered")),
             "State-changing forms are never submitted by this authorized profile."),
        _row("Subdomains", "subdomain", 0, len(surface.get("subdomains") or []),
             "Subdomains are discovered but not scanned in this task."),
        _row("TCP ports probed", "port", _int(cov.get("ports_probed")), 0),
        _row("Open services", "service", len(report.get("open_ports") or []), 0),
        _row("Pages crawled", "page", _int(cov.get("pages_crawled")), 0),
    ]
    return [row for row in rows if row]


def build_coverage_ledger(report: dict) -> dict:
    """Group a report's counters into tested/untested asset rows with reasons."""
    report = report if isinstance(report, dict) else {}
    rows = _source_rows(report) if _is_source_report(report) else _web_rows(report)
    rows = rows[:MAX_ROWS]

    tested = sum(row["tested"] for row in rows)
    untested = sum(row["untested"] for row in rows)
    total = tested + untested
    limitations = []
    if _is_source_report(report):
        limitations = [str(x) for x in (report.get("warnings") or [])] + [str(x) for x in (report.get("limitations") or [])]
    else:
        active = report.get("active_scan") if isinstance(report.get("active_scan"), dict) else {}
        limitations = [str(x) for x in (active.get("limitations") or [])]
    limitations = [_text(x) for x in limitations if str(x).strip()][:MAX_LIMITATIONS]

    return {
        "rows": rows,
        "summary": {
            "assets_total": total,
            "assets_tested": tested,
            "assets_untested": untested,
            "percent_tested": round(tested * 100 / total) if total else 100,
            "groups": len(rows),
            "groups_tested": sum(1 for row in rows if row["status"] == "tested"),
            "groups_partial": sum(1 for row in rows if row["status"] == "partial"),
            "groups_untested": sum(1 for row in rows if row["status"] == "not_tested"),
        },
        "limitations": limitations,
        "policy": ("Tested counts prove where the scan looked, not that an asset is safe. "
                   "Untested assets are unknown, not clean: widen the scope or raise the "
                   "budget before treating them as covered."),
    }


def render_coverage_markdown(ledger: dict) -> str:
    summary = (ledger or {}).get("summary") or {}
    lines = ["# Coverage ledger", "",
             f"**{summary.get('assets_tested', 0)} of {summary.get('assets_total', 0)} assets tested "
             f"({summary.get('percent_tested', 0)}%), {summary.get('assets_untested', 0)} not tested.**", ""]
    rows = (ledger or {}).get("rows") or []
    if rows:
        lines += ["| Asset group | Tested | Not tested | Status | Reason |",
                  "|---|---:|---:|---|---|"]
        for row in rows:
            reason = (row.get("reason") or "").replace("|", "\\|")
            lines.append(f"| {row['asset']} | {row['tested']} | {row['untested']} | "
                         f"{STATUS_LABELS.get(row['status'], row['status'])} | {reason} |")
        lines.append("")
    limitations = (ledger or {}).get("limitations") or []
    if limitations:
        lines += ["## Limitations", ""]
        lines += [f"- {item}" for item in limitations]
        lines.append("")
    if (ledger or {}).get("policy"):
        lines += [f"> {ledger['policy']}", ""]
    return "\n".join(lines)
