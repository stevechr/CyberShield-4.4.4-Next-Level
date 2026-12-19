"""Self-contained HTML and PDF reports for a saved red-team run.

The HTML report is one printable file with inline CSS and no scripts. The PDF
report is written directly (standard Helvetica fonts, no third-party package)
so the same report can be downloaded as a real PDF, not only printed.
"""
from __future__ import annotations

import html
import json
import textwrap
from datetime import datetime, timezone

MAX_EVIDENCE = 420
MAX_ITEMS = 60

SEV_ORDER = ("critical", "high", "medium", "low", "info")
SEV_RGB = {
    "critical": (0.64, 0.06, 0.17),
    "high": (0.78, 0.18, 0.13),
    "medium": (0.72, 0.42, 0.03),
    "low": (0.10, 0.37, 0.70),
    "info": (0.35, 0.41, 0.50),
}


def _sev(value) -> str:
    text = str(value or "info").lower()
    return text if text in SEV_RGB else "info"


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _evidence(value, limit: int = MAX_EVIDENCE) -> str:
    if isinstance(value, (dict, list)):
        try:
            value = json.dumps(value, ensure_ascii=True, default=str)
        except (TypeError, ValueError):
            value = str(value)
    text = str(value or "")
    return text[:limit]


def _label(value) -> str:
    return str(value or "").replace("_", " ")


def _meta(run: dict) -> dict:
    result = run.get("result") or {}
    playbook = result.get("playbook") or {}
    target = result.get("target") or {}
    hostname = run.get("hostname") or target.get("hostname") or "target"
    created = run.get("created_at") or ""
    try:
        created = datetime.fromisoformat(str(created).replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        created = str(created)[:32]
    return {
        "result": result,
        "playbook": playbook,
        "target": target,
        "hostname": hostname,
        "created": created,
        "run_id": run.get("id") or result.get("run_id") or "",
        "risk": result.get("risk") or {},
        "counts": (result.get("risk") or {}).get("counts") or {},
        "evidence": result.get("evidence_summary"),
        "findings": result.get("findings") or [],
        "mitre": result.get("mitre"),
        "paths": result.get("attack_paths") or [],
        "coverage": result.get("coverage") or {},
        "compliance": result.get("compliance"),
        "remediation": result.get("remediation_priorities"),
        "ai": result.get("ai_review"),
        "safety": result.get("safety") or {},
        "retest": run.get("retest"),
    }


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #

_CSS = """
:root{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;background:#f4f6fb;color:#16202f;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:900px;margin:0 auto;padding:32px 24px 64px}
header{background:#0e1b38;color:#fff;border-radius:12px;padding:26px 28px;margin-bottom:22px}
header .brand{display:flex;align-items:center;gap:9px;font-size:11px;letter-spacing:.14em;color:#a9bce8;font-weight:700}
header .brand svg{width:22px;height:22px;flex:0 0 auto;color:#7ea2ff}
header h1{margin:8px 0 6px;font-size:24px}
header .sub{color:#c2cfea;font-size:13px}
h2{font-size:17px;margin:26px 0 10px;border-bottom:1px solid #dde3ef;padding-bottom:6px}
h3{font-size:14px;margin:18px 0 8px}
.card{background:#fff;border:1px solid #dde3ef;border-radius:10px;padding:16px 18px;margin-bottom:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:12px}
.cell{background:#fff;border:1px solid #dde3ef;border-radius:8px;padding:11px 13px}
.cell b{display:block;font-size:12px;color:#5a6678;text-transform:uppercase;letter-spacing:.04em}
.cell span{font-size:19px;font-weight:700}
.pill{display:inline-block;border:1px solid #dde3ef;border-radius:999px;padding:1px 9px;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#5a6678;margin:0 6px 4px 0}
.sev-critical{color:#a30f2b;border-color:#a30f2b}
.sev-high{color:#c72e21;border-color:#c72e21}
.sev-medium{color:#b86b05;border-color:#b86b05}
.sev-low{color:#1a5fb4;border-color:#1a5fb4}
.sev-info{color:#5a6678}
.finding{border:1px solid #dde3ef;border-left:4px solid #94a3b8;border-radius:8px;padding:12px 14px;margin-bottom:10px;background:#fff}
.finding.critical{border-left-color:#a30f2b}.finding.high{border-left-color:#c72e21}.finding.medium{border-left-color:#b86b05}.finding.low{border-left-color:#1a5fb4}.finding.info{border-left-color:#64748b}
.finding .head{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}
.muted{color:#5a6678}
.small{font-size:12px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f7f9fd;border:1px solid #e5eaf4;border-radius:6px;padding:8px 10px;font-size:12px;margin:6px 0 0}
ol,ul{margin:6px 0 6px 20px;padding:0}
.notice{background:#fff8e6;border:1px solid #f2d38a;border-radius:8px;padding:10px 12px;font-size:13px;margin:8px 0}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;border-bottom:1px solid #e5eaf4;padding:6px 8px}
th{color:#5a6678;font-size:11px;text-transform:uppercase;letter-spacing:.04em}
footer{margin-top:30px;color:#7b8698;font-size:11px;text-align:center}
@media print{
  body{background:#fff}
  .wrap{max-width:none;padding:0}
  header{background:#fff;color:#16202f;border:1px solid #dde3ef}
  header .brand,header .sub{color:#5a6678}
  .card,.cell,.finding{break-inside:avoid}
  a{color:inherit;text-decoration:none}
}
"""


def render_report_html(run: dict) -> str:
    m = _meta(run)
    result, risk, counts = m["result"], m["risk"], m["counts"]
    pb = m["playbook"]
    target = m["target"]
    parts: list[str] = []
    add = parts.append

    add(f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Red-team report · {_esc(m['hostname'])}</title>
<meta name="robots" content="noindex,nofollow">
<style>{_CSS}</style></head><body><div class="wrap">
<header><div class="brand"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"/><path d="M9 12l2 2 4-4"/></svg><span>CYBERSOFT SHIELD · RED TEAM PLAYBOOK REPORT</span></div>
<h1>{_esc(m['hostname'])}</h1>
<div class="sub">{_esc(pb.get('name') or 'Red Team Agent')} · {_esc(_label(pb.get('depth')))} tier · generated {_esc(m['created'])} · run {_esc(str(m['run_id'])[:12])}</div></header>""")

    # Summary
    add('<h2>Summary</h2><div class="grid">')
    add(f'<div class="cell"><b>Risk rating</b><span>{_esc(_label(risk.get("rating") or "unknown"))}</span></div>')
    for sev in SEV_ORDER:
        add(f'<div class="cell"><b>{_esc(sev)}</b><span>{_esc(counts.get(sev, 0))}</span></div>')
    add(f'<div class="cell"><b>Target IP</b><span>{_esc(target.get("primary_ip") or "not resolved")}</span></div>')
    add('</div>')
    add(f'<div class="card small muted">{_esc(risk.get("note") or "")}</div>')

    evidence = m["evidence"]
    if evidence:
        add('<h2>Evidence quality</h2><div class="grid">')
        for key in ("verified", "inferred", "unverified"):
            add(f'<div class="cell"><b>{_esc(key)}</b><span>{_esc(evidence.get(key, 0))}</span></div>')
        add('</div>')
        unverified = evidence.get("unverified_titles") or []
        if unverified:
            add('<div class="notice"><b>Findings without structured evidence:</b><ul>'
                + "".join(f'<li>{_esc(t)}</li>' for t in unverified) + '</ul></div>')
        add(f'<p class="small muted">{_esc(evidence.get("note") or "")}</p>')

    # Coverage
    coverage = m["coverage"]
    if coverage:
        add('<h2>Coverage</h2><div class="card">')
        add(f'<p><b>Checks run:</b> {_esc(coverage.get("checks_run", 0))}</p>')
        types = coverage.get("check_types") or {}
        if types:
            add('<table><thead><tr><th>Check type</th><th>Count</th></tr></thead><tbody>')
            for name, count in types.items():
                add(f'<tr><td>{_esc(_label(name))}</td><td>{_esc(count)}</td></tr>')
            add('</tbody></table>')
        failed = coverage.get("failed_checks") or []
        if failed:
            add('<div class="notice"><b>Checks that failed:</b> ' + _esc(", ".join(
                f"{f.get('type')} ({f.get('reason')})" if f.get("reason") else str(f.get("type"))
                for f in failed)) + '</div>')
        not_tested = coverage.get("not_tested") or []
        if not_tested:
            add('<h3>Not tested</h3><ul>' + "".join(f'<li>{_esc(x)}</li>' for x in not_tested) + '</ul>')
        add(f'<p class="small muted">{_esc(coverage.get("note") or "")}</p></div>')

    # MITRE
    mitre = m["mitre"]
    if mitre:
        add('<h2>MITRE ATT&amp;CK mapping</h2>')
        add(f'<p class="small muted">{_esc(mitre.get("note") or "")}</p>')
        techniques = mitre.get("techniques") or []
        if techniques:
            add('<table><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Findings</th></tr></thead><tbody>')
            for tech in techniques:
                add(f'<tr><td><b>{_esc(tech.get("id"))}</b></td><td>{_esc(tech.get("name"))}</td>'
                    f'<td>{_esc(tech.get("tactic"))}</td><td>{_esc(tech.get("count"))}</td></tr>')
            add('</tbody></table>')
        else:
            add('<div class="notice">No ATT&amp;CK technique matched the evidence.</div>')
        unmapped = mitre.get("unmapped_findings") or []
        if unmapped:
            add(f'<h3>Unmapped evidence ({_esc(mitre.get("unmapped_count"))})</h3>')
            add('<p class="small muted">These findings matched no ATT&amp;CK rule. They are kept here instead of being dropped.</p>')
            for f in unmapped:
                add(f'<div class="finding {_sev(f.get("severity"))}"><div class="head"><b>{_esc(f.get("title"))}</b>'
                    f'<span class="pill sev-{_sev(f.get("severity"))}">{_esc(f.get("severity"))}</span></div>'
                    f'<div class="small muted">{_esc(f.get("check_id"))}</div>'
                    f'<pre>{_esc(f.get("evidence") or "no structured evidence")}</pre>'
                    f'{"<div class=small><b>Fix:</b> " + _esc(f.get("recommendation")) + "</div>" if f.get("recommendation") else ""}</div>')

    # Attack paths
    if m["paths"] is not None:
        add('<h2>Attack-path hypotheses</h2>')
        add('<p class="small muted">Every path is a hypothesis derived from evidence, not a validated exploit.</p>')
        if not m["paths"]:
            add('<div class="notice">No attack-path hypothesis was formed from this evidence.</div>')
        for path in m["paths"]:
            sev = _sev(path.get("severity"))
            add(f'<div class="finding {sev}"><div class="head"><b>{_esc(path.get("name"))}</b><span>'
                f'<span class="pill sev-{sev}">{_esc(path.get("severity"))}</span>'
                f'<span class="pill">Hypothesis · not validated</span></span></div>'
                f'<div class="small" style="margin:6px 0"><b>Objective:</b> {_esc(path.get("objective"))}</div>'
                f'<div class="small"><b>Techniques:</b> {_esc(", ".join(t.get("id", "") + " " + t.get("name", "") for t in path.get("techniques") or []))}</div>'
                f'<ol class="small muted">{"".join("<li>" + _esc(s) + "</li>" for s in path.get("steps") or [])}</ol>')
            supporting = path.get("supporting_findings") or []
            if supporting:
                add(f'<h3 style="margin:10px 0 6px">Supporting evidence ({_esc(path.get("supporting_count"))})</h3>')
                for f in supporting:
                    add(f'<div style="padding:6px 0;border-bottom:1px solid #e5eaf4"><b>{_esc(f.get("title"))}</b> '
                        f'<span class="pill sev-{_sev(f.get("severity"))}">{_esc(f.get("severity"))}</span> '
                        f'<span class="small muted">{_esc(f.get("check_id"))}</span>'
                        f'<pre>{_esc(f.get("evidence") or "no structured evidence")}</pre></div>')
            add(f'<div class="notice"><b>Safe next step:</b> {_esc(path.get("safe_next_step"))}</div></div>')

    # Retest
    retest = m["retest"]
    if retest:
        add('<h2>Retest comparison</h2>')
        ps = retest.get("path_summary") or {}
        fs = (retest.get("findings") or {}).get("summary") or {}
        add('<div class="grid">'
            f'<div class="cell"><b>Paths still supported</b><span>{_esc(ps.get("still_supported", 0))}</span></div>'
            f'<div class="cell"><b>No longer supported</b><span>{_esc(ps.get("no_longer_supported", 0))}</span></div>'
            f'<div class="cell"><b>Cannot confirm</b><span>{_esc(ps.get("cannot_confirm", 0))}</span></div>'
            f'<div class="cell"><b>New paths</b><span>{_esc(ps.get("new_total", 0))}</span></div>'
            f'<div class="cell"><b>Findings still reproducible</b><span>{_esc(fs.get("still_reproducible", 0))}</span></div>'
            f'<div class="cell"><b>Findings fixed</b><span>{_esc(fs.get("fixed", 0))}</span></div></div>')
        for row in retest.get("paths") or []:
            sev = _sev(row.get("current_severity") or row.get("previous_severity"))
            add(f'<div class="finding {sev}"><div class="head"><b>{_esc(row.get("name"))}</b>'
                f'<span class="pill sev-{sev}">{_esc(_label(row.get("status")))}</span></div>'
                f'<div class="small muted">{_esc(row.get("reason"))}</div>'
                f'<div class="small">Supporting findings: {_esc(row.get("previous_supporting"))} → {_esc(row.get("current_supporting"))} · '
                f'Severity: {_esc(row.get("previous_severity") or "n/a")} → {_esc(row.get("current_severity") or "n/a")}</div></div>')
        entries = (retest.get("findings") or {}).get("entries") or []
        if entries:
            add('<h3>Per-finding retest</h3><table><thead><tr><th>Status</th><th>Finding</th><th>Severity</th></tr></thead><tbody>')
            for row in entries:
                add(f'<tr><td>{_esc(_label(row.get("status")))}</td><td>{_esc(row.get("title"))}</td><td>{_esc(row.get("severity"))}</td></tr>')
            add('</tbody></table>')
        add(f'<div class="card small muted">{_esc(retest.get("note") or "")}</div>')

    # AI review
    ai = m["ai"]
    if ai:
        add('<h2>AI review</h2><div class="card">')
        add(f'<span class="pill">{_esc(ai.get("status") or "unknown")}</span>'
            f'<span class="pill">{_esc(ai.get("provider") or "no provider configured")}</span>')
        add(f'<p>{_esc(ai.get("executive_summary") or ai.get("summary") or "No summary returned.")}</p>')
        for label, key in (("Key risks", "key_risks"), ("Prioritised actions", "prioritized_actions"),
                           ("False-positive checks", "false_positive_checks")):
            items = ai.get(key) or []
            if items:
                add(f'<h3>{label}</h3><ul>' + "".join(f'<li>{_esc(x)}</li>' for x in items) + '</ul>')
        add(f'<p class="small muted">{_esc(ai.get("disclaimer") or "")}</p></div>')

    # Compliance
    compliance = m["compliance"]
    if compliance:
        add('<h2>Compliance context</h2><div class="card">')
        for name, row in (compliance.get("summary") or {}).items():
            add(f'<div class="cell" style="margin-bottom:8px"><b>{_esc(name)}</b>'
                f'<span>{_esc(row.get("controls_touched"))} control(s) · {_esc(row.get("findings_mapped"))} finding(s)</span></div>')
        add(f'<p class="small muted">{_esc(compliance.get("note") or "")}</p></div>')

    # Remediation
    remediation = m["remediation"]
    if remediation:
        add('<h2>Remediation priorities</h2>')
        for item in remediation:
            add(f'<div class="finding {_sev(item.get("severity"))}"><div class="head"><b>{_esc(item.get("title"))}</b>'
                f'<span class="pill sev-{_sev(item.get("severity"))}">{_esc(item.get("severity"))}</span></div>'
                f'<div class="small" style="margin-top:6px">{_esc(item.get("action"))}</div>'
                f'{"<pre>" + _esc(item.get("evidence")) + "</pre>" if item.get("evidence") else ""}</div>')

    # Findings
    add(f'<h2>Findings ({_esc(len(m["findings"]))})</h2>')
    if not m["findings"]:
        add('<div class="notice">No findings were returned. That is not proof that the target is secure.</div>')
    for index, f in enumerate(m["findings"], 1):
        add(f'<div class="finding {_sev(f.get("severity"))}"><div class="head">'
            f'<b>{index}. {_esc(f.get("title"))}</b>'
            f'<span class="pill sev-{_sev(f.get("severity"))}">{_esc(f.get("severity"))}</span></div>'
            f'<div class="small muted">Check {_esc(f.get("check_id") or "n/a")} · confidence {_esc(f.get("confidence"))} · evidence {_esc(f.get("evidence_quality") or "unverified")}</div>'
            + (f'<div class="small" style="margin-top:6px">{_esc(f.get("description"))}</div>' if f.get("description") else "")
            + (f'<pre>{_esc(f.get("evidence"))}</pre>' if f.get("evidence") else "")
            + (f'<div class="small" style="margin-top:6px"><b>Fix:</b> {_esc(f.get("recommendation"))}</div>' if f.get("recommendation") else "")
            + '</div>')

    # Safety
    safety = m["safety"]
    if safety:
        add('<h2>Safety and limits</h2><div class="card small">')
        for key in ("authorization", "exploitation", "validation"):
            if safety.get(key):
                add(f'<p><b>{_esc(key.capitalize())}:</b> {_esc(safety.get(key))}</p>')
        if safety.get("prohibited"):
            add(f'<p><b>Not performed:</b> {_esc(", ".join(safety.get("prohibited") or []))}.</p>')
        add('</div>')

    add(f'<footer>Confidential security assessment · Generated by CyberSoft Shield · '
        f'Run {_esc(m["run_id"])} · Validate every finding before remediation decisions.</footer>')
    add('</div></body></html>')
    return "".join(parts)


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #

_PDF_STYLES = {
    "h1": (16, True, (0.06, 0.11, 0.22)),
    "h2": (12, True, (0.10, 0.26, 0.55)),
    "txt": (9, False, (0.12, 0.17, 0.27)),
    "small": (8, False, (0.35, 0.41, 0.50)),
    **{sev: (9, True, rgb) for sev, rgb in SEV_RGB.items()},
}
_PDF_WRAP = {"h1": 60, "h2": 84, "txt": 100, "small": 118}
_PAGE_W, _PAGE_H = 612, 792
_MARGIN_X = 42
_TOP_Y = 700
_BOTTOM_Y = 52


def _pdf_escape(text: str) -> str:
    clean = str(text).encode("latin-1", "replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_lines(run: dict) -> list[tuple[str, str]]:
    m = _meta(run)
    result, risk, counts = m["result"], m["risk"], m["counts"]
    pb = m["playbook"]
    lines: list[tuple[str, str]] = []

    def add(kind: str, text: str = ""):
        lines.append((kind, str(text)))

    add("h1", f"Red-team report: {m['hostname']}")
    add("small", f"Playbook: {pb.get('name') or 'Red Team Agent'} | Depth: {_label(pb.get('depth'))} | Tier: {pb.get('tier')}")
    add("small", f"Mode: {_label(result.get('mode'))} | Generated: {m['created']} | Run: {m['run_id']}")
    add("space")

    add("h2", "Summary")
    add("txt", f"Risk rating: {_label(risk.get('rating'))} | Findings: {risk.get('total', len(m['findings']))}")
    add("txt", " | ".join(f"{sev.capitalize()}: {counts.get(sev, 0)}" for sev in SEV_ORDER))
    add("small", f"Target IP: {m['target'].get('primary_ip') or 'not resolved'} | CMS: {m['target'].get('cms') or 'unknown'}")
    add("small", risk.get("note") or "")
    evidence = m["evidence"]
    if evidence:
        add("h2", "Evidence quality")
        add("txt", f"Verified: {evidence.get('verified', 0)} | Inferred: {evidence.get('inferred', 0)} | "
                   f"Unverified: {evidence.get('unverified', 0)}")
        unverified = evidence.get("unverified_titles") or []
        if unverified:
            add("small", "Findings without structured evidence: " + "; ".join(str(x) for x in unverified))
        add("small", evidence.get("note") or "")
    add("space")

    coverage = m["coverage"]
    if coverage:
        add("h2", "Coverage")
        add("txt", f"Checks run: {coverage.get('checks_run', 0)}")
        for name, count in (coverage.get("check_types") or {}).items():
            add("small", f"- {_label(name)}: {count} check(s)")
        for failed in coverage.get("failed_checks") or []:
            add("small", f"- FAILED {failed.get('type')}: {failed.get('reason') or 'no reason given'}")
        add("txt", "Not tested:")
        for item in coverage.get("not_tested") or []:
            add("small", f"- {item}")
        add("small", coverage.get("note") or "")
        add("space")

    mitre = m["mitre"]
    if mitre:
        add("h2", "MITRE ATT&CK mapping")
        add("small", mitre.get("note") or "")
        for tech in (mitre.get("techniques") or [])[:40]:
            add("txt", f"{tech.get('id')} {tech.get('name')} [{tech.get('tactic')}] - {tech.get('count')} finding(s)")
            for f in (tech.get("findings") or [])[:3]:
                add("small", f"    {f.get('title')} [{f.get('severity')}] {f.get('check_id') or ''}")
                if f.get("evidence"):
                    add("small", f"    evidence: {_evidence(f.get('evidence'), 200)}")
        unmapped = mitre.get("unmapped_findings") or []
        if unmapped:
            add("txt", f"Unmapped evidence ({mitre.get('unmapped_count')}):")
            for f in unmapped[:15]:
                add("small", f"- {f.get('title')} [{f.get('severity')}] {_evidence(f.get('evidence'), 160)}")
        add("space")

    if m["paths"] is not None:
        add("h2", "Attack-path hypotheses (not validated)")
        if not m["paths"]:
            add("small", "No attack-path hypothesis was formed from this evidence.")
        for path in m["paths"]:
            add(_sev(path.get("severity")), f"{path.get('name')} [{path.get('severity')}] - hypothesis, not validated")
            add("small", f"Objective: {path.get('objective')}")
            add("small", f"Techniques: {', '.join(t.get('id', '') for t in path.get('techniques') or [])}")
            for step in path.get("steps") or []:
                add("small", f"- {step}")
            add("small", f"Safe next step: {path.get('safe_next_step')}")
            add("space")

    retest = m["retest"]
    if retest:
        add("h2", "Retest comparison")
        ps = retest.get("path_summary") or {}
        fs = (retest.get("findings") or {}).get("summary") or {}
        add("txt", f"Paths still supported: {ps.get('still_supported', 0)} | no longer supported: "
                   f"{ps.get('no_longer_supported', 0)} | cannot confirm: {ps.get('cannot_confirm', 0)} | new: {ps.get('new_total', 0)}")
        add("txt", f"Findings still reproducible: {fs.get('still_reproducible', 0)} | fixed: {fs.get('fixed', 0)} | "
                   f"cannot confirm: {fs.get('cannot_confirm', 0)} | new: {fs.get('new_total', 0)}")
        for row in retest.get("paths") or []:
            add(_sev(row.get("current_severity") or row.get("previous_severity")),
                f"{_label(row.get('status')).upper()}: {row.get('name')}")
            add("small", f"{row.get('reason')} Supporting findings {row.get('previous_supporting')} -> {row.get('current_supporting')}")
        add("small", retest.get("note") or "")
        add("space")

    ai = m["ai"]
    if ai:
        add("h2", "AI review")
        add("small", f"Status: {ai.get('status') or 'unknown'} | Provider: {ai.get('provider') or 'none configured'}")
        add("txt", ai.get("executive_summary") or ai.get("summary") or "No summary returned.")
        for item in (ai.get("key_risks") or [])[:10]:
            add("small", f"- Key risk: {item}")
        for item in (ai.get("prioritized_actions") or [])[:10]:
            add("small", f"- Action: {item}")
        add("small", ai.get("disclaimer") or "")
        add("space")

    compliance = m["compliance"]
    if compliance:
        add("h2", "Compliance context")
        for name, row in (compliance.get("summary") or {}).items():
            add("small", f"- {name}: {row.get('controls_touched')} control(s), {row.get('findings_mapped')} finding(s)")
        add("small", compliance.get("note") or "")
        add("space")

    remediation = m["remediation"]
    if remediation:
        add("h2", "Remediation priorities")
        for item in remediation:
            add(_sev(item.get("severity")), f"{item.get('title')} [{item.get('severity')}]")
            add("small", f"Action: {item.get('action')}")
        add("space")

    add("h2", f"Findings ({len(m['findings'])})")
    if not m["findings"]:
        add("small", "No findings were returned. That is not proof that the target is secure.")
    for index, f in enumerate(m["findings"], 1):
        add(_sev(f.get("severity")), f"{index}. {f.get('title')} [{f.get('severity')}]")
        add("small", f"Check: {f.get('check_id') or 'n/a'} | Confidence: {f.get('confidence')} | Evidence: {f.get('evidence_quality') or 'unverified'}")
        if f.get("description"):
            add("txt", f.get("description"))
        if f.get("evidence"):
            add("small", f"Evidence: {_evidence(f.get('evidence'))}")
        if f.get("recommendation"):
            add("small", f"Fix: {f.get('recommendation')}")
        add("space")

    safety = m["safety"]
    if safety:
        add("h2", "Safety and limits")
        for key in ("authorization", "exploitation", "validation"):
            if safety.get(key):
                add("small", f"{key.capitalize()}: {safety.get(key)}")
        if safety.get("prohibited"):
            add("small", f"Not performed: {', '.join(safety.get('prohibited') or [])}.")
    return lines


def render_report_pdf(run: dict) -> bytes:
    """Create a real PDF report with the standard Helvetica fonts."""
    lines = _pdf_lines(run)
    pages: list[list[tuple[str, str, int]]] = []
    current: list[tuple[str, str, int]] = []
    y = _TOP_Y
    for kind, text in lines:
        if kind == "space":
            if y - 8 < _BOTTOM_Y:
                pages.append(current)
                current, y = [], _TOP_Y
            else:
                y -= 8
            continue
        size = _PDF_STYLES.get(kind, _PDF_STYLES["txt"])[0]
        line_height = size + 5
        width = _PDF_WRAP.get(kind, 108)
        parts = textwrap.wrap(" ".join(str(text).split()), width=width,
                             break_long_words=True, break_on_hyphens=False) or [""]
        for part in parts:
            if y - line_height < _BOTTOM_Y:
                pages.append(current)
                current, y = [], _TOP_Y
            current.append((kind, part, y))
            y -= line_height
    if current or not pages:
        pages.append(current)

    playbook = (_meta(run)["playbook"].get("name") or "Red Team Agent")[:70]

    def text_op(txt, x, ypos, size=9, bold=False, rgb=(0.12, 0.17, 0.27)):
        font = "F2" if bold else "F1"
        return f"{rgb[0]} {rgb[1]} {rgb[2]} rg BT /{font} {size} Tf {x} {ypos} Td ({_pdf_escape(txt)}) Tj ET"

    def rect(x, ypos, w, h, rgb):
        return f"{rgb[0]} {rgb[1]} {rgb[2]} rg {x} {ypos} {w} {h} re f"

    def shield(x, ytop, size=26, rgb=(0.49, 0.64, 1.0)):
        """Vector shield on a 24-unit grid, matching the site emblem."""
        s = size / 24.0
        pts = [(12, 2), (20, 5), (20, 11.09), (12, 22), (4, 11.09), (4, 5)]
        coords = [(x + px * s, ytop - py * s) for px, py in pts]
        path = f"{coords[0][0]:.2f} {coords[0][1]:.2f} m " + " ".join(
            f"{cx:.2f} {cy:.2f} l" for cx, cy in coords[1:])
        return f"{rgb[0]} {rgb[1]} {rgb[2]} rg {path} h f"

    pages_ops = []
    for page_no, chunk in enumerate(pages, 1):
        ops = [
            rect(0, 0, _PAGE_W, _PAGE_H, (0.99, 0.995, 1.0)),
            rect(0, 728, _PAGE_W, 64, (0.055, 0.105, 0.22)),
            rect(0, 724, _PAGE_W, 4, (0.15, 0.36, 0.83)),
            text_op("CYBERSOFT SHIELD", _MARGIN_X, 770, 9, True, (0.75, 0.84, 1.0)),
            text_op("RED TEAM PLAYBOOK REPORT", _MARGIN_X, 750, 13, True, (1, 1, 1)),
            text_op(playbook, _MARGIN_X, 736, 8, True, (0.72, 0.82, 1.0)),
            shield(542, 774, 26),
        ]
        for kind, text, ypos in chunk:
            size, bold, rgb = _PDF_STYLES.get(kind, _PDF_STYLES["txt"])
            ops.append(text_op(text, _MARGIN_X, ypos, size, bold, rgb))
        ops.append(rect(_MARGIN_X, 38, 528, 1, (0.84, 0.88, 0.94)))
        ops.append(text_op("CONFIDENTIAL | Generated by CyberSoft Shield", _MARGIN_X, 23, 7, False, (0.42, 0.49, 0.60)))
        ops.append(text_op(f"Page {page_no} of {len(pages)}", 515, 23, 7, False, (0.42, 0.49, 0.60)))
        pages_ops.append(ops)

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"",
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    ]
    page_ids = [5 + i * 2 for i in range(len(pages_ops))]
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[1] = f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("ascii")
    for i, ops in enumerate(pages_ops):
        pid, cid = 5 + i * 2, 6 + i * 2
        stream = "\n".join(ops).encode("latin-1", "replace")
        objects.append(
            f"{pid} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_W} {_PAGE_H}] "
            f"/Resources << /ProcSet [/PDF /Text] /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {cid} 0 R >>\nendobj\n".encode("ascii"))
        objects.append(f"{cid} 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
                       + stream + b"\nendstream\nendobj\n")
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
    return bytes(out)
