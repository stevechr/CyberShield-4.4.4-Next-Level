"""Bounded red-team playbooks over the existing read-only scanner engines.

The playbooks are CyberShield-native profiles inspired by public AI red-team
projects (Pentest AI, RTG Red OS Arsenal, Strix, Decepticon and general red-team
agents). No third-party code is bundled and nothing here executes exploits,
brute-forces credentials, persists, evades detection or exfiltrates data. A
playbook sequences the existing safe scanners, maps the evidence to MITRE
ATT&CK and turns it into attack-path hypotheses that still need a human to
validate them.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass

from app.ai_orchestrator import run_agentic_analysis
from app.compliance import compliance_summary, map_findings
from app.finding_correlation import correlate_findings
from app.scanner import run_safe_assessment
from app.va_deep import run_deep_va

SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_FINDINGS = 300
MAX_TEXT = 600
MAX_PATH_FINDINGS = 10
MAX_TECHNIQUE_FINDINGS = 25


class RedTeamError(ValueError):
    """Unknown playbook or invalid red-team input."""


@dataclass(frozen=True)
class Playbook:
    id: str
    name: str
    tagline: str
    inspiration: str
    depth: str  # "standard" or "advanced"
    focus: str
    stages: tuple[str, ...]  # subset of mitre, paths, compliance, ai, remediation

    @property
    def tier(self) -> str:
        return "standard-scan" if self.depth == "standard" else "advanced-scan"


PLAYBOOK_ORDER = ("red_team_agent", "pentest_ai", "strix", "decepticon", "rtg_red_os_arsenal")

PLAYBOOKS: dict[str, Playbook] = {
    "red_team_agent": Playbook(
        "red_team_agent", "Red Team Agent",
        "The full chain: recon, deep validation, ATT&CK mapping, attack paths, compliance and AI review.",
        "General AI red-team agent workflow", "advanced", "Full-spectrum red-team assessment",
        ("mitre", "paths", "compliance", "ai", "remediation"),
    ),
    "pentest_ai": Playbook(
        "pentest_ai", "Pentest AI",
        "Planner-first pentest: quick recon, then AI-prioritised findings and fixes.",
        "Pentest AI style planning assistant", "standard", "Fast triage with AI prioritisation",
        ("mitre", "paths", "ai", "remediation"),
    ),
    "strix": Playbook(
        "strix", "Strix",
        "Autonomous web-pentest profile: crawl-level web checks, ATT&CK mapping and path hypotheses.",
        "Strix style autonomous web pentesting", "advanced", "Web application and API surface",
        ("mitre", "paths", "ai"),
    ),
    "decepticon": Playbook(
        "decepticon", "Decepticon",
        "Red-teaming profile focused on attack paths, control gaps and AI-assisted impact analysis.",
        "Decepticon style red-teaming agent", "advanced", "Attack paths and control gaps",
        ("mitre", "paths", "compliance", "ai"),
    ),
    "rtg_red_os_arsenal": Playbook(
        "rtg_red_os_arsenal", "RTG Red OS Arsenal",
        "Toolkit sweep: infrastructure, DNS and email surface mapped to ATT&CK with compliance context.",
        "RTG Red OS Arsenal toolkit workflow", "standard", "Infrastructure, DNS and email surface",
        ("mitre", "paths", "compliance", "remediation"),
    ),
}

_PHASE_TEXT = {
    "scope": ("Authorization and scope gate", "Target parsed and restricted to a public hostname; the caller confirmed authorization."),
    "recon": ("Reconnaissance", "Safe assessment: DNS/ASN, hosting, CMS fingerprint, TLS certificate, HTTP headers and redirects."),
    "deep": ("Deep validation", "Deeper read-only checks: cookies/CORS, SPF/DMARC/CAA, methods, sensitive paths, TLS protocols and bounded port inventory."),
    "mitre": ("MITRE ATT&CK mapping", "Evidence is mapped to ATT&CK techniques by deterministic rules; no technique is claimed as executed."),
    "paths": ("Attack-path hypotheses", "Findings are chained into plausible paths. Every path is a hypothesis that needs manual validation."),
    "compliance": ("Compliance context", "Indicative control mapping for triage, not an audit or a certification."),
    "ai": ("AI review", "Optional bounded LLM specialists review the evidence when a provider is configured; output is advisory."),
    "remediation": ("Remediation priorities", "Findings are ordered by severity with the scanner's own fix guidance."),
    "coverage": ("Coverage ledger", "What ran, what failed and what was not tested, so gaps are explicit instead of assumed clean."),
    "report": ("Report assembly", "Structured JSON report with evidence, limits and safety notes."),
}


def _clean(value, limit: int = MAX_TEXT) -> str:
    text = str(value or "")
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    return text[:limit]


def _evidence_text(evidence) -> str:
    if isinstance(evidence, dict):
        if not evidence:
            return ""
        try:
            return json.dumps(evidence, ensure_ascii=True, default=str)[:MAX_TEXT]
        except (TypeError, ValueError):
            return ""
    if isinstance(evidence, (list, tuple)) and not evidence:
        return ""
    return _clean(evidence, MAX_TEXT)


def _normalise(scan_result: dict) -> tuple[list[dict], dict]:
    raw = scan_result.get("findings") if isinstance(scan_result, dict) else []
    raw = [item for item in (raw or []) if isinstance(item, dict)]
    correlation = correlate_findings(raw)
    rows = []
    for item in correlation["findings"][:MAX_FINDINGS]:
        severity = _clean(item.get("severity") or "info", 16).lower()
        if severity not in SEVERITY:
            severity = "info"
        title = _clean(item.get("title") or item.get("label") or "Unlabelled finding", 180)
        fingerprint = str(item.get("fingerprint") or "")
        if not fingerprint:
            fingerprint = hashlib.sha256((title + "|" + _evidence_text(item.get("evidence"))).encode()).hexdigest()
        evidence = _evidence_text(item.get("evidence"))
        confidence = _clean(item.get("confidence") or "unknown", 16)
        # Say plainly how each claim was obtained instead of treating them all as proof.
        if confidence in ("medium", "low"):
            quality = "inferred"
        elif confidence == "high" and evidence:
            quality = "verified"
        elif evidence:
            quality = "inferred"
        else:
            quality = "unverified"
        rows.append({
            "id": fingerprint[:80],
            "check_id": _clean(item.get("check_id") or "", 40),
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "evidence_quality": quality,
            "description": _clean(item.get("description") or item.get("detail") or "", MAX_TEXT),
            "evidence": evidence,
            "recommendation": _clean(item.get("recommendation") or "", MAX_TEXT),
            "source_count": int(item.get("source_count") or 1),
            "sources": [_clean(x, 40) for x in (item.get("sources") or [])][:10],
        })
    return rows, correlation["stats"]


def _evidence_summary(findings: list[dict]) -> dict:
    counts = {"verified": 0, "inferred": 0, "unverified": 0}
    for finding in findings:
        counts[finding.get("evidence_quality") or "unverified"] = \
            counts.get(finding.get("evidence_quality") or "unverified", 0) + 1
    return {
        **counts,
        "total": len(findings),
        "unverified_titles": [f["title"] for f in findings
                              if f.get("evidence_quality") == "unverified"][:20],
        "note": ("Verified means the engine observed it directly and kept structured evidence. "
                 "Inferred covers version-based CVEs and heuristics that still need manual confirmation. "
                 "Unverified findings had no structured evidence and are listed here, not hidden."),
    }


# Deterministic ATT&CK rules. Each rule describes what the evidence suggests
# an attacker could attempt; it never means the technique was performed.
MITRE_RULES = (
    {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access",
     "pattern": re.compile(r"sql injection|cross-site|\bxss\b|\bssrf\b|\bxxe\b|traversal|deseriali|command injection|\brce\b|remote code|template injection|open redirect|injection|csrf", re.I)},
    {"id": "T1059.007", "name": "JavaScript", "tactic": "Execution",
     "pattern": re.compile(r"cross-site scripting|\bxss\b|\bdom\b|javascript", re.I)},
    {"id": "T1552.001", "name": "Credentials In Files", "tactic": "Credential Access",
     "pattern": re.compile(r"secret|api key|private key|\.env\b|credential|password|backup|config file|token", re.I)},
    {"id": "T1539", "name": "Steal Web Session Cookie", "tactic": "Credential Access",
     "pattern": re.compile(r"cookie|session", re.I)},
    {"id": "T1557", "name": "Adversary-in-the-Middle", "tactic": "Credential Access",
     "pattern": re.compile(r"\btls\b|\bssl\b|certificate|\bhsts\b|cipher|mixed content|redirect", re.I)},
    {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access",
     "pattern": re.compile(r"login|authentication|password|rate limit|lockout", re.I)},
    {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access",
     "pattern": re.compile(r"default credential|admin|\bauth bypass\b|anonymous|\bidor\b|\bbola\b|access control|authori[sz]ation", re.I)},
    {"id": "T1083", "name": "File and Directory Discovery", "tactic": "Discovery",
     "pattern": re.compile(r"directory listing|sensitive path|exposed path|discovery|robots|\bbackup\b|\.git\b|\.env\b", re.I)},
    {"id": "T1592", "name": "Gather Victim Host Information", "tactic": "Reconnaissance",
     "pattern": re.compile(r"version|banner|\bserver\b|technology|fingerprint|\bcms\b|header|\bport\b", re.I)},
    {"id": "T1590", "name": "Gather Victim Network Information", "tactic": "Reconnaissance",
     "pattern": re.compile(r"\bdns\b|\bspf\b|\bdmarc\b|\bmx\b|\basn\b|subdomain|\bcaa\b", re.I)},
    {"id": "T1566", "name": "Phishing", "tactic": "Initial Access",
     "pattern": re.compile(r"\bspf\b|\bdmarc\b|\bdkim\b|spoof|mta-sts|\bsmtp\b|exchange", re.I)},
    {"id": "T1021", "name": "Remote Services", "tactic": "Lateral Movement",
     "pattern": re.compile(r"\brdp\b|\bssh\b|\bsmb\b|exchange|database|mysql|redis|\bport\b|service", re.I)},
    {"id": "T1133", "name": "External Remote Services", "tactic": "Initial Access",
     "pattern": re.compile(r"\bvpn\b|remote desktop|\brdp\b|exchange|\bssh\b|\bsmb\b|citrix|rdweb", re.I)},
    {"id": "T1213", "name": "Data from Information Repositories", "tactic": "Collection",
     "pattern": re.compile(r"swagger|openapi|graphql|api doc|directory listing|exposed (?:file|path|backup)", re.I)},
    {"id": "T1596", "name": "Search Open Technical Databases", "tactic": "Reconnaissance",
     "pattern": re.compile(r"robots\.txt|sitemap|\.git\b|backup file|archive|public repository", re.I)},
    {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery",
     "pattern": re.compile(r"port inventory|open port|service inventory|banner inventory", re.I)},
    {"id": "T1505", "name": "Server Software Component", "tactic": "Persistence",
     "pattern": re.compile(r"webshell|backdoor|malware", re.I)},
    {"id": "T1111", "name": "Multi-Factor Authentication Interception", "tactic": "Credential Access",
     "pattern": re.compile(r"\bmfa\b|two-factor|2fa", re.I)},
)


def _evidence_ref(finding: dict, limit: int = 160) -> dict:
    return {"id": str(finding.get("id") or ""), "title": str(finding.get("title") or ""),
            "severity": str(finding.get("severity") or "info"),
            "check_id": str(finding.get("check_id") or ""),
            "evidence": str(finding.get("evidence") or "")[:limit]}


def map_mitre(findings: list[dict]) -> dict:
    """Map finding text to ATT&CK techniques, and keep what mapped nowhere.

    Every finding ends up either under a technique or in ``unmapped_findings``,
    so nothing is silently dropped from the report.
    """
    techniques: dict[str, dict] = {}
    unmapped: list[dict] = []
    for finding in findings:
        text = " ".join((finding["title"], finding["description"], finding["evidence"], finding["recommendation"]))
        matched = False
        for rule in MITRE_RULES:
            if not rule["pattern"].search(text):
                continue
            matched = True
            entry = techniques.setdefault(rule["id"], {
                "id": rule["id"], "name": rule["name"], "tactic": rule["tactic"],
                "count": 0, "findings": [],
            })
            entry["count"] += 1
            if len(entry["findings"]) < MAX_TECHNIQUE_FINDINGS:
                entry["findings"].append(_evidence_ref(finding))
        if not matched:
            unmapped.append({**_evidence_ref(finding, 240),
                             "recommendation": finding["recommendation"][:200]})
    ranked = sorted(techniques.values(), key=lambda row: (
        min(SEVERITY.get(item["severity"], 9) for item in row["findings"]), row["id"]))
    return {
        "techniques": ranked,
        "technique_count": len(ranked),
        "tactics": sorted({row["tactic"] for row in ranked}),
        "unmapped_findings": unmapped[:50],
        "unmapped_count": len(unmapped),
        "note": "Indicative mapping from scanner evidence to ATT&CK techniques. It does not show that any technique was executed.",
    }


_PATH_TEMPLATES = (
    {"id": "AP-PUBLIC-ENTRY", "name": "Public input to application compromise",
     "requires": {"T1190"}, "objective": "Turn an exposed input into an application-level compromise.",
     "steps": ["Identify an input that reaches server-side logic", "Confirm the injection class with inert test values",
               "Measure impact in an authorised test account", "Fix and retest"],
     "safe_next_step": "The scanner already sent inert probes. Manual confirmation needs an authorised test account and an agreed test window."},
    {"id": "AP-SESSION", "name": "Session theft or interception",
     "requires": {"T1539", "T1557"}, "objective": "Reuse or intercept a victim session.",
     "steps": ["Observe cookies without protective flags or weak transport settings", "Capture a session in a lab setup",
               "Replay it against the application"],
     "safe_next_step": "Check cookie flags and TLS settings, then test session rotation with your own account."},
    {"id": "AP-CREDS", "name": "Exposed artifact to credential recovery",
     "requires": {"T1083", "T1552.001"}, "objective": "Recover a credential or secret from an exposed file.",
     "steps": ["Fetch an exposed backup, config or environment file", "Extract a secret", "Authenticate as a valid account"],
     "safe_next_step": "The scanner records the exposed path and bounded evidence only. Do not download third-party data; ask the owner to rotate the secret."},
    {"id": "AP-SPOOF", "name": "Email spoofing to phishing",
     "requires": {"T1566"}, "objective": "Send mail that appears to come from the target domain.",
     "steps": ["Observe missing or weak SPF/DMARC", "Send a test message to your own mailbox",
               "Assess whether the domain can be impersonated"],
     "safe_next_step": "Use a mailbox you own and a plain test message; never phish real users."},
    {"id": "AP-REMOTE", "name": "Remote service reach",
     "requires": {"T1021", "T1046"}, "objective": "Reach an exposed remote service and test its authentication.",
     "steps": ["Inventory open ports and banners", "Fingerprint the service", "Test authentication with provided credentials only"],
     "safe_next_step": "Review the port inventory and close services that should not be public. Do not attempt credential guessing."},
    {"id": "AP-WEBSHELL", "name": "Webshell persistence",
     "requires": {"T1505"}, "objective": "Establish persistence through a malicious upload.",
     "steps": ["Find an upload or file-write path", "Drop a benign marker file", "Confirm execution"],
     "safe_next_step": "Use a harmless marker with the owner's approval and delete it afterwards."},
    {"id": "AP-BRUTE", "name": "Login guessing to valid account",
     "requires": {"T1110", "T1078"}, "objective": "Obtain a valid account on an exposed login.",
     "steps": ["Find an exposed login", "Check lockout and rate limiting", "Use known test credentials only"],
     "safe_next_step": "Confirm rate limiting and lockout with a handful of allowed attempts on test accounts. No password guessing."},
)


def build_attack_paths(findings: list[dict], mitre: dict) -> list[dict]:
    """Chain mapped techniques into hypotheses. Nothing here is validated."""
    present = {row["id"]: row for row in mitre["techniques"]}
    paths = []
    for template in _PATH_TEMPLATES:
        matched = sorted(template["requires"] & set(present))
        if not matched:
            continue
        supporting: dict[str, dict] = {}
        for technique_id in matched:
            for item in present[technique_id]["findings"]:
                supporting.setdefault(item["id"], {"id": item["id"], "title": item["title"],
                                                   "severity": item["severity"],
                                                   "check_id": item.get("check_id", ""),
                                                   "evidence": item.get("evidence", "")})
        rows = list(supporting.values())
        worst = min((SEVERITY.get(item["severity"], 9) for item in rows), default=9)
        severity = next((name for name, rank in SEVERITY.items() if rank == worst), "info")
        paths.append({
            "id": template["id"], "name": template["name"], "objective": template["objective"],
            "steps": list(template["steps"]),
            "techniques": [{"id": tid, "name": present[tid]["name"]} for tid in matched],
            "supporting_findings": rows[:MAX_PATH_FINDINGS],
            "supporting_count": len(rows),
            "severity": severity,
            "confidence": "medium" if len(rows) >= 2 and worst <= 1 else "low",
            "validated": False,
            "required_authorization": True,
            "safe_next_step": template["safe_next_step"],
        })
    return sorted(paths, key=lambda row: (SEVERITY.get(row["severity"], 9), row["id"]))


def _risk(findings: list[dict]) -> dict:
    counts = {level: 0 for level in SEVERITY}
    for finding in findings:
        counts[finding["severity"]] += 1
    if counts["critical"]:
        rating = "critical"
    elif counts["high"]:
        rating = "high"
    elif counts["medium"]:
        rating = "moderate"
    elif counts["low"]:
        rating = "low"
    else:
        rating = "no_confirmed_findings"
    return {"rating": rating, "counts": counts, "total": len(findings),
            "note": "A zero-finding result is not proof that the target is secure."}


def _remediation(findings: list[dict]) -> list[dict]:
    rows = [f for f in findings if f["severity"] != "info" and f["recommendation"]]
    rows = sorted(rows, key=lambda f: SEVERITY.get(f["severity"], 9))
    return [{"finding_id": f["id"], "severity": f["severity"], "title": f["title"],
             "evidence": f["evidence"][:240], "action": f["recommendation"]} for f in rows[:15]]


_NOT_TESTED_BASE = (
    "Client-side JavaScript execution: the scanner reads HTTP responses, it does not run a browser.",
    "Authenticated business logic and multi-step workflows: need a test account and agreed rules of engagement.",
    "Source code, repository secrets and malware: use the source/ZIP audit tools; a hostname scan cannot see them.",
    "Credential attacks or exploitation of any kind: deliberately out of scope for these playbooks.",
)


def _coverage(scan_result: dict, tier: str, thorough: bool = False) -> dict:
    """State what actually ran, what failed, and what was not tested."""
    checks = [c for c in (scan_result.get("checks") or []) if isinstance(c, dict)]
    by_type: dict[str, int] = {}
    failed = []
    for check in checks:
        ctype = _clean(check.get("type") or "unknown", 40)
        by_type[ctype] = by_type.get(ctype, 0) + 1
        if str(check.get("status") or "").lower() == "failed":
            evidence = check.get("evidence")
            reason = evidence.get("reason") if isinstance(evidence, dict) else ""
            failed.append({"type": ctype, "reason": _clean(reason, 80)})
    not_tested = list(_NOT_TESTED_BASE)
    if tier != "advanced-scan":
        not_tested.insert(0, "TLS protocol/cipher audit and TCP port inventory: advanced tier only (use Red Team Agent, Strix, or enable Advanced scanning).")
    depth = scan_result.get("depth")
    return {
        "checks_run": len(checks),
        "check_types": by_type,
        "failed_checks": failed[:20],
        "not_tested": not_tested,
        "tier": tier,
        "thorough": bool(thorough or (isinstance(depth, dict) and depth.get("mode") == "thorough")),
        "depth": depth if isinstance(depth, dict) else None,
        "note": "Coverage is reported, not assumed: a check that did not run is unknown, never clean.",
    }


def _ai_review(hostname: str, depth: str, scan_result: dict) -> dict:
    try:
        analysis = run_agentic_analysis(hostname, depth, scan_result)
    except Exception as exc:  # the deterministic report must survive an AI failure
        return {"status": "unavailable", "error": type(exc).__name__,
                "summary": "AI review could not complete. Deterministic results remain available."}
    review = analysis.get("ai_analysis") or {}
    return {
        "status": review.get("status"),
        "enabled": review.get("enabled"),
        "provider": review.get("provider"),
        "model": review.get("model"),
        "executive_summary": review.get("executive_summary") or review.get("summary"),
        "key_risks": review.get("key_risks") or [],
        "false_positive_checks": review.get("false_positive_checks") or [],
        "prioritized_actions": review.get("prioritized_actions") or [],
        "confidence": review.get("confidence"),
        "budget": review.get("budget"),
        "disclaimer": review.get("disclaimer") or "AI analysis is advisory; confirm every statement against scanner evidence.",
    }


def _public_playbook(playbook: Playbook) -> dict:
    return {
        "id": playbook.id, "name": playbook.name, "tagline": playbook.tagline,
        "inspiration": playbook.inspiration, "depth": playbook.depth,
        "focus": playbook.focus,
        "phases": [{"id": stage, "name": _PHASE_TEXT[stage][0]} for stage in playbook.stages],
    }


def playbook_catalog() -> list[dict]:
    return [_public_playbook(PLAYBOOKS[pid]) for pid in PLAYBOOK_ORDER]


def run_playbook(hostname: str, playbook_id: str = "red_team_agent",
                 scan_result: dict | None = None, force_advanced: bool = False,
                 thorough: bool = False) -> dict:
    """Run one playbook. Pass ``scan_result`` to analyse an existing scan.

    ``force_advanced`` upgrades a standard-depth playbook to the advanced tier,
    so every deep check (TLS audit, port inventory, active engine, surface and
    email posture) runs and its evidence is kept in the report.

    ``thorough`` implies the advanced tier and widens every safe read-only
    limit (more ports, pages, passive sources and intelligence lookups) so the
    scan can take its time. It never adds intrusive behaviour.
    """
    playbook = PLAYBOOKS.get((playbook_id or "").strip().lower())
    if playbook is None:
        raise RedTeamError("Unknown playbook. Choose one from /api/redteam/playbooks.")
    if force_advanced or thorough:
        tier = "advanced-scan"
    else:
        tier = "advanced-scan" if playbook.depth == "advanced" else "standard-scan"
    started = time.monotonic()

    performed_scan = scan_result is None
    if performed_scan:
        scan_result = run_safe_assessment(hostname)
        scan_result = run_deep_va(hostname, tier, scan_result, thorough=thorough)

    findings, correlation_stats = _normalise(scan_result)
    risk = _risk(findings)
    mitre = map_mitre(findings) if "mitre" in playbook.stages else None
    paths = build_attack_paths(findings, mitre) if ("paths" in playbook.stages and mitre) else None

    compliance = None
    if "compliance" in playbook.stages:
        mapping = map_findings(findings)
        compliance = {
            "summary": compliance_summary(mapping),
            "frameworks": {name: {control: len(refs) for control, refs in rows.items()}
                           for name, rows in mapping["frameworks"].items()},
            "unmapped_findings": len(mapping["unmapped"]),
            "note": "Indicative control mapping for triage, not an audit or a certification.",
        }

    remediation = _remediation(findings) if "remediation" in playbook.stages else None
    ai_review = _ai_review(hostname, playbook.depth, scan_result) if "ai" in playbook.stages else None
    coverage = _coverage(scan_result, tier, thorough=thorough)

    phases = [
        {"id": "scope", "name": _PHASE_TEXT["scope"][0], "status": "passed", "detail": _PHASE_TEXT["scope"][1]},
        {"id": "recon", "name": _PHASE_TEXT["recon"][0], "status": "completed" if performed_scan else "not_run",
         "detail": _PHASE_TEXT["recon"][1] if performed_scan else "Existing scan evidence was supplied; no new scan was started."},
        {"id": "deep", "name": _PHASE_TEXT["deep"][0], "status": "completed" if performed_scan else "not_run",
         "detail": (f"{_PHASE_TEXT['deep'][1]} Tier: {tier}."
                    + (" Thorough mode: every safe limit widened." if thorough else "")
                    if performed_scan
                    else "Existing scan evidence was supplied; no deep scan was started.")},
    ]
    if mitre is not None:
        phases.append({"id": "mitre", "name": _PHASE_TEXT["mitre"][0], "status": "completed",
                       "detail": f"{_PHASE_TEXT['mitre'][1]} Techniques: {mitre['technique_count']}."})
    if paths is not None:
        phases.append({"id": "paths", "name": _PHASE_TEXT["paths"][0], "status": "completed",
                       "detail": f"{_PHASE_TEXT['paths'][1]} Paths: {len(paths)}."})
    if compliance is not None:
        phases.append({"id": "compliance", "name": _PHASE_TEXT["compliance"][0], "status": "completed",
                       "detail": _PHASE_TEXT["compliance"][1]})
    if ai_review is not None:
        phases.append({"id": "ai", "name": _PHASE_TEXT["ai"][0],
                       "status": "completed" if ai_review.get("status") == "completed" else (ai_review.get("status") or "unavailable"),
                       "detail": f"{_PHASE_TEXT['ai'][1]} Provider: {ai_review.get('provider') or 'none configured'}."})
    if remediation is not None:
        phases.append({"id": "remediation", "name": _PHASE_TEXT["remediation"][0], "status": "completed",
                       "detail": f"{_PHASE_TEXT['remediation'][1]} Items: {len(remediation)}."})
    phases.append({"id": "coverage", "name": _PHASE_TEXT["coverage"][0], "status": "completed",
                   "detail": f"{_PHASE_TEXT['coverage'][1]} Checks: {coverage['checks_run']}, not tested: {len(coverage['not_tested'])}."})
    phases.append({"id": "report", "name": _PHASE_TEXT["report"][0], "status": "completed", "detail": _PHASE_TEXT["report"][1]})

    return {
        "engine": "CyberShield Red Team Playbooks",
        "engine_version": "1.0.0",
        "run_id": uuid.uuid4().hex,
        "playbook": {"id": playbook.id, "name": playbook.name, "tagline": playbook.tagline,
                     "inspiration": playbook.inspiration, "depth": playbook.depth,
                     "focus": playbook.focus, "tier": tier, "thorough": bool(thorough)},
        "mode": "safe_validation_only",
        "target": {
            "hostname": _clean(scan_result.get("hostname") or hostname, 253),
            "primary_ip": _clean(scan_result.get("primary_ip") or "", 64),
            "cms": _clean((scan_result.get("cms") or {}).get("name") or "", 80),
            "tls_expires_at": _clean(scan_result.get("tls_expires_at") or "", 64),
            "completed_at": _clean(scan_result.get("completed_at") or "", 64),
        },
        "phases": phases,
        "risk": risk,
        "mitre": mitre,
        "attack_paths": paths,
        "findings": findings,
        "finding_stats": correlation_stats,
        "evidence_summary": _evidence_summary(findings),
        "compliance": compliance,
        "remediation_priorities": remediation,
        "ai_review": ai_review,
        "coverage": coverage,
        "safety": {
            "authorization": "The caller must confirm they are authorized to assess the target.",
            "exploitation": "No exploit code is executed. Checks are the existing read-only, bounded scanner probes.",
            "validation": "Attack paths are hypotheses derived from evidence; none is validated automatically.",
            "prohibited": ["brute force", "credential harvesting", "persistence", "evasion", "data exfiltration", "target modification"],
        },
        "data_retention": "Returned to the caller; this module persists nothing.",
        "duration_ms": round((time.monotonic() - started) * 1000, 2),
    }


PATH_RETEST_STATUSES = ("still_supported", "no_longer_supported", "cannot_confirm")


def _retest_findings(rows: list[dict]) -> list[dict]:
    """Normalise findings so the shared retest matcher can compare them."""
    return [{"fingerprint": row.get("id"), "check_id": row.get("check_id"),
             "title": row.get("title"), "severity": row.get("severity"),
             "confidence": row.get("confidence"), "evidence": row.get("evidence")}
            for row in rows or [] if isinstance(row, dict)]


def compare_playbook_runs(previous: dict, current: dict | None) -> dict:
    """Compare an earlier red-team result with a fresh retest of the same target.

    Each attack-path hypothesis is marked ``still_supported`` when evidence for
    it appears again, ``no_longer_supported`` when it does not, and
    ``cannot_confirm`` when no retest ran. Findings are matched with the shared
    retest loop, which keeps the original evidence. A human still validates.
    """
    from app.retest import build_retest

    previous = previous or {}
    prev_paths = previous.get("attack_paths") or []
    current_paths = (current or {}).get("attack_paths") or []
    current_by_id = {str(path.get("id")): path for path in current_paths}

    rows = []
    for path in prev_paths:
        now = current_by_id.get(str(path.get("id")))
        if current is None:
            status, reason = "cannot_confirm", "No retest was run."
        elif now is None:
            status, reason = ("no_longer_supported",
                              "The retest evidence no longer supports this path.")
        else:
            status, reason = ("still_supported",
                              "The retest evidence still supports this path.")
        rows.append({
            "id": path.get("id"), "name": path.get("name"),
            "previous_severity": path.get("severity"),
            "current_severity": (now or {}).get("severity"),
            "previous_supporting": path.get("supporting_count"),
            "current_supporting": (now or {}).get("supporting_count", 0),
            "techniques": [t.get("id") for t in path.get("techniques") or []],
            "current_techniques": [t.get("id") for t in (now or {}).get("techniques") or []],
            "status": status, "reason": reason, "validated": False,
        })

    previous_ids = {str(path.get("id")) for path in prev_paths}
    new_paths = [{"id": path.get("id"), "name": path.get("name"), "severity": path.get("severity")}
                 for path in current_paths if str(path.get("id")) not in previous_ids]

    findings = build_retest(
        {"findings": _retest_findings(previous.get("findings"))},
        {"findings": _retest_findings((current or {}).get("findings"))} if current else None,
    )
    path_summary = {status: sum(1 for row in rows if row["status"] == status)
                    for status in PATH_RETEST_STATUSES}
    path_summary.update({"previous_total": len(prev_paths), "new_total": len(new_paths)})
    return {
        "previous_run_id": previous.get("run_id"),
        "current_run_id": (current or {}).get("run_id"),
        "paths": rows,
        "path_summary": path_summary,
        "new_paths": new_paths,
        "findings": findings,
        "note": ("A retest re-runs the same playbook and compares the evidence. "
                 "No path is automatically marked validated or fixed; a human confirms it."),
    }


_RISK_SCORE = {"critical": 4, "high": 3, "moderate": 2, "low": 1,
               "no_confirmed_findings": 0}


def build_trend(runs: list[dict]) -> dict:
    """Summarise saved runs of one asset over time, oldest to newest.

    ``runs`` are history summaries (risk_rating, findings_count, paths_count).
    The direction is a hint for triage, not a verdict: different playbooks or
    depths are not strictly comparable, and the note says so.
    """
    points = []
    for run in sorted(runs or [], key=lambda row: str(row.get("created_at") or "")):
        rating = str(run.get("risk_rating") or "unknown").lower()
        points.append({
            "run_id": run.get("id"),
            "at": run.get("created_at"),
            "hostname": run.get("hostname"),
            "playbook": run.get("playbook_name") or run.get("playbook"),
            "risk_rating": rating,
            "risk_score": _RISK_SCORE.get(rating),
            "findings": int(run.get("findings_count") or 0),
            "paths": int(run.get("paths_count") or 0),
        })
    playbooks = {str(row["playbook"]) for row in points if row["playbook"]}
    result = {
        "hostname": points[-1]["hostname"] if points else None,
        "runs": len(points),
        "series": points,
        "direction": "not_enough_runs",
        "delta_findings": None,
        "delta_paths": None,
        "first": points[0] if points else None,
        "last": points[-1] if points else None,
        "comparable_playbooks": len(playbooks) <= 1,
        "note": ("Direction is a triage hint, not a verdict. A shorter run can look "
                 "cleaner because it tested less: compare the coverage ledger too."),
    }
    if len(points) < 2:
        return result
    first, last = points[0], points[-1]
    result["delta_findings"] = last["findings"] - first["findings"]
    result["delta_paths"] = last["paths"] - first["paths"]
    if first["risk_score"] is None or last["risk_score"] is None:
        result["direction"] = "unknown"
    elif last["risk_score"] > first["risk_score"]:
        result["direction"] = "worsening"
    elif last["risk_score"] < first["risk_score"]:
        result["direction"] = "improving"
    elif last["findings"] != first["findings"]:
        result["direction"] = "worsening" if last["findings"] > first["findings"] else "improving"
    else:
        result["direction"] = "stable"
    if not result["comparable_playbooks"]:
        result["note"] += " These runs used different playbooks."
    return result
