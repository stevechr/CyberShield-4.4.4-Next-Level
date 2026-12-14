"""Indicative mapping of findings to common compliance controls.

This is a triage aid, not an audit: a control is listed only because a finding
touches the same topic, and an empty control list does not prove compliance.
"""
from __future__ import annotations

import re

FRAMEWORKS: dict[str, dict[str, tuple[str, re.Pattern]]] = {
    "PCI-DSS 4.0": {
        "4.2.1": ("Strong cryptography for data in transit", re.compile(r"tls|certificate|hsts|ssl|mixed content|cipher", re.I)),
        "5.3.1": ("Anti-malware mechanisms", re.compile(r"malware|webshell|backdoor|source", re.I)),
        "6.2.4": ("Secure coding and application testing", re.compile(r"act-|web-|authz|sec-code|cms-|intel-", re.I)),
        "6.4.1": ("Protection of public-facing web applications", re.compile(r"waf|act-tpl|act-disc|admin", re.I)),
        "8.3.1": ("Authentication and access control", re.compile(r"auth|login|idor|bola|anon", re.I)),
    },
    "OWASP ASVS 4.0": {
        "V1.2": ("Secure architecture", re.compile(r"act-|surface|discovery|port", re.I)),
        "V2.1": ("Authentication security", re.compile(r"auth|login", re.I)),
        "V4.1": ("Access control", re.compile(r"authz|idor|bola|anon|csrf", re.I)),
        "V5.1": ("Input validation", re.compile(r"act-param|traversal|xxe|ssrf|redirect|sql", re.I)),
        "V7.1": ("Error handling and logging", re.compile(r"sql error|debug|error signature", re.I)),
        "V9.1": ("Communication security", re.compile(r"tls|certificate|hsts|mixed|ssl", re.I)),
        "V14.3": ("Web services and API", re.compile(r"web-|api|graphql|cors", re.I)),
    },
    "ISO 27001:2022": {
        "A.8.8": ("Technical vulnerability management", re.compile(r".", re.I)),
        "A.8.9": ("Configuration management", re.compile(r"header|cookie|admin|expos|port|config", re.I)),
        "A.8.12": ("Data leakage prevention", re.compile(r"web-data|secret|sensitive|expos", re.I)),
        "A.8.16": ("Monitoring activities", re.compile(r"monitor|asset|dns change|content", re.I)),
        "A.8.20": ("Network security", re.compile(r"tls|port|service|smtp|exchange", re.I)),
        "A.8.26": ("Application security requirements", re.compile(r"act-|web-|cms-|source", re.I)),
    },
    "SOC 2 (CC)": {
        "CC6.1": ("Logical access", re.compile(r"auth|login|idor|bola|anon|csrf", re.I)),
        "CC6.8": ("Malicious software prevention", re.compile(r"malware|webshell|backdoor", re.I)),
        "CC7.1": ("Vulnerability detection", re.compile(r".", re.I)),
        "CC7.2": ("Monitoring", re.compile(r"monitor|asset|dns change", re.I)),
    },
    "NIST SP 800-53 r5": {
        "AC-3": ("Access enforcement", re.compile(r"auth|idor|bola|anon|csrf", re.I)),
        "AU-6": ("Audit review", re.compile(r"monitor|asset", re.I)),
        "RA-5": ("Vulnerability monitoring and scanning", re.compile(r".", re.I)),
        "SA-11": ("Developer testing", re.compile(r"act-|web-|source|cms-", re.I)),
        "SC-8": ("Transmission confidentiality", re.compile(r"tls|ssl|certificate|hsts|mixed", re.I)),
        "SI-3": ("Malicious code protection", re.compile(r"malware|webshell|backdoor", re.I)),
    },
}


def _ref(finding: dict) -> dict:
    return {"fingerprint": str(finding.get("fingerprint") or "")[:120],
            "check_id": str(finding.get("check_id") or "")[:40],
            "title": str(finding.get("title") or "")[:180],
            "severity": str(finding.get("severity") or "info")[:20]}


def map_findings(findings: list[dict]) -> dict:
    """Map each finding text to the controls it touches, and list what mapped nowhere."""
    frameworks: dict[str, dict[str, list[dict]]] = {name: {} for name in FRAMEWORKS}
    unmapped: list[dict] = []
    for finding in findings or []:
        text = " ".join(str(finding.get(key) or "") for key in ("check_id", "title", "category", "description")).strip()
        ref = _ref(finding)
        mapped = False
        for name, controls in FRAMEWORKS.items():
            for control, (_label, pattern) in controls.items():
                if pattern.search(text):
                    frameworks[name].setdefault(control, []).append(ref)
                    mapped = True
        if not mapped:
            unmapped.append(ref)
    return {"frameworks": {name: rows for name, rows in frameworks.items() if rows},
            "unmapped": unmapped}


def compliance_summary(mapping: dict) -> dict:
    return {name: {"controls_touched": len(rows),
                   "findings_mapped": len({ref["fingerprint"] for refs in rows.values() for ref in refs})}
            for name, rows in mapping.get("frameworks", {}).items()}


def render_compliance_markdown(mapping: dict) -> str:
    lines = ["# Compliance mapping (indicative)", ""]
    for name, rows in mapping.get("frameworks", {}).items():
        lines += [f"## {name}", ""]
        for control, refs in sorted(rows.items()):
            titles = sorted({ref["title"] for ref in refs})
            lines.append(f"- **{control}**: {len(refs)} finding(s) - " + "; ".join(titles[:3]))
        lines.append("")
    if mapping.get("unmapped"):
        lines += ["## Unmapped findings", ""]
        lines += [f"- {ref['check_id']}: {ref['title']}" for ref in mapping["unmapped"]]
    return "\n".join(lines) + "\n"
