"""Run the real scanning engines against the local benchmark target and score them.

Scoring is deliberately conservative:

* recall: each planted signal must be matched by a finding with the same check
  id and the same parameter or path;
* false positives: a low-or-higher finding whose evidence points at an endpoint
  with no planted weakness. Informational reflections are excluded;
* every other finding is listed as unmatched for manual review instead of being
  counted as a false positive, because the target can legitimately produce
  findings that are not part of the planted set (for example a parameter that
  changes the response status).

No result is simulated: the engines make real HTTP requests through an
in-process ASGI client against ``vulnerable_app``.
"""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlsplit

from fastapi.testclient import TestClient

from app.active_engine import run_active_assessment
from app.finding_correlation import correlate_findings
from benchmark.ground_truth import BENCHMARK_WORDLIST, CLEAN_PATHS, EXPECTED
from benchmark.vulnerable_app import create_app

BASE_URL = "http://bench.localhost"


def make_fetch(client: TestClient):
    """Adapt the engine's fetch(url, method, headers, body) contract to the ASGI client."""
    def fetch(url: str, method: str = "GET", headers: dict | None = None, body: bytes | None = None) -> dict:
        parsed = urlsplit(url)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        response = client.request(method, path, headers=headers or {}, content=body)
        return {"status": response.status_code, "headers": dict(response.headers), "body": response.text}
    return fetch


def _matches(expected: dict, finding: dict) -> bool:
    if finding.get("check_id") not in expected["check_ids"]:
        return False
    evidence = finding.get("evidence") or {}
    if expected.get("param") and evidence.get("parameter") != expected["param"]:
        return False
    if expected.get("path") and evidence.get("path") != expected["path"]:
        return False
    if expected.get("title") and expected["title"].lower() not in (finding.get("title") or "").lower():
        return False
    return True


def _evidence_path(finding: dict) -> str:
    evidence = finding.get("evidence") or {}
    return str(evidence.get("path") or urlsplit(str(evidence.get("action") or "")).path or "")


def run_benchmark(wordlist: list[str] | None = None) -> dict:
    client = TestClient(create_app(), base_url=BASE_URL, follow_redirects=False)
    result = run_active_assessment(
        make_fetch(client), BASE_URL,
        max_pages=20, max_params=25, max_requests=400,
        max_discovery_paths=40, wordlist=wordlist or BENCHMARK_WORDLIST,
    )
    findings = result.get("findings") or []

    matched: list[dict] = []
    missed: list[dict] = []
    used: set[int] = set()
    for expected in EXPECTED:
        hit = None
        for index, finding in enumerate(findings):
            if index not in used and _matches(expected, finding):
                hit = (index, finding)
                break
        if hit:
            used.add(hit[0])
            matched.append({"id": expected["id"], "check_id": hit[1].get("check_id"),
                            "title": hit[1].get("title"), "severity": hit[1].get("severity")})
        else:
            missed.append({"id": expected["id"], "check_ids": sorted(expected["check_ids"])})

    false_positives = []
    unmatched = []
    for index, finding in enumerate(findings):
        if index in used:
            continue
        row = {"check_id": finding.get("check_id"), "title": finding.get("title"),
               "severity": finding.get("severity"), "path": _evidence_path(finding)}
        if finding.get("severity") != "info" and _evidence_path(finding) in CLEAN_PATHS:
            false_positives.append(row)
        else:
            unmatched.append(row)

    return {
        "target": BASE_URL,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "correlation": correlate_findings(findings)["stats"],
        "requests_made": (result.get("summary") or {}).get("requests_made"),
        "pages_crawled": (result.get("summary") or {}).get("pages_crawled"),
        "expected": len(EXPECTED),
        "detected": len(matched),
        "recall": round(len(matched) / len(EXPECTED), 3),
        "clean_endpoint_false_positives": len(false_positives),
        "matched": matched,
        "missed": missed,
        "false_positives": false_positives,
        "unmatched_for_review": unmatched,
    }


def render_markdown(report: dict) -> str:
    lines = [
        "# Scanner benchmark",
        "",
        f"- Target: `{report['target']}` (in-process, deliberately vulnerable)",
        f"- Generated: {report['generated_at']}",
        f"- Requests made: {report['requests_made']} across {report['pages_crawled']} crawled pages",
        f"- Correlation: {report['correlation']['input']} findings -> "
        f"{report['correlation']['output']} after merging {report['correlation']['merged']} duplicate(s)",
        f"- Recall: **{report['detected']}/{report['expected']}** ({report['recall']:.0%})",
        f"- False positives on clean endpoints: **{report['clean_endpoint_false_positives']}**",
        "",
        "| Planted signal | Detected | Check | Severity |",
        "|---|---|---|---|",
    ]
    matched_by_id = {row["id"]: row for row in report["matched"]}
    for expected_id in [row["id"] for row in report["matched"]] + [row["id"] for row in report["missed"]]:
        row = matched_by_id.get(expected_id)
        if row:
            lines.append(f"| {expected_id} | yes | {row['check_id']} | {row['severity']} |")
        else:
            lines.append(f"| {expected_id} | **no** | - | - |")
    if report["false_positives"]:
        lines += ["", "## False positives", ""]
        lines += [f"- `{row['check_id']}` {row['title']} at `{row['path']}`" for row in report["false_positives"]]
    if report["unmatched_for_review"]:
        lines += ["", "## Unmatched findings for review", ""]
        lines += [f"- `{row['check_id']}` ({row['severity']}) {row['title']} at `{row['path']}`"
                  for row in report["unmatched_for_review"]]
    return "\n".join(lines) + "\n"
