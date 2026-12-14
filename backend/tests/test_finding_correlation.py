from app.finding_correlation import correlate_findings, correlation_key, prioritize_findings


def _finding(check_id, path, severity="medium", confidence="medium", cve=None):
    evidence = {"path": path} if path else {}
    if cve:
        evidence["cve"] = cve
    return {"check_id": check_id, "title": check_id, "severity": severity,
            "confidence": confidence, "fingerprint": f"{check_id}:{path}", "evidence": evidence}


def test_exposure_findings_from_two_engines_merge():
    rows = [_finding("ACT-DISC", "/.env", "high", "high"),
            _finding("ACT-TPL", "/.env", "critical", "medium")]
    result = correlate_findings(rows)
    assert result["stats"] == {"input": 2, "output": 1, "merged": 1}
    merged = result["findings"][0]
    assert merged["severity"] == "critical"
    assert merged["sources"] == ["ACT-DISC", "ACT-TPL"]
    assert merged["evidence"]["path"] == "/.env"


def test_same_check_different_paths_do_not_merge():
    rows = [_finding("ACT-DISC", "/.env"), _finding("ACT-DISC", "/admin/")]
    assert correlate_findings(rows)["stats"]["output"] == 2


def test_cve_findings_merge_by_cve():
    rows = [_finding("INTEL-CVE", "/a", cve="CVE-2024-1"),
            _finding("INTEL-CVE", "/b", cve="CVE-2024-1")]
    assert correlation_key(rows[0]) == correlation_key(rows[1]) == "cve:CVE-2024-1"
    assert correlate_findings(rows)["stats"]["output"] == 1


def test_prioritize_orders_by_severity_then_confidence():
    rows = [_finding("A", "/1", "low", "high"),
            _finding("B", "/2", "critical", "low"),
            _finding("C", "/3", "high", "high")]
    assert [row["check_id"] for row in prioritize_findings(rows)] == ["B", "C", "A"]
