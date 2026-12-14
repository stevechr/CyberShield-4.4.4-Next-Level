from app.ai_evaluation import evaluate_remediation, strip_unsupported_cves, summarise_evaluations


def test_supported_cve_passes():
    result = evaluate_remediation("Upgrade nginx; CVE-2024-1234 is fixed in 1.25.",
                                  context="CVE-2024-1234 affects nginx")
    assert result["passed"] is True
    assert result["unsupported_cves"] == []


def test_unsupported_cve_is_flagged_and_stripped():
    result = evaluate_remediation("Patch CVE-2099-9999 now.", context="nginx 1.24 headers")
    assert "unsupported_cve" in result["issues"]
    assert result["unsupported_cves"] == ["CVE-2099-9999"]
    stripped = strip_unsupported_cves("Patch CVE-2099-9999 now.", result["unsupported_cves"])
    assert "CVE-2099-9999" not in stripped


def test_empty_overclaim_and_long_text():
    assert evaluate_remediation("")["issues"] == ["empty"]
    assert "overclaim" in evaluate_remediation("This guarantees 100% security.")["issues"]
    assert "too_long" in evaluate_remediation("x" * 50, max_chars=10)["issues"]


def test_summary_counts():
    rows = [evaluate_remediation("ok"), evaluate_remediation("")]
    summary = summarise_evaluations(rows)
    assert summary["evaluated"] == 2
    assert summary["passed"] == 1
    assert summary["issue_counts"] == {"empty": 1}
