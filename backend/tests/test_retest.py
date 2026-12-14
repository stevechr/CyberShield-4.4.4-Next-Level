from app.retest import build_retest, render_retest_markdown


def _finding(fingerprint, severity="high", title="t", evidence="proof"):
    return {"fingerprint": fingerprint, "check_id": "X", "title": title,
            "severity": severity, "confidence": "medium", "detail": evidence}


def _report(*findings, status="ok"):
    return {"status": status, "findings": list(findings)}


def test_classifies_still_reproducible_fixed_and_new():
    previous = _report(_finding("a"), _finding("b", "medium"))
    current = _report(_finding("a"), _finding("c", "critical"))
    result = build_retest(previous, current)
    states = {row["key"]: row["status"] for row in result["entries"]}
    assert states == {"a": "still_reproducible", "b": "fixed"}
    assert [row["key"] for row in result["new_findings"]] == ["c"]
    assert result["summary"]["still_reproducible"] == 1
    assert result["summary"]["fixed"] == 1


def test_original_evidence_is_preserved():
    result = build_retest(_report(_finding("a", evidence="GET /admin returned 200")), _report())
    assert result["entries"][0]["original_evidence"] == "GET /admin returned 200"


def test_without_rescan_everything_is_cannot_confirm():
    result = build_retest(_report(_finding("a")))
    assert result["entries"][0]["status"] == "cannot_confirm"
    assert result["summary"]["scanned"] is False


def test_failed_rescan_does_not_mark_findings_fixed():
    result = build_retest(_report(_finding("a")), _report(status="error"))
    assert result["entries"][0]["status"] == "cannot_confirm"


def test_manual_verdict_overrides_automatic_state():
    result = build_retest(_report(_finding("a")), _report(_finding("a")),
                          verdicts={"a": "cannot_confirm"})
    assert result["entries"][0]["status"] == "cannot_confirm"
    assert result["entries"][0]["manual_verdict"] is True


def test_invalid_manual_verdict_is_ignored():
    result = build_retest(_report(_finding("a")), _report(), verdicts={"a": "hacked"})
    assert result["entries"][0]["status"] == "fixed"
    assert result["entries"][0]["manual_verdict"] is False


def test_markdown_lists_status_sections():
    text = render_retest_markdown(build_retest(_report(_finding("a")), _report()))
    assert "Fixed" in text and "Retest result" in text
