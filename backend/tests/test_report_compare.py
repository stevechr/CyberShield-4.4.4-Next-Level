from app.report_compare import compare_reports, render_comparison_markdown


def _report(*findings):
    return {"findings": list(findings)}


def _finding(fingerprint, severity="high", title="t"):
    return {"fingerprint": fingerprint, "check_id": "X", "title": title,
            "severity": severity, "confidence": "medium"}


def test_classifies_new_fixed_and_persisting():
    previous = _report(_finding("a"), _finding("b", "medium"), _finding("c"))
    current = _report(_finding("a"), _finding("c", "critical"), _finding("d"))
    result = compare_reports(previous, current)
    assert [row["key"] for row in result["new"]] == ["d"]
    assert [row["key"] for row in result["fixed"]] == ["b"]
    assert [row["key"] for row in result["persisting"]] == ["a", "c"]
    assert result["severity_changes"] == [
        {"key": "c", "title": "t", "from": "high", "to": "critical"}]
    assert result["summary"]["new"] == 1 and result["summary"]["fixed"] == 1


def test_markdown_lists_sections():
    text = render_comparison_markdown(compare_reports(_report(_finding("a")), _report(_finding("b"))))
    assert "New findings" in text and "Fixed findings" in text
