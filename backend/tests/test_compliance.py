from app.compliance import compliance_summary, map_findings, render_compliance_markdown


def _finding(fingerprint, check_id, title, category=""):
    return {"fingerprint": fingerprint, "check_id": check_id, "title": title,
            "category": category, "description": ""}


def test_findings_map_to_expected_controls():
    findings = [
        _finding("a", "WEB-REDIRECT", "Open redirect in parameter", "Web Application"),
        _finding("b", "AUTHZ-BOLA-001", "Possible IDOR/BOLA", "Access Control"),
        _finding("c", "WEB-MIXED", "Mixed content on HTTPS page", "Web Application"),
    ]
    mapping = map_findings(findings)
    pci = mapping["frameworks"]["PCI-DSS 4.0"]
    assert "6.2.4" in pci
    assert "4.2.1" in pci
    assert any(ref["fingerprint"] == "b" for ref in pci["8.3.1"])
    asvs = mapping["frameworks"]["OWASP ASVS 4.0"]
    assert "V5.1" in asvs and "V9.1" in asvs
    summary = compliance_summary(mapping)
    assert summary["PCI-DSS 4.0"]["controls_touched"] >= 2
    assert "Compliance mapping" in render_compliance_markdown(mapping)


def test_unmapped_findings_are_listed():
    mapping = map_findings([{"fingerprint": "x", "check_id": "", "title": "",
                             "category": "", "description": ""}])
    assert [ref["fingerprint"] for ref in mapping["unmapped"]] == ["x"]
