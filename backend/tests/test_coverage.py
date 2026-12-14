from app.coverage import build_coverage_ledger, render_coverage_markdown


def _web_report(**overrides):
    report = {
        "mode": "was",
        "target": "example.test",
        "coverage": {"ports_probed": 1000, "open_ports": 2, "pages_crawled": 12,
                     "parameters_tested": 4, "elapsed_seconds": 30},
        "active_scan": {
            "parameters_discovered": 7,
            "parameters_tested": 4,
            "forms_discovered": 3,
            "discovery": {"wordlist_entries": 50, "paths_tested": 20, "paths_found": 2},
            "limitations": ["Differential checks stopped at the request budget.",
                            "Only GET parameters are exercised."],
        },
        "surface": {"subdomains": ["a.example.test", "b.example.test"]},
        "open_ports": [{"port": 443}, {"port": 80}],
        "findings": [],
    }
    report.update(overrides)
    return report


def _source_report():
    return {
        "mode": "zip_source_deep_audit",
        "target": "src.zip",
        "files_scanned": 40,
        "files_skipped": 6,
        "source_files_found": 50,
        "archive_entries": 120,
        "coverage": "partial",
        "warnings": ["Archive entry cap reached (100 entries); remaining entries were not inspected.",
                     "Nested archive not opened: vendor/lib.zip."],
        "limits": {"max_archive_entries": 100},
        "dependency_manifests": ["package.json", "requirements.txt"],
        "findings": [],
    }


def test_web_ledger_counts_tested_and_untested_assets():
    ledger = build_coverage_ledger(_web_report())
    rows = {row["asset"]: row for row in ledger["rows"]}
    assert rows["HTTP parameters"]["tested"] == 4
    assert rows["HTTP parameters"]["untested"] == 3
    assert rows["HTTP parameters"]["status"] == "partial"
    assert rows["Forms (state-changing)"]["status"] == "not_tested"
    assert rows["Subdomains"]["untested"] == 2
    assert rows["Discovery paths"]["tested"] == 20
    assert rows["TCP ports probed"]["tested"] == 1000
    summary = ledger["summary"]
    assert summary["assets_total"] == summary["assets_tested"] + summary["assets_untested"]
    assert summary["assets_untested"] >= 7


def test_web_ledger_explains_untested_reasons():
    ledger = build_coverage_ledger(_web_report())
    rows = {row["asset"]: row for row in ledger["rows"]}
    assert "budget" in rows["HTTP parameters"]["reason"].lower()
    assert "never submitted" in rows["Forms (state-changing)"]["reason"]
    assert "not scanned" in rows["Subdomains"]["reason"]


def test_source_ledger_tracks_partial_file_coverage():
    ledger = build_coverage_ledger(_source_report())
    rows = {row["asset"]: row for row in ledger["rows"]}
    assert rows["Source files"]["tested"] == 40
    assert rows["Source files"]["untested"] == 10
    assert rows["Archive entries"]["untested"] == 20
    assert rows["Nested archives"]["untested"] == 1
    assert rows["Dependency manifests"]["tested"] == 2
    assert ledger["summary"]["assets_untested"] > 0


def test_empty_or_unknown_report_is_honest():
    ledger = build_coverage_ledger({})
    assert ledger["rows"] == []
    assert ledger["summary"]["assets_total"] == 0
    assert ledger["policy"]


def test_markdown_shows_the_headline_and_policy():
    text = render_coverage_markdown(build_coverage_ledger(_web_report()))
    assert "assets tested" in text
    assert "| Asset group |" in text
    assert "Untested assets are unknown" in text
