from app.webtests import scan_dom_xss


def _response(body: str, url: str = "https://example.test/page") -> dict:
    return {"url": url, "status": 200, "headers": {}, "body": body}


def test_direct_source_to_sink_is_reported():
    findings = scan_dom_xss([_response(
        '<script>document.getElementById("x").innerHTML = location.hash;</script>')])
    assert len(findings) == 1
    row = findings[0]
    assert row["check_id"] == "WEB-DOM-XSS"
    assert row["evidence"]["sink"] == "innerHTML"
    assert row["evidence"]["source"] == "location.hash"
    assert row["confidence"] == "medium"
    assert row["evidence"]["path"] == "/page"


def test_tainted_variable_is_reported_with_lower_confidence():
    findings = scan_dom_xss([_response(
        "<script>var h = location.search; document.write(h);</script>")])
    assert len(findings) == 1
    assert findings[0]["evidence"]["sink"] == "document.write"
    assert findings[0]["evidence"]["source"] == "location.search"
    assert findings[0]["evidence"]["via"] == "h"
    assert findings[0]["confidence"] == "low"


def test_sanitized_flow_is_not_reported():
    findings = scan_dom_xss([_response(
        '<script>el.innerHTML = escapeHtml(location.hash);</script>')])
    assert findings == []


def test_constant_sink_is_not_reported():
    findings = scan_dom_xss([_response('<script>el.innerHTML = "<b>hello</b>";</script>')])
    assert findings == []


def test_event_handler_is_analysed():
    findings = scan_dom_xss([_response('<button onclick="eval(location.hash)">go</button>')])
    assert len(findings) == 1
    assert findings[0]["evidence"]["sink"] == "eval"
    assert "event handler" in findings[0]["description"]


def test_message_event_data_is_a_source():
    findings = scan_dom_xss([_response(
        '<script>window.addEventListener("message", function(e){'
        "document.body.innerHTML = e.data;});</script>")])
    assert len(findings) == 1
    assert findings[0]["evidence"]["source"] == "message event.data"


def test_duplicate_sink_source_pairs_are_deduplicated():
    findings = scan_dom_xss([_response(
        "<script>a.innerHTML = location.hash; b.innerHTML = location.hash;</script>")])
    assert len(findings) == 1


def test_findings_are_capped():
    responses = [
        _response("<script>el.innerHTML = location.hash;</script>",
                  url="https://example.test/a"),
        _response("<script>el.innerHTML = location.search;</script>",
                  url="https://example.test/b"),
        _response("<script>el.innerHTML = document.referrer;</script>",
                  url="https://example.test/c"),
    ]
    findings = scan_dom_xss(responses, max_findings=2)
    assert len(findings) == 2


def test_same_code_on_several_paths_is_one_finding():
    findings = scan_dom_xss([
        _response("<script>el.innerHTML = location.hash;</script>",
                  url="https://example.test/a"),
        _response("<script>el.innerHTML = location.hash;</script>",
                  url="https://example.test/b"),
    ])
    assert len(findings) == 1
    assert findings[0]["evidence"]["paths"] == ["/a", "/b"]
    assert findings[0]["evidence"]["path_count"] == 2
    assert findings[0]["evidence"]["path"] == "/a"


def test_script_without_a_source_is_ignored():
    findings = scan_dom_xss([_response("<script>document.write('hello');</script>")])
    assert findings == []
