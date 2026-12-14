"""Active engine tests against a local HTTP server (no external network)."""
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from app.active_engine import (
    RequestBudget,
    crawl_site,
    discover_paths,
    match_templates,
    parse_api_spec,
    parse_graphql_introspection,
    run_active_assessment,
    verify_parameter,
)
from app.wordlists import load_wordlist

SPEC = {
    "openapi": "3.0.1",
    "info": {"title": "Demo API"},
    "servers": [{"url": "https://api.example.test"}],
    "paths": {
        "/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True}]}},
        "/search": {"post": {"parameters": [{"name": "q", "in": "query"}]}},
    },
}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, content_type="text/html; charset=utf-8", extra=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/":
            self._send(200, '<html><body><a href="/page?q=hello">page</a>'
                            '<a href="/graphql">graphql</a>'
                            '<a href="/go?next=/home">go</a>'
                            '<a href="https://outside.example/secret">outside</a>'
                            '<form action="/search" method="get"><input name="s"></form></body></html>')
        elif parsed.path == "/go":
            target = (query.get("next") or [""])[0]
            if target.startswith("https://cybershield-probe.invalid"):
                self._send(302, "", extra={"Location": target})
            else:
                self._send(200, "<html><body>no redirect</body></html>")
        elif parsed.path == "/page":
            value = (query.get("q") or [""])[0]
            self._send(200, f"<html><body>You searched: {value}</body></html>")
        elif parsed.path == "/search":
            value = (query.get("s") or [""])[0]
            self._send(200, f"<html><body>Search: {value}</body></html>")
        elif parsed.path == "/.env":
            self._send(200, "DB_PASSWORD=secret\nAPI_KEY=abcdef\n", "text/plain")
        elif parsed.path == "/swagger.json":
            self._send(200, json.dumps(SPEC), "application/json")
        elif parsed.path == "/hidden":
            self._send(200, "<html><title>Hidden area</title>internal notes and files</html>")
        elif parsed.path == "/admin":
            self._send(200, "<html><title>Admin panel</title>sign in to manage</html>")
        elif parsed.path == "/backup.zip":
            self._send(200, "PK\x03\x04 fake archive payload", "application/zip")
        elif parsed.path == "/protected":
            self._send(403, "forbidden")
        elif parsed.path == "/robots.txt":
            host = self.headers.get("Host")
            self._send(200, f"User-agent: *\nDisallow: /private\nSitemap: http://{host}/sitemap.xml\n", "text/plain")
        elif parsed.path == "/sitemap.xml":
            host = self.headers.get("Host")
            self._send(200, f"<urlset><url><loc>http://{host}/page?q=sitemap</loc></url></urlset>", "application/xml")
        else:
            self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        if urlsplit(self.path).path == "/graphql":
            self._send(200, json.dumps({"data": {"__schema": {"queryType": {"name": "Query"},
                                                             "types": [{"name": "Query"}]}}}),
                       "application/json")
        else:
            self._send(404, "not found")

    def log_message(self, *args):
        return


@pytest.fixture()
def server():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture()
def fetch():
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(_NoRedirect)

    def _fetch(url, method="GET", headers=None, body=None):
        request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
        try:
            with opener.open(request, timeout=5) as response:
                return {"status": response.status, "headers": dict(response.headers),
                        "body": response.read(200_000).decode("utf-8", "replace"), "error": None}
        except urllib.error.HTTPError as exc:
            return {"status": exc.code, "headers": dict(exc.headers),
                    "body": exc.read().decode("utf-8", "replace"), "error": None}
    return _fetch


class Soft404Handler(BaseHTTPRequestHandler):
    """Every unknown path answers 200 with the same custom error page."""

    def do_GET(self):
        body = f"<html><title>Page not found</title><body>Nothing here: {self.path}</body></html>"
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        return


@pytest.fixture()
def soft_server():
    srv = HTTPServer(("127.0.0.1", 0), Soft404Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_crawl_discovers_pages_forms_and_parameters(server, fetch):
    result = crawl_site(fetch, server, max_pages=10)
    urls = {page["url"] for page in result["pages"]}
    assert server + "/" in urls
    assert any("/page?q=hello" in url for url in urls)
    assert result["forms"] and result["forms"][0]["action"].endswith("/search")
    params = {row["parameter"] for row in result["parameters"]}
    assert {"q", "s"} <= params
    # Off-origin links must never enter the crawl set.
    assert not any("outside.example" in url for url in result["discovered_urls"])


def test_template_matching_flags_env_and_spec(server, fetch):
    responses = []
    for path in ("/.env", "/swagger.json"):
        responses.append({"url": server + path, **fetch(server + path)})
    findings = match_templates(responses)
    ids = {finding["evidence"]["template"] for finding in findings}
    assert "exposed-env" in ids
    assert "openapi-spec" in ids


def test_parse_openapi_spec_and_graphql_result():
    parsed = parse_api_spec(json.dumps(SPEC))
    assert parsed["endpoint_count"] == 2
    assert parsed["servers"] == ["https://api.example.test"]
    assert {row["path"] for row in parsed["endpoints"]} == {"/users/{id}", "/search"}

    introspection = parse_graphql_introspection(json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}, "types": []}}}))
    assert introspection["query_type"] == "Query"


def test_differential_flags_raw_reflection(server, fetch):
    result = verify_parameter(fetch, server + "/page?q=hello", "q", RequestBudget(5))
    assert result["raw_reflection"] is True
    assert result["finding"]["title"] == "Reflected input (possible XSS)"


def test_differential_skips_sensitive_parameters(server, fetch):
    result = verify_parameter(fetch, server + "/page?password=x", "password", RequestBudget(5))
    assert result["status"] == "skipped_sensitive_parameter"


def test_run_active_assessment_end_to_end(server, fetch):
    result = run_active_assessment(fetch, server, max_pages=8, max_params=4, max_requests=60)
    titles = {finding["title"] for finding in result["findings"]}
    assert "Exposed environment configuration (.env)" in titles
    assert "Reflected input (possible XSS)" in titles
    assert "GraphQL introspection enabled" in titles
    assert result["summary"]["api"]["endpoint_count"] == 2
    assert result["summary"]["requests_made"] <= 60


def test_run_active_assessment_respects_request_budget(server, fetch):
    result = run_active_assessment(fetch, server, max_pages=20, max_params=8, max_requests=5)
    assert result["summary"]["requests_made"] <= 5


def test_wordlist_discovery_finds_real_paths(server, fetch):
    result = discover_paths(fetch, server, RequestBudget(40),
                            ["/hidden", "/admin", "/backup.zip", "/protected", "/missing"], max_paths=10)
    paths = {row["path"] for row in result["found"]}
    assert {"/hidden", "/admin", "/backup.zip", "/protected"} <= paths
    assert "/missing" not in paths
    severities = {finding["evidence"]["path"]: finding["severity"] for finding in result["findings"]}
    assert severities["/admin"] == "medium"
    assert severities["/backup.zip"] == "high"
    assert "/protected" not in severities  # a 403 is recorded, not reported as exposed


def test_wordlist_discovery_suppresses_soft_404(soft_server, fetch):
    result = discover_paths(fetch, soft_server, RequestBudget(20),
                            ["/admin", "/anything", "/.env"], max_paths=10)
    assert result["soft_404"]["custom"] is True
    assert result["found"] == []
    assert result["findings"] == []


def test_wordlist_discovery_skips_unsafe_paths(server, fetch):
    result = discover_paths(fetch, server, RequestBudget(20),
                            ["/logout", "/delete-account", "/admin"], max_paths=10)
    assert result["tested"] == 1
    assert {row["path"] for row in result["found"]} == {"/admin"}


def test_wordlist_discovery_respects_budget(server, fetch):
    result = discover_paths(fetch, server, RequestBudget(3),
                            ["/a", "/b", "/c", "/d", "/e"], max_paths=10)
    assert result["exhausted"] is True
    assert result["tested"] <= 3


def test_run_active_assessment_wires_discovery(server, fetch):
    result = run_active_assessment(fetch, server, max_pages=8, max_params=4,
                                   max_requests=120, max_discovery_paths=30)
    discovery = result["summary"]["discovery"]
    assert discovery is not None
    assert discovery["paths_tested"] > 0
    paths = {row["path"] for row in discovery["found"]}
    assert "/admin" in paths
    assert result["summary"]["requests_made"] <= 120


def test_run_active_assessment_wires_supplemental_checks(server, fetch):
    result = run_active_assessment(fetch, server, max_pages=8, max_params=4,
                                   max_requests=80, max_discovery_paths=0)
    check_ids = {finding.get("check_id") for finding in result["findings"]}
    assert "WEB-REDIRECT" in check_ids
    assert result["summary"]["supplemental"]["redirect_tested"] >= 1


def test_bundled_wordlist_loads():
    words = load_wordlist("common")
    assert "/admin" in words
    assert "/.git/config" in words
    assert all(word.startswith("/") and " " not in word for word in words)
    assert len(words) > 100
