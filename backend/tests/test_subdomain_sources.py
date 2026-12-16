from app import surface as surface_mod
from app import subdomain_sources as ss


def _getter(payloads):
    def http_get(url):
        for needle, body in payloads.items():
            if needle in url:
                return body
        raise OSError("no source for " + url)
    return http_get


def test_clean_hosts_filters_foreign_and_malformed():
    values = ["a.example.com", "*.b.example.com", "EXAMPLE.com.", "evil.com",
              "a..example.com", "x.example.com.evil.com", "-bad.example.com"]
    assert ss.clean_hosts("example.com", values) == ["a.example.com", "b.example.com"]


def test_crtsh_parses_name_value_lines():
    payload = '[{"name_value":"a.example.com\\nb.example.com","common_name":"example.com"}]'
    assert ss.source_crtsh("example.com", lambda url: payload, 5) == ["a.example.com", "b.example.com"]


def test_each_source_parser():
    getter = _getter({
        "otx.alienvault.com": '{"passive_dns":[{"hostname":"api.example.com"}]}',
        "hackertarget": "shop.example.com,1.2.3.4\nmail.example.com,1.2.3.5\nerror check your input\n",
        "certspotter": '[{"dns_names":["dev.example.com","*.dev.example.com"]}]',
        "urlscan": '{"results":[{"page":{"domain":"www.example.com"}}]}',
        "rapiddns": "<table><tr><td>cdn.example.com</td><td>1.2.3.4</td></tr></table>",
    })
    assert ss.source_alienvault("example.com", getter, 5) == ["api.example.com"]
    assert ss.source_hackertarget("example.com", getter, 5) == ["shop.example.com", "mail.example.com"]
    assert ss.source_certspotter("example.com", getter, 5) == ["dev.example.com"]
    assert ss.source_urlscan("example.com", getter, 5) == ["www.example.com"]
    assert ss.source_rapiddns("example.com", getter, 5) == ["cdn.example.com"]


def test_enumerate_passive_merges_sources_and_survives_a_dead_one():
    getter = _getter({
        "crt.sh": '[{"name_value":"a.example.com\\nshared.example.com"}]',
        "hackertarget": "shared.example.com,1.2.3.4\nb.example.com,1.2.3.5\n",
    })
    result = ss.enumerate_passive("example.com", http_get=getter, timeout=5,
                                  sources=["crt.sh", "hackertarget", "certspotter"])
    hosts = {row["host"]: row["sources"] for row in result["hosts"]}
    assert hosts["a.example.com"] == ["crt.sh"]
    assert hosts["shared.example.com"] == ["crt.sh", "hackertarget"]
    assert hosts["b.example.com"] == ["hackertarget"]
    assert result["source_status"]["certspotter"] == {"status": "error", "error": "OSError", "found": 0}
    assert result["source_status"]["crt.sh"] == {"status": "ok", "found": 2}
    assert result["total"] == 3


def test_enumerate_passive_truncates_without_losing_the_total():
    getter = _getter({"crt.sh": '[{"name_value":"a.example.com\\nb.example.com"}]'})
    result = ss.enumerate_passive("example.com", http_get=getter, timeout=5, limit=1,
                                  sources=["crt.sh"])
    assert len(result["hosts"]) == 1
    assert result["total"] == 2
    assert result["truncated"] is True


def test_surface_merges_passive_hosts_with_their_sources(monkeypatch):
    monkeypatch.setattr(surface_mod, "_resolver", lambda timeout=3: object())
    monkeypatch.setattr(surface_mod, "enumerate_dns",
                        lambda domain, resolver=None, timeout=3: {"A": ["1.2.3.4"], "AAAA": []})
    monkeypatch.setattr(surface_mod, "lookup_asn", lambda *args, **kwargs: None)
    monkeypatch.setattr(surface_mod, "discover_subdomains", lambda *args, **kwargs: [
        {"host": "known.example.com", "addresses": ["1.2.3.4"], "public": True}])
    monkeypatch.setattr(surface_mod, "enumerate_passive", lambda *args, **kwargs: {
        "hosts": [{"host": "passive.example.com", "sources": ["crt.sh", "urlscan"]},
                  {"host": "known.example.com", "sources": ["urlscan"]}],
        "total": 2, "truncated": False, "source_status": {"crt.sh": {"status": "ok", "found": 1}},
        "sources": ["crt.sh", "urlscan"], "note": ""})

    result = surface_mod.discover_surface(
        "example.com", include_passive=True, http_get=lambda url: "",
        resolve=lambda host: ["1.2.3.4"] if host == "passive.example.com" else [])
    assert result["passive_checked"] is True
    rows = {row["host"]: row for row in result["subdomains"]}
    assert rows["passive.example.com"] == {"host": "passive.example.com", "addresses": ["1.2.3.4"],
                                           "public": True, "sources": ["crt.sh", "urlscan"]}
    # A host found by both the wordlist and a passive source keeps every source.
    assert rows["known.example.com"]["sources"] == ["urlscan", "wordlist"]
    assert result["passive_source_status"]["source_status"]["crt.sh"]["found"] == 1


def test_subdomains_endpoint(monkeypatch):
    monkeypatch.setattr(surface_mod, "discover_surface", lambda *args, **kwargs: {
        "domain": "example.com",
        "subdomains": [{"host": "a.example.com", "addresses": ["1.2.3.4"], "public": True,
                        "sources": ["crt.sh"]}],
        "addresses": ["1.2.3.4"], "asn": [], "passive_source_status": {"source_status": {}},
        "ct_checked": True, "ct_names": 1,
    })
    from app.main import app
    from fastapi.testclient import TestClient

    with TestClient(app, base_url="http://localhost") as client:
        response = client.post("/api/tools/subdomains", json={"domain": "example.com"})
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["count"] == 1
        assert body["sources"] == ["crt.sh"]
        assert body["subdomains"][0]["host"] == "a.example.com"
        assert client.post("/api/tools/subdomains", json={"domain": "http://example.com/x"}).status_code == 422
