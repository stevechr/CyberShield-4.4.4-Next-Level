from app.exposure import assess_origin_exposure, discover_virtual_hosts


def test_vhost_discovery_reports_only_distinct_pages():
    def probe(host, ip, path):
        if host == "admin.bench.test":
            return {"status": 401, "headers": {}, "body": "<title>Admin</title>login"}
        return {"status": 200, "headers": {}, "body": "<title>Main</title>home"}

    rows = discover_virtual_hosts("bench.test", "192.0.2.10", probe)
    assert [row["host"] for row in rows] == ["admin.bench.test"]
    assert rows[0]["status"] == 401


def test_vhost_discovery_ignores_errors_and_redirect_duplicates():
    def probe(host, ip, path):
        if host == "www.bench.test":
            return {"status": 301, "headers": {"Location": "https://bench.test/"}, "body": ""}
        raise OSError("connection refused")

    assert discover_virtual_hosts("bench.test", "192.0.2.10", probe) == []


def test_origin_exposure_needs_a_cdn():
    subdomains = [{"host": "mail.example.com", "addresses": ["203.0.113.9"]},
                  {"host": "api.example.com", "addresses": ["203.0.113.10"]}]
    assert assess_origin_exposure("example.com", ["203.0.113.10"], subdomains,
                                  hosting_provider="DigitalOcean") == []
    rows = assess_origin_exposure("example.com", ["203.0.113.10"], subdomains,
                                  hosting_provider="Cloudflare")
    assert [row["host"] for row in rows] == ["mail.example.com"]
    assert rows[0]["kind"] == "possible_origin"
