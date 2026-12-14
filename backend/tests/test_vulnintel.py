"""Vulnerability-intelligence tests, fully offline with fake HTTP."""
import json

from app.vulnintel import (
    assess_components,
    assess_products,
    component_cpe_candidates,
    cpe_candidates,
    extract_products,
    fetch_epss,
    fetch_kev,
    parse_nvd,
    query_nvd,
)


def test_component_cpe_candidates_uses_known_alias():
    assert component_cpe_candidates("elementor", "3.5.0") == [
        "cpe:2.3:a:elementor:elementor:3.5.0:*:*:*:*:*:*:*"]
    assert component_cpe_candidates("my-plugin", "1.2") == [
        "cpe:2.3:a:my-plugin:my_plugin:1.2:*:*:*:*:*:*:*"]
    assert component_cpe_candidates("", "1.0") == []


def test_assess_components_queries_nvd_per_component():
    urls = []

    def http_get(url, headers=None, timeout=8.0):
        urls.append(url)
        return json.dumps({"vulnerabilities": []})

    result = assess_components([{"slug": "elementor", "version": "3.5.0"}],
                               http_get=http_get, enrich=False)
    assert result["components_checked"] == 1
    assert result["cves"] == 0 and result["findings"] == []
    assert any("cpeName" in url and "elementor" in url for url in urls)

NVD_PAYLOAD = json.dumps({
    "vulnerabilities": [{
        "cve": {
            "id": "CVE-2021-23017",
            "published": "2021-06-01T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "An off-by-one in nginx resolver."},
                             {"lang": "es", "value": "otro"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {
                "baseScore": 9.8, "baseSeverity": "CRITICAL",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
            "references": [
                {"url": "https://nginx.org/en/security_advisories.html", "tags": ["Vendor Advisory"]},
                {"url": "https://example.test/fix", "tags": ["Patch"]},
            ],
        }
    }]
})

EPSS_PAYLOAD = json.dumps({"data": [
    {"cve": "CVE-2021-23017", "epss": "0.94321", "percentile": "0.99512", "date": "2026-12-14"}
]})

KEV_PAYLOAD = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2021-23017"}, {"cveID": "CVE-2020-0001"}
]})


def routing_http_get(url, headers=None):
    if "services.nvd.nist.gov" in url:
        return NVD_PAYLOAD
    if "api.first.org" in url:
        return EPSS_PAYLOAD
    if "known_exploited" in url:
        return KEV_PAYLOAD
    raise AssertionError(f"unexpected URL {url}")


def test_extract_products_from_headers_and_html():
    products = extract_products(
        {"server": "nginx/1.18.0 (Ubuntu)", "x-powered-by": "PHP/7.4.3"},
        '<meta name="generator" content="WordPress 6.4.2">'
        '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>',
    )
    pairs = {(row["product"], row["version"]) for row in products}
    assert ("nginx", "1.18.0") in pairs
    assert ("php", "7.4.3") in pairs
    assert ("wordpress", "6.4.2") in pairs


def test_extract_products_rejects_unsafe_versions():
    assert extract_products({"server": "nginx/<script>"}) == []
    assert extract_products({}) == []


def test_cpe_candidates_use_known_vendor_aliases():
    nginx = cpe_candidates("nginx", "1.18.0")
    assert "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*" in nginx
    assert "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*" in nginx
    assert cpe_candidates("nginx", "1.18/0") == []


def test_parse_nvd_normalizes_metrics_and_references():
    rows = parse_nvd(NVD_PAYLOAD, "nginx", "1.18.0")
    assert len(rows) == 1
    row = rows[0]
    assert row["cve"] == "CVE-2021-23017"
    assert row["score"] == 9.8
    assert row["severity"] == "critical"
    assert row["vector"].startswith("CVSS:3.1")
    assert row["description"] == "An off-by-one in nginx resolver."
    assert row["patch_references"] == ["https://example.test/fix"]


def test_parse_nvd_survives_bad_payload():
    assert parse_nvd("not json") == []
    assert parse_nvd("{}") == []


def test_query_nvd_builds_cpe_url_and_returns_rows():
    seen = {}

    def http_get(url):
        seen["url"] = url
        return NVD_PAYLOAD

    rows = query_nvd("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", http_get=http_get)
    assert len(rows) == 1
    assert "cpeName=cpe%3A2.3%3Aa%3Af5%3Anginx%3A1.18.0" in seen["url"]
    assert "resultsPerPage=" in seen["url"]


def test_query_nvd_returns_empty_on_failure():
    def http_get(url):
        raise OSError("offline")

    assert query_nvd("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", http_get=http_get) == []


def test_fetch_epss_and_kev_parse_payloads():
    epss = fetch_epss(["CVE-2021-23017"], http_get=routing_http_get)
    assert epss["CVE-2021-23017"]["epss"] == 0.9432
    assert epss["CVE-2021-23017"]["percentile"] == 0.9951
    kev = fetch_kev(http_get=routing_http_get)
    assert "CVE-2021-23017" in kev
    assert "CVE-2020-0001" in kev


def test_assess_products_end_to_end():
    result = assess_products(
        [{"product": "nginx", "version": "1.18.0", "source": "server"}],
        http_get=routing_http_get,
    )
    assert result["kev_checked"] is True
    assert result["epss_checked"] is True
    assert len(result["cves"]) == 1
    finding = result["findings"][0]
    assert finding["severity"] == "critical"
    assert finding["evidence"]["known_exploited"] is True
    assert finding["evidence"]["epss"] == 0.9432
    assert "(known exploited)" in finding["title"]


def test_assess_products_dedupes_the_same_cve():
    result = assess_products(
        [{"product": "nginx", "version": "1.18.0"},
         {"product": "nginx", "version": "1.18.1"}],
        http_get=routing_http_get,
    )
    assert [row["cve"] for row in result["cves"]].count("CVE-2021-23017") == 1


def test_assess_products_survives_network_failure():
    def http_get(url, headers=None):
        raise OSError("offline")

    result = assess_products([{"product": "nginx", "version": "1.18.0"}], http_get=http_get)
    assert result["cves"] == []
    assert result["findings"] == []
