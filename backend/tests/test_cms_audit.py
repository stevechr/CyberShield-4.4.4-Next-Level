"""CMS and dependency inventory tests, fully offline."""
import json

from app.cms_audit import (
    audit_cms,
    dependency_products,
    fingerprint,
    parse_composer_lock,
    parse_package_json,
    wordpress_inventory,
)

WP_HOME = (
    '<html><head><meta name="generator" content="WordPress 6.4.2">'
    '<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.1">'
    '<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8.4"></script>'
    '</head><body></body></html>'
)


def test_fingerprint_detects_wordpress_and_generator():
    result = fingerprint({"server": "nginx"}, WP_HOME)
    assert result["generator"] == "WordPress 6.4.2"
    assert result["cms"][0]["name"] == "WordPress"
    assert result["cms"][0]["confidence"] == "high"


def test_wordpress_inventory_extracts_plugins_and_themes():
    inventory = wordpress_inventory(WP_HOME)
    assert inventory["plugins"] == [{"name": "contact-form-7", "version": "5.8.4"}]
    assert inventory["themes"] == [{"name": "twentytwentyfour", "version": "1.1"}]


def test_parse_package_json_reads_dependencies():
    rows = parse_package_json(json.dumps({"dependencies": {"jquery": "^3.7.1", "lodash": "~4.17.21"},
                                          "devDependencies": {"jest": "29.0.0"}}))
    assert {"name": "jquery", "version": "3.7.1", "ecosystem": "npm", "section": "dependencies"} in rows
    assert any(row["name"] == "lodash" and row["version"] == "4.17.21" for row in rows)


def test_parse_composer_lock_reads_packages():
    payload = json.dumps({"packages": [{"name": "monolog/monolog", "version": "2.9.1"}],
                          "packages-dev": [{"name": "phpunit/phpunit", "version": "9.6.0"}]})
    rows = parse_composer_lock(payload)
    assert {row["name"] for row in rows} == {"monolog/monolog", "phpunit/phpunit"}
    assert all(row["ecosystem"] == "composer" for row in rows)


def test_dependency_products_maps_known_packages():
    products = dependency_products([{"name": "jquery", "version": "3.7.1"},
                                     {"name": "laravel/framework", "version": "10.0.0"},
                                     {"name": "unknown-package", "version": "1.0.0"}])
    assert products == [{"product": "jquery", "version": "3.7.1", "source": "dependency"},
                        {"product": "laravel", "version": "10.0.0", "source": "dependency"}]


def fake_fetch(routes):
    calls = []

    def _fetch(url, method="GET", headers=None, body=None):
        calls.append(url)
        for suffix, response in routes.items():
            if url.endswith(suffix):
                return response
        return {"status": 404, "headers": {}, "body": "not found"}
    _fetch.calls = calls
    return _fetch


def test_audit_cms_reports_real_exposures():
    fetch = fake_fetch({
        "/package.json": {"status": 200, "headers": {}, "body": json.dumps({"dependencies": {"jquery": "3.7.1"}})},
        "/composer.json": {"status": 404, "headers": {}, "body": ""},
        "/composer.lock": {"status": 404, "headers": {}, "body": ""},
        "/wp-json/wp/v2/users": {"status": 200, "headers": {}, "body": json.dumps([{"slug": "admin"}])},
        "/xmlrpc.php": {"status": 405, "headers": {}, "body": "XML-RPC server accepts POST requests only."},
        "/wp-content/debug.log": {"status": 200, "headers": {}, "body": "PHP Fatal error: boom\nstack trace"},
    })
    result = audit_cms(fetch, "https://target.test", root_body=WP_HOME, max_requests=10)
    titles = {finding["title"] for finding in result["findings"]}
    assert "WordPress user enumeration is enabled" in titles
    assert "WordPress XML-RPC is enabled" in titles
    assert "WordPress debug log is publicly readable" in titles
    assert "Dependency manifest is publicly readable: /package.json" in titles
    assert result["products"] == [{"product": "jquery", "version": "3.7.1", "source": "npm"}]
    assert result["requests"] <= 10


def test_audit_cms_respects_the_request_cap():
    fetch = fake_fetch({})
    result = audit_cms(fetch, "https://target.test", root_body=WP_HOME, max_requests=2)
    assert result["requests"] == 2
    assert len(fetch.calls) == 2
