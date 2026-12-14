"""CMS, theme/plugin and dependency inventory.

Reads only public responses: generator tags, asset URLs, and exposed manifests
(package.json, composer.lock). It never logs in, uploads, or edits content.
Dependency versions are handed to the vulnerability-intelligence engine.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

MAX_CMS_REQUESTS = 12

_CMS_MARKERS = {
    "WordPress": ("wp-content/", "wp-includes/", "wp-json"),
    "Drupal": ("sites/default/files", "drupal.settings", "/core/misc/drupal"),
    "Joomla": ("/media/jui/", "option=com_"),
    "Moodle": ("/theme/boost/", "moodle", "m.str"),
    "Laravel": ("laravel_session", "whoops"),
    "Next.js": ("__next_data__", "/_next/static/"),
    "React": ("data-reactroot", "react-dom"),
}
_GENERATOR_RE = re.compile(r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']""", re.I)
_WP_ASSET_RE = re.compile(r"""/wp-content/(plugins|themes)/([A-Za-z0-9._-]+)/[^"'?\s]*?(?:\?ver=([0-9][0-9A-Za-z.\-_]*))?["']""", re.I)
_VERSION_RE = re.compile(r"([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[0-9A-Za-z.\-_]*)?)")

_PACKAGE_TO_PRODUCT = {
    "jquery": "jquery", "lodash": "lodash", "express": "express", "moment": "moment",
    "axios": "axios", "bootstrap": "bootstrap", "react": "react", "next": "next",
    "vue": "vue", "laravel/framework": "laravel", "symfony/http-kernel": "symfony",
    "monolog/monolog": "monolog", "phpunit/phpunit": "phpunit",
}


def fingerprint(headers: dict, body: str) -> dict:
    """Identify a CMS from headers, HTML and generator metadata."""
    header_blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()).lower()
    body_low = (body or "")[:200_000].lower()
    generator = ""
    match = _GENERATOR_RE.search(body or "")
    if match:
        generator = match.group(1)[:120]
    names = []
    for name, markers in _CMS_MARKERS.items():
        hits = [marker for marker in markers if marker in body_low or marker in header_blob]
        if hits:
            confident = len(hits) >= 2 or generator.lower().startswith(name.lower())
            names.append({"name": name, "confidence": "high" if confident else "medium",
                          "evidence": hits[:3]})
    return {"cms": names, "generator": generator}


def wordpress_inventory(body: str) -> dict:
    """Extract plugin/theme slugs and versions from wp-content asset URLs."""
    plugins: dict[str, str] = {}
    themes: dict[str, str] = {}
    for kind, slug, version in _WP_ASSET_RE.findall(body or ""):
        bucket = plugins if kind.lower() == "plugins" else themes
        slug = slug.lower()
        if slug and version and slug not in bucket:
            bucket[slug] = version[:32]
        elif slug and slug not in bucket:
            bucket[slug] = ""
    return {"plugins": [{"name": key, "version": value} for key, value in plugins.items()][:50],
            "themes": [{"name": key, "version": value} for key, value in themes.items()][:20]}


def _clean_version(value: str) -> str:
    value = str(value or "").strip()
    match = _VERSION_RE.search(value)
    return match.group(1)[:32] if match else ""


def parse_package_json(text: str) -> list[dict]:
    try:
        data = json.loads(text or "{}")
    except (TypeError, ValueError):
        return []
    rows = []
    for section in ("dependencies", "devDependencies"):
        for name, version in (data.get(section) or {}).items():
            clean = _clean_version(version)
            if clean:
                rows.append({"name": str(name)[:100], "version": clean, "ecosystem": "npm", "section": section})
    return rows[:200]


def parse_composer_lock(text: str) -> list[dict]:
    try:
        data = json.loads(text or "{}")
    except (TypeError, ValueError):
        return []
    rows = []
    for section in ("packages", "packages-dev"):
        for item in data.get(section) or []:
            if isinstance(item, dict) and item.get("name") and item.get("version"):
                clean = _clean_version(str(item["version"]))
                if clean:
                    rows.append({"name": str(item["name"])[:100], "version": clean,
                                 "ecosystem": "composer", "section": section})
    return rows[:200]


def dependency_products(dependencies: list[dict]) -> list[dict]:
    """Map known packages to the product keys used by vulnerability intelligence."""
    rows = []
    seen = set()
    for item in dependencies or []:
        key = str(item.get("name") or "").lower()
        product = _PACKAGE_TO_PRODUCT.get(key) or _PACKAGE_TO_PRODUCT.get(key.split("/")[-1])
        if product and product not in seen:
            seen.add(product)
            rows.append({"product": product, "version": item["version"], "source": item.get("ecosystem") or "dependency"})
    return rows[:8]


def audit_cms(fetch, base_url: str, root_body: str = "", root_headers: dict | None = None,
              max_requests: int = MAX_CMS_REQUESTS) -> dict:
    """Fingerprint the CMS, inventory plugins/themes, and read exposed manifests."""
    base = base_url.rstrip("/") + "/"
    fp = fingerprint(root_headers or {}, root_body or "")
    names = {row["name"] for row in fp["cms"]}
    inventory = wordpress_inventory(root_body or "") if "WordPress" in names else {"plugins": [], "themes": []}
    dependencies: list[dict] = []
    exposures: list[dict] = []
    findings: list[dict] = []
    requests = 0

    def probe(path: str) -> dict | None:
        nonlocal requests
        if requests >= max_requests:
            return None
        requests += 1
        try:
            return fetch(urljoin(base, path.lstrip("/")), method="GET") or {}
        except Exception:
            return None

    def status_of(response: dict | None) -> int | None:
        return (response or {}).get("status")

    def text_of(response: dict | None) -> str:
        return str((response or {}).get("body") or "")

    for path in ("package.json", "composer.json", "composer.lock"):
        response = probe(path)
        if status_of(response) != 200:
            continue
        body = text_of(response)
        parsed = (parse_package_json(body) if path == "package.json"
                  else parse_composer_lock(body) if path == "composer.lock"
                  else [])
        if path == "composer.json" and not parsed:
            try:
                manifest = json.loads(body)
                parsed = [{"name": name, "version": _clean_version(version), "ecosystem": "composer"}
                          for name, version in (manifest.get("require") or {}).items()
                          if _clean_version(version)]
            except (TypeError, ValueError):
                parsed = []
        exposures.append({"path": "/" + path, "status": 200, "entries": len(parsed)})
        dependencies.extend(parsed)
        if parsed:
            findings.append({
                "fingerprint": f"cms:manifest:{path}", "check_id": "CMS-MANIFEST",
                "category": "CMS and Dependencies", "severity": "low", "confidence": "high",
                "title": f"Dependency manifest is publicly readable: /{path}",
                "description": "The manifest lists exact package versions, which helps an attacker match known CVEs.",
                "evidence": {"path": "/" + path, "packages": len(parsed),
                             "sample": [row["name"] for row in parsed[:8]]},
                "recommendation": "Remove manifests from the web root or block them at the server.",
            })

    if "WordPress" in names:
        users = probe("wp-json/wp/v2/users")
        try:
            user_rows = json.loads(text_of(users)) if status_of(users) == 200 else []
        except (TypeError, ValueError):
            user_rows = []
        slugs = [str(row.get("slug"))[:50] for row in user_rows if isinstance(row, dict) and row.get("slug")]
        if slugs:
            findings.append({
                "fingerprint": "cms:wp-users", "check_id": "CMS-WP", "category": "CMS and Dependencies",
                "severity": "medium", "confidence": "high",
                "title": "WordPress user enumeration is enabled",
                "description": "The REST API exposes usernames, which makes password guessing easier.",
                "evidence": {"path": "/wp-json/wp/v2/users", "users": slugs[:10]},
                "recommendation": "Disable the users endpoint for anonymous requests or use a plugin that blocks enumeration.",
            })
        xmlrpc = probe("xmlrpc.php")
        if status_of(xmlrpc) in (200, 405) and "xml-rpc" in text_of(xmlrpc).lower():
            findings.append({
                "fingerprint": "cms:wp-xmlrpc", "check_id": "CMS-WP", "category": "CMS and Dependencies",
                "severity": "low", "confidence": "high",
                "title": "WordPress XML-RPC is enabled",
                "description": "XML-RPC is reachable and is commonly abused for brute force and pingback abuse.",
                "evidence": {"path": "/xmlrpc.php", "status": status_of(xmlrpc)},
                "recommendation": "Disable XML-RPC if it is not required, or block it at the web server.",
            })
        for log_path in ("wp-content/debug.log", "wp-content/uploads/debug.log"):
            log = probe(log_path)
            body = text_of(log).lower()
            if status_of(log) == 200 and any(marker in body for marker in ("stack trace", "php fatal", "warning:", "error:")):
                findings.append({
                    "fingerprint": f"cms:log:{log_path}", "check_id": "CMS-EXPOSURE",
                    "category": "CMS and Dependencies", "severity": "high", "confidence": "high",
                    "title": "WordPress debug log is publicly readable",
                    "description": "The debug log can leak file paths, database errors, and secrets.",
                    "evidence": {"path": "/" + log_path, "status": 200, "bytes": len(body)},
                    "recommendation": "Disable WP_DEBUG_LOG in production, delete the file, and block log files at the server.",
                })
        if inventory["plugins"]:
            findings.append({
                "fingerprint": "cms:wp-plugins", "check_id": "CMS-WP", "category": "CMS and Dependencies",
                "severity": "info", "confidence": "high",
                "title": f"WordPress plugin/theme inventory: {len(inventory['plugins'])} plugins, {len(inventory['themes'])} themes",
                "description": "Visible asset paths disclose installed extensions and some versions.",
                "evidence": {"plugins": inventory["plugins"][:20], "themes": inventory["themes"][:10]},
                "recommendation": "Remove unused plugins/themes and keep every remaining extension updated.",
            })

    for path in ("CHANGELOG.txt", "core/CHANGELOG.txt", "administrator/manifests/files/joomla.xml", "lib/upgrade.txt"):
        if not names & {"Drupal", "Joomla", "Moodle"}:
            break
        response = probe(path)
        if status_of(response) == 200:
            match = _VERSION_RE.search(text_of(response)[:5000])
            if match:
                findings.append({
                    "fingerprint": f"cms:version:{path}", "check_id": "CMS-VERSION",
                    "category": "CMS and Dependencies", "severity": "info", "confidence": "medium",
                    "title": f"CMS version file is readable: /{path}",
                    "description": "A version file is publicly served and discloses the CMS release.",
                    "evidence": {"path": "/" + path, "version": match.group(1)[:32]},
                    "recommendation": "Block changelog and manifest files at the web server and keep the CMS patched.",
                })

    if fp["generator"]:
        findings.append({
            "fingerprint": "cms:generator", "check_id": "CMS-VERSION", "category": "CMS and Dependencies",
            "severity": "info", "confidence": "high",
            "title": "CMS generator metadata is exposed",
            "description": "The HTML generator tag discloses the CMS and sometimes its version.",
            "evidence": {"generator": fp["generator"]},
            "recommendation": "Remove generator metadata if you do not rely on it for support tooling.",
        })

    return {"cms": fp["cms"], "generator": fp["generator"], "inventory": inventory,
            "dependencies": dependencies[:200], "products": dependency_products(dependencies),
            "exposures": exposures, "requests": requests, "findings": findings}
