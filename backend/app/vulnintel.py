"""Vulnerability intelligence: product/version extraction, CPE matching,
NVD lookups, and EPSS / CISA KEV enrichment.

Every lookup is injected through ``http_get`` so the module stays offline in
tests. A version taken from a banner is a lead, not proof: findings carry
``confidence: medium`` until a human or an authenticated check confirms it.
"""

from __future__ import annotations

import json
import re
import urllib.request
from urllib.parse import quote, urlencode

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

MAX_PRODUCTS = 4
MAX_CVES_PER_PRODUCT = 12
MAX_FINDINGS = 25

# product key -> CPE (vendor, product) pairs used by NVD. First match wins.
CPE_ALIASES: dict[str, tuple[tuple[str, str], ...]] = {
    "apache": (("apache", "http_server"),),
    "nginx": (("f5", "nginx"), ("nginx", "nginx")),
    "php": (("php", "php"),),
    "openssl": (("openssl", "openssl"),),
    "iis": (("microsoft", "internet_information_services"),),
    "tomcat": (("apache", "tomcat"),),
    "lighttpd": (("lighttpd", "lighttpd"),),
    "wordpress": (("wordpress", "wordpress"),),
    "drupal": (("drupal", "drupal"),),
    "joomla": (("joomla", "joomla!"),),
    "jquery": (("jquery", "jquery"),),
    "lodash": (("lodash", "lodash"),),
    "express": (("expressjs", "express"),),
    "moment": (("momentjs", "moment"),),
    "axios": (("axios", "axios"),),
    "bootstrap": (("getbootstrap", "bootstrap"), ("twbs", "bootstrap")),
    "react": (("facebook", "react"),),
    "next": (("vercel", "next.js"),),
    "vue": (("vuejs", "vue"),),
    "laravel": (("laravel", "laravel"),),
    "symfony": (("sensiolabs", "symfony"),),
    "monolog": (("monolog_project", "monolog"),),
    "phpunit": (("phpunit_project", "phpunit"),),
}

_PRODUCT_PATTERNS = (
    (re.compile(r"\bapache(?: httpd)?/([0-9][0-9A-Za-z.\-_]*)", re.I), "apache", "server"),
    (re.compile(r"\bnginx/([0-9][0-9A-Za-z.\-_]*)", re.I), "nginx", "server"),
    (re.compile(r"\b(?:php|hhvm)/([0-9][0-9A-Za-z.\-_]*)", re.I), "php", "x-powered-by"),
    (re.compile(r"\bopenssl/([0-9][0-9A-Za-z.\-_]*)", re.I), "openssl", "server"),
    (re.compile(r"\bmicrosoft-iis/([0-9][0-9A-Za-z.\-_]*)", re.I), "iis", "server"),
    (re.compile(r"\biis/([0-9][0-9A-Za-z.\-_]*)", re.I), "iis", "server"),
    (re.compile(r"\btomcat/([0-9][0-9A-Za-z.\-_]*)", re.I), "tomcat", "server"),
    (re.compile(r"\blighttpd/([0-9][0-9A-Za-z.\-_]*)", re.I), "lighttpd", "server"),
)

_BODY_PATTERNS = (
    (re.compile(r"wordpress[\s/]+([0-9][0-9A-Za-z.\-_]*)", re.I), "wordpress"),
    (re.compile(r"drupal[\s/]+([0-9][0-9A-Za-z.\-_]*)", re.I), "drupal"),
    (re.compile(r"joomla!?[\s/]+([0-9][0-9A-Za-z.\-_]*)", re.I), "joomla"),
    (re.compile(r"jquery[/\s-]?v?([0-9]+\.[0-9]+\.[0-9]+)", re.I), "jquery"),
)

_SAFE_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z._\-]{0,31}$")


def _clean_version(value: str) -> str | None:
    version = (value or "").strip().rstrip(".")
    return version if _SAFE_VERSION_RE.match(version) else None


def extract_products(headers: dict, body: str = "") -> list[dict]:
    """Pull vendor product names and versions out of HTTP headers and HTML."""
    header_blob = " ".join(f"{key}: {value}" for key, value in (headers or {}).items())
    body_low = (body or "")[:200_000]
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for regex, product, source in _PRODUCT_PATTERNS:
        for match in regex.finditer(header_blob):
            version = _clean_version(match.group(1))
            if version and (product, version) not in seen:
                seen.add((product, version))
                found.append({"product": product, "version": version, "source": source})
    for regex, product in _BODY_PATTERNS:
        for match in regex.finditer(body_low):
            version = _clean_version(match.group(1))
            if version and (product, version) not in seen:
                seen.add((product, version))
                found.append({"product": product, "version": version, "source": "html"})
    return found[:MAX_PRODUCTS * 2]


def cpe_candidates(product: str, version: str) -> list[str]:
    """Build exact-version CPE 2.3 names for the known vendor aliases."""
    if not _SAFE_VERSION_RE.match(version or ""):
        return []
    return [f"cpe:2.3:a:{vendor}:{name}:{version}:*:*:*:*:*:*:*"
            for vendor, name in CPE_ALIASES.get(product, ((product, product),))]


def _severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _best_metric(metrics: dict) -> dict:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key) or []
        if rows:
            data = rows[0].get("cvssData") or {}
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                return {"score": float(score),
                        "vector": str(data.get("vectorString") or ""),
                        "severity": str(data.get("baseSeverity") or rows[0].get("baseSeverity") or _severity(float(score))).lower()}
    return {"score": 0.0, "vector": "", "severity": "info"}


def parse_nvd(payload: str, product: str = "", version: str = "") -> list[dict]:
    """Normalize an NVD API 2.0 response into flat CVE rows."""
    try:
        data = json.loads(payload or "{}")
    except (TypeError, ValueError):
        return []
    rows = []
    for item in (data.get("vulnerabilities") or [])[:MAX_CVES_PER_PRODUCT * 2]:
        cve = (item or {}).get("cve") or {}
        cve_id = str(cve.get("id") or "")
        if not cve_id.startswith("CVE-"):
            continue
        descriptions = cve.get("descriptions") or []
        description = next((d.get("value") for d in descriptions if d.get("lang") == "en"), "")
        metric = _best_metric(cve.get("metrics") or {})
        references = [str(ref.get("url")) for ref in (cve.get("references") or []) if ref.get("url")][:8]
        patch_refs = [str(ref.get("url")) for ref in (cve.get("references") or [])
                      if ref.get("url") and any("patch" in str(tag).lower() for tag in (ref.get("tags") or []))][:4]
        rows.append({
            "cve": cve_id,
            "product": product,
            "version": version,
            "score": metric["score"],
            "severity": metric["severity"] or _severity(metric["score"]),
            "vector": metric["vector"],
            "description": re.sub(r"\s+", " ", str(description or ""))[:600],
            "published": str(cve.get("published") or "")[:10],
            "references": references,
            "patch_references": patch_refs,
        })
    return rows


def _default_http_get(url: str, headers: dict | None = None, timeout: float = 8.0) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "CybersoftShield-VulnIntel/1.0", **(headers or {})})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read(4_000_000).decode("utf-8", "replace")


def query_nvd(cpe: str, http_get=_default_http_get, api_key: str | None = None,
              limit: int = MAX_CVES_PER_PRODUCT) -> list[dict]:
    """Ask NVD for CVEs matching one exact CPE. Returns [] on any failure."""
    url = f"{NVD_API}?{urlencode({'cpeName': cpe, 'resultsPerPage': limit})}"
    headers = {"apiKey": api_key} if api_key else None
    try:
        payload = http_get(url, headers) if headers else http_get(url)
    except Exception:
        return []
    return parse_nvd(payload)


def fetch_epss(cve_ids: list[str], http_get=_default_http_get) -> dict[str, dict]:
    """Fetch EPSS probability and percentile for up to 50 CVEs."""
    ids = [cve for cve in dict.fromkeys(cve_ids) if cve][:50]
    if not ids:
        return {}
    url = f"{EPSS_API}?{urlencode({'cve': ','.join(ids), 'limit': len(ids)})}"
    try:
        data = json.loads(http_get(url) or "{}")
    except Exception:
        return {}
    scores = {}
    for row in data.get("data") or []:
        cve = str((row or {}).get("cve") or "")
        if cve:
            try:
                scores[cve] = {"epss": round(float(row.get("epss")), 4),
                               "percentile": round(float(row.get("percentile")), 4),
                               "date": str(row.get("date") or "")[:10]}
            except (TypeError, ValueError):
                continue
    return scores


def fetch_kev(http_get=_default_http_get) -> set[str]:
    """Fetch the CISA Known Exploited Vulnerabilities catalog as a CVE set."""
    try:
        data = json.loads(http_get(KEV_URL) or "{}")
    except Exception:
        return set()
    return {str(row.get("cveID")) for row in (data.get("vulnerabilities") or [])
            if str(row.get("cveID") or "").startswith("CVE-")}


def _cve_finding(row: dict, product: str, version: str) -> dict | None:
    if row["severity"] == "info" and not row["score"]:
        return None
    evidence = {
        "cve": row["cve"],
        "product": product,
        "version": version,
        "cvss": row["score"],
        "cvss_vector": row["vector"],
        "epss": row.get("epss"),
        "epss_percentile": row.get("percentile"),
        "known_exploited": bool(row.get("kev")),
        "published": row.get("published"),
        "references": row.get("references", [])[:5],
    }
    if row.get("patch_references"):
        evidence["patch_references"] = row["patch_references"]
    title = f"{row['cve']} affects {product} {version}"
    if row.get("kev"):
        title += " (known exploited)"
    description = row.get("description") or "NVD describes a vulnerability in this product version."
    if row.get("epss") is not None:
        description += f" EPSS {row['epss'] * 100:.1f}% (percentile {row.get('percentile', 0) * 100:.0f})."
    if row.get("kev"):
        description += " Listed in CISA KEV, so exploitation has been observed."
    return {
        "fingerprint": f"intel:{row['cve']}:{product}:{version}",
        "check_id": "INTEL-CVE",
        "category": "Vulnerability Intelligence",
        "severity": row["severity"],
        "confidence": "medium",
        "title": title,
        "description": description,
        "evidence": evidence,
        "recommendation": f"Update {product} to a supported, patched version and verify the fixed release for {row['cve']}.",
    }


def assess_products(products: list[dict], http_get=_default_http_get,
                    api_key: str | None = None, max_products: int = MAX_PRODUCTS,
                    min_cvss: float = 0.0, enrich: bool = True) -> dict:
    """Match product versions to CVEs and enrich with EPSS and KEV.

    Returns ``{"products", "cves", "findings", "kev_checked", "epss_checked"}``.
    """
    matched: dict[str, dict] = {}
    queried: list[dict] = []
    for product in (products or [])[:max_products]:
        name, version = str(product.get("product") or ""), str(product.get("version") or "")
        if not name or not version:
            continue
        rows: list[dict] = []
        for cpe in cpe_candidates(name, version):
            rows = query_nvd(cpe, http_get=http_get, api_key=api_key)
            queried.append({"product": name, "version": version, "cpe": cpe, "matches": len(rows)})
            if rows:
                break
        for row in rows:
            row["product"], row["version"] = name, version
            matched.setdefault(row["cve"], row)

    cves = list(matched.values())
    kev_checked = epss_checked = False
    if enrich and cves:
        kev = fetch_kev(http_get=http_get)
        kev_checked = True
        epss = fetch_epss([row["cve"] for row in cves], http_get=http_get)
        epss_checked = True
        for row in cves:
            row["kev"] = row["cve"] in kev
            score = epss.get(row["cve"]) or {}
            row["epss"] = score.get("epss")
            row["percentile"] = score.get("percentile")

    cves.sort(key=lambda row: (bool(row.get("kev")), row.get("epss") or 0, row["score"]), reverse=True)
    findings = []
    for row in cves:
        if row["score"] < min_cvss:
            continue
        finding = _cve_finding(row, row["product"], row["version"])
        if finding:
            findings.append(finding)
        if len(findings) >= MAX_FINDINGS:
            break
    return {"products": queried, "cves": cves, "findings": findings,
            "kev_checked": kev_checked, "epss_checked": epss_checked}

# ---------------------------------------------------------------------------
# CMS component (plugin/theme) CVE enrichment
# ---------------------------------------------------------------------------

# Slugs whose NVD vendor/product names are known. Everything else falls back to
# the slug itself, which is how most WordPress plugins are published.
COMPONENT_ALIASES: dict[str, tuple[str, str]] = {
    "elementor": ("elementor", "elementor"),
    "woocommerce": ("woocommerce", "woocommerce"),
    "contact-form-7": ("contact-form-7", "contact_form_7"),
    "wordpress-seo": ("yoast", "wordpress_seo"),
    "jetpack": ("jetpack", "jetpack"),
    "akismet": ("akismet", "akismet"),
    "revslider": ("revslider", "revslider"),
    "layerslider": ("layerslider", "layerslider"),
    "duplicator": ("duplicator", "duplicator"),
    "wp-file-manager": ("wp-file-manager", "wp-file-manager"),
}


def component_cpe_candidates(slug: str, version: str) -> list[str]:
    """Build exact-version CPE names for one CMS plugin or theme."""
    slug = (slug or "").strip().lower()
    if not slug or not version:
        return []
    vendor, product = COMPONENT_ALIASES.get(slug, (slug, slug.replace("-", "_")))
    return [f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"]


def assess_components(components: list[dict], http_get=_default_http_get,
                      api_key: str | None = None, max_components: int = 3,
                      enrich: bool = True) -> dict:
    """Match plugin/theme versions to CVEs and enrich them with EPSS and KEV."""
    pairs: list[tuple[str, str, dict]] = []
    seen_cves: set[str] = set()
    for component in (components or [])[:max_components]:
        slug = str(component.get("slug") or component.get("name") or "").strip().lower()
        version = _clean_version(str(component.get("version") or ""))
        if not slug or not version:
            continue
        for cpe in component_cpe_candidates(slug, version):
            for row in query_nvd(cpe, http_get=http_get, api_key=api_key):
                if row["cve"] in seen_cves:
                    continue
                seen_cves.add(row["cve"])
                pairs.append((slug, version, row))
    cve_ids = [row["cve"] for _slug, _version, row in pairs][:20]
    epss: dict[str, dict] = {}
    kev: set[str] = set()
    if enrich and cve_ids:
        try:
            epss = fetch_epss(cve_ids, http_get=http_get)
        except Exception:
            epss = {}
        try:
            kev = fetch_kev(http_get=http_get)
        except Exception:
            kev = set()
    findings = []
    for slug, version, row in pairs:
        row = dict(row)
        if row["cve"] in epss:
            row["epss"] = epss[row["cve"]].get("epss")
            row["percentile"] = epss[row["cve"]].get("percentile")
        row["kev"] = row["cve"] in kev
        finding = _cve_finding(row, slug, version)
        if finding:
            findings.append(finding)
    return {"components_checked": min(len(components or []), max_components),
            "cves": len(pairs), "findings": findings,
            "epss_checked": len(epss), "kev_checked": bool(kev)}
