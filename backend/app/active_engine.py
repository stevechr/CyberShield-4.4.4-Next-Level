"""Bounded, evidence-based active web assessment.

This module is transport agnostic: the caller supplies a ``fetch`` callable::

    fetch(url, method="GET", headers=None, body=None) -> {
        "status": int | None,
        "headers": dict[str, str],
        "body": str,
        "error": str | None,
    }

The desktop VA app adapts its pinned socket probe to that shape, and the
backend deep scan adapts ``va_deep._http_probe_path``. Keeping the logic here
means both engines crawl, match templates and verify parameters identically.

Safety boundaries enforced by this module:

* only the exact scanned origin (scheme, host, port) is requested;
* only GET requests are fuzzed (plus one GraphQL introspection POST);
* a hard request budget bounds every assessment;
* state-changing and credential-like parameters are never manipulated;
* findings are candidate evidence (reflection, error signature, behaviour
  change), never claims of successful exploitation.
"""

from __future__ import annotations

import html
import json
import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from app.wordlists import load_wordlist
from app.webtests import run_supplemental_web_tests

MAX_BODY_CHARS = 262_144
DEFAULT_MAX_PAGES = 20
DEFAULT_MAX_PARAMS = 8
DEFAULT_MAX_REQUESTS = 160
DEFAULT_MAX_DISCOVERY_PATHS = 0
DEFAULT_MAX_DISCOVERY_FINDINGS = 40

_SKIP_EXTENSIONS = {
    ".7z", ".avi", ".bmp", ".css", ".csv", ".doc", ".docx", ".eot", ".exe", ".gif",
    ".gz", ".ico", ".jpeg", ".jpg", ".m4a", ".mkv", ".mov", ".mp3", ".mp4", ".msi",
    ".otf", ".pdf", ".png", ".ppt", ".pptx", ".rar", ".svg", ".tar", ".tgz", ".ttf",
    ".wav", ".webm", ".webp", ".woff", ".woff2", ".xls", ".xlsx", ".zip",
}

# Paths that can change state or end a session must never be crawled or fuzzed.
_UNSAFE_PATH_RE = re.compile(
    r"(?:log-?out|sign-?out|delete|destroy|remove|unsubscribe|revoke|reset|"
    r"checkout|purchase|pay(?:ment)?|transfer|withdraw|drop|truncate)",
    re.I,
)

# Parameters whose value can change state, credentials, or send messages.
_UNSAFE_PARAM_RE = re.compile(
    r"^(?:password|passwd|pwd|secret|token|api[_-]?key|csrf|xsrf|session|"
    r"auth|authorization|otp|mfa|code|email|phone|card|iban|amount|quantity|"
    r"action|method|cmd|command|redirect|url|next|return|callback)$",
    re.I,
)

_SCRIPT_ENDPOINT_RE = re.compile(
    r"""["'](/(?:api|rest|v\d+|graphql|gql|admin|user|account|auth|search|upload|download|files?|orders?|items?|products?)/[A-Za-z0-9_\-./{}]*)["']""",
    re.I,
)
_FETCH_CALL_RE = re.compile(r"""(?:fetch|axios\.(?:get|post)|\.open)\s*\(\s*["']([^"']+)["']""", re.I)
_FORM_BLOCK_RE = re.compile(r"<form\b([^>]*)>(.*?)</form\s*>", re.I | re.S)
_INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I)
_ATTR_RE = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*["']([^"']*)["']""")
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


class BudgetExhausted(RuntimeError):
    """Raised when the assessment reaches its request budget."""


class RequestBudget:
    """Small counter shared by every stage of one assessment."""

    def __init__(self, limit: int = DEFAULT_MAX_REQUESTS):
        self.limit = max(1, int(limit))
        self.used = 0

    def take(self) -> None:
        if self.used >= self.limit:
            raise BudgetExhausted("request budget exhausted")
        self.used += 1


def _base_parts(base_url: str) -> tuple[str, str, int | None]:
    parsed = urlsplit(base_url if "://" in base_url else f"http://{base_url}")
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Active assessment needs an http(s) base URL.")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return parsed.scheme.lower(), parsed.hostname.lower().rstrip("."), port


def _same_origin(url: str, base_url: str) -> bool:
    try:
        scheme, host, port = _base_parts(base_url)
        parsed = urlsplit(url)
        p_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        return False
    return (
        parsed.scheme.lower() == scheme
        and (parsed.hostname or "").lower().rstrip(".") == host
        and p_port == port
    )


def _normalize_url(base_url: str, href: str) -> str | None:
    """Resolve one candidate link and keep it only when it is safe and in scope."""
    raw = (href or "").strip()
    if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "blob:")):
        return None
    try:
        absolute = urljoin(base_url, raw)
        parsed = urlsplit(absolute)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username or parsed.password or "\r" in absolute or "\n" in absolute:
        return None
    if not _same_origin(absolute, base_url):
        return None
    path = parsed.path or "/"
    if len(path) > 2000 or _UNSAFE_PATH_RE.search(path):
        return None
    suffix = path.rsplit("/", 1)[-1].lower()
    if "." in suffix and ("." + suffix.rsplit(".", 1)[-1]) in _SKIP_EXTENSIONS:
        return None
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), path, parsed.query, ""))


def _fetch_checked(fetch, url: str, budget: RequestBudget, method: str = "GET",
                   headers: dict | None = None, body: bytes | None = None) -> dict:
    budget.take()
    try:
        raw = fetch(url, method=method, headers=headers or {}, body=body) or {}
    except BudgetExhausted:
        raise
    except Exception as exc:  # a single failed request never aborts the assessment
        return {"url": url, "status": None, "headers": {}, "body": "", "error": type(exc).__name__}
    response_headers = {}
    for key, value in (raw.get("headers") or {}).items():
        response_headers[str(key).lower()] = str(value)
    return {
        "url": url,
        "status": raw.get("status"),
        "headers": response_headers,
        "body": str(raw.get("body") or "")[:MAX_BODY_CHARS],
        "error": raw.get("error"),
    }


def _extract_links(body: str, page_url: str) -> list[str]:
    found: list[str] = []
    for match in re.finditer(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)["']""", body, re.I):
        normalized = _normalize_url(page_url, html.unescape(match.group(1)))
        if normalized:
            found.append(normalized)
    for regex in (_SCRIPT_ENDPOINT_RE, _FETCH_CALL_RE):
        for match in regex.finditer(body):
            normalized = _normalize_url(page_url, html.unescape(match.group(1)))
            if normalized:
                found.append(normalized)
    return list(dict.fromkeys(found))


def _extract_forms(body: str, page_url: str) -> list[dict]:
    forms = []
    for match in _FORM_BLOCK_RE.finditer(body):
        attrs = {k.lower(): v for k, v in _ATTR_RE.findall(match.group(1))}
        action = _normalize_url(page_url, attrs.get("action") or page_url)
        if not action:
            continue
        fields = []
        for input_match in _INPUT_RE.finditer(match.group(2)):
            input_attrs = {k.lower(): v for k, v in _ATTR_RE.findall(input_match.group(1))}
            name = (input_attrs.get("name") or "").strip()
            if name and len(fields) < 40:
                fields.append({"name": name[:200], "type": (input_attrs.get("type") or "text").lower()[:20]})
        forms.append({"action": action, "method": (attrs.get("method") or "get").lower(), "fields": fields})
    return forms


def _parameters_from(url: str, source: str) -> list[dict]:
    parsed = urlsplit(url)
    rows = []
    for name, _value in parse_qsl(parsed.query, keep_blank_values=True):
        if name and len(name) <= 100:
            rows.append({"url": urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, "")),
                         "parameter": name[:100], "source": source})
    return rows


def crawl_site(fetch, base_url: str, max_pages: int = DEFAULT_MAX_PAGES,
               max_depth: int = 2, budget: RequestBudget | None = None) -> dict:
    """Crawl the scanned origin within a page and request budget."""
    scheme, host, port = _base_parts(base_url)
    netloc = host if port in (80, 443) else f"{host}:{port}"
    seed = urlunsplit((scheme, netloc, "/", "", ""))
    budget = budget or RequestBudget(max_pages * 4 + 20)

    queue: list[tuple[str, int]] = [(seed, 0)]
    seen = {seed}
    pages: list[dict] = []
    responses: list[dict] = []
    forms: list[dict] = []
    parameters: list[dict] = []
    discovered: list[str] = []
    sitemap_urls: list[str] = []
    robots = {"found": False, "disallow": [], "sitemaps": []}

    try:
        robots_res = _fetch_checked(fetch, urljoin(seed, "/robots.txt"), budget)
        if robots_res["status"] == 200 and robots_res["body"]:
            robots["found"] = True
            for line in robots_res["body"].splitlines()[:200]:
                key, _, value = line.strip().partition(":")
                key, value = key.strip().lower(), value.strip()
                if key == "disallow" and value and len(robots["disallow"]) < 50:
                    robots["disallow"].append(value[:300])
                elif key == "sitemap" and value.startswith(("http://", "https://")):
                    robots["sitemaps"].append(value[:500])
    except BudgetExhausted:
        pass

    sitemap_candidates = list(dict.fromkeys(robots["sitemaps"] + [urljoin(seed, "/sitemap.xml")]))[:2]
    for sitemap_url in sitemap_candidates:
        if not _same_origin(sitemap_url, seed):
            continue
        try:
            sitemap_res = _fetch_checked(fetch, sitemap_url, budget)
        except BudgetExhausted:
            break
        if sitemap_res["status"] == 200:
            for loc in _LOC_RE.findall(sitemap_res["body"])[:200]:
                normalized = _normalize_url(seed, loc)
                if normalized:
                    sitemap_urls.append(normalized)

    # Sitemap entries are hints, not replacements for links found on pages.
    for url in sitemap_urls[:max_pages]:
        if len(queue) >= max_pages * 3:
            break
        if url not in seen:
            seen.add(url)
            queue.append((url, 1))

    while queue and len(pages) < max_pages:
        try:
            url, depth = queue.pop(0)
            res = _fetch_checked(fetch, url, budget)
        except BudgetExhausted:
            break
        content_type = res["headers"].get("content-type", "")
        pages.append({"url": url, "status": res["status"], "content_type": content_type[:80],
                      "length": len(res["body"]), "depth": depth, "error": res["error"]})
        responses.append(res)
        parameters.extend(_parameters_from(url, "crawl"))
        if res["status"] and res["body"] and ("html" in content_type.lower() or not content_type):
            for link in _extract_links(res["body"], url):
                discovered.append(link)
                if depth < max_depth and link not in seen and len(seen) < max_pages * 6:
                    seen.add(link)
                    queue.append((link, depth + 1))
            for form in _extract_forms(res["body"], url):
                forms.append(form)
                if form["method"] == "get":
                    for field in form["fields"]:
                        parameters.append({"url": form["action"], "parameter": field["name"], "source": "form"})

    unique_params = list({(row["url"].split("?")[0], row["parameter"]): row for row in parameters}.values())
    return {
        "base_url": seed,
        "pages": pages,
        "forms": forms[:100],
        "parameters": unique_params[:200],
        "discovered_urls": list(dict.fromkeys(discovered))[:300],
        "sitemap_urls": sitemap_urls[:100],
        "robots": robots,
        "requests": budget.used,
        "_responses": responses,
    }


# ---------------------------------------------------------------------------
# Wordlist path discovery
# ---------------------------------------------------------------------------

_SOFT_404_TOKEN = "__cybershield_probe_7f3a9c__"
_INTERESTING_STATUS = {200, 201, 204, 301, 302, 303, 307, 308, 401, 403}

_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:\.env|\.git|\.svn|\.hg|\.bzr|\.ds_store|\.htaccess|\.htpasswd|"
    r"id_rsa|\.ssh|\.aws|\.kube|\.docker|credentials|secrets?|passwd|shadow|"
    r"wp-config)(?:[./]|$)|\.(?:pem|key)$|(?:^|/)token", re.I)
_BACKUP_PATH_RE = re.compile(
    r"backup|(?:^|/)(?:bak|old|archive|dump|db|database|sql)(?:[./]|$)|"
    r"\.(?:sql|zip|tar|tgz|gz|rar|7z|bak)$", re.I)
_ADMIN_PATH_RE = re.compile(
    r"admin|phpinfo|server-(?:status|info)|actuator|console|manager|"
    r"h2-console|druid|jolokia|debug|profiler|telescope|horizon|_debugbar|"
    r"login|signin|dashboard|webmail|phpmyadmin|adminer", re.I)
_DOCS_PATH_RE = re.compile(
    r"swagger|openapi|api-docs|apidocs|graphql|graphiql|wsdl|\.well-known|"
    r"metrics|prometheus|health", re.I)


def _page_signature(body: str, drop: tuple[str, ...] = ()) -> str:
    """Normalize a body so a custom error page matches itself across paths."""
    text = re.sub(r"\s+", " ", (body or "").lower())
    for item in drop:
        value = (item or "").lower().rstrip("/")
        if value and value != "/":
            text = text.replace(value, "")
    text = text.replace(_SOFT_404_TOKEN, "")
    return re.sub(r"\d+", "#", text)[:4000]


def _title_of(body: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.I | re.S)
    return re.sub(r"\s+", " ", html.unescape(match.group(1)).lower()).strip()[:200] if match else ""


def _is_soft_404(candidate: dict, baseline: dict) -> bool:
    """True when the server answers the same way for every unknown path."""
    if not baseline.get("status") or candidate.get("status") != baseline["status"]:
        return False
    if candidate["status"] in (301, 302, 303, 307, 308):
        base_loc = (baseline.get("headers") or {}).get("location", "").replace(_SOFT_404_TOKEN, "")
        loc = (candidate.get("headers") or {}).get("location", "").replace(_SOFT_404_TOKEN, "")
        return base_loc.rstrip("/") == loc.rstrip("/")
    if candidate["status"] != 200:
        return False
    drop = (urlsplit(candidate.get("url") or "").path, urlsplit(baseline.get("url") or "").path)
    base_sig = _page_signature(baseline.get("body"), drop)
    sig = _page_signature(candidate.get("body"), drop)
    if base_sig and sig == base_sig:
        return True
    base_title, title = _title_of(baseline.get("body")), _title_of(candidate.get("body"))
    if base_title and base_title == title:
        return True
    return (bool(base_sig) and len(base_sig) < 5000
            and abs(len(sig) - len(base_sig)) <= max(16, int(len(base_sig) * 0.02)))


def _classify_discovered(path: str) -> tuple[str, str]:
    """Map a discovered path to a severity and a short kind."""
    if _SENSITIVE_PATH_RE.search(path):
        return "high", "sensitive file"
    if _BACKUP_PATH_RE.search(path):
        return "high", "backup or data dump"
    if _ADMIN_PATH_RE.search(path):
        return "medium", "admin interface"
    if _DOCS_PATH_RE.search(path):
        return "low", "documentation endpoint"
    return "info", "reachable path"


def _discovery_finding(row: dict, severity: str, kind: str) -> dict | None:
    if severity == "info" or row.get("status") not in (200, 201, 204):
        return None
    titles = {
        "high": f"Sensitive file or backup is publicly accessible: {row['path']}",
        "medium": f"Administrative or diagnostic interface is accessible: {row['path']}",
        "low": f"API documentation or metrics endpoint is accessible: {row['path']}",
    }
    recommendations = {
        "high": "Remove the file from the web root, block dotfiles and backup extensions at the server, and rotate any exposed secrets.",
        "medium": "Require authentication, restrict the interface by network or role, and remove diagnostics from production.",
        "low": "Restrict documentation and metrics endpoints to trusted networks or authenticated users.",
    }
    return {
        "fingerprint": f"discovery:{row['path']}",
        "check_id": "ACT-DISC",
        "category": "Active Web Assessment",
        "severity": severity,
        "confidence": "high",
        "title": titles.get(severity, f"Hidden path discovered: {row['path']}"),
        "description": f"Wordlist discovery found a {kind} that responds openly to unauthenticated GET requests.",
        "evidence": {"path": row["path"], "status": row["status"],
                     "content_type": row.get("content_type", ""),
                     "body_length": row.get("body_length", 0),
                     "redirect": row.get("redirect", "")},
        "recommendation": recommendations.get(severity, "Review whether this path should be public."),
    }


def discover_paths(fetch, base_url: str, budget: RequestBudget, wordlist: list[str],
                   max_paths: int | None = None, skip_paths: tuple | list = (),
                   max_findings: int = DEFAULT_MAX_DISCOVERY_FINDINGS) -> dict:
    """Probe a wordlist against one origin and report real (non-soft-404) hits."""
    if not wordlist:
        return {"tested": 0, "found": [], "urls": [], "findings": [], "exhausted": False,
                "soft_404": None, "_responses": []}
    scheme, host, port = _base_parts(base_url)
    netloc = host if port in (80, 443) else f"{host}:{port}"
    seed = urlunsplit((scheme, netloc, "/", "", ""))
    skip = set()
    for item in skip_paths:
        value = str(item or "")
        skip.add(value if value.startswith("/") else "/" + value)
        skip.add((value.rstrip("/") or "/") + "/")

    baseline = _fetch_checked(fetch, urljoin(seed, f"/{_SOFT_404_TOKEN}"), budget)
    soft_404 = {
        "status": baseline.get("status"),
        "custom": bool(baseline.get("status") == 200),
        "body_length": len(baseline.get("body") or ""),
    }

    limit = len(wordlist) if max_paths is None else max(0, int(max_paths))
    rows: list[dict] = []
    findings: list[dict] = []
    responses: list[dict] = []
    tested = 0
    exhausted = False
    try:
        for entry in wordlist:
            if tested >= limit:
                break
            path = entry if entry.startswith("/") else "/" + entry
            if path in skip or _UNSAFE_PATH_RE.search(path):
                continue
            tested += 1
            response = _fetch_checked(fetch, urljoin(seed, path), budget)
            if response.get("status") is None:
                continue
            if response["status"] not in _INTERESTING_STATUS:
                continue
            if _is_soft_404(response, baseline):
                continue
            row = {
                "path": path,
                "url": response["url"],
                "status": response["status"],
                "content_type": (response["headers"].get("content-type") or "")[:80],
                "body_length": len(response.get("body") or ""),
                "redirect": (response["headers"].get("location") or "")[:300],
            }
            rows.append(row)
            if response["status"] in (200, 201, 204):
                responses.append(response)
            severity, kind = _classify_discovered(path)
            finding = _discovery_finding(row, severity, kind)
            if finding and len(findings) < max_findings:
                findings.append(finding)
    except BudgetExhausted:
        exhausted = True

    return {
        "tested": tested,
        "found": rows,
        "urls": [row["url"] for row in rows],
        "findings": findings,
        "exhausted": exhausted,
        "soft_404": soft_404,
        "_responses": responses,
    }


# ---------------------------------------------------------------------------
# Template matching
# ---------------------------------------------------------------------------

BUILTIN_TEMPLATES: list[dict] = [
    {
        "id": "exposed-env", "title": "Exposed environment configuration (.env)", "severity": "critical",
        "path_regex": r"(?:^|/)\.env(?:\.(?:local|production|prod|dev|staging))?$", "status": [200],
        "body_count": [{"regex": r"(?m)^[A-Z_][A-Z0-9_]{1,63}=", "min": 2}],
        "body_not_regex": [r"(?i)<html"], "probe_paths": ["/.env"],
        "description": "A dotenv-style configuration file is publicly readable.",
        "recommendation": "Block access to dotfiles at the web server, remove the file from the document root, and rotate every exposed secret.",
    },
    {
        "id": "git-head", "title": "Exposed Git metadata (.git/HEAD)", "severity": "high",
        "path_regex": r"(?:^|/)\.git/HEAD$", "status": [200],
        "body_regex": [r"(?m)^ref:\s+refs/(?:heads|tags)/[A-Za-z0-9._/-]+\s*$"],
        "probe_paths": ["/.git/HEAD"],
        "description": "Git repository metadata is served publicly and can lead to source disclosure.",
        "recommendation": "Deny access to .git directories and redeploy from a clean artifact without repository metadata.",
    },
    {
        "id": "git-config", "title": "Exposed Git configuration (.git/config)", "severity": "high",
        "path_regex": r"(?:^|/)\.git/config$", "status": [200],
        "body_regex": [r"(?i)\[core\]", r"(?i)repositoryformatversion"],
        "probe_paths": ["/.git/config"],
        "description": "Git configuration is publicly readable and may reveal remotes and credentials.",
        "recommendation": "Deny access to .git directories and review the repository for leaked credentials.",
    },
    {
        "id": "phpinfo", "title": "PHP diagnostics page exposed (phpinfo)", "severity": "medium",
        "path_regex": r"(?:^|/)phpinfo\.php$", "status": [200],
        "body_regex": [r"(?i)php version", r"(?i)phpinfo\(\)"],
        "probe_paths": ["/phpinfo.php"],
        "description": "PHP configuration and environment details are publicly readable.",
        "recommendation": "Remove phpinfo files from production and restrict diagnostics to localhost.",
    },
    {
        "id": "server-status", "title": "Web server status page exposed", "severity": "medium",
        "path_regex": r"(?:^|/)server-status$", "status": [200],
        "body_regex": [r"(?i)server version", r"(?i)server uptime"],
        "probe_paths": ["/server-status"],
        "description": "The Apache status page reveals requests, clients, and server internals.",
        "recommendation": "Require localhost access for /server-status or disable the module.",
    },
    {
        "id": "actuator-env", "title": "Spring Boot actuator environment exposed", "severity": "high",
        "path_regex": r"(?:^|/)actuator/env/?$", "status": [200],
        "body_regex": [r"(?i)propertysources", r"(?i)activeprofiles"],
        "probe_paths": ["/actuator/env"],
        "description": "Spring Boot environment properties may include credentials and connection strings.",
        "recommendation": "Disable or authenticate actuator endpoints and expose only health/metrics internally.",
    },
    {
        "id": "actuator-health", "title": "Spring Boot actuator health endpoint public", "severity": "info",
        "path_regex": r"(?:^|/)actuator/health$", "status": [200],
        "body_regex": [r'(?i)"status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE|UNKNOWN)"'],
        "probe_paths": ["/actuator/health"],
        "description": "Health details are public. This is usually low risk but confirms framework exposure.",
        "recommendation": "Expose health checks only to the load balancer or monitoring network where possible.",
    },
    {
        "id": "openapi-spec", "title": "API specification publicly exposed", "severity": "low",
        "path_regex": r"(?:^|/)(?:swagger|openapi)\.(?:json|ya?ml)$", "status": [200],
        "body_regex": [r'(?i)"?(?:openapi|swagger)"?\s*:'],
        "probe_paths": ["/swagger.json", "/openapi.json"],
        "description": "The API contract is readable and helps map endpoints and parameters.",
        "recommendation": "Serve API documentation only in non-production environments or behind authentication.",
    },
    {
        "id": "wp-users", "title": "WordPress user enumeration endpoint exposed", "severity": "low",
        "path_regex": r"(?:^|/)wp-json/wp/v2/users/?$", "status": [200],
        "body_regex": [r'"slug"\s*:'], "body_not_regex": [r'"code"\s*:\s*"rest_no_route"'],
        "probe_paths": ["/wp-json/wp/v2/users"],
        "description": "The WordPress REST API lists user accounts and slugs.",
        "recommendation": "Disable unauthenticated user listing with a REST filter or a security plugin.",
    },
    {
        "id": "ds-store", "title": "macOS .DS_Store file exposed", "severity": "low",
        "path_regex": r"(?:^|/)\.DS_Store$", "status": [200],
        "body_regex": [r"^\x00\x00\x00\x01Bud1"],
        "probe_paths": ["/.DS_Store"],
        "description": "Directory metadata can reveal file and folder names.",
        "recommendation": "Block dotfiles and remove .DS_Store from deployed artifacts.",
    },
    {
        "id": "directory-listing", "title": "Directory listing enabled", "severity": "low",
        "path_regex": r".*", "status": [200],
        "body_regex": [r"(?i)<title>\s*index of /", r"(?i)parent directory"],
        "probe_paths": [],
        "description": "The server returns an auto-generated file index for a directory.",
        "recommendation": "Disable autoindex and serve only explicit routes.",
    },
    {
        "id": "backup-archive", "title": "Backup archive exposed", "severity": "high",
        "path_regex": r"(?:^|/)(?:backup|db|database|www)\.(?:zip|tar|tar\.gz|tgz|sql|bak)$", "status": [200],
        "body_regex": [r"^(?:PK\x03\x04|\x1f\x8b|-- MySQL dump|-- PostgreSQL)"],
        "probe_paths": ["/backup.zip", "/backup.sql"],
        "description": "A backup archive or database dump is downloadable.",
        "recommendation": "Remove backups from the web root and store them in private object storage.",
    },
]


def _template_matches(template: dict, response: dict) -> bool:
    try:
        path = urlsplit(response["url"]).path or "/"
    except ValueError:
        return False
    if template.get("path_regex") and not re.search(template["path_regex"], path, re.I):
        return False
    if template.get("status") and response.get("status") not in template["status"]:
        return False
    body = response.get("body") or ""
    for pattern in template.get("body_regex", []):
        if not re.search(pattern, body, re.I | re.M | re.S):
            return False
    for pattern in template.get("body_not_regex", []):
        if re.search(pattern, body, re.I | re.M | re.S):
            return False
    for item in template.get("body_count", []):
        if len(re.findall(item["regex"], body, re.I | re.M)) < int(item.get("min", 1)):
            return False
    for header, pattern in (template.get("header_regex") or {}).items():
        if not re.search(pattern, response.get("headers", {}).get(header.lower(), ""), re.I):
            return False
    return True


def _template_finding(template: dict, response: dict, base_url: str) -> dict:
    path = urlsplit(response["url"]).path or "/"
    return {
        "fingerprint": f"template:{template['id']}:{path}",
        "check_id": "ACT-TPL",
        "category": "Active Web Assessment",
        "severity": template.get("severity", "info"),
        "confidence": "high",
        "title": template["title"],
        "description": template.get("description", ""),
        "evidence": {"path": path, "status": response.get("status"),
                     "template": template["id"], "body_length": len(response.get("body") or "")},
        "recommendation": template.get("recommendation", ""),
    }


def match_templates(responses: list[dict], templates: list[dict] | None = None,
                    base_url: str = "") -> list[dict]:
    """Return one finding per template and path that matches a fetched response."""
    findings = []
    seen = set()
    for response in responses:
        if not response.get("status"):
            continue
        for template in templates or BUILTIN_TEMPLATES:
            key = (template["id"], urlsplit(response.get("url") or "").path)
            if key in seen or not _template_matches(template, response):
                continue
            seen.add(key)
            findings.append(_template_finding(template, response, base_url))
    return findings


def template_probe_paths(templates: list[dict] | None = None) -> list[str]:
    paths = []
    for template in templates or BUILTIN_TEMPLATES:
        paths.extend(template.get("probe_paths") or [])
    return list(dict.fromkeys(paths))


# ---------------------------------------------------------------------------
# API document import
# ---------------------------------------------------------------------------

def _load_structured(text: str):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        pass
    try:
        import yaml  # optional: only needed for YAML specifications
    except Exception:
        return None
    try:
        return yaml.safe_load(text)
    except Exception:
        return None


def parse_api_spec(text: str) -> dict | None:
    """Parse an OpenAPI/Swagger document into an endpoint and parameter inventory."""
    spec = _load_structured(text or "")
    if not isinstance(spec, dict):
        return None
    if not ("openapi" in spec or "swagger" in spec):
        return None
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        paths = {}
    endpoints = []
    for path, item in list(paths.items())[:500]:
        if not isinstance(item, dict):
            continue
        methods = [m.upper() for m in item if str(m).lower() in {"get", "post", "put", "patch", "delete", "head", "options"}]
        parameters = []
        for param in (item.get("parameters") or [])[:50]:
            if isinstance(param, dict) and param.get("name"):
                parameters.append({"name": str(param["name"])[:100], "in": str(param.get("in") or "")[:20],
                                   "required": bool(param.get("required"))})
        endpoints.append({"path": str(path)[:300], "methods": methods,
                          "parameters": parameters, "security": bool(item.get("security") or spec.get("security"))})
    servers = []
    for server in (spec.get("servers") or [])[:10]:
        if isinstance(server, dict) and server.get("url"):
            servers.append(str(server["url"])[:300])
    if not servers and spec.get("host"):
        servers.append(f"{spec.get('schemes', ['https'])[0] if spec.get('schemes') else 'https'}://{spec['host']}{spec.get('basePath', '')}")
    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    return {
        "kind": "openapi",
        "version": str(spec.get("openapi") or spec.get("swagger") or "")[:30],
        "title": str(info.get("title") or "")[:200],
        "servers": servers,
        "endpoint_count": len(endpoints),
        "endpoints": endpoints,
        "has_graphql": any("graphql" in str(e["path"]).lower() for e in endpoints),
    }


def parse_graphql_introspection(text: str) -> dict | None:
    """Recognize a GraphQL introspection response and summarize its types."""
    try:
        data = json.loads(text or "")
    except (TypeError, ValueError):
        return None
    schema = ((data.get("data") or {}).get("__schema") if isinstance(data, dict) else None)
    if not isinstance(schema, dict):
        return None
    types = schema.get("types") or []
    return {"kind": "graphql", "type_count": len(types) if isinstance(types, list) else 0,
            "query_type": ((schema.get("queryType") or {}).get("name") if isinstance(schema.get("queryType"), dict) else None),
            "mutation_type": ((schema.get("mutationType") or {}).get("name") if isinstance(schema.get("mutationType"), dict) else None)}


# ---------------------------------------------------------------------------
# Differential parameter verification
# ---------------------------------------------------------------------------

_CONTROL_TOKEN = "csctrl7f3a"
_PAYLOAD_MARKER = "cs7f3a"
_PAYLOAD_VALUE = "cs7f3a'\"<csx>"

_SQL_ERROR_PATTERNS = [
    r"(?i)you have an error in your sql syntax",
    r"(?i)unclosed quotation mark after the character string",
    r"(?i)quoted string not properly terminated",
    r"(?i)warning:\s*mysql_",
    r"(?i)mysqli?_sql_syntax",
    r"(?i)pg_query\(\)|postgresql.*error",
    r"(?i)ora-\d{5}",
    r"(?i)sqlite(?:3)?_error|sqlite exception",
    r"(?i)sqlstate\[[0-9a-z]{5}\]",
    r"(?i)jdbc.*(?:syntax|exception)",
    r"(?i)syntax error at or near",
]


def _set_param(url: str, name: str, value: str) -> str:
    parsed = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != name]
    pairs.append((name, value))
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), ""))


def _param_finding(title: str, severity: str, confidence: str, url: str, param: str,
                   description: str, evidence: dict, recommendation: str) -> dict:
    path = urlsplit(url).path or "/"
    return {
        "fingerprint": f"param:{param}:{path}:{title}",
        "check_id": "ACT-PARAM",
        "category": "Active Web Assessment",
        "severity": severity,
        "confidence": confidence,
        "title": title,
        "description": description,
        "evidence": {"path": path, "parameter": param, **evidence},
        "recommendation": recommendation,
    }


def verify_parameter(fetch, url: str, parameter: str, budget: RequestBudget) -> dict:
    """Compare a benign control value with one marker payload for a GET parameter."""
    if _UNSAFE_PARAM_RE.match(parameter or ""):
        return {"parameter": parameter, "status": "skipped_sensitive_parameter", "finding": None}
    control_url = _set_param(url, parameter, _CONTROL_TOKEN)
    payload_url = _set_param(url, parameter, _PAYLOAD_VALUE)
    control = _fetch_checked(fetch, control_url, budget)
    if not control.get("status"):
        return {"parameter": parameter, "status": "control_failed", "finding": None}
    payload = _fetch_checked(fetch, payload_url, budget)
    if not payload.get("status"):
        return {"parameter": parameter, "status": "payload_failed", "finding": None}

    control_body, payload_body = control["body"], payload["body"]
    control_low, payload_low = control_body.lower(), payload_body.lower()
    raw_reflection = _PAYLOAD_MARKER in payload_body and (_PAYLOAD_MARKER not in control_body)
    encoded_reflection = (not raw_reflection) and (_PAYLOAD_MARKER in html.unescape(payload_body)
                                                   and _PAYLOAD_MARKER not in control_body)
    special_raw = raw_reflection and (f"{_PAYLOAD_MARKER}'\"" in payload_body or "<csx>" in payload_body)
    new_sql_errors = [rx for rx in _SQL_ERROR_PATTERNS
                      if re.search(rx, payload_body) and not re.search(rx, control_body)]
    status_changed = control["status"] != payload["status"]
    length_delta = abs(len(payload_body) - len(control_body))
    length_ratio = length_delta / max(1, len(control_body))

    finding = None
    if new_sql_errors:
        finding = _param_finding(
            "SQL error signature after parameter manipulation", "high", "medium", url, parameter,
            "A database error message appeared only for the marker payload, which suggests the value reaches a SQL query unsafely. This is a candidate that needs manual confirmation.",
            {"control_status": control["status"], "payload_status": payload["status"],
             "error_signature_count": len(new_sql_errors), "response_delta": length_delta},
            "Use parameterized queries (prepared statements) and validate input types. Confirm manually before treating this as a confirmed injection.",
        )
    elif special_raw:
        finding = _param_finding(
            "Reflected input (possible XSS)", "medium", "medium", url, parameter,
            "The marker payload was returned with quote and angle-bracket characters intact, so the parameter is reflected without output encoding. Context determines whether script execution is possible.",
            {"control_status": control["status"], "payload_status": payload["status"],
             "raw_reflection": True, "response_delta": length_delta},
            "HTML-encode output for the correct context (element, attribute, script, URL) and apply a restrictive Content-Security-Policy.",
        )
    elif raw_reflection or encoded_reflection:
        finding = _param_finding(
            "Parameter value reflected in response", "info", "low", url, parameter,
            "The marker value appears in the response. It was encoded in this case, so no injection is implied.",
            {"control_status": control["status"], "payload_status": payload["status"],
             "encoded_reflection": encoded_reflection, "response_delta": length_delta},
            "Keep context-aware output encoding and review where this value is rendered.",
        )
    elif status_changed or length_ratio >= 0.5:
        finding = _param_finding(
            "Parameter changes response behaviour", "low", "low", url, parameter,
            "The response status or size changed substantially for the marker payload. This can be normal validation, but it is worth reviewing.",
            {"control_status": control["status"], "payload_status": payload["status"],
             "length_delta": length_delta, "length_ratio": round(length_ratio, 2)},
            "Review how this parameter is validated and handled; no injection was confirmed.",
        )
    return {
        "parameter": parameter,
        "status": "finding" if finding else "no_difference",
        "control_status": control["status"],
        "payload_status": payload["status"],
        "raw_reflection": raw_reflection,
        "encoded_reflection": encoded_reflection,
        "sql_error_signature": bool(new_sql_errors),
        "status_changed": status_changed,
        "length_delta": length_delta,
        "finding": finding,
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def run_active_assessment(fetch, base_url: str, spec_text: str | None = None,
                          max_pages: int = DEFAULT_MAX_PAGES, max_depth: int = 2,
                          max_params: int = DEFAULT_MAX_PARAMS,
                          max_requests: int = DEFAULT_MAX_REQUESTS,
                          max_template_probes: int = 12,
                          templates: list[dict] | None = None,
                          wordlist: list[str] | None = None,
                          max_discovery_paths: int = DEFAULT_MAX_DISCOVERY_PATHS) -> dict:
    """Run crawl, wordlist discovery, template matching, API import and bounded differential checks."""
    budget = RequestBudget(max_requests)
    limitations: list[str] = []
    crawl = crawl_site(fetch, base_url, max_pages=max_pages, max_depth=max_depth, budget=budget)
    responses = crawl.pop("_responses", [])
    base = crawl["base_url"]

    # Wordlist discovery: real paths only, with soft-404 suppression.
    discovery = None
    words: list[str] = []
    if max_discovery_paths > 0 and budget.used < budget.limit:
        words = wordlist if wordlist is not None else load_wordlist("common")
        fetched_paths = {urlsplit(r["url"]).path for r in responses}
        try:
            discovery = discover_paths(fetch, base, budget, words,
                                       max_paths=max_discovery_paths,
                                       skip_paths=fetched_paths)
        except Exception as exc:
            limitations.append(f"Wordlist discovery failed: {type(exc).__name__}.")
        if discovery:
            responses.extend(discovery.pop("_responses", []))
            crawl["discovered_urls"] = list(dict.fromkeys(
                crawl["discovered_urls"] + discovery["urls"]))[:300]
            if discovery["exhausted"]:
                limitations.append("Wordlist discovery stopped at the request budget.")
            if not words:
                limitations.append("The bundled wordlist was not found; path discovery was skipped.")
                discovery = None

    # Probe the template paths once each, skipping anything already fetched.
    fetched_paths = {urlsplit(r["url"]).path for r in responses}
    for path in template_probe_paths(templates)[:max_template_probes]:
        if path in fetched_paths:
            continue
        try:
            responses.append(_fetch_checked(fetch, urljoin(base, path), budget))
        except BudgetExhausted:
            limitations.append("Template probing stopped at the request budget.")
            break

    template_findings = match_templates(responses, templates, base)

    # API document import: explicit text wins, otherwise identify a fetched spec.
    api = None
    if spec_text:
        api = parse_api_spec(spec_text)
    if api is None:
        for response in responses:
            body = response.get("body") or ""
            if '"openapi"' in body[:2000] or '"swagger"' in body[:2000] or "openapi:" in body[:2000]:
                api = parse_api_spec(body)
                if api:
                    break

    # GraphQL introspection: one POST, only when a GraphQL endpoint was seen.
    graphql = None
    graphql_candidates = [u for u in crawl["discovered_urls"] if "graphql" in urlsplit(u).path.lower()][:1]
    if not graphql_candidates and (api or {}).get("has_graphql"):
        graphql_candidates = [urljoin(base, "/graphql")]
    if graphql_candidates and budget.used < budget.limit:
        probe_url = graphql_candidates[0]
        try:
            introspection = _fetch_checked(
                fetch, probe_url, budget, method="POST",
                headers={"Content-Type": "application/json"},
                body=b'{"query":"query{__schema{queryType{name}}}"}',
            )
            graphql = parse_graphql_introspection(introspection["body"])
            if graphql:
                graphql["endpoint"] = urlsplit(probe_url).path
        except BudgetExhausted:
            limitations.append("GraphQL introspection check skipped at the request budget.")

    differential = []
    differential_findings = []
    tested = set()
    for row in crawl["parameters"]:
        if len(differential) >= max_params:
            break
        key = (row["url"].split("?")[0], row["parameter"])
        if key in tested or _UNSAFE_PARAM_RE.match(row["parameter"]):
            continue
        tested.add(key)
        try:
            result = verify_parameter(fetch, row["url"], row["parameter"], budget)
        except BudgetExhausted:
            limitations.append("Differential checks stopped at the request budget.")
            break
        differential.append({k: v for k, v in result.items() if k != "finding"})
        if result.get("finding"):
            differential_findings.append(result["finding"])

    supplemental = None
    supplemental_findings: list[dict] = []
    if budget.used < budget.limit:
        try:
            supplemental = run_supplemental_web_tests(
                fetch, crawl["parameters"], crawl["forms"], responses, budget,
                discovered_urls=crawl["discovered_urls"])
            supplemental_findings = supplemental.pop("findings", [])
        except Exception as exc:
            limitations.append(f"Supplemental web checks failed: {type(exc).__name__}.")

    if crawl["robots"]["found"]:
        limitations.append("robots.txt was recorded as a hint; this authorized assessment does not treat it as an access control.")
    limitations.append("Only GET parameters (plus one GraphQL introspection POST) are exercised; forms that change state are never submitted.")
    limitations.append("Reflection and error signatures are candidates, not proof of exploitability; confirm them manually.")
    if supplemental:
        limitations.append("Supplemental checks are non-destructive: no file was read, no internal host was contacted, and no other user's object was requested.")

    findings = template_findings + differential_findings + supplemental_findings
    if discovery:
        findings.extend(discovery["findings"])
    if graphql:
        findings.append({
            "fingerprint": f"graphql:introspection:{graphql['endpoint']}",
            "check_id": "ACT-API",
            "category": "Active Web Assessment",
            "severity": "low",
            "confidence": "high",
            "title": "GraphQL introspection enabled",
            "description": "The GraphQL endpoint answered an introspection query, exposing the schema.",
            "evidence": {"path": graphql["endpoint"], "type_count": graphql["type_count"],
                         "query_type": graphql.get("query_type")},
            "recommendation": "Disable introspection in production and apply query depth and cost limits.",
        })

    summary = {
        "pages_crawled": len(crawl["pages"]),
        "requests_made": budget.used,
        "request_budget": budget.limit,
        "parameters_discovered": len(crawl["parameters"]),
        "parameters_tested": len(differential),
        "templates_matched": len(template_findings),
        "forms_discovered": len(crawl["forms"]),
        "sitemap_urls": len(crawl["sitemap_urls"]),
        "discovery": ({
            "wordlist_entries": len(words),
            "paths_tested": discovery["tested"],
            "paths_found": len(discovery["found"]),
            "soft_404": discovery["soft_404"],
            "found": discovery["found"][:50],
        } if discovery else None),
        "api": ({k: v for k, v in api.items() if k != "endpoints"} | {"sample_endpoints": api["endpoints"][:20]}) if api else None,
        "graphql": graphql,
        "differential": differential,
        "supplemental": supplemental,
        "robots": crawl["robots"],
        "limitations": limitations,
    }
    return {"findings": findings, "summary": summary, "crawl": {
        "pages": crawl["pages"], "discovered_urls": crawl["discovered_urls"][:100],
        "parameters": crawl["parameters"][:100],
    }}
