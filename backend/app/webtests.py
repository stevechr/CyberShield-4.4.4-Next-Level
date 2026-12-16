"""Non-destructive supplemental web/API checks.

These complement the active engine and never read other users' data:

* open redirect: a marker URL that never resolves, and redirects are not followed;
* SQL injection: a single quote next to a control value, judged only by new database
  error signatures; no data is extracted and no destructive statement is sent;
* reflected XSS: a marker with inert HTML tags, reported only when it comes back
  unencoded, so nothing is ever executed;
* JWT flaws: tokens already in responses are decoded and checked for alg:none,
  a missing exp claim or an expired exp, without guessing secrets;
* path traversal: a non-existent marker file, judged only by error signatures;
* SSRF surface: a ``.invalid`` host, judged only by server-side fetch errors;
* XXE: an entity pointing at a non-existent local file, judged only by expansion
  or parser errors, so no real file is read;
* CSRF: POST forms without an anti-CSRF token field;
* file uploads: upload forms without a token or over plain HTTP (markup only);
* request smuggling: one ambiguous Content-Length/Transfer-Encoding request,
  with no smuggled second request;
* mixed content: http:// subresources on already-fetched HTTPS pages;
* DOM XSS: inline JavaScript that passes a browser-controlled source into an
  HTML/code sink (static source-to-sink analysis, nothing is executed);
* sensitive data: secrets accidentally rendered in crawled responses, masked;
* IDOR surface: enumerable identifiers are listed, never requested with other IDs;
* rate limiting: observed headers only, no request flooding.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDIRECT_PARAM_RE = re.compile(
    r"^(?:redirect|redirect_uri|redirect_url|url|next|return|returnurl|return_url|"
    r"callback|continue|dest|destination|target|goto|out|link)$", re.I)
TRAVERSAL_PARAM_RE = re.compile(
    r"^(?:file|filename|filepath|path|page|template|download|dir|folder|document|"
    r"include|load|read|src)$", re.I)
SSRF_PARAM_RE = re.compile(
    r"^(?:url|uri|src|source|dest|destination|host|endpoint|proxy|fetch|image|avatar|webhook)$", re.I)
XML_PARAM_RE = re.compile(
    r"^(?:xml|xml_data|data|body|payload|document|doc|soap|saml|feed|import|content|query|input)$", re.I)

OPEN_REDIRECT_MARKER = "https://cybershield-probe.invalid/open-redirect"
SSRF_MARKER_HOST = "cybershield-ssrf.invalid"
CONTROL_MARKER = "cybershield-control-7f3a"
XXE_MARKER = "cybershield-xxe-9c41"
XXE_TARGET = f"/{XXE_MARKER}-missing.txt"
XSS_MARKER = "csxq7f3a"

SQL_ERROR_SIGNATURES = (
    re.compile(r"SQL syntax|You have an error in your SQL|Warning.{0,20}mysql_|valid MySQL result", re.I),
    re.compile(r"PostgreSQL.{0,20}ERROR|pg_query\(\)|pg_exec\(\)|syntax error at or near", re.I),
    re.compile(r"Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|SQLServer JDBC Driver", re.I),
    re.compile(r"Unclosed quotation mark after the character string", re.I),
    re.compile(r"\bORA-\d{4,5}\b", re.I),
    re.compile(r"SQLite\.Exception|sqlite3\.OperationalError|unrecognized token:", re.I),
    re.compile(r"quoted string not properly terminated", re.I),
)

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{0,}")

CSRF_TOKEN_FIELD_RE = re.compile(
    r"csrf|xsrf|token|authenticity|nonce|__requestverificationtoken", re.I)

_ERROR_SIGNATURES = (
    re.compile(r"root:.*:0:0:"),
    re.compile(r"\[extensions\]\s*\n"),
    re.compile(r"(?:no such file|permission denied|failed to open stream)", re.I),
    re.compile(r"java\.io\.FileNotFoundException", re.I),
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"OSError: \[Errno"),
)
_FETCH_ERROR_SIGNATURES = (
    re.compile(r"(?:getaddrinfo|name resolution|failed to resolve|nodename nor servname|could not resolve)", re.I),
    re.compile(r"(?:connection refused|urlopen error|failed to connect|connect timeout)", re.I),
)
_XXE_ERROR_SIGNATURES = (
    re.compile(r"failed to load external entity", re.I),
    re.compile(r"(?:no such file or directory|file not found|FileNotFoundException)", re.I),
    re.compile(r"(?:systemId|SYSTEM\s+identifier|entity\s+[\"']?xxe)", re.I),
)

SENSITIVE_PATTERNS = (
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "medium"),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "high"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "high"),
    ("Stripe secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"), "high"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "high"),
)
_PLACEHOLDER_RE = re.compile(r"(?:example|placeholder|your[_-]?(?:key|token)|x{4,}|test|dummy|redacted|sample)", re.I)

_IDOR_PARAM_RE = re.compile(r"^(?:id|user_?id|account_?id|order_?id|invoice_?id|tenant_?id|object_?id)$", re.I)
_RATE_HEADER_RE = re.compile(r"^(?:x-)?rate[-_]?limit|^retry-after$|^x-ratelimit", re.I)


def set_query_param(url: str, name: str, value: str) -> str:
    parsed = urlsplit(url)
    pairs = [(key, item) for key, item in parse_qsl(parsed.query, keep_blank_values=True) if key != name]
    pairs.append((name, value))
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), ""))


def mask_secret(value: str) -> str:
    value = value or ""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-2:]} ({len(value)} chars)"


def scan_sensitive_data(responses: list[dict], max_findings: int = 10) -> list[dict]:
    """Find secret-looking strings in already-fetched responses, without storing them."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for response in responses:
        body = response.get("body") or ""
        if not body:
            continue
        path = urlsplit(response.get("url") or "").path or "/"
        for label, regex, severity in SENSITIVE_PATTERNS:
            for match in regex.finditer(body):
                raw = match.group(0)
                if _PLACEHOLDER_RE.search(body[max(0, match.start() - 40):match.start() + len(raw) + 40]):
                    continue
                key = (label, path)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "fingerprint": f"sensitive:{label}:{path}",
                    "check_id": "WEB-DATA",
                    "category": "Web Application",
                    "severity": severity,
                    "confidence": "medium",
                    "title": f"Potential secret exposed in response: {label}",
                    "description": "A string matching a known credential format was returned to an unauthenticated client. Confirm it is a live secret, then rotate it.",
                    "evidence": {"path": path, "pattern": label,
                                 "match": mask_secret(raw), "status": response.get("status")},
                    "recommendation": "Remove secrets from client-visible responses, rotate the credential, and keep it in server-side configuration.",
                })
                if len(findings) >= max_findings:
                    return findings
    return findings


_INSECURE_RESOURCE_RE = re.compile(
    r"""(?:src|href|action)\s*=\s*["'](http://[^"' >]+)""", re.I)


def scan_mixed_content(responses: list[dict], max_findings: int = 5) -> list[dict]:
    """Find http:// resources loaded by already-fetched HTTPS pages."""
    findings: list[dict] = []
    seen: set[str] = set()
    for response in responses or []:
        page = response.get("url") or ""
        if urlsplit(page).scheme != "https":
            continue
        path = urlsplit(page).path or "/"
        insecure = []
        for match in _INSECURE_RESOURCE_RE.finditer(response.get("body") or ""):
            resource = match.group(1)
            if resource not in insecure:
                insecure.append(resource)
        if not insecure or path in seen:
            continue
        seen.add(path)
        findings.append({
            "fingerprint": f"mixed-content:{path}",
            "check_id": "WEB-MIXED",
            "category": "Web Application",
            "severity": "low",
            "confidence": "high",
            "title": "Mixed content: insecure resources on an HTTPS page",
            "description": "The HTTPS page loads subresources over plain HTTP. Browsers block or warn about active mixed content, and the resources can be modified in transit.",
            "evidence": {"path": path, "insecure_resources": insecure[:5],
                         "count": len(insecure)},
            "recommendation": "Serve every subresource over HTTPS (or protocol-relative URLs), enable HSTS, and add a Content-Security-Policy with upgrade-insecure-requests.",
        })
        if len(findings) >= max_findings:
            break
    return findings


def audit_file_uploads(forms: list[dict], max_findings: int = 5) -> list[dict]:
    """Flag upload forms that lack a token or submit over plain HTTP (markup only)."""
    findings: list[dict] = []
    for form in forms or []:
        fields = form.get("fields") or []
        if not any(str(field.get("type") or "").lower() == "file" for field in fields):
            continue
        names = [str(field.get("name") or "") for field in fields]
        has_token = any(CSRF_TOKEN_FIELD_RE.search(name) for name in names)
        action = str(form.get("action") or "/")
        scheme = urlsplit(action).scheme.lower()
        issues = []
        if not has_token:
            issues.append("no anti-CSRF token field")
        if scheme == "http":
            issues.append("submits over plain HTTP")
        if not issues:
            continue
        findings.append({
            "fingerprint": f"upload:{urlsplit(action).path}",
            "check_id": "WEB-UPLOAD",
            "category": "Web Application",
            "severity": "low",
            "confidence": "low",
            "title": "File upload form without protective markup",
            "description": "A form accepts file uploads with " + " and ".join(issues) + ". Server-side extension, content-type and size validation cannot be verified without uploading a file, which this scanner does not do.",
            "evidence": {"action": action, "fields": names[:10], "issues": issues},
            "recommendation": "Add an anti-CSRF token, serve the form over HTTPS, and validate extension, content type, size and storage path on the server (never execute uploaded files).",
        })
        if len(findings) >= max_findings:
            break
    return findings


def check_smuggling_surface(fetch, url: str, budget) -> dict | None:
    """Send one ambiguous request; never append a smuggled second request."""
    budget.take()
    headers = {"Content-Length": "5", "Transfer-Encoding": "chunked", "Connection": "close"}
    try:
        response = fetch(url, method="GET", headers=headers, body=b"0\r\n\r\n") or {}
    except Exception:
        return None
    status = response.get("status")
    if status is None or status in (400, 411, 501, 505):
        return None
    return {
        "fingerprint": f"smuggling:{urlsplit(url).path}",
        "check_id": "WEB-SMUGGLING",
        "category": "Web Application",
        "severity": "low",
        "confidence": "low",
        "title": "Server accepted conflicting Content-Length and Transfer-Encoding",
        "description": "The endpoint answered a request that carried both framing headers instead of rejecting it. Inconsistent parsing between a proxy and the backend enables HTTP request smuggling. This probe sent no second request and changed no state.",
        "evidence": {"path": urlsplit(url).path, "status": status},
        "recommendation": "Reject requests that carry both Content-Length and Transfer-Encoding, normalize framing at the edge, and disable backend connection reuse for ambiguous requests.",
    }


def audit_forms(forms: list[dict], max_findings: int = 10) -> list[dict]:
    """Flag state-changing forms that carry no anti-CSRF token field."""
    findings: list[dict] = []
    for form in forms or []:
        if str(form.get("method") or "get").lower() != "post":
            continue
        fields = [str(field.get("name") or "") for field in form.get("fields") or []]
        if not fields or any(CSRF_TOKEN_FIELD_RE.search(name) for name in fields):
            continue
        action = str(form.get("action") or "/")
        findings.append({
            "fingerprint": f"csrf:{urlsplit(action).path}",
            "check_id": "WEB-CSRF",
            "category": "Web Application",
            "severity": "low",
            "confidence": "low",
            "title": "POST form without an anti-CSRF token field",
            "description": "The form changes state over POST but has no token-like hidden field. SameSite cookies can mitigate this; confirm the server validates the request origin.",
            "evidence": {"action": action, "fields": fields[:20]},
            "recommendation": "Add a per-session anti-CSRF token and validate it server-side, or enforce SameSite=Strict/Lax plus origin checks.",
        })
        if len(findings) >= max_findings:
            break
    return findings


def inventory_idor_surface(parameters: list[dict], discovered_urls: list[str], limit: int = 30) -> list[dict]:
    """List enumerable identifiers without requesting any other object."""
    rows: list[dict] = []
    seen: set[str] = set()
    for parameter in parameters or []:
        name = str(parameter.get("parameter") or "")
        if _IDOR_PARAM_RE.match(name) and parameter.get("url"):
            key = f"{urlsplit(parameter['url']).path}?{name}"
            if key not in seen:
                seen.add(key)
                rows.append({"kind": "parameter", "target": key})
    for url in discovered_urls or []:
        path = urlsplit(url).path
        if re.search(r"/(?:\d{1,10}|[0-9a-f]{8}-[0-9a-f-]{27,36})(?:/|$)", path, re.I):
            if path not in seen:
                seen.add(path)
                rows.append({"kind": "path", "target": path})
    return rows[:limit]


def rate_limit_headers(responses: list[dict]) -> dict:
    """Report rate-limit headers that the server already sends (no extra requests)."""
    observed: dict[str, str] = {}
    for response in responses or []:
        for key, value in (response.get("headers") or {}).items():
            if _RATE_HEADER_RE.search(str(key)) and key not in observed:
                observed[str(key)] = str(value)[:80]
    return observed


def _header(headers: dict, name: str) -> str:
    target = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == target:
            return str(value)
    return ""


def check_open_redirect(fetch, url: str, parameter: str, budget) -> dict | None:
    """Send a marker URL and inspect Location without following it."""
    budget.take()
    response = fetch(set_query_param(url, parameter, OPEN_REDIRECT_MARKER), method="GET") or {}
    location = _header(response.get("headers") or {}, "location")
    marker_host = urlsplit(OPEN_REDIRECT_MARKER).hostname
    if marker_host and marker_host in location:
        return {
            "fingerprint": f"open-redirect:{urlsplit(url).path}:{parameter}",
            "check_id": "WEB-REDIRECT",
            "category": "Web Application",
            "severity": "medium",
            "confidence": "high",
            "title": "Open redirect in parameter",
            "description": "The application redirected to an attacker-supplied URL. This enables phishing and, in OAuth flows, token theft.",
            "evidence": {"path": urlsplit(url).path, "parameter": parameter,
                         "location": location[:300], "status": response.get("status")},
            "recommendation": "Allow-list redirect destinations or accept only relative paths; never redirect to arbitrary hosts.",
        }
    return None


def check_path_traversal(fetch, url: str, parameter: str, budget) -> dict | None:
    """Probe a non-existent marker file; judge only by new error signatures."""
    budget.take()
    control = fetch(set_query_param(url, parameter, CONTROL_MARKER), method="GET") or {}
    budget.take()
    payload = fetch(set_query_param(url, parameter, "....//....//....//" + CONTROL_MARKER + ".txt"),
                    method="GET") or {}
    control_body = str(control.get("body") or "")
    payload_body = str(payload.get("body") or "")
    new_errors = [regex.pattern for regex in _ERROR_SIGNATURES
                  if regex.search(payload_body) and not regex.search(control_body)]
    if not new_errors and payload.get("status") == control.get("status"):
        return None
    if not new_errors and payload.get("status") not in (200, 500):
        return None
    return {
        "fingerprint": f"traversal:{urlsplit(url).path}:{parameter}",
        "check_id": "WEB-TRAVERSAL",
        "category": "Web Application",
        "severity": "low",
        "confidence": "low",
        "title": "Path traversal candidate in parameter",
        "description": "The response changed for a traversal sequence pointing at a file that does not exist, which suggests the value reaches a file path. No file was read.",
        "evidence": {"path": urlsplit(url).path, "parameter": parameter,
                     "control_status": control.get("status"), "payload_status": payload.get("status"),
                     "error_signatures": new_errors[:3]},
        "recommendation": "Resolve user paths against a fixed base directory, reject '..' segments, and never pass raw input to file APIs.",
    }


def check_ssrf_surface(fetch, url: str, parameter: str, budget) -> dict | None:
    """Probe a .invalid host; a server-side resolution error suggests SSRF."""
    budget.take()
    payload_url = f"http://{SSRF_MARKER_HOST}/probe"
    response = fetch(set_query_param(url, parameter, payload_url), method="GET") or {}
    body = str(response.get("body") or "")
    if SSRF_MARKER_HOST not in body:
        return None
    if not any(regex.search(body) for regex in _FETCH_ERROR_SIGNATURES):
        return None
    return {
        "fingerprint": f"ssrf:{urlsplit(url).path}:{parameter}",
        "check_id": "WEB-SSRF",
        "category": "Web Application",
        "severity": "low",
        "confidence": "low",
        "title": "Possible SSRF surface in parameter",
        "description": "The server tried to resolve or connect to a host supplied in the parameter. The payload used a non-routable .invalid name, so no internal service was contacted.",
        "evidence": {"path": urlsplit(url).path, "parameter": parameter,
                     "marker_host": SSRF_MARKER_HOST, "status": response.get("status")},
        "recommendation": "Allow-list outbound destinations, block private and link-local ranges, and never fetch user-supplied URLs directly.",
    }


def check_sql_injection(fetch, url: str, parameter: str, budget) -> dict | None:
    """Send one quote next to a control value; judge only by new database errors."""
    budget.take()
    control = fetch(set_query_param(url, parameter, CONTROL_MARKER), method="GET") or {}
    budget.take()
    payload = fetch(set_query_param(url, parameter, CONTROL_MARKER + "'"), method="GET") or {}
    control_body = str(control.get("body") or "")
    payload_body = str(payload.get("body") or "")
    new_errors = [regex.pattern for regex in SQL_ERROR_SIGNATURES
                  if regex.search(payload_body) and not regex.search(control_body)]
    if not new_errors:
        return None
    return {
        "fingerprint": f"sqli:{urlsplit(url).path}:{parameter}",
        "check_id": "WEB-SQLI",
        "category": "Web Application",
        "severity": "high",
        "confidence": "medium",
        "title": "SQL injection error in parameter",
        "description": "A single quote in the parameter produced a database error that the control value did not. No data was extracted and no destructive statement was sent.",
        "evidence": {"path": urlsplit(url).path, "parameter": parameter,
                     "control_status": control.get("status"), "payload_status": payload.get("status"),
                     "error_signatures": new_errors[:3]},
        "recommendation": "Use parameterized queries or prepared statements, and never build SQL from request input.",
    }


def check_reflected_xss(fetch, url: str, parameter: str, budget) -> dict | None:
    """Reflect an inert tag payload; report only when it returns unencoded."""
    budget.take()
    payload_value = f'{XSS_MARKER}"><svg/onload=alert(1)>'
    response = fetch(set_query_param(url, parameter, payload_value), method="GET") or {}
    body = str(response.get("body") or "")
    if XSS_MARKER not in body:
        return None
    if f'{XSS_MARKER}"><svg' in body:
        context, confidence = "html", "medium"
    elif f'{XSS_MARKER}"' in body and "&quot;" not in body:
        context, confidence = "attribute", "low"
    else:
        return None
    return {
        "fingerprint": f"xss-reflected:{urlsplit(url).path}:{parameter}",
        "check_id": "WEB-XSS",
        "category": "Web Application",
        "severity": "medium",
        "confidence": confidence,
        "title": "Reflected XSS candidate in parameter",
        "description": "The parameter value came back in the page with HTML metacharacters unencoded. The payload is inert here, but a browser would render it.",
        "evidence": {"path": urlsplit(url).path, "parameter": parameter, "context": context,
                     "status": response.get("status")},
        "recommendation": "Encode output for its context (HTML, attribute, JavaScript), validate input, and add a Content-Security-Policy.",
    }


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def inspect_jwt_tokens(responses: list[dict], limit: int = 5) -> list[dict]:
    """Decode tokens already present in responses; never guess a signing secret."""
    findings: list[dict] = []
    seen: set[str] = set()
    for response in responses or []:
        for match in _JWT_RE.finditer(str(response.get("body") or "")):
            token = match.group(0)
            if token in seen:
                continue
            seen.add(token)
            if len(seen) > limit:
                return findings
            parts = token.split(".")
            try:
                header = json.loads(_b64url_decode(parts[0]))
                payload = json.loads(_b64url_decode(parts[1]))
            except (ValueError, json.JSONDecodeError):
                continue
            if not isinstance(header, dict) or not isinstance(payload, dict):
                continue
            algorithm = str(header.get("alg") or "")
            issues = []
            if algorithm.lower() == "none":
                issues.append("alg none")
            if "exp" not in payload:
                issues.append("no exp claim")
            else:
                try:
                    if float(payload["exp"]) < time.time():
                        issues.append("already expired")
                except (TypeError, ValueError):
                    issues.append("invalid exp")
            if not issues:
                continue
            findings.append({
                "fingerprint": f"jwt:{hashlib.sha256(token.encode()).hexdigest()[:12]}",
                "check_id": "WEB-JWT",
                "category": "Web Application",
                "severity": "high" if "alg none" in issues else "low",
                "confidence": "high" if "alg none" in issues else "medium",
                "title": "Weak JWT configuration",
                "description": "A JSON Web Token found in a response has a weak configuration. No secret was guessed and no token was replayed.",
                "evidence": {"issues": issues, "alg": algorithm, "token": mask_secret(token),
                             "url": response.get("url")},
                "recommendation": "Reject alg none, pin an explicit algorithm, set a short exp, and rotate signing keys.",
            })
    return findings


_INLINE_SCRIPT_RE = re.compile(r"(?is)<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>")
_EVENT_HANDLER_RE = re.compile(r"(?is)\bon[a-z]{3,}\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")

_DOM_SOURCES = (
    (re.compile(r"location\s*\.\s*hash", re.I), "location.hash"),
    (re.compile(r"location\s*\.\s*search", re.I), "location.search"),
    (re.compile(r"location\s*\.\s*href", re.I), "location.href"),
    (re.compile(r"document\s*\.\s*(?:URL|documentURI)", re.I), "document.URL"),
    (re.compile(r"document\s*\.\s*referrer", re.I), "document.referrer"),
    (re.compile(r"window\s*\.\s*name", re.I), "window.name"),
    (re.compile(r"document\s*\.\s*cookie", re.I), "document.cookie"),
)
_MESSAGE_SOURCE_RE = re.compile(r"(?:\bevent|\be|\bmsg|\bmessage)\s*\.\s*data\b")

_DOM_SINKS = (
    (re.compile(r"\.\s*innerHTML\s*\+?=", re.I), "innerHTML"),
    (re.compile(r"\.\s*outerHTML\s*\+?=", re.I), "outerHTML"),
    (re.compile(r"document\s*\.\s*write(?:ln)?\s*\(", re.I), "document.write"),
    (re.compile(r"\.\s*insertAdjacentHTML\s*\(", re.I), "insertAdjacentHTML"),
    (re.compile(r"(?<![\w.$])eval\s*\(", re.I), "eval"),
    (re.compile(r"(?<![\w.$])Function\s*\("), "Function"),
    (re.compile(r"set(?:Timeout|Interval)\s*\(", re.I), "setTimeout/setInterval"),
    (re.compile(r"\.\s*(?:html|append|prepend|after|before|replaceWith)\s*\(", re.I), "jQuery html/append"),
    (re.compile(r"location\s*(?:\.\s*href)?\s*=(?!=)", re.I), "location assignment"),
)
# A sink fed through one of these is treated as handled, not reported.
_DOM_SANITIZER_RE = re.compile(
    r"escapeHtml|escape_html|sanitiz|DOMPurify|textContent|innerText|"
    r"encodeURIComponent|encodeURI|htmlEncode|htmlspecialchars", re.I)
_ASSIGNMENT_RE = re.compile(r"(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{0,200})")


def _dom_blocks(body: str) -> list[tuple[str, str]]:
    """Return (kind, code) pairs from inline scripts and event handlers."""
    blocks = [("script", match.group(1)) for match in _INLINE_SCRIPT_RE.finditer(body)]
    for match in _EVENT_HANDLER_RE.finditer(body):
        code = match.group(1) if match.group(1) is not None else match.group(2)
        if code:
            blocks.append(("event handler", code))
    return blocks


def _dom_sources(code: str) -> list[tuple[str, int]]:
    found = []
    for regex, label in _DOM_SOURCES:
        for match in regex.finditer(code):
            found.append((label, match.start()))
    if re.search(r"addEventListener\s*\(\s*['\"]message['\"]", code, re.I):
        for match in _MESSAGE_SOURCE_RE.finditer(code):
            found.append(("message event.data", match.start()))
    return found


def _statement_at(code: str, index: int, limit: int = 220) -> str:
    end = len(code)
    for stop in (";", "\n"):
        position = code.find(stop, index)
        if position != -1:
            end = min(end, position)
    return re.sub(r"\s+", " ", code[index:min(end, index + limit)]).strip()


def scan_dom_xss(responses: list[dict], max_findings: int = 10) -> list[dict]:
    """Statically trace browser-controlled sources into DOM/code sinks.

    This reads the JavaScript that was already fetched. Nothing is executed and
    no payload is sent, so a hit is a candidate for manual confirmation.
    """
    groups: dict[tuple[str, str, str, str], dict] = {}
    for response in responses or []:
        body = str(response.get("body") or "")
        if not body or ("<script" not in body.lower() and "on" not in body.lower()):
            continue
        path = urlsplit(response.get("url") or "").path or "/"
        for kind, code in _dom_blocks(body):
            sources = _dom_sources(code)
            if not sources:
                continue
            tainted: dict[str, str] = {}
            for assignment in _ASSIGNMENT_RE.finditer(code):
                variable, value = assignment.group(1), assignment.group(2)
                source_in_value = next(
                    (label for regex, label in _DOM_SOURCES if regex.search(value)), None)
                if source_in_value:
                    tainted[variable] = source_in_value
                    continue
                for other, label in tainted.items():
                    if re.search(rf"\b{re.escape(other)}\b", value):
                        tainted[variable] = label
                        break
            for regex, sink in _DOM_SINKS:
                for match in regex.finditer(code):
                    statement = _statement_at(code, match.start())
                    if _DOM_SANITIZER_RE.search(statement):
                        continue
                    source = next(
                        (label for source_regex, label in _DOM_SOURCES
                         if source_regex.search(statement)), None)
                    if (source is None
                            and any(label == "message event.data" for label, _ in sources)
                            and _MESSAGE_SOURCE_RE.search(statement)):
                        source = "message event.data"
                    via = "direct"
                    if source is None:
                        for variable, label in tainted.items():
                            if re.search(rf"\b{re.escape(variable)}\b", statement):
                                source, via = label, variable
                                break
                    if source is None:
                        continue
                    key = (sink, source, via, statement)
                    row = groups.get(key)
                    if row is None:
                        if len(groups) >= max_findings:
                            continue
                        row = {"kind": kind, "sink": sink, "source": source, "via": via,
                               "statement": statement, "status": response.get("status"),
                               "paths": []}
                        groups[key] = row
                    if path not in row["paths"]:
                        row["paths"].append(path)
    findings: list[dict] = []
    for row in groups.values():
        digest = hashlib.sha256(row["statement"].encode()).hexdigest()[:8]
        findings.append({
            "fingerprint": f"dom-xss:{row['sink']}:{row['source']}:{digest}",
            "check_id": "WEB-DOM-XSS",
            "category": "Web Application",
            "severity": "medium",
            "confidence": "medium" if row["via"] == "direct" else "low",
            "title": "DOM XSS: untrusted input reaches a dangerous sink",
            "description": (
                f"Inline JavaScript ({row['kind']}) reads a browser-controlled value "
                f"({row['source']}) and passes it to {row['sink']}. This is static analysis: "
                "nothing was executed. Confirm it in a browser with a harmless payload."),
            "evidence": {"path": row["paths"][0], "paths": row["paths"][:10],
                         "path_count": len(row["paths"]), "sink": row["sink"],
                         "source": row["source"], "via": row["via"],
                         "snippet": row["statement"][:180], "status": row["status"]},
            "recommendation": (
                "Render untrusted values with textContent, sanitize HTML with "
                "DOMPurify, avoid eval/document.write, and add a strict CSP."),
        })
    return findings


def _query_value(url: str, name: str) -> str:
    for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if key == name:
            return value
    return ""


def _looks_like_xml(value: str) -> bool:
    stripped = (value or "").strip()
    return stripped.startswith("<") and ">" in stripped


def check_xxe(fetch, url: str, parameter: str, budget) -> dict | None:
    """Send an entity pointing at a non-existent file; never reads a real one."""
    budget.take()
    control_value = f'<?xml version="1.0"?><cs_probe>{XXE_MARKER}</cs_probe>'
    control = fetch(set_query_param(url, parameter, control_value), method="GET") or {}
    budget.take()
    payload_value = (f'<?xml version="1.0"?><!DOCTYPE cs_probe [<!ENTITY xxe SYSTEM '
                     f'"file://{XXE_TARGET}">]><cs_probe>&xxe;</cs_probe>')
    payload = fetch(set_query_param(url, parameter, payload_value), method="GET") or {}
    control_body = str(control.get("body") or "")
    payload_body = str(payload.get("body") or "")
    if "<!ENTITY" in payload_body or "<!DOCTYPE" in payload_body:
        return None  # the input is echoed back, which proves nothing about parsing
    error_seen = (any(regex.search(payload_body) for regex in _XXE_ERROR_SIGNATURES)
                  and not any(regex.search(control_body) for regex in _XXE_ERROR_SIGNATURES))
    if not error_seen:
        return None
    located = XXE_TARGET in payload_body
    return {
        "fingerprint": f"xxe:{urlsplit(url).path}:{parameter}",
        "check_id": "WEB-XXE",
        "category": "Web Application",
        "severity": "medium",
        "confidence": "medium" if located else "low",
        "title": "XML external entity processing detected",
        "description": "The XML parser tried to resolve an external entity supplied in the request. The entity pointed at a file that does not exist, so no real file was read.",
        "evidence": {"path": urlsplit(url).path, "parameter": parameter,
                     "control_status": control.get("status"), "payload_status": payload.get("status"),
                     "marker_path_in_error": located, "parser_error": error_seen},
        "recommendation": "Disable DTD and external entity resolution in the XML parser (for example defusedxml), and never parse untrusted XML with entity expansion enabled.",
    }


def run_supplemental_web_tests(fetch, parameters: list[dict], forms: list[dict],
                               responses: list[dict], budget,
                               discovered_urls: list[str] | None = None,
                               max_redirect_params: int = 3, max_traversal_params: int = 2,
                               max_ssrf_params: int = 2, max_xxe_params: int = 2,
                               max_sqli_params: int = 3, max_xss_params: int = 3,
                               max_smuggling_probes: int = 1) -> dict:
    """Run every supplemental check within the shared request budget."""
    findings = (scan_sensitive_data(responses) + audit_forms(forms)
                + scan_mixed_content(responses) + audit_file_uploads(forms)
                + inspect_jwt_tokens(responses) + scan_dom_xss(responses))
    counters = {"redirect_tested": 0, "traversal_tested": 0, "ssrf_tested": 0,
                "xxe_tested": 0, "sqli_tested": 0, "xss_tested": 0, "smuggling_tested": 0}
    exhausted = False
    redirects = traversals = ssrf = xxe = sqli = xss = 0
    smuggling = None
    if parameters and max_smuggling_probes > 0 and budget.used < budget.limit:
        smuggling = check_smuggling_surface(fetch, str(parameters[0].get("url") or ""), budget)
        counters["smuggling_tested"] = 1
        if smuggling:
            findings.append(smuggling)
    for row in parameters or []:
        if budget.used >= budget.limit:
            exhausted = True
            break
        name, url = str(row.get("parameter") or ""), str(row.get("url") or "")
        if not name or not url:
            continue
        try:
            handled = False
            if redirects < max_redirect_params and REDIRECT_PARAM_RE.match(name):
                redirects += 1
                counters["redirect_tested"] += 1
                handled = True
                finding = check_open_redirect(fetch, url, name, budget)
                if finding:
                    findings.append(finding)
            # A parameter named ``url`` is both a redirect and an SSRF candidate.
            # When the redirect check found nothing, still probe it for SSRF.
            if not handled and traversals < max_traversal_params and TRAVERSAL_PARAM_RE.match(name):
                traversals += 1
                counters["traversal_tested"] += 1
                handled = True
                finding = check_path_traversal(fetch, url, name, budget)
                if finding:
                    findings.append(finding)
            if ssrf < max_ssrf_params and SSRF_PARAM_RE.match(name):
                ssrf += 1
                counters["ssrf_tested"] += 1
                handled = True
                finding = check_ssrf_surface(fetch, url, name, budget)
                if finding:
                    findings.append(finding)
            if not handled and xxe < max_xxe_params and (XML_PARAM_RE.match(name) or _looks_like_xml(_query_value(url, name))):
                xxe += 1
                counters["xxe_tested"] += 1
                finding = check_xxe(fetch, url, name, budget)
                if finding:
                    findings.append(finding)
            if sqli < max_sqli_params:
                sqli += 1
                counters["sqli_tested"] += 1
                finding = check_sql_injection(fetch, url, name, budget)
                if finding:
                    findings.append(finding)
            if xss < max_xss_params:
                xss += 1
                counters["xss_tested"] += 1
                finding = check_reflected_xss(fetch, url, name, budget)
                if finding:
                    findings.append(finding)
        except Exception:
            continue
    return {
        "findings": findings,
        **counters,
        "exhausted": exhausted,
        "csrf_forms": len([f for f in findings if f.get("check_id") == "WEB-CSRF"]),
        "sensitive_matches": len([f for f in findings if f.get("check_id") == "WEB-DATA"]),
        "mixed_content_pages": len([f for f in findings if f.get("check_id") == "WEB-MIXED"]),
        "upload_forms": len([f for f in findings if f.get("check_id") == "WEB-UPLOAD"]),
        "idor_surface": inventory_idor_surface(parameters, discovered_urls or []),
        "rate_limit_headers": rate_limit_headers(responses),
    }
