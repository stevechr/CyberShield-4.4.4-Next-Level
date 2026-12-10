"""Short-lived, same-host login checks for one explicitly selected HTTPS page."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
from html.parser import HTMLParser
from http.cookies import SimpleCookie
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from app.config import settings

MAX_AUTH_BODY_BYTES = 256 * 1024
MAX_FORM_FIELDS = 60
MAX_REDIRECTS = 5


class _LoginFormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.current: dict | None = None

    def handle_starttag(self, tag, attrs):
        attrs = {str(k).lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            self.current = {"action": attrs.get("action", ""), "method": attrs.get("method", "get").lower(), "fields": []}
            self.forms.append(self.current)
        elif self.current is not None and tag.lower() == "input":
            name = attrs.get("name", "")
            if name and len(self.current["fields"]) < MAX_FORM_FIELDS:
                self.current["fields"].append({"name": name[:200], "type": attrs.get("type", "text").lower(),
                                               "value": attrs.get("value", "")[:4000], "id": attrs.get("id", "")[:200]})

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self.current = None


def _validated_page_url(value: str, host: str, default: str = "/") -> str:
    raw = (value or default).strip()
    if not raw:
        raw = default
    if raw.startswith("/"):
        raw = f"https://{host}{raw}"
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Login and protected-page URLs must be valid HTTPS URLs on the scanned hostname.") from exc
    if (parsed.scheme.lower() != "https" or parsed.hostname is None
            or parsed.hostname.lower().rstrip(".") != host.lower().rstrip(".")
            or parsed.username or parsed.password or port not in (None, 443)
            or parsed.fragment or "\r" in raw or "\n" in raw or "\x00" in raw):
        raise ValueError("Login and protected-page URLs must use HTTPS on the exact scanned hostname, without embedded credentials or a custom port.")
    if len(parsed.path) > 2000 or len(parsed.query) > 1000:
        raise ValueError("The selected login or protected-page URL is too long.")
    return urlunsplit(("https", host, parsed.path or "/", parsed.query, ""))


def _request_pinned(host: str, ip: str, method: str, url: str, body: bytes | None, cookies: dict[str, str]):
    parsed_ip = ipaddress.ip_address(ip.split("%", 1)[0])
    if not parsed_ip.is_global:
        raise ValueError("The selected target resolves to a non-public address; authenticated requests are blocked.")
    parsed = urlsplit(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    if len(path) > 3000 or any(c in path for c in "\r\n\x00"):
        raise ValueError("The selected path is invalid or too long.")
    raw = socket.create_connection((ip, 443), timeout=settings.scan_connect_timeout)
    tls = None
    try:
        raw.settimeout(settings.scan_total_timeout)
        tls = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        headers = [
            f"{method} {path} HTTP/1.1", f"Host: {host}",
            "User-Agent: CybersoftShield-AuthorizedPageCheck/1.0", "Accept: text/html,application/xhtml+xml",
            "Accept-Encoding: identity", "Connection: close",
        ]
        if cookies:
            safe_pairs = [f"{k}={v}" for k, v in cookies.items() if re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,200}", k) and not re.search(r"[\r\n;]", v)]
            if safe_pairs:
                headers.append("Cookie: " + "; ".join(safe_pairs)[:8000])
        if body is not None:
            headers.extend(["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body)}"])
        tls.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + (body or b""))
        response = http.client.HTTPResponse(tls)
        response.begin()
        status = response.status
        response_headers = response.getheaders()
        response_body = response.read(MAX_AUTH_BODY_BYTES + 1)
        truncated = len(response_body) > MAX_AUTH_BODY_BYTES
        response.close()
        return {"status": status, "headers": response_headers,
                "body": response_body[:MAX_AUTH_BODY_BYTES].decode("utf-8", "replace"), "truncated": truncated}
    finally:
        if tls is not None:
            tls.close()
        else:
            raw.close()


def _set_cookies(headers: list[tuple[str, str]], jar: dict[str, str]) -> None:
    for name, value in headers:
        if name.lower() != "set-cookie":
            continue
        parsed = SimpleCookie()
        try:
            parsed.load(value)
        except Exception:
            continue
        for key, morsel in parsed.items():
            if morsel.value:
                jar[key] = morsel.value[:4000]
            elif key in jar:
                jar.pop(key, None)


def _follow_same_host(host: str, ip: str, method: str, url: str, body: bytes | None,
                      cookies: dict[str, str]) -> tuple[dict, str, int]:
    current = url
    redirects = 0
    for _ in range(MAX_REDIRECTS + 1):
        result = _request_pinned(host, ip, method, current, body, cookies)
        _set_cookies(result["headers"], cookies)
        headers = {k.lower(): v for k, v in result["headers"]}
        location = headers.get("location")
        if result["status"] not in (301, 302, 303, 307, 308) or not location:
            return result, current, redirects
        next_url = _validated_page_url(urljoin(current, location), host)
        redirects += 1
        if result["status"] in (302, 303) and method != "GET":
            method, body = "GET", None
        elif result["status"] in (307, 308) and method != "GET":
            # Never automatically resend a password-bearing form after a redirect.
            return result, current, redirects
        current = next_url
    return result, current, redirects


def _field_name(form: dict, configured: str, candidates: tuple[str, ...], field_type: str) -> str | None:
    names = {f["name"] for f in form["fields"]}
    if configured:
        return configured if configured in names else None
    for item in form["fields"]:
        if field_type == "password" and item["type"] == "password":
            return item["name"]
        haystack = (item["name"] + " " + item["id"]).lower()
        if field_type != "password" and item["type"] in ("text", "email") and any(term in haystack for term in candidates):
            return item["name"]
    return None


def run_authenticated_page_check(host: str, ip: str, login_url: str, username: str, password: str,
                                 protected_path: str = "/", username_field: str = "",
                                 password_field: str = "", success_text: str = "") -> dict:
    """Submit one same-host HTML login form and inspect one selected HTTPS page in-memory."""
    login = _validated_page_url(login_url, host)
    protected = _validated_page_url(protected_path, host)
    if not username or len(username) > 256 or not password or len(password) > 1024:
        raise ValueError("Enter a username (up to 256 characters) and password (up to 1,024 characters).")
    if len(username_field) > 200 or len(password_field) > 200 or len(success_text) > 120:
        raise ValueError("Login field names or success text exceed the allowed length.")
    cookies: dict[str, str] = {}
    try:
        page, login_final, redirects_before = _follow_same_host(host, ip, "GET", login, None, cookies)
        if page["status"] < 200 or page["status"] >= 400:
            return {"status": "login_page_unavailable", "login_status_code": page["status"],
                    "protected_path": urlsplit(protected).path, "findings": [], "limitations": ["The login page did not return a usable response; no credentials were submitted."]}
        parser = _LoginFormParser()
        parser.feed(page["body"])
        chosen = None
        user_name = pass_name = None
        for form in parser.forms:
            candidate_pass = _field_name(form, password_field, (), "password")
            candidate_user = _field_name(form, username_field, ("user", "email", "login", "account"), "text")
            if candidate_pass and candidate_user and form["method"] == "post":
                chosen, user_name, pass_name = form, candidate_user, candidate_pass
                break
        if not chosen:
            return {"status": "login_form_not_supported", "login_status_code": page["status"],
                    "login_path": urlsplit(login_final).path, "protected_path": urlsplit(protected).path,
                    "findings": [], "limitations": ["No standard same-host POST login form with matching username and password fields was found. JavaScript-only, federated, CAPTCHA, and multi-step sign-in flows are not automated."]}
        action = _validated_page_url(urljoin(login_final, chosen["action"] or login_final), host)
        fields = [(f["name"], f["value"]) for f in chosen["fields"] if f["type"] == "hidden"]
        fields.extend((f["name"], f["value"]) for f in chosen["fields"] if f["type"] == "submit" and f["value"])
        values = dict(fields)
        values[user_name] = username
        values[pass_name] = password
        body = urlencode(values).encode("utf-8")
        if len(body) > 16_384:
            raise ValueError("The detected login form is too large to submit safely.")
        submitted, submit_final, redirects_after = _follow_same_host(host, ip, "POST", action, body, cookies)
        if submitted["status"] in (401, 403):
            return {"status": "login_not_confirmed", "login_status_code": submitted["status"],
                    "protected_path": urlsplit(protected).path, "findings": [],
                    "limitations": ["The login form returned an authentication-denied status. Credentials were discarded after this request."]}
        protected_result, protected_final, protected_redirects = _follow_same_host(host, ip, "GET", protected, None, cookies)
        page_parser = _LoginFormParser()
        page_parser.feed(protected_result["body"])
        password_form_visible = any(_field_name(f, password_field, (), "password") for f in page_parser.forms)
        marker_found = bool(success_text and success_text.casefold() in protected_result["body"].casefold())
        if marker_found:
            status = "verified_by_success_text"
        elif protected_result["status"] in (401, 403) or password_form_visible:
            status = "login_not_confirmed"
        elif 200 <= protected_result["status"] < 300:
            status = "page_accessible_authentication_unverified"
        else:
            status = "protected_page_unavailable"
        headers = {k.lower(): v for k, v in protected_result["headers"]}
        findings = []
        for header, title in (("content-security-policy", "Authenticated page missing Content-Security-Policy"),
                              ("x-content-type-options", "Authenticated page missing X-Content-Type-Options"),
                              ("referrer-policy", "Authenticated page missing Referrer-Policy")):
            if header not in headers:
                findings.append({"check_id": "AUTH-HEADER-001", "fingerprint": hashlib.sha256(f"{host}|{urlsplit(protected_final).path}|{header}".encode()).hexdigest(),
                                 "severity": "low", "confidence": "medium", "category": "Authenticated Page Security",
                                 "title": title, "description": f"The selected protected page response did not include {header}.",
                                 "evidence": {"path": urlsplit(protected_final).path, "status_code": protected_result["status"]},
                                 "recommendation": f"Set an appropriate {header} response header on this page."})
        return {"status": status, "login_status_code": submitted["status"],
                "protected_status_code": protected_result["status"], "login_path": urlsplit(login_final).path,
                "protected_path": urlsplit(protected_final).path, "redirects_followed": redirects_before + redirects_after + protected_redirects,
                "response_truncated": protected_result["truncated"], "success_text_matched": marker_found,
                "security_headers": {key: key in headers for key in ("content-security-policy", "x-content-type-options", "referrer-policy")},
                "findings": findings,
                "limitations": ["Credentials and session cookies are used only for this request and are not included in the report or stored by this application.",
                                "This checks one standard HTML login form and one selected page. JavaScript-only, federated, CAPTCHA, and multi-step sign-in flows are not automated.",
                                "A successful HTTP response does not prove the account has the intended permissions; provide a success-text marker to confirm sign-in."]}
    except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError):
        return {"status": "connection_failed", "protected_path": urlsplit(protected).path,
                "findings": [], "limitations": ["The authenticated-page request failed. Credentials and session cookies were discarded and no response content was retained."]}
