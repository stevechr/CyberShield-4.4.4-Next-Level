import hashlib, html, ipaddress, re, socket, ssl, time
from datetime import datetime, timezone
from urllib.parse import urlparse
from app.config import settings

class UnsafeTarget(ValueError): pass

def normalize_hostname(value: str) -> str:
    host = value.strip().rstrip(".").lower()
    if not host or "://" in host or "/" in host or ":" in host or "@" in host:
        raise UnsafeTarget("Enter a hostname only, without URL, path, port or credentials.")
    try: host = host.encode("idna").decode("ascii")
    except UnicodeError as exc: raise UnsafeTarget("Invalid hostname.") from exc
    if len(host)>253 or "." not in host: raise UnsafeTarget("A fully qualified domain name is required.")
    for label in host.split("."):
        if not label or len(label)>63 or label.startswith("-") or label.endswith("-") or not all(c.isalnum() or c=="-" for c in label):
            raise UnsafeTarget("Invalid hostname.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise UnsafeTarget("IP address targets are not supported in this profile.")
    return host

def extract_hostname_from_target(value: str) -> str:
    """Accept either a bare hostname or a full http(s) URL and return a normalized hostname."""
    raw = (value or "").strip()
    if not raw:
        raise UnsafeTarget("Enter a hostname or URL.")
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise UnsafeTarget("Only http:// or https:// URLs are supported.")
        if parsed.username or parsed.password:
            raise UnsafeTarget("Credentials in URL are not allowed.")
        return normalize_hostname(parsed.hostname)
    return normalize_hostname(raw)

def resolve_public(hostname: str) -> list[str]:
    try: rows = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc: raise UnsafeTarget("DNS resolution failed.") from exc
    addresses = sorted({row[4][0] for row in rows})
    if not addresses: raise UnsafeTarget("No A/AAAA records found.")
    parsed = [ipaddress.ip_address(a.split("%",1)[0]) for a in addresses]
    if any(not ip.is_global for ip in parsed):
        raise UnsafeTarget("Target resolves to a non-public address and is blocked.")
    return addresses

def _read_http(sock, host, method="HEAD", request_path="/"):
    req = (f"{method} {request_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CybersoftShield-SafeAssessment/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").encode("ascii")
    sock.sendall(req)
    data=b""
    while len(data)<settings.scan_max_response_bytes:
        chunk=sock.recv(min(4096,settings.scan_max_response_bytes-len(data)))
        if not chunk: break
        data+=chunk
        if method=="HEAD" and b"\r\n\r\n" in data: break
    raw_head,_,raw_body=data.partition(b"\r\n\r\n")
    lines=raw_head.decode("iso-8859-1","replace").split("\r\n")
    code=None
    if lines:
        p=lines[0].split()
        if len(p)>1 and p[1].isdigit(): code=int(p[1])
    headers={}
    for line in lines[1:]:
        if ":" in line:
            k,v=line.split(":",1); headers[k.strip().lower()]=v.strip()
    body=raw_body.decode("utf-8","replace") if method=="GET" else ""
    return code,headers,body

def _read_head(sock, host):
    code,headers,_=_read_http(sock,host,method="HEAD")
    return code,headers

_CMS_SIGNATURES = [
    ("WordPress", ["wp-content/", "wp-includes/", "wp-json"], ["x-wp-cf-super-cache", "wp-settings"]),
    ("Shopify", ["cdn.shopify.com", "shopify.theme"], ["x-shopify-stage"]),
    ("Wix", ["wixstatic.com", "wix.com"], ["x-wix-request-id"]),
    ("Squarespace", ["static.squarespace.com", "squarespace.com"], ["x-squarespace-renderer"]),
    ("Webflow", ["data-wf-domain", "assets.website-files.com", "webflow.com"], []),
    ("Drupal", ["sites/default/files", "drupal.settings"], ["x-drupal-cache", "x-drupal-dynamic-cache"]),
    ("Joomla", ["/media/jui/", "joomla!"], []),
    ("Magento", ["mage.cookies", "/static/version"], ["x-magento-vary"]),
    ("Ghost", ["ghost-url", "content=\"ghost"], ["x-ghost-cache-status"]),
    ("Next.js", ["__next_data__", "/_next/static/"], ["x-nextjs-cache"]),
    ("Nuxt", ["__nuxt__", "/_nuxt/"], []),
    ("Laravel", [], ["laravel_session"]),
    ("ASP.NET", ["__viewstate"], ["x-aspnet-version", "asp.net"]),
]

_TECH_MARKERS = [
    ("Cloudflare", ["cf-ray", "cloudflare"]),
    ("Nginx", ["nginx"]),
    ("Apache", ["apache"]),
    ("LiteSpeed", ["litespeed"]),
    ("PHP", ["phpsessid", "php/"]),
    ("Express", ["express"]),
]

def detect_cms(headers: dict, body: str = "") -> dict:
    """Identify CMS, framework, and server technologies from passive HTTP headers and bounded HTML body."""
    hdr_blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()).lower()
    body_low = (body or "").lower()
    server = (headers or {}).get("server") or (headers or {}).get("x-powered-by")
    techs = [name for name, markers in _TECH_MARKERS if any(m in hdr_blob for m in markers)]
    for name, body_markers, header_markers in _CMS_SIGNATURES:
        hits = [m for m in header_markers if m in hdr_blob] + [m for m in body_markers if m in body_low]
        if hits:
            return {
                "name": name,
                "confidence": "high" if len(hits) >= 2 else "medium",
                "evidence": hits[:3],
                "server": server,
                "technologies": techs,
            }
    return {"name": "Not detected", "confidence": "none", "evidence": [], "server": server, "technologies": techs}

def extract_site_info(body: str) -> dict:
    """Extract page title and meta description from bounded HTML."""
    if not body:
        return {"title": None, "description": None}
    t_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    title = html.unescape(re.sub(r"\s+", " ", t_m.group(1)).strip())[:160] if t_m else None
    desc = None
    for pat in (
        r'<meta[^>]+(?:name|property)=["\'](?:description|og:description)["\'][^>]+content=["\'](.*?)["\']',
        r'<meta[^>]+content=["\'](.*?)["\'][^>]+(?:name|property)=["\'](?:description|og:description)["\']',
    ):
        d_m = re.search(pat, body, re.IGNORECASE | re.DOTALL)
        if d_m and d_m.group(1).strip():
            raw_desc = html.unescape(re.sub(r"\s+", " ", d_m.group(1)).strip())
            desc = (raw_desc[:107].rsplit(" ", 1)[0] + "…") if len(raw_desc) > 110 else raw_desc
            break
    return {"title": title, "description": desc}

_HOSTING_HEADERS = [
    ("Cloudflare", ["cf-ray"]),
    ("Amazon AWS", ["x-amz-cf-id", "x-amz-request-id", "awselb"]),
    ("Vercel", ["x-vercel-id"]),
    ("Netlify", ["x-nf-request-id"]),
    ("GitHub Pages", ["x-github-request-id"]),
    ("Fly.io", ["fly-request-id"]),
    ("Microsoft Azure", ["x-azure-ref"]),
    ("Google Cloud", ["x-goog-generation", "via: 1.1 google"]),
    ("Shopify", ["x-shopify-stage"]),
    ("Wix", ["x-wix-request-id"]),
]

_HOSTING_PTR = [
    ("Amazon AWS", ["amazonaws.com"]),
    ("Google Cloud", ["googleusercontent.com", "1e100.net"]),
    ("Microsoft Azure", ["azure.com", "cloudapp.net"]),
    ("DigitalOcean", ["digitalocean.com"]),
    ("Hetzner", ["hetzner.", "your-server.de"]),
    ("OVHcloud", ["ovh.net", "ovh.ca"]),
    ("Akamai / Linode", ["linode.com", "akamaitechnologies.com"]),
    ("Vultr", ["vultrusercontent.com"]),
    ("Cloudflare", ["cloudflare.com"]),
]

def detect_hosting(ip: str, headers: dict) -> dict:
    """Identify hosting/cloud/CDN provider from response headers and reverse DNS (PTR)."""
    hdr_blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()).lower()
    ptr = None
    try:
        ptr = socket.gethostbyaddr(ip)[0].lower()
    except Exception:
        pass
    for provider, markers in _HOSTING_HEADERS:
        if any(m in hdr_blob for m in markers):
            return {"provider": provider, "ptr": ptr, "source": "http_headers"}
    if ptr:
        for provider, suffixes in _HOSTING_PTR:
            if any(s in ptr for s in suffixes):
                return {"provider": provider, "ptr": ptr, "source": "reverse_dns"}
    return {"provider": ptr or "Unknown", "ptr": ptr, "source": "reverse_dns" if ptr else "none"}

def _probe_impl(host, ip, port, verify_tls=True, method="HEAD", request_path="/"):
    started=time.monotonic()
    raw=socket.create_connection((ip,port),timeout=settings.scan_connect_timeout)
    try:
        raw.settimeout(settings.scan_total_timeout)
        if port==443:
            ctx=ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
            with ctx.wrap_socket(raw,server_hostname=host) as tls:
                cert=tls.getpeercert()
                code,headers,body=_read_http(tls,host,method=method,request_path=request_path)
                expiry=cert.get("notAfter")
                exp_ts=ssl.cert_time_to_seconds(expiry) if expiry else None
                days=int((exp_ts-datetime.now(timezone.utc).timestamp())/86400) if exp_ts is not None else None
                exp_iso=datetime.fromtimestamp(exp_ts,tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if exp_ts is not None else None
                subject=dict(x[0] for x in cert.get("subject",())) if cert else {}
                issuer=dict(x[0] for x in cert.get("issuer",())) if cert else {}
                res={"port":port,"status_code":code,"headers":headers,"tls":True,
                     "tls_days_left":days,"tls_expires_at":exp_iso,"tls_subject":subject.get("commonName"),
                     "tls_issuer":issuer.get("organizationName") or issuer.get("commonName"),
                     "tls_san_count":len(cert.get("subjectAltName",())) if cert else 0,
                     "latency_ms":int((time.monotonic()-started)*1000)}
                if method=="GET": res["body"]=body
                return res
        code,headers,body=_read_http(raw,host,method=method,request_path=request_path)
        res={"port":port,"status_code":code,"headers":headers,"tls":False,
             "latency_ms":int((time.monotonic()-started)*1000)}
        if method=="GET": res["body"]=body
        return res
    finally: raw.close()

def _probe(host, ip, port, verify_tls=True, request_path="/"):
    return _probe_impl(host, ip, port, verify_tls=verify_tls, method="HEAD", request_path=request_path)

def _probe_get(host, ip, port, verify_tls=False, request_path="/"):
    return _probe_impl(host, ip, port, verify_tls=verify_tls, method="GET", request_path=request_path)

def _same_scope_redirect(host, location):
    """Return (host, port, path) only for an HTTPS redirect inside the scanned
    site: the same host or its www. variant. Anything else stays untouched."""
    if not location:
        return None
    try:
        target = urlparse(location)
        port = target.port or (443 if target.scheme == "https" else 80)
    except ValueError:
        return None
    if target.scheme != "https" or port != 443:
        return None
    base = host.lower().rstrip(".")
    redir = (target.hostname or "").lower().rstrip(".")
    allowed = {base, base[4:] if base.startswith("www.") else "www." + base}
    if redir not in allowed:
        return None
    path = target.path or "/"
    if target.query:
        path += "?" + target.query
    return redir, port, path

def _follow_https_redirects(host, ip, res, max_hops=3):
    """Follow same-site HTTPS redirects so header checks judge the final page
    instead of a 3xx hop. Returns (response, final_host, final_ip)."""
    final_host, final_ip, hops = host, ip, 0
    seen = {host.lower()}
    while hops < max_hops and res and res.get("status_code") in (301, 302, 303, 307, 308):
        nxt = _same_scope_redirect(final_host, (res.get("headers") or {}).get("location", ""))
        if not nxt or nxt[0] in seen:
            break
        redir_host, _port, path = nxt
        seen.add(redir_host)
        try:
            redir_ip = resolve_public(redir_host)[0]
            res = _probe(redir_host, redir_ip, 443, request_path=path)
        except (UnsafeTarget, OSError, ssl.SSLError, TimeoutError):
            break
        final_host, final_ip = redir_host, redir_ip
        hops += 1
    if hops:
        res = dict(res)
        res["redirects_followed"] = hops
        res["final_host"] = final_host
    return res, final_host, final_ip

def run_safe_assessment(hostname):
    host=normalize_hostname(hostname)
    addresses=resolve_public(host)
    ip=addresses[0]  # pin the socket connection to a previously validated public IP
    checks=[]; findings=[]
    def add(title,severity,description,evidence,recommendation):
        fp=hashlib.sha256((host+"|"+title).encode()).hexdigest()
        findings.append({"fingerprint":fp,"title":title,"severity":severity,"confidence":"high",
                         "description":description,"evidence":evidence,"recommendation":recommendation})
    final_host, final_ip = host, ip
    try:
        https=_probe(host,ip,443)
        https, final_host, final_ip = _follow_https_redirects(host, ip, https)
        checks.append({"type":"https_head","status":"passed","evidence":https})
    except ssl.SSLCertVerificationError as exc:
        try:
            https=_probe(host,ip,443,verify_tls=False)
            checks.append({"type":"https_head","status":"failed","evidence":{
                "reason":"certificate_validation_failed","verification_error":type(exc).__name__,
                "status_code":https.get("status_code"),"tls_days_left":https.get("tls_days_left")}})
            days=https.get("tls_days_left")
            if days is not None and days<0:
                add("TLS certificate expired","critical","HTTPS endpoint presented an expired certificate.",
                    {"days_expired":abs(days)},"Renew the certificate and verify the complete chain.")
            else:
                add("TLS certificate validation failed","high","HTTPS certificate validation failed.",
                    {"verification_error":type(exc).__name__,"days_remaining":days},
                    "Install a valid certificate issued by a trusted CA and verify the full certificate chain.")
        except (OSError,ssl.SSLError,TimeoutError) as fallback_exc:
            https=None; checks.append({"type":"https_head","status":"failed","evidence":{"reason":type(fallback_exc).__name__}})
    except (OSError,ssl.SSLError,TimeoutError) as exc:
        https=None; checks.append({"type":"https_head","status":"failed","evidence":{"reason":type(exc).__name__}})
    try:
        http=_probe(host,ip,80); checks.append({"type":"http_head","status":"passed","evidence":http})
    except (OSError,ssl.SSLError,TimeoutError) as exc:
        http=None; checks.append({"type":"http_head","status":"failed","evidence":{"reason":type(exc).__name__}})
    if https:
        days=https.get("tls_days_left"); headers=https.get("headers",{})
        if days is not None and days<0:
            add("TLS certificate expired","critical","HTTPS endpoint presented an expired certificate.",
                {"days_expired":abs(days)},"Renew the certificate and verify the complete chain.")
        elif days is not None and 0<=days<=14:
            add("TLS certificate nearing expiry","high","TLS certificate expires within 14 days.",
                {"days_remaining":days},"Renew the certificate and configure expiry monitoring.")
        for header,title,sev,rec in [
            ("strict-transport-security","HTTP Strict Transport Security missing","medium","After confirming HTTPS is deployed correctly, configure an appropriate HSTS policy."),
            ("content-security-policy","Content Security Policy missing","medium","Define a restrictive Content-Security-Policy appropriate for the application."),
            ("x-frame-options","X-Frame-Options missing","low","Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors) to prevent clickjacking."),
            ("x-content-type-options","X-Content-Type-Options missing","low","Set X-Content-Type-Options: nosniff."),
            ("permissions-policy","Permissions-Policy missing","info","Define a Permissions-Policy header to restrict browser features like camera and geolocation."),
            ("referrer-policy","Referrer-Policy missing","info","Set a Referrer-Policy suitable for the site's privacy requirements."),
            ("cross-origin-opener-policy","Cross-Origin-Opener-Policy missing","info","Set Cross-Origin-Opener-Policy to isolate browsing context where appropriate."),
            ("cross-origin-resource-policy","Cross-Origin-Resource-Policy missing","info","Set Cross-Origin-Resource-Policy to control cross-origin resource loading.")]:
            if header not in headers:
                # CSP frame-ancestors is the modern clickjacking control and
                # makes a separate X-Frame-Options finding redundant.
                if header == "x-frame-options" and "frame-ancestors" in (headers.get("content-security-policy", "").lower()):
                    continue
                add(title,sev,f"HTTPS response did not include {header}.",{"observed_headers":sorted(headers)} ,rec)
        # Correlation checks: inspect the quality of headers we already fetched,
        # with no additional network requests. Only directive names and bounded
        # token summaries are reported, never raw cookie or header values.
        hsts=(headers.get("strict-transport-security") or "").lower()
        if hsts:
            age_match=re.search(r"max-age\s*=\s*(\d+)",hsts)
            age=int(age_match.group(1)) if age_match else None
            if age is None or age < 15768000:
                add("Weak HSTS max-age","low",
                    "The HSTS max-age is absent or shorter than the recommended 180 days.",
                    {"max_age_seconds":age,"has_include_subdomains":"includesubdomains" in hsts},
                    "Set max-age to at least 15768000 (180 days) and add includeSubDomains after verifying all subdomains support HTTPS.")
        csp=(headers.get("content-security-policy") or "").lower()
        if csp and ("unsafe-inline" in csp or "unsafe-eval" in csp):
            add("Permissive CSP script sources","medium",
                "Content-Security-Policy allows unsafe-inline or unsafe-eval script execution.",
                {"unsafe_inline":"unsafe-inline" in csp,"unsafe_eval":"unsafe-eval" in csp},
                "Use nonces or hashes instead of unsafe-inline/unsafe-eval, then re-test application functionality.")
        cookie_flags=[]
        raw_cookie=(headers.get("set-cookie") or "").lower()
        if raw_cookie:
            cookie_flags.append({"secure":"secure" in raw_cookie,"httponly":"httponly" in raw_cookie,"samesite":"samesite" in raw_cookie})
        if cookie_flags and any(not c["secure"] or not c["httponly"] or not c["samesite"] for c in cookie_flags):
            add("Cookies missing protective flags","medium",
                "One or more cookies were observed without Secure, HttpOnly or SameSite attributes.",
                {"cookies_checked":len(cookie_flags),
                 "missing_secure":sum(1 for c in cookie_flags if not c["secure"]),
                 "missing_httponly":sum(1 for c in cookie_flags if not c["httponly"]),
                 "missing_samesite":sum(1 for c in cookie_flags if not c["samesite"])},
                "Set Secure, HttpOnly and an appropriate SameSite value on session cookies.")
    if http and https and http.get("status_code") in (200,301,302,307,308):
        loc=http.get("headers",{}).get("location","")
        if not loc.lower().startswith("https://"):
            add("HTTP endpoint does not clearly redirect to HTTPS","medium",
                "HTTP response did not demonstrate a redirect to HTTPS.",
                {"http_status":http.get("status_code"),"location":loc},
                "Redirect HTTP requests to HTTPS and ensure cookies are Secure.")
    elif http and not https and http.get("status_code") in (200,301,302,307,308):
        add("No HTTPS service detected","high","The target responded on HTTP but HTTPS could not be validated.",
            {"http_status":http.get("status_code")},"Enable HTTPS with a valid certificate and redirect HTTP to HTTPS.")
    hdrs=(https or http or {}).get("headers",{})
    body=""
    if https or http:
        try:
            probe_port=443 if https else 80
            get_res=_probe_get(final_host,final_ip,probe_port,verify_tls=False)
            hdrs=get_res.get("headers",{}) or hdrs
            body=get_res.get("body","")
        except (OSError,ssl.SSLError,TimeoutError):
            pass
    cms_info=detect_cms(hdrs,body)
    site_info=extract_site_info(body)
    hosting_info=detect_hosting(ip,hdrs)
    tls_expires_at=(https or {}).get("tls_expires_at")
    return {"hostname":host,"primary_ip":ip,"resolved_addresses":addresses,"cms":cms_info,
            "site_info":site_info,"hosting":hosting_info,"tls_expires_at":tls_expires_at,
            "checks":checks,"findings":findings,"completed_at":datetime.now(timezone.utc).isoformat()}
