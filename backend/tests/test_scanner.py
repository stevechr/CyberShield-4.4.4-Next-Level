import pytest
from app.scanner import normalize_hostname,UnsafeTarget
@pytest.mark.parametrize("value",["https://example.com","example.com/path","127.0.0.1","localhost","example.com:443"])
def test_rejects_non_hostnames(value):
    with pytest.raises(UnsafeTarget): normalize_hostname(value)
def test_normalizes_hostname():
    assert normalize_hostname("Example.COM.")=="example.com"


def test_blocks_private_dns_answers(monkeypatch):
    import socket
    from app.scanner import resolve_public
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[
        (socket.AF_INET,socket.SOCK_STREAM,6,"",("127.0.0.1",443))
    ])
    with pytest.raises(UnsafeTarget):
        resolve_public("example.com")

def test_accepts_public_dns_answers(monkeypatch):
    import socket
    from app.scanner import resolve_public
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[
        (socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))
    ])
    assert resolve_public("example.com")==["8.8.8.8"]


def test_tls_validation_failure_is_reported_without_crashing(monkeypatch):
    import ssl
    import app.scanner as scanner
    monkeypatch.setattr(scanner,"resolve_public",lambda host:["8.8.8.8"])
    calls={"count":0}
    def probe(host,ip,port,verify_tls=True):
        calls["count"]+=1
        if verify_tls:
            raise ssl.SSLCertVerificationError("untrusted certificate")
        return {"port":port,"status_code":200,"headers":{},"tls":True,
                "tls_days_left":-2,"latency_ms":12}
    monkeypatch.setattr(scanner,"_probe",probe)
    result=scanner.run_safe_assessment("example.com")
    assert any(f["title"]=="TLS certificate expired" for f in result["findings"])
    assert calls["count"]==3  # failed verified TLS, fallback TLS metadata, HTTP
    assert result["checks"][0]["status"]=="failed"

def test_header_quality_findings_use_fetched_headers_only(monkeypatch):
    import app.scanner as scanner
    monkeypatch.setattr(scanner,"resolve_public",lambda host:["8.8.8.8"])
    def probe(host,ip,port,verify_tls=True):
        return {"port":port,"status_code":200,"headers":{
            "strict-transport-security":"max-age=300",
            "content-security-policy":"default-src 'self' 'unsafe-inline'",
            "set-cookie":"sid=abc; Path=/",
        },"tls":True,"tls_days_left":100,"latency_ms":10}
    monkeypatch.setattr(scanner,"_probe",probe)
    monkeypatch.setattr(scanner,"_probe_get",lambda *a,**k:{"headers":{},"body":""})
    result=scanner.run_safe_assessment("example.com")
    titles={f["title"] for f in result["findings"]}
    assert "Weak HSTS max-age" in titles
    assert "Permissive CSP script sources" in titles
    assert "Cookies missing protective flags" in titles
    # Evidence must not leak the raw cookie value.
    assert all("abc" not in str(f["evidence"]) for f in result["findings"])


def test_http_probe_sends_real_crlf_request_lines():
    from app.scanner import _read_head
    class FakeSocket:
        def __init__(self): self.sent=b""; self.done=False
        def sendall(self,data): self.sent=data
        def recv(self,n):
            if self.done: return b""
            self.done=True
            return b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    sock=FakeSocket()
    code,headers=_read_head(sock,"example.com")
    assert code==200
    assert b"\r\n" in sock.sent
    assert b"\\r" not in sock.sent


def test_redirect_scope_stays_inside_scanned_site():
    from app.scanner import _same_scope_redirect
    assert _same_scope_redirect("example.com", "https://evil.com/") is None
    assert _same_scope_redirect("example.com", "http://example.com/") is None
    assert _same_scope_redirect("example.com", "https://www.example.com/x")[0] == "www.example.com"
    assert _same_scope_redirect("www.example.com", "https://example.com/x")[0] == "example.com"


def test_https_redirect_is_followed_before_header_checks(monkeypatch):
    import app.scanner as scanner
    monkeypatch.setattr(scanner, "resolve_public", lambda host: ["8.8.8.8"])
    final_headers = {
        "strict-transport-security": "max-age=63072000",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "permissions-policy": "camera=()",
        "referrer-policy": "no-referrer",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
    }
    def probe(host, ip, port, verify_tls=True, request_path="/"):
        if host == "example.com" and port == 443:
            return {"port": 443, "status_code": 308, "headers": {"location": "https://www.example.com/"},
                    "tls": True, "tls_days_left": 90, "latency_ms": 5}
        return {"port": port, "status_code": 200, "headers": final_headers,
                "tls": port == 443, "tls_days_left": 90, "latency_ms": 5}
    monkeypatch.setattr(scanner, "_probe", probe)
    monkeypatch.setattr(scanner, "_probe_get", lambda *a, **k: {"headers": {}, "body": ""})
    result = scanner.run_safe_assessment("example.com")
    titles = {f["title"] for f in result["findings"]}
    assert "Content Security Policy missing" not in titles
    assert "X-Frame-Options missing" not in titles
    assert result["checks"][0]["evidence"]["redirects_followed"] == 1
    assert result["hostname"] == "example.com"
