"""Self-update tests: version ordering, secure URLs, verified downloads, installers."""
import hashlib
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "desktop"))
import updater as up  # noqa: E402


def test_version_compare_is_strictly_newer():
    assert up.is_newer("4.7.0", "4.6.0")
    assert up.is_newer("v4.10", "4.9.9")
    assert not up.is_newer("4.6.0", "4.6.0")
    assert not up.is_newer("4.5.9", "4.6.0")
    assert not up.is_newer("", "4.6.0")


def test_update_url_requires_https_except_loopback():
    assert up.require_secure_url("https://cybersoftshield.com/") == "https://cybersoftshield.com"
    assert up.require_secure_url("http://127.0.0.1:3000") == "http://127.0.0.1:3000"
    for bad in ("http://example.com", "ftp://example.com", ""):
        with pytest.raises(ValueError):
            up.require_secure_url(bad)


def test_app_version_for_both_apps():
    info = {"version": "4.7.0", "guard": {"version": "1.3.0"}}
    assert up.app_version(info, "va") == "4.7.0"
    assert up.app_version(info, "guard") == "1.3.0"


def test_asset_selection_prefers_setup_on_windows(monkeypatch):
    info = {
        "version": "4.7.0",
        "build_sha256": "a" * 64,
        "setup_sha256": "b" * 64,
        "linux_build_sha256": "c" * 64,
        "script_sha256": "d" * 64,
        "download_urls": {"windows": "/w", "windows_setup": "/setup", "linux": "/l", "script": "/s"},
        "guard": {"windows_sha256": "e" * 64, "linux_sha256": "f" * 64, "download_urls": {"windows": "/gw", "linux": "/gl"}},
    }
    monkeypatch.setattr(up.platform, "system", lambda: "Windows")
    monkeypatch.setattr(up.sys, "frozen", True, raising=False)
    assert up.asset_for(info, "va") == ("/setup", "b" * 64, "CybersoftShield-Setup.exe")
    assert up.asset_for(info, "guard") == ("/setup", "b" * 64, "CybersoftShield-Setup.exe")

    monkeypatch.setattr(up.platform, "system", lambda: "Linux")
    assert up.asset_for(info, "va") == ("/l", "c" * 64, "CybersoftShieldVA-linux")
    assert up.asset_for(info, "guard") == ("/gl", "f" * 64, "CybersoftShieldGuard-linux")

    monkeypatch.setattr(up.sys, "frozen", False, raising=False)
    assert up.asset_for(info, "va") is None
    assert up.asset_for(info, "guard") is None


@pytest.fixture()
def file_server():
    payload = b"new-build-bytes" * 1000
    state = {"payload": payload, "status": 200}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = state["payload"]
            self.send_response(state["status"])
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", state
    server.shutdown()


def test_download_streams_and_verifies_hash(file_server):
    base, state = file_server
    expected = hashlib.sha256(state["payload"]).hexdigest()
    seen = []
    path = up.download(base, "/update.bin", expected, lambda done, total: seen.append((done, total)))
    try:
        assert path.read_bytes() == state["payload"]
        assert seen and seen[-1] == (len(state["payload"]), len(state["payload"]))
    finally:
        path.unlink(missing_ok=True)


def test_download_rejects_bad_hash_and_cleans_up(file_server, tmp_path, monkeypatch):
    base, _ = file_server
    monkeypatch.setattr(up.tempfile, "tempdir", str(tmp_path))
    with pytest.raises(ValueError, match="integrity"):
        up.download(base, "/update.bin", "0" * 64)
    assert not list(tmp_path.glob("cs_shield_update_*"))


def test_download_requires_published_checksum(file_server):
    base, _ = file_server
    with pytest.raises(ValueError, match="checksum"):
        up.download(base, "/update.bin", None)


def test_windows_setup_install_uses_all_users_for_program_files(monkeypatch, tmp_path):
    captured = []
    monkeypatch.setattr(up, "_start_windows_helper", lambda lines: captured.extend(lines))
    monkeypatch.setattr(up.platform, "system", lambda: "Windows")
    monkeypatch.setattr(up.sys, "frozen", True, raising=False)
    exe = tmp_path / "Program Files" / "Cybersoft Shield" / "CybersoftShieldVA.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ")
    monkeypatch.setattr(up.sys, "executable", str(exe))
    setup = tmp_path / "CybersoftShield-Setup.exe"
    setup.write_bytes(b"MZ")

    message = up.install(setup, {}, "va", "CybersoftShield-Setup.exe")

    assert "installer" in message.lower()
    assert "/ALLUSERS" in captured[0] and "/VERYSILENT" in captured[0]
    assert str(exe) in captured[1]


def test_windows_portable_install_stages_next_to_exe(monkeypatch, tmp_path):
    captured = []
    monkeypatch.setattr(up, "_start_windows_helper", lambda lines: captured.extend(lines))
    monkeypatch.setattr(up.platform, "system", lambda: "Windows")
    monkeypatch.setattr(up.sys, "frozen", True, raising=False)
    exe = tmp_path / "CybersoftShieldVA.exe"
    exe.write_bytes(b"MZ-old")
    monkeypatch.setattr(up.sys, "executable", str(exe))
    downloaded = tmp_path / "download.exe"
    downloaded.write_bytes(b"MZ-new")

    up.install(downloaded, {}, "va", "CybersoftShieldVA-windows.exe")

    assert (tmp_path / "CybersoftShieldVA.exe.new").read_bytes() == b"MZ-new"
    assert "move /y" in captured[0]


def test_api_publishes_update_hashes():
    from app import desktop_api

    info = desktop_api.desktop_version()
    assert info["version"]
    assert info["setup_sha256"]
    assert info["guard"]["windows_sha256"]
    assert info["guard"]["linux_sha256"]


class _FakeResponse:
    def __init__(self, body: bytes):
        self.body = body

    def read(self) -> bytes:
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_fetch_version_info_uses_the_server_when_it_answers(monkeypatch):
    seen = []

    def fake_urlopen(request, timeout=None):
        seen.append(request.full_url)
        return _FakeResponse(b'{"version": "4.7.0"}')

    monkeypatch.setattr(up.urllib.request, "urlopen", fake_urlopen)
    info = up.fetch_version_info("https://updates.test")
    assert info["version"] == "4.7.0"
    assert seen == ["https://updates.test/api/desktop/version"]


def test_fetch_version_info_falls_back_to_github_release(monkeypatch):
    import json

    seen = []

    def fake_urlopen(request, timeout=None):
        url = request.full_url
        seen.append(url)
        if "/api/desktop/version" in url:
            raise OSError("name resolution failed")
        if url == up.GITHUB_LATEST_API:
            return _FakeResponse(json.dumps({
                "tag_name": "v9.9.9",
                "assets": [
                    {"name": "CybersoftShieldVA-windows.exe", "browser_download_url": "https://example.test/va.exe"},
                    {"name": "SHA256SUMS-windows.txt", "browser_download_url": "https://example.test/sums.txt"},
                ],
            }).encode())
        if url == "https://example.test/sums.txt":
            return _FakeResponse(("a" * 64 + " *CybersoftShieldVA-windows.exe\n").encode())
        raise OSError("unexpected " + url)

    monkeypatch.setattr(up, "DEFAULT_UPDATE_BASE", "https://official.test")
    monkeypatch.setattr(up.urllib.request, "urlopen", fake_urlopen)
    info = up.fetch_version_info("https://broken.test")
    assert info["version"] == "9.9.9"
    assert info["build_sha256"] == "a" * 64
    assert info["download_urls"]["windows"] == "https://example.test/va.exe"
    assert info["source"] == "github"
    assert seen[0] == "https://broken.test/api/desktop/version"
    assert "https://official.test/api/desktop/version" in seen
    assert up.GITHUB_LATEST_API in seen


def test_fetch_version_info_reports_every_source(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise OSError("offline")

    monkeypatch.setattr(up.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(ValueError, match="Could not reach any update source"):
        up.fetch_version_info("https://broken.test")


def test_download_accepts_an_absolute_asset_url(file_server):
    base, state = file_server
    expected = hashlib.sha256(state["payload"]).hexdigest()
    path = up.download("https://unused.test", base + "/update.bin", expected)
    try:
        assert path.read_bytes() == state["payload"]
    finally:
        path.unlink(missing_ok=True)
