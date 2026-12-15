import os
import pathlib
import sys

ROOT_DIR = pathlib.Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

if os.environ.get("VERCEL"):
    # Vercel sits behind one proxy and serves deployment-specific hostnames.
    prod = os.environ.get("VERCEL_PROJECT_PRODUCTION_URL", "").strip().lower()
    vercel_url = os.environ.get("VERCEL_URL", "").strip().lower()
    raw_hosts = [x.strip().lower() for x in os.environ.get("ALLOWED_HOSTS", "").split(",") if x.strip()]
    safe_existing = [
        h for h in raw_hosts
        if h != "*" and ("*" not in h or h == "*.vercel.app")
    ]
    hosts = ["localhost", "127.0.0.1", "*.vercel.app", *safe_existing]
    for h in (prod, vercel_url):
        if h:
            hosts.append(h)
    os.environ["ALLOWED_HOSTS"] = ",".join(dict.fromkeys(hosts))
    os.environ.setdefault("APP_ENV", "production")
    os.environ.setdefault("TRUSTED_PROXY_COUNT", "1")
    if prod:
        os.environ.setdefault("FRONTEND_ORIGIN", f"https://{prod}")
    # Vercel's function filesystem is read-only except for /tmp. Without this the
    # SQLite database cannot be opened and every sign-in fails with a 500.
    # /tmp is per-instance, so move to durable storage before relying on sessions.
    os.environ.setdefault("CYBERSHIELD_AUTOMATION_DB", "/tmp/cybershield-automation.sqlite3")

from app.main import app  # noqa: E402,F401
