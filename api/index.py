import os
import pathlib
import sys

ROOT_DIR = pathlib.Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

if os.environ.get("VERCEL"):
    # Vercel puts exactly one proxy in front of the function and serves many *.vercel.app hostnames.
    os.environ.setdefault("ALLOWED_HOSTS", "localhost,127.0.0.1,*.vercel.app")
    os.environ.setdefault("APP_ENV", "production")
    os.environ.setdefault("TRUSTED_PROXY_COUNT", "1")

from app.main import app  # noqa: E402,F401
