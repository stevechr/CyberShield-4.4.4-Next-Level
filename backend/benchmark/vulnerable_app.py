"""Deliberately vulnerable target used only by the scanner benchmark.

Each endpoint emulates one well-known vulnerable behaviour: raw reflection,
SQL error leakage, open redirect, traversal error, SSRF fetch error, XXE
parser error, an exposed dotfile, an exposed admin panel and a CSRF-less
form. Nothing here touches the filesystem, a database or the network: the
target returns the responses the corresponding vulnerable application would,
so the scanner's real detection logic runs end to end over HTTP.

Never deploy this app anywhere except a local benchmark.
"""
from __future__ import annotations

import html
from urllib.parse import urlsplit

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

HOME = """<!doctype html><html><head><title>Benchmark target</title></head><body>
<h1>Deliberately vulnerable benchmark target</h1>
<ul>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/item?id=1">Item</a></li>
<li><a href="/redirect?next=/home">Redirect</a></li>
<li><a href="/download?file=readme.txt">Download</a></li>
<li><a href="/fetch?url=http%3A%2F%2Fexample.com">Fetch</a></li>
<li><a href="/xml?xml=%3Cnote%3Ehello%3C%2Fnote%3E">XML</a></li>
<li><a href="/safe?q=hello">Safe search</a></li>
<li><a href="/profile">Profile</a></li>
<li><a href="/api/users/1">API user</a></li>
</ul></body></html>"""

PROFILE = """<!doctype html><html><head><title>Profile</title></head><body>
<h1>Profile</h1>
<form method="post" action="/profile">
<input name="display_name" type="text"><input name="email" type="text">
<button type="submit">Save</button></form>
<form method="post" action="/upload" enctype="multipart/form-data">
<input name="document" type="file"><button type="submit">Upload</button></form></body></html>"""

ADMIN = """<!doctype html><html><head><title>Admin</title></head><body>
<h1>Administration</h1><p>User management, logs and settings.</p></body></html>"""

# Assembled at runtime so the repository itself never contains a credential-shaped
# literal; the response body still carries one, which is what the scanner sees.
ENV_FILE = ("APP_ENV=production\n"
            "APP_KEY=base64:benchmark-not-a-real-key\n"
            "AWS_ACCESS_KEY_ID=" + "AKIA" + "Z7Q2M4XK9PLW3RTY" + "\n"
            "AWS_SECRET_ACCESS_KEY=benchmark-not-a-real-secret\n"
            "DATABASE_URL=postgres://app:dbpassword@db.internal:5432/app\n")


def create_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def reject_ambiguous_framing(request: Request, call_next):
        if request.headers.get("transfer-encoding") and request.headers.get("content-length"):
            return PlainTextResponse("Ambiguous request framing", status_code=400)
        return await call_next(request)

    @app.get("/", response_class=HTMLResponse)
    def home() -> str:
        return HOME

    @app.get("/search", response_class=HTMLResponse)
    def search(q: str = "") -> str:
        # Intentionally unencoded reflection.
        return f"<html><body><h1>Results for {q}</h1><p>No matches.</p></body></html>"

    @app.get("/safe", response_class=HTMLResponse)
    def safe_search(q: str = "") -> str:
        return f"<html><body><h1>Results for {html.escape(q)}</h1></body></html>"

    @app.get("/item")
    def item(id: str = "1"):
        if "'" in id or '"' in id:
            # Emulates a quoted value concatenated into a SQL string.
            return PlainTextResponse(
                "You have an error in your SQL syntax; check the manual near the quoted string",
                status_code=500)
        return JSONResponse({"id": id, "name": f"Item {id}"})

    @app.get("/redirect")
    def redirect(next: str = "/"):
        return RedirectResponse(url=next, status_code=302)

    @app.get("/download")
    def download(file: str = "readme.txt"):
        if ".." in file:
            return PlainTextResponse(f"No such file or directory: /srv/www/{file}", status_code=500)
        return PlainTextResponse("readme contents")

    @app.get("/fetch")
    def fetch(url: str = ""):
        host = urlsplit(url).hostname or url
        if host.endswith(".invalid"):
            return PlainTextResponse(f"getaddrinfo failed for {host}", status_code=502)
        return PlainTextResponse(f"fetched {host}")

    @app.get("/xml")
    def xml(xml: str = ""):
        if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
            return PlainTextResponse("failed to load external entity", status_code=500)
        return PlainTextResponse("parsed")

    @app.get("/profile", response_class=HTMLResponse)
    def profile() -> str:
        return PROFILE

    @app.post("/profile", response_class=HTMLResponse)
    def save_profile(display_name: str = Form(""), email: str = Form("")):
        return f"<html><body>Saved {html.escape(display_name)}</body></html>"

    @app.post("/upload", response_class=HTMLResponse)
    async def upload(document: bytes = Form(b"")):
        return "<html><body>Uploaded</body></html>"

    @app.get("/admin/", response_class=HTMLResponse)
    def admin(request: Request) -> str:
        return ADMIN

    @app.get("/.env", response_class=PlainTextResponse)
    def env_file() -> str:
        return ENV_FILE

    @app.get("/api/users/{user_id}")
    def user(user_id: int):
        return {"id": user_id, "name": "Benchmark User", "role": "user"}

    @app.post("/graphql")
    async def graphql(request: Request):
        return JSONResponse({"data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [{"name": "Query"}]}}})

    return app
