"""Discovery wordlists shipped with Cybersoft Shield.

The bundled list lives in ``app/wordlists/*.txt``. Operators can add their own
lists next to it, or point ``CYBERSHIELD_WORDLIST_DIR`` at a folder, without
touching code. Entries are normalized to a single leading slash and unsafe
paths are dropped by the active engine, not here.
"""

from __future__ import annotations

import os
from pathlib import Path

WORDLIST_DIR = Path(__file__).resolve().parent / "wordlists"
ENV_WORDLIST_DIR = "CYBERSHIELD_WORDLIST_DIR"
MAX_WORDLIST_ENTRIES = 5000

# Kept small on purpose: used only when the packaged .txt file is unavailable
# (for example a serverless bundle that did not include the data folder).
_FALLBACK_WORDS = (
    "/admin", "/login", "/dashboard", "/api", "/api/v1", "/graphql", "/swagger.json",
    "/openapi.json", "/swagger-ui.html", "/.env", "/.git/config", "/.git/HEAD",
    "/.DS_Store", "/backup.zip", "/backup.sql", "/db.sql", "/phpinfo.php",
    "/server-status", "/actuator", "/actuator/env", "/actuator/health", "/metrics",
    "/console", "/uploads/", "/files/", "/logs/", "/debug", "/config.json",
    "/wp-admin", "/wp-login.php", "/wp-json/wp/v2/users", "/robots.txt",
    "/sitemap.xml", "/.well-known/security.txt", "/health", "/status",
)


def _candidate_dirs(extra_dirs: tuple[str | Path, ...] = ()) -> list[Path]:
    dirs = [WORDLIST_DIR]
    env_dir = os.environ.get(ENV_WORDLIST_DIR, "").strip()
    if env_dir:
        dirs.append(Path(env_dir))
    dirs.extend(Path(item) for item in extra_dirs if item)
    unique: list[Path] = []
    for directory in dirs:
        resolved = directory.expanduser()
        if resolved not in unique:
            unique.append(resolved)
    return unique


def available_wordlists(extra_dirs: tuple[str | Path, ...] = ()) -> list[str]:
    """Return the names of every readable ``.txt`` wordlist."""
    names: list[str] = []
    for directory in _candidate_dirs(extra_dirs):
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.txt")):
            if path.stem not in names:
                names.append(path.stem)
    return names


def _iter_raw_lines(filename: str, extra_dirs: tuple[str | Path, ...] = ()) -> tuple[bool, list[str]]:
    """Read every non-comment line of a wordlist, first directory wins."""
    lines: list[str] = []
    found = False
    for directory in _candidate_dirs(extra_dirs):
        path = directory / filename
        if not path.is_file():
            continue
        found = True
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            value = line.split("#", 1)[0].strip()
            if value:
                lines.append(value)
    return found, lines


def normalize_entry(entry: str) -> str | None:
    """Turn one line into a clean root-relative path."""
    value = (entry or "").strip()
    if not value or value.startswith("#"):
        return None
    if "://" in value or value.startswith("//"):
        return None
    value = value.split("#", 1)[0].strip()
    value = value.lstrip("/")
    if not value or len(value) > 300 or any(ch in value for ch in ("\x00", "\r", "\n", " ", "\\")):
        return None
    return "/" + value


def load_wordlist(name: str = "common",
                  extra_dirs: tuple[str | Path, ...] = (),
                  limit: int = MAX_WORDLIST_ENTRIES) -> list[str]:
    """Load and de-duplicate a path wordlist by name, first directory wins."""
    filename = f"{name}.txt" if not str(name).endswith(".txt") else str(name)
    found, lines = _iter_raw_lines(filename, extra_dirs)
    if not found:
        return [normalize_entry(word) for word in _FALLBACK_WORDS
                if normalize_entry(word)][:limit]
    entries: list[str] = []
    seen: set[str] = set()
    for line in lines:
        normalized = normalize_entry(line)
        if normalized and normalized not in seen:
            seen.add(normalized)
            entries.append(normalized)
            if len(entries) >= limit:
                break
    return entries


def load_subdomain_labels(name: str = "subdomains",
                          extra_dirs: tuple[str | Path, ...] = (),
                          limit: int = MAX_WORDLIST_ENTRIES) -> list[str]:
    """Load DNS label candidates such as ``www`` or ``api-dev``."""
    filename = f"{name}.txt" if not str(name).endswith(".txt") else str(name)
    _found, lines = _iter_raw_lines(filename, extra_dirs)
    labels: list[str] = []
    seen: set[str] = set()
    for line in lines:
        label = line.strip().strip(".").lower()
        if not label or label in seen or len(label) > 63:
            continue
        if not all(part and all(ch.isalnum() or ch == "-" for ch in part)
                   for part in label.split(".")):
            continue
        seen.add(label)
        labels.append(label)
        if len(labels) >= limit:
            break
    return labels
