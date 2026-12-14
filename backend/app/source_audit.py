"""Bounded, offline source-code ZIP and folder inspection shared by web and desktop scans."""

from __future__ import annotations

import hashlib
import io
import os
import pathlib
import re
import zipfile
from datetime import datetime, timezone
from typing import BinaryIO

from app.malware_indicators import scan_filename as scan_malware_filename
from app.malware_indicators import scan_text as scan_malware_text

PROFILES = {"basic", "advanced", "deep"}
MAX_ARCHIVE_ENTRIES = 20_000
MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_SOURCE_FILE_BYTES = 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 100 * 1024 * 1024

SOURCE_EXTENSIONS = {
    ".py", ".pyi", ".pyx", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
    ".php", ".phtml", ".rb", ".java", ".kt", ".kts", ".scala", ".groovy", ".cs", ".fs", ".vb",
    ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".m", ".mm",
    ".swift", ".dart", ".ex", ".exs", ".erl", ".hrl", ".clj", ".cljs", ".cljc", ".hs", ".lhs",
    ".lua", ".pl", ".pm", ".r", ".R", ".jl", ".sh", ".bash", ".zsh", ".fish", ".bat", ".cmd",
    ".ps1", ".psm1", ".sql", ".html", ".htm", ".css", ".scss", ".less", ".xml", ".xsl", ".xslt",
    ".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".conf", ".properties", ".tf", ".tfvars",
    ".hcl", ".proto", ".graphql", ".gql", ".ipynb", ".dockerfile", ".mk", ".gradle", ".lock",
    ".csproj", ".fsproj", ".vbproj", ".vcxproj", ".sln", ".slnx", ".props", ".targets",
    ".xcconfig", ".plist", ".editorconfig", ".gitignore", ".dockerignore", ".npmrc", ".pypirc",
}
SOURCE_FILENAMES = {
    ".env", ".htaccess", ".user.ini", ".editorconfig", ".gitignore", ".dockerignore", ".npmrc", ".pypirc",
    "dockerfile", "containerfile", "makefile", "gnumakefile", "requirements.txt", "pipfile",
    "pyproject.toml", "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "composer.json", "composer.lock", "gemfile", "gemfile.lock", "go.mod", "go.sum", "cargo.toml", "cargo.lock",
    "pom.xml", "build.gradle", "build.gradle.kts", "gradle.properties", "web.config", "app.config",
    "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
}
IGNORED_DIRS = {".git", ".svn", ".hg", ".venv", "venv", "node_modules", "__pycache__", "site-packages"}

# These are static indicators. They do not prove exploitability and do not perform data-flow analysis.
RULES = [
    ("SEC-SECRET-001", "critical", "Private key material in source", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I), "Remove the private key from the repository and rotate it."),
    ("SEC-SECRET-002", "critical", "Cloud access key pattern", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Revoke and rotate the exposed credential, then use a managed identity or secret store."),
    ("SEC-SECRET-003", "high", "Hardcoded credential or token assignment", re.compile(r"(?i)(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|jwt[_-]?secret)\s*[:=]\s*(['\"])(?!\s*(?:$|<|\$\{|\{\{|changeme|example|replace|your[_ -]|test|dummy|none|null|false|true))[^'\"\r\n]{8,}\1"), "Move the value to a secret store, revoke it if real, and avoid committing it."),
    ("SEC-CODE-001", "high", "OS command execution sink", re.compile(r"(?:\bos\.system\s*\(|\bshell\s*=\s*True\b|\bchild_process\.(?:exec|execSync)\s*\(|\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\()", re.I), "Avoid shell string construction; use safe argument arrays and validate untrusted inputs."),
    ("SEC-CODE-002", "high", "Dynamic code execution or unsafe deserialization", re.compile(r"(?:\beval\s*\(|\bexec\s*\(|\bpickle\.loads?\s*\(|\byaml\.load\s*\(|\bunserialize\s*\(|\bObjectInputStream\s*\()", re.I), "Use a safe parser and never execute or deserialize attacker-controlled data."),
    ("SEC-CODE-003", "high", "Potential SQL injection through string construction", re.compile(r"(?:execute|executemany|query|raw)\s*\([^\n]*(?:\+\s*\w|\%\s*\(|\.format\s*\(|f['\"])", re.I), "Use prepared statements or parameterized queries; do not concatenate user input into SQL."),
    ("SEC-CODE-004", "high", "TLS certificate verification disabled", re.compile(r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|_create_unverified_context\s*\()", re.I), "Enable certificate and hostname verification in production."),
    ("SEC-CODE-005", "medium", "Potential cross-site scripting sink", re.compile(r"(?:\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML\s*=|\bv-html\s*=)", re.I), "Use safe text rendering or sanitize and validate untrusted markup."),
    ("SEC-CODE-006", "medium", "Permissive cross-origin policy", re.compile(r"(?:Access-Control-Allow-Origin\s*[:=]\s*['\"]?\*|cors\s*\(\s*\{[^}]{0,160}origin\s*:\s*['\"]\*['\"])", re.I), "Restrict cross-origin access to explicit trusted origins."),
    ("SEC-CODE-007", "medium", "Debug mode enabled", re.compile(r"(?:\bDEBUG\s*[:=]\s*(?:True|true|1)\b|\bdebug\s*[:=]\s*true\b)", re.I), "Disable debug mode in production and avoid exposing diagnostic pages."),
    ("SEC-CODE-008", "medium", "Weak randomness used near security-sensitive code", re.compile(r"(?:Math\.random\s*\(|random\.random\s*\()", re.I), "Use a cryptographically secure random generator for tokens, reset links, and secrets."),
    ("SEC-CODE-009", "medium", "Potentially weak hash used for password or token security", re.compile(r"(?i)(?:password|passwd|token|secret).{0,100}(?:md5|sha1)\s*\(|(?:md5|sha1)\s*\(.{0,100}(?:password|passwd|token|secret)"), "Use a password hashing function such as Argon2id, scrypt, or bcrypt; use modern hashes for integrity."),
    ("SEC-CODE-010", "high", "TLS verification disabled in client configuration", re.compile(r"(?:InsecureSkipVerify\s*:\s*true|CERT_NONE|verify_mode\s*=\s*ssl\.CERT_NONE|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)", re.I), "Enable certificate and hostname validation for outbound connections."),
    ("SEC-CODE-011", "high", "JWT signature verification may be disabled", re.compile(r"(?:verify_signature\s*[:=]\s*False|verify\s*[:=]\s*False.{0,80}jwt|algorithms?\s*[:=]\s*\[[^]]*['\"]none['\"])", re.I), "Require an explicit trusted signing algorithm and validate every token signature."),
    ("SEC-CODE-012", "high", "Potential unsafe XML external entity configuration", re.compile(r"(?:resolve_entities\s*=\s*True|external[_ ]entities?\s*=\s*True|FEATURE_SECURE_PROCESSING.{0,80}false|DocumentBuilderFactory.{0,160}setFeature)", re.I), "Disable external entity processing and use a hardened XML parser configuration."),
    ("SEC-CODE-013", "high", "Potential server-side request forgery source and request", re.compile(r"(?:requests\.(?:get|post|put|delete)\s*\(\s*(?:request\.(?:args|json|form)|params?\[)|fetch\s*\(\s*(?:req\.(?:query|body)|request\.(?:args|json)))", re.I), "Validate destinations against an allowlist and block private, loopback, and link-local addresses after DNS resolution."),
    ("SEC-CODE-014", "medium", "Cookie security flags may be disabled", re.compile(r"(?:httponly\s*=\s*False|secure\s*=\s*False.{0,80}cookie|httpOnly\s*:\s*false|secure\s*:\s*false.{0,80}sameSite)", re.I), "Set Secure, HttpOnly, and an appropriate SameSite policy on session cookies."),
    ("SEC-CODE-015", "high", "Container configured to run with elevated privileges", re.compile(r"(?:privileged\s*:\s*true|user\s*:\s*['\"]?0(?::0)?['\"]?\s*$)", re.I | re.M), "Run containers as a non-root user and avoid privileged mode unless strictly required."),
]
DEEP_RULES = {
    "SEC-CODE-003", "SEC-CODE-008", "SEC-CODE-009",
    "SEC-CODE-013", "SEC-CODE-015",
}


def _profile(value: str) -> str:
    selected = (value or "deep").lower()
    if selected not in PROFILES:
        raise ValueError("Source scan profile must be basic, advanced, or deep.")
    return selected


def _is_source_file(name: str) -> bool:
    base = pathlib.PurePosixPath(name.replace("\\", "/")).name.lower()
    return base in SOURCE_FILENAMES or base.startswith(".env") or pathlib.PurePosixPath(base).suffix.lower() in SOURCE_EXTENSIONS


def _unsafe_member(name: str) -> bool:
    normalized = (name or "").replace("\\", "/")
    return (normalized.startswith("/") or bool(re.match(r"^[a-zA-Z]:", normalized))
            or "\x00" in normalized or ".." in pathlib.PurePosixPath(normalized).parts)


def _finding(rule_id: str, severity: str, title: str, path: str, line_no: int | None,
             snippet: str, recommendation: str) -> dict:
    evidence = {"file": path[:500]}
    if line_no is not None:
        # Do not copy the matched credential into the report.
        scrubbed = re.sub(r"(?i)(password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|jwt[_-]?secret)(\s*[:=]\s*)(['\"])[^'\"]*(['\"])", r"\1\2\3[REDACTED]\4", snippet)
        evidence.update({"line": line_no, "snippet": scrubbed.strip()[:240]})
    return {
        "check_id": rule_id,
        "fingerprint": hashlib.sha256(f"{rule_id}|{path}|{line_no or 0}".encode()).hexdigest(),
        "severity": severity,
        "category": "Source Code Security",
        "confidence": "medium",
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _scan_text(path: str, content: str, profile: str, findings: list[dict]) -> None:
    selected = _profile(profile)
    findings.extend(scan_malware_filename(path))
    findings.extend(scan_malware_text(path, content))
    for line_no, line in enumerate(content.splitlines()[:10_000], 1):
        for rule_id, severity, title, pattern, recommendation in RULES:
            if selected == "basic" and not rule_id.startswith("SEC-SECRET"):
                continue
            if selected == "advanced" and rule_id in DEEP_RULES:
                continue
            if pattern.search(line):
                findings.append(_finding(rule_id, severity, title, path, line_no, line, recommendation))


def _is_ignored(name: str) -> bool:
    parts = pathlib.PurePosixPath(name.replace("\\", "/")).parts
    return any(part.lower() in IGNORED_DIRS for part in parts)


def _base_report(target: str, profile: str) -> dict:
    return {
        "mode": f"zip_source_{profile}_audit",
        "profile": profile,
        "target": target,
        "files_scanned": 0,
        "files_skipped": 0,
        "source_files_found": 0,
        "bytes_scanned": 0,
        "findings": [],
        "warnings": [],
        "limitations": ["Static pattern checks can miss vulnerabilities and produce false positives; findings require code review.",
                        "Nested archives are identified but not opened; no code is executed and no files are extracted."],
        "limits": {"max_archive_entries": MAX_ARCHIVE_ENTRIES, "max_uncompressed_bytes": MAX_UNCOMPRESSED_BYTES,
                   "max_source_file_bytes": MAX_SOURCE_FILE_BYTES, "max_total_source_bytes": MAX_TOTAL_SOURCE_BYTES},
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


def _finish(report: dict) -> dict:
    findings = report["findings"]
    if report["files_scanned"] == 0:
        findings.append(_finding("SRC-COVERAGE-001", "info", "No supported source files were scanned",
                                 report["target"], None, "", "Choose a ZIP containing supported source files or configuration manifests."))
        report["coverage"] = "no_source_files"
    elif report["warnings"] or report["files_scanned"] < report["source_files_found"]:
        report["coverage"] = "partial"
    else:
        report["coverage"] = "complete"
    report["findings"] = sorted(findings, key=lambda f: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f["severity"], 5), f["title"]))
    report["finding_count"] = len(report["findings"])
    report["dependency_manifests"] = report.get("dependency_manifests", [])
    return report


def scan_source_zip(source: str | pathlib.Path | BinaryIO | bytes, archive_name: str = "source.zip", profile: str = "deep") -> dict:
    """Inspect source files inside ZIP without extracting. All work is bounded by entry and byte limits."""
    selected = _profile(profile)
    target = (pathlib.Path(source).name if isinstance(source, (str, pathlib.Path)) else archive_name)[:255]
    report = _base_report(target, selected)
    if isinstance(source, bytes):
        source = io.BytesIO(source)
    try:
        archive = zipfile.ZipFile(source, "r")
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        raise ValueError("The selected file is not a readable ZIP archive.") from exc

    source_bytes = 0
    total_uncompressed = 0
    manifest_names: set[str] = set()
    with archive:
        infos = archive.infolist()
        report["archive_entries"] = len(infos)
        if not infos:
            report["warnings"].append("The archive is empty.")
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            report["warnings"].append(f"Archive entry cap reached ({MAX_ARCHIVE_ENTRIES:,} entries); remaining entries were not inspected.")
            report["files_skipped"] += len(infos) - MAX_ARCHIVE_ENTRIES
            infos = infos[:MAX_ARCHIVE_ENTRIES]
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename
            if _unsafe_member(name):
                report["findings"].append(_finding("SRC-ARCHIVE-001", "high", "Unsafe Path Entry in ZIP", name, None, "", "Remove absolute and parent-directory entries; do not extract this archive."))
                report["warnings"].append(f"Skipped unsafe archive path: {name[:180]}.")
                report["files_skipped"] += 1
                continue
            if _is_ignored(name):
                report["files_skipped"] += 1
                continue
            total_uncompressed += max(0, info.file_size)
            base = pathlib.PurePosixPath(name).name.lower()
            if base.startswith(".env") or base in {"id_rsa", "id_ed25519", "credentials", "secrets.yml"} or pathlib.PurePosixPath(base).suffix.lower() in {".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db"}:
                report["findings"].append(_finding("SEC-SECRET-FILE-001", "high", "Potential secret or private-key file included", name, None, "", "Remove secrets and private keys from the archive; rotate any real credentials."))
            if pathlib.PurePosixPath(base).suffix.lower() in {".zip", ".7z", ".rar", ".tar", ".gz"}:
                report["warnings"].append(f"Nested archive not opened: {name[:180]}.")
            # Namelist-only indicators: no extraction or execution. Office macro
            # parts and executable payloads hidden inside an archive are flagged
            # for human review because a plain .zip can disguise them.
            if base == "vbaproject.bin":
                report["findings"].append(_finding("SRC-ARCHIVE-MACRO-001", "high", "Office macro project inside archive", name, None, "", "Inspect the document offline; strip macros unless the source is trusted."))
            elif pathlib.PurePosixPath(base).suffix.lower() in {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js"} and not _is_source_file(name):
                report["findings"].append(_finding("SRC-ARCHIVE-BIN-001", "medium", "Executable content inside archive", name, None, "", "Confirm the executable is expected; scan it before running."))
            if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                report["warnings"].append("Archive uncompressed-size cap reached; remaining entries were not inspected.")
                report["files_skipped"] += 1
                break
            if not _is_source_file(name):
                report["files_skipped"] += 1
                continue
            report["source_files_found"] += 1
            if info.file_size > MAX_SOURCE_FILE_BYTES:
                report["files_skipped"] += 1
                report["warnings"].append(f"Skipped oversized source file: {name[:180]} ({info.file_size:,} bytes).")
                continue
            if source_bytes + info.file_size > MAX_TOTAL_SOURCE_BYTES:
                report["warnings"].append("Aggregate source-text cap reached; remaining source files were not inspected.")
                report["files_skipped"] += 1
                continue
            try:
                with archive.open(info, "r") as member:
                    data = member.read(MAX_SOURCE_FILE_BYTES + 1)
                if len(data) > MAX_SOURCE_FILE_BYTES:
                    report["files_skipped"] += 1
                    report["warnings"].append(f"Skipped source file exceeding the per-file cap: {name[:180]}.")
                    continue
            except (OSError, RuntimeError, EOFError, zipfile.BadZipFile, NotImplementedError) as exc:
                report["files_skipped"] += 1
                report["warnings"].append(f"Could not read {name[:180]} ({type(exc).__name__}).")
                continue
            source_bytes += len(data)
            report["bytes_scanned"] = source_bytes
            report["files_scanned"] += 1
            if base in SOURCE_FILENAMES or base.startswith(".env") or base in {"gemfile", "go.mod", "go.sum", "cargo.toml", "cargo.lock", "pom.xml", "build.gradle", "build.gradle.kts"}:
                manifest_names.add(name[:500])
            text = data.decode("utf-8-sig", "replace")
            _scan_text(name, text, selected, report["findings"])

    report["dependency_manifests"] = sorted(manifest_names)
    return _finish(report)


def scan_source_folder(root_path: str | pathlib.Path, profile: str = "deep") -> dict:
    """Walk a source directory without following symlinks and apply the same limits/rules as ZIP scans."""
    selected = _profile(profile)
    root = pathlib.Path(root_path).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Select a source directory or a .zip archive.")
    report = _base_report(str(root), selected)
    source_bytes = 0
    visited = 0
    ignored_dirs = 0
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = pathlib.Path(current)
        kept_dirs = []
        for dirname in dirnames:
            child = current_path / dirname
            if dirname.lower() in IGNORED_DIRS or child.is_symlink():
                report["files_skipped"] += 1
                ignored_dirs += 1
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in filenames:
            path = current_path / filename
            if path.is_symlink() or not path.is_file():
                report["files_skipped"] += 1
                continue
            rel = path.relative_to(root).as_posix()
            visited += 1
            if visited > MAX_ARCHIVE_ENTRIES:
                report["warnings"].append(f"Folder entry cap reached ({MAX_ARCHIVE_ENTRIES:,} files).")
                report["files_skipped"] += 1
                break
            try:
                resolved = path.resolve(strict=True)
                if not resolved.is_relative_to(root):
                    report["findings"].append(_finding("SRC-ARCHIVE-001", "high", "Source path escaped selected folder", rel, None, "", "Remove links that point outside the selected source folder."))
                    report["files_skipped"] += 1
                    continue
                size = resolved.stat().st_size
            except OSError as exc:
                report["files_skipped"] += 1
                report["warnings"].append(f"Could not inspect {rel[:180]} ({type(exc).__name__}).")
                continue
            if size > MAX_UNCOMPRESSED_BYTES:
                report["files_skipped"] += 1
                report["warnings"].append(f"Skipped oversized file: {rel[:180]}.")
                continue
            base = path.name.lower()
            if base.startswith(".env") or base in {"id_rsa", "id_ed25519", "credentials", "secrets.yml"} or path.suffix.lower() in {".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db"}:
                report["findings"].append(_finding("SEC-SECRET-FILE-001", "high", "Potential secret or private-key file included", rel, None, "", "Remove secrets and private keys from the source folder; rotate any real credentials."))
            if not _is_source_file(rel):
                report["files_skipped"] += 1
                continue
            report["source_files_found"] += 1
            if size > MAX_SOURCE_FILE_BYTES or source_bytes + size > MAX_TOTAL_SOURCE_BYTES:
                report["files_skipped"] += 1
                report["warnings"].append(f"Skipped source file due to size limits: {rel[:180]}.")
                continue
            try:
                data = resolved.read_bytes()
            except OSError as exc:
                report["files_skipped"] += 1
                report["warnings"].append(f"Could not read {rel[:180]} ({type(exc).__name__}).")
                continue
            source_bytes += len(data)
            report["bytes_scanned"] = source_bytes
            report["files_scanned"] += 1
            if base in SOURCE_FILENAMES or base.startswith(".env"):
                report.setdefault("dependency_manifests", []).append(rel[:500])
            _scan_text(rel, data.decode("utf-8-sig", "replace"), selected, report["findings"])
        if visited > MAX_ARCHIVE_ENTRIES:
            break
    if ignored_dirs:
        report["warnings"].append(f"{ignored_dirs} dependency, cache, version-control, or symlinked directories were excluded to keep the scan bounded.")
    report["dependency_manifests"] = sorted(set(report.get("dependency_manifests", [])))
    return _finish(report)
