#!/usr/bin/env python3
"""Cybersoft Shield Webroot Agent — local file, webshell and integrity auditing.

This agent is deliberately local-only: it makes no network requests, executes no
scanned files, and never modifies the website being assessed. Baselines and
reports are written only to paths explicitly selected by the operator.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

AGENT_VERSION = "1.1.0"
MAX_FILES = 100_000
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
HASH_CHUNK = 1024 * 1024
SKIP_DIRS = {".git", ".svn", ".hg", ".venv", "__pycache__", ".cache", "node_modules"}
TEXT_EXTENSIONS = {
    ".php", ".phtml", ".php5", ".pht", ".inc", ".js", ".mjs", ".cjs",
    ".jsx", ".ts", ".tsx", ".html", ".htm", ".py", ".sh", ".pl", ".asp", ".aspx", ".jsp", ".cgi",
    ".rb", ".go", ".rs", ".java", ".kt", ".cs", ".tf", ".tfvars", ".toml", ".properties",
    ".env", ".txt", ".conf", ".ini", ".yaml", ".yml", ".json", ".xml", ".gradle",
}
UPLOAD_DIR_NAMES = {"uploads", "upload", "media", "files", "attachments"}
EXECUTABLE_WEB_EXTENSIONS = {".php", ".phtml", ".php5", ".pht", ".phar", ".asp", ".aspx", ".jsp", ".cgi"}
BACKUP_EXTENSIONS = {".bak", ".old", ".orig", ".save", ".swp", ".sql", ".dump", ".zip", ".tar", ".gz", ".7z"}

RULES = [
    ("critical", "PHP dynamic execution of encoded payload", re.compile(r"\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13)\s*\(", re.I), "Investigate the file, compare it with a trusted release, and remove unauthorised code."),
    ("critical", "PHP execution of request-controlled input", re.compile(r"\b(?:eval|assert)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b", re.I), "Treat request input as untrusted; remove dynamic execution and investigate possible webshell activity."),
    ("critical", "Shell command execution from request input", re.compile(r"\b(?:system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b", re.I), "Remove request-controlled command execution and investigate possible remote command execution."),
    ("high", "Known webshell family marker", re.compile(r"\b(?:FilesMan|WSO\s*\d|c99shell|r57shell|b374k)\b", re.I), "Quarantine for offline analysis and compare against a trusted application backup."),
    ("high", "Obfuscated JavaScript execution", re.compile(r"\b(?:eval\s*\(\s*atob\s*\(|new\s+Function\s*\(\s*atob\s*\()", re.I), "Review the script origin and deobfuscate it in an isolated analysis environment."),
    ("critical", "Private key material in webroot", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Remove the key from the webroot, rotate it, and store it outside the public document root."),
    ("high", "Cloud access key pattern", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Revoke and rotate the exposed key; use a secret manager or workload identity."),
    ("critical", "PHP include of request-controlled input", re.compile(r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)\b", re.I), "Never include request data; allowlist fixed template names and investigate for remote file inclusion."),
    ("high", "PHP preg_replace with the /e modifier", re.compile(r"preg_replace\s*\(\s*['\"][^'\"]*/[a-z]*e[a-z]*['\"]", re.I), "Replace the /e modifier with preg_replace_callback; it can execute arbitrary code."),
    ("critical", "JSP execution of request input", re.compile(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*request\s*\.\s*getParameter", re.I), "Remove request-controlled process execution and restore the application from a trusted build."),
    ("critical", "ASP evaluation of request input", re.compile(r"\b(?:eval|execute)\s*\(?\s*request(?:\.form|\.querystring|\.item|\.cookies|\()", re.I), "Never evaluate request data; remove the file and investigate the upload path."),
    ("critical", "Reverse-shell one-liner", re.compile(r"(?:/dev/tcp/|bash\s+-i\s+[^\r\n]{0,80}(?:>&|0<&))|\b(?:nc|ncat)\s+-e\s+(?:/bin/)?(?:ba|da|z)?sh\b", re.I), "Treat the host as compromised: isolate it, preserve evidence, and remove the unauthorised code."),
    ("high", "Encoded PowerShell command", re.compile(r"powershell(?:\.exe)?[^\r\n]{0,80}-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}", re.I), "Decode the command in an isolated environment and investigate how it was planted."),
    ("critical", "EICAR antivirus test signature", re.compile(r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*"), "This is the harmless industry test string; it confirms the scanner works and needs no cleanup."),
]

SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
    r"password|passwd|secret|private[_-]?key|bearer)\b\s*[:=]\s*['\"]?"
    r"([A-Za-z0-9_./+=:-]{20,})"
)
SECRET_PLACEHOLDERS = {
    "changeme", "change-me", "example", "placeholder", "your-secret",
    "your_api_key", "your-api-key", "replace-me", "redacted", "none", "null",
}


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in Counter(value).values())


def _looks_like_secret(value: str) -> bool:
    candidate = value.strip().strip("'\"`;,)}]")
    normalized = candidate.lower()
    if len(candidate) < 24 or normalized in SECRET_PLACEHOLDERS:
        return False
    if any(marker in normalized for marker in ("${", "process.env", "getenv", "example", "placeholder", "redacted")):
        return False
    classes = sum((any(c.islower() for c in candidate), any(c.isupper() for c in candidate), any(c.isdigit() for c in candidate), any(not c.isalnum() for c in candidate)))
    return classes >= 3 and _shannon_entropy(candidate) >= 3.5


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fingerprint(path: str, rule: str) -> str:
    return hashlib.sha256(f"{path}|{rule}".encode("utf-8", "replace")).hexdigest()


def _add_finding(findings: list[dict], path: str, severity: str, title: str, detail: str, recommendation: str, line: int | None = None) -> None:
    finding = {
        "fingerprint": _fingerprint(path, title),
        "severity": severity,
        "title": title,
        "path": path,
        "detail": detail,
        "recommendation": recommendation,
        "confidence": "medium" if severity != "critical" else "high",
    }
    if line is not None:
        finding["line"] = line
    findings.append(finding)


def _open_checked(path: Path, expected_info):
    """Open without following a final symlink and verify the file identity."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (expected_info.st_dev, expected_info.st_ino, expected_info.st_size, expected_info.st_mtime_ns):
            raise OSError("File changed during scan")
        return os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise


def _hash_file(path: Path, expected_info) -> str:
    digest = hashlib.sha256()
    with _open_checked(path, expected_info) as handle:
        for chunk in iter(lambda: handle.read(HASH_CHUNK), b""):
            digest.update(chunk)
        after = os.fstat(handle.fileno())
        if (after.st_size, after.st_mtime_ns) != (expected_info.st_size, expected_info.st_mtime_ns):
            raise OSError("File changed while hashing")
    return digest.hexdigest()


def _scan_text(path: Path, relative: str, findings: list[dict], expected_info) -> bool:
    try:
        with _open_checked(path, expected_info) as handle:
            raw = handle.read(MAX_TEXT_BYTES + 1)
            after = os.fstat(handle.fileno())
            if (after.st_size, after.st_mtime_ns) != (expected_info.st_size, expected_info.st_mtime_ns):
                return False
    except OSError:
        return False
    if b"\0" in raw[:8192]:
        return True
    text = raw.decode("utf-8", "replace")
    for line_no, line in enumerate(text.splitlines(), 1):
        for severity, title, pattern, recommendation in RULES:
            if pattern.search(line):
                _add_finding(findings, relative, severity, title, "A suspicious code pattern matched. Source content is intentionally not copied into the report.", recommendation, line_no)
        match = SECRET_ASSIGNMENT.search(line)
        if match and _looks_like_secret(match.group(1)):
            _add_finding(
                findings,
                relative,
                "high",
                "High-entropy credential assignment",
                "A credential-like variable contains a high-entropy hard-coded value. The value is not copied into the report.",
                "Revoke and rotate the credential, remove it from source history where appropriate, and load it from a secret manager or environment variable.",
                line_no,
            )
    return True


def scan_root(root_value: str) -> dict:
    root = Path(root_value).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("The scan root must be an existing directory.")

    findings: list[dict] = []
    files: dict[str, dict] = {}
    skipped = {"symlinks": 0, "directories": 0, "oversized": 0, "unreadable": 0, "limits": 0}
    total_bytes = 0
    file_count = 0

    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept_dirs = []
        for dirname in dirnames:
            child = current_path / dirname
            if child.is_symlink():
                skipped["symlinks"] += 1
                continue
            if dirname.lower() in SKIP_DIRS:
                skipped["directories"] += 1
                rel_dir = child.relative_to(root).as_posix()
                if dirname.lower() in {".git", ".svn", ".hg"}:
                    _add_finding(findings, rel_dir, "high", "Version-control metadata directory in webroot", "Repository metadata may expose source history and configuration if web-served.", "Remove repository metadata from the public document root and block access at the web server.")
                else:
                    _add_finding(findings, rel_dir, "medium", "Dependency or cache directory excluded from deep scan", "This directory was excluded to keep the local scan bounded; files inside it were not hashed or content-inspected.", "Move development-only dependencies and caches outside the public webroot, or scan them separately in a controlled source audit.")
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in filenames:
            file_path = current_path / filename
            try:
                if file_path.is_symlink():
                    skipped["symlinks"] += 1
                    continue
                resolved = file_path.resolve(strict=True)
                if not resolved.is_relative_to(root):
                    skipped["symlinks"] += 1
                    continue
                info = resolved.stat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                relative = resolved.relative_to(root).as_posix()
                file_count += 1
                if file_count > MAX_FILES:
                    skipped["limits"] += 1
                    break
                if info.st_size > MAX_FILE_BYTES:
                    skipped["oversized"] += 1
                    continue
                if total_bytes + info.st_size > MAX_TOTAL_BYTES:
                    skipped["limits"] += 1
                    break
                total_bytes += info.st_size
                digest = _hash_file(resolved, info)
                files[relative] = {"sha256": digest, "size": info.st_size, "mtime_ns": info.st_mtime_ns, "mode": stat.S_IMODE(info.st_mode)}

                parts_lower = [part.lower() for part in Path(relative).parts]
                suffix = resolved.suffix.lower()
                lower_name = filename.lower()
                in_uploads = any(part in UPLOAD_DIR_NAMES for part in parts_lower[:-1])

                if (lower_name == ".env" or lower_name.startswith(".env.") or lower_name in {
                    "id_rsa", "id_ed25519", "credentials.json", ".npmrc", ".pypirc",
                    "secrets.yml", "secrets.yaml", "secrets.json",
                } or suffix in {".pem", ".p12", ".pfx", ".key", ".jks", ".keystore"}):
                    _add_finding(findings, relative, "high", "Potential secret or private-key file in webroot", "A sensitive configuration or key-like file is present under the selected webroot.", "Move secrets outside the document root, restrict permissions, and rotate exposed credentials.")
                if in_uploads and suffix in EXECUTABLE_WEB_EXTENSIONS:
                    _add_finding(findings, relative, "critical", "Executable server-side script inside upload directory", "A server-executable file is present beneath an upload/media directory.", "Disable script execution in upload directories, quarantine the file, and investigate its origin.")
                # Filename-only indicator: no content read, no execution. Common
                # generic webshell names warrant human review, not a verdict.
                if lower_name in {
                    "shell.php", "shell.asp", "shell.aspx", "shell.jsp", "cmd.php",
                    "cmd.aspx", "c99.php", "b374k.php", "r57.php", "wso.php",
                    "filesman.php", "eval.php", "backdoor.php", "phpspy.php",
                }:
                    _add_finding(findings, relative, "high", "Filename matches a common webshell name", "The filename matches a name commonly used for web shells. Content was not executed; confirm by manual review.", "Quarantine for offline analysis and compare against a trusted application backup.")
                if suffix in BACKUP_EXTENSIONS or lower_name.endswith(("~", ".php.bak", ".env.bak")):
                    _add_finding(findings, relative, "medium", "Backup or database artifact in webroot", "A backup/archive/database-style file may expose source code or data if served publicly.", "Move backups outside the document root and deny public access to backup artifacts.")
                # POSIX permission bits are unreliable on Windows (normal files report 0o666), so skip this check there.
                if os.name != "nt" and (info.st_mode & stat.S_IWOTH):
                    _add_finding(findings, relative, "high", "World-writable file in webroot", "The file is writable by all local users on this host.", "Restrict ownership and permissions to the web service account and deployment operator.")

                if suffix in TEXT_EXTENSIONS and info.st_size <= MAX_TEXT_BYTES:
                    if not _scan_text(resolved, relative, findings, info):
                        skipped["unreadable"] += 1
            except (OSError, PermissionError):
                skipped["unreadable"] += 1
                continue
        if file_count > MAX_FILES or skipped["limits"]:
            break

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda item: (severity_order.get(item["severity"], 9), item["path"], item["title"]))
    return {
        "agent_version": AGENT_VERSION,
        "root": str(root),
        "scanned_at": utc_now(),
        "files_scanned": len(files),
        "bytes_hashed": total_bytes,
        "skipped": skipped,
        "files": files,
        "findings": findings,
        "summary": {severity: sum(1 for item in findings if item["severity"] == severity) for severity in severity_order},
        "limitations": [
            "Static rules identify suspicious indicators and can produce false positives or miss novel threats.",
            "High-entropy secret checks are limited to credential-like assignments; high entropy by itself is not reported as a secret.",
            "Files larger than 50 MiB are skipped entirely; binary files and text files larger than 2 MiB are hashed but not content-inspected.",
            "Version-control, dependency, virtual-environment and cache directories are excluded from deep scanning and reported as coverage gaps.",
            "This local agent does not execute files, contact external reputation services, or replace endpoint protection and incident response.",
        ],
    }


def _safe_output_path(root: Path, output_value: str) -> Path:
    candidate = Path(output_value).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    candidate = Path(os.path.abspath(candidate))
    resolved_parent = candidate.parent.resolve()
    resolved = resolved_parent / candidate.name
    if candidate == root or candidate.is_relative_to(root) or resolved == root or resolved.is_relative_to(root):
        raise ValueError("Reports and baselines must be stored outside the scanned webroot.")
    if candidate.is_symlink():
        raise ValueError("Output path must not be a symbolic link.")
    return resolved


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".cybersoft-shield-", suffix=".tmp", dir=str(path.parent))
    temp = Path(temp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def create_baseline(root_value: str, baseline_value: str, force: bool = False) -> dict:
    report = scan_root(root_value)
    root = Path(report["root"])
    baseline_path = _safe_output_path(root, baseline_value)
    blocking = [finding for finding in report["findings"] if finding["severity"] in ("critical", "high")]
    coverage_gaps = {key: value for key, value in report["skipped"].items() if value}
    if (blocking or coverage_gaps) and not force:
        raise ValueError(f"Baseline not created: {len(blocking)} critical/high finding(s) and {coverage_gaps} coverage gap(s). Investigate first or explicitly use --force after review.")
    baseline = {
        "format": "cybersoft-shield-baseline-v1",
        "agent_version": AGENT_VERSION,
        "root": report["root"],
        "created_at": utc_now(),
        "files": report["files"],
    }
    write_json(baseline_path, baseline)
    return {"baseline": str(baseline_path), "root": report["root"], "files_baselined": len(report["files"]), "created_at": baseline["created_at"]}


def compare_baseline(report: dict, baseline: dict) -> dict:
    if baseline.get("format") != "cybersoft-shield-baseline-v1":
        raise ValueError("Unsupported or invalid baseline format.")
    if Path(report["root"]).resolve() != Path(baseline.get("root", "")).resolve():
        raise ValueError("Baseline root does not match the current scan root.")
    old_files = baseline.get("files") or {}
    new_files = report.get("files") or {}
    new_paths = sorted(set(new_files) - set(old_files))
    deleted_paths = sorted(set(old_files) - set(new_files))
    changed_paths = sorted(path for path in set(new_files) & set(old_files) if new_files[path].get("sha256") != old_files[path].get("sha256"))
    events = []
    for path in new_paths:
        events.append({"event": "new_file", "severity": "high", "path": path, "sha256": new_files[path]["sha256"]})
    for path in changed_paths:
        events.append({"event": "modified_file", "severity": "high", "path": path, "previous_sha256": old_files[path].get("sha256"), "current_sha256": new_files[path].get("sha256")})
    for path in deleted_paths:
        events.append({"event": "deleted_file", "severity": "medium", "path": path, "previous_sha256": old_files[path].get("sha256")})
    return {"new_files": new_paths, "modified_files": changed_paths, "deleted_files": deleted_paths, "events": events}


def _load_baseline(root: Path, baseline_value: str) -> tuple[Path, dict]:
    baseline_path = _safe_output_path(root, baseline_value)
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline not found: {baseline_path}. Run the baseline command first.")
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    return baseline_path, data


def _run_scan(args: argparse.Namespace) -> int:
    report = scan_root(args.root)
    root = Path(report["root"])
    if args.baseline:
        _, baseline = _load_baseline(root, args.baseline)
        report["integrity"] = compare_baseline(report, baseline)
    if args.output:
        write_json(_safe_output_path(root, args.output), report)
    print(json.dumps({key: value for key, value in report.items() if key != "files"}, indent=2))
    return 1 if report["findings"] or report.get("integrity", {}).get("events") else 0


def _run_baseline(args: argparse.Namespace) -> int:
    result = create_baseline(args.root, args.baseline, force=args.force)
    print(json.dumps(result, indent=2))
    return 0


def _run_monitor(args: argparse.Namespace) -> int:
    root = Path(args.root).expanduser().resolve(strict=True)
    baseline_path, baseline = _load_baseline(root, args.baseline)
    events_path = _safe_output_path(root, args.events)
    if events_path == baseline_path:
        raise ValueError("The event log and baseline must use different files.")
    interval = max(30, min(args.interval, 86400))
    print(f"Monitoring {root} against baseline {baseline_path} every {interval}s. Press Ctrl+C to stop.", flush=True)
    previously_active: set[str] = set()
    try:
        while True:
            report = scan_root(str(root))
            integrity = compare_baseline(report, baseline)
            active = list(integrity["events"])
            active.extend({"event": "security_finding", "severity": item["severity"], "path": item["path"], "title": item["title"], "fingerprint": item["fingerprint"]} for item in report["findings"])
            current_keys = set()
            for event in active:
                key = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
                current_keys.add(key)
                if key in previously_active:
                    continue
                record = {"timestamp": utc_now(), **event}
                print(json.dumps(record, sort_keys=True), flush=True)
                events_path.parent.mkdir(parents=True, exist_ok=True)
                with events_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, sort_keys=True) + "\n")
            previously_active = current_keys
            time.sleep(interval)
    except KeyboardInterrupt:
        print("Monitoring stopped.", flush=True)
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local CyberShield webroot malware-indicator and integrity scanner.")
    parser.add_argument("--version", action="version", version=f"Cybersoft Shield Agent {AGENT_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan files and compare with an optional baseline.")
    scan.add_argument("--root", required=True, help="Website document root or application directory.")
    scan.add_argument("--output", help="Write JSON report outside the scanned root.")
    scan.add_argument("--baseline", help="Compare against a baseline JSON file.")
    scan.set_defaults(func=_run_scan)

    baseline = sub.add_parser("baseline", help="Create a local file-integrity baseline.")
    baseline.add_argument("--root", required=True)
    baseline.add_argument("--baseline", required=True, help="Baseline JSON path outside the scanned root.")
    baseline.add_argument("--force", action="store_true", help="Allow baseline creation despite critical/high findings; use only after manual review.")
    baseline.set_defaults(func=_run_baseline)

    monitor = sub.add_parser("monitor", help="Continuously compare the webroot with a trusted baseline.")
    monitor.add_argument("--root", required=True)
    monitor.add_argument("--baseline", required=True)
    monitor.add_argument("--interval", type=int, default=300, help="Polling interval in seconds (minimum 30).")
    monitor.add_argument("--events", default=str(Path.home() / ".cybersoft-shield" / "monitor-events.jsonl"), help="Append events to a file outside the scanned root.")
    monitor.set_defaults(func=_run_monitor)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
