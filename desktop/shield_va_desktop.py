#!/usr/bin/env python3
"""
Cybersoft Shield Desktop VA Tool (Windows / macOS / Linux)
Works 100% offline once installed. Zero third-party dependencies required.
"""
import base64
import hashlib
import html
import io
import ipaddress
from itertools import islice
import json
import os
import pathlib
import platform
import re
import socket
import ssl
import sys
import threading
import time
import tkinter as tk
import urllib.error
import urllib.request
import uuid
import webbrowser
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, urlencode

try:
    import updater as update_support
except ImportError:  # single-file source download without the updater module
    update_support = None

try:
    import licensing as license_support
except ImportError:  # single-file source download without the licensing module
    license_support = None

_SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
_PROJECT_ROOT = _SCRIPT_DIR.parent if _SCRIPT_DIR.name.casefold() == "desktop" else _SCRIPT_DIR
_BACKEND_PATH = str(_PROJECT_ROOT / "backend")
if _BACKEND_PATH not in sys.path:
    sys.path.insert(0, _BACKEND_PATH)
from app.source_audit import scan_source_folder, scan_source_zip
from app.resource_budget import scan_workers
from app.active_engine import run_active_assessment
from app.wordlists import available_wordlists, load_wordlist
from app.coverage import STATUS_LABELS, build_coverage_ledger, render_coverage_markdown
from app.retest import build_retest, render_retest_markdown
from app.surface import discover_surface
from app.vulnintel import assess_products, extract_products
from app.email_surface import audit_email_infrastructure, exchange_findings, probe_exchange
from app.cms_audit import audit_cms


def resource_path(relative: str) -> pathlib.Path:
    """Resolve bundled resources in source and PyInstaller builds."""
    base = pathlib.Path(getattr(sys, "_MEIPASS", pathlib.Path(__file__).resolve().parent))
    return base / relative

def _report_logo_data_uri(max_px: int = 320) -> str:
    """Return the genuine shield emblem as a compact PNG data URI for reports."""
    try:
        path = resource_path("assets/cybersoft-shield-emblem.png")
        if not path.is_file():
            path = resource_path("assets/cyber-soft-shield-logo.png")
        return "data:image/png;base64," + base64.b64encode(path.read_bytes()).decode("ascii")
    except Exception:
        return ""


def _load_logo_photo(max_width: int, max_height: int):
    """Scale the shield logo down to fit a widget. Returns None when unavailable."""
    try:
        image = tk.PhotoImage(file=str(resource_path("assets/cyber-soft-shield-logo.png")))
    except Exception:
        return None
    factor = max(1, (image.width() + max_width - 1) // max_width,
                 (image.height() + max_height - 1) // max_height)
    return image.subsample(factor, factor) if factor > 1 else image


def apply_app_icon(root: tk.Tk) -> None:
    """Apply the CyberSoft Shield icon at a size the window manager can render."""
    if sys.platform == "win32":
        try:
            root.iconbitmap(default=str(resource_path("assets/cybersoft-shield.ico")))
            return
        except Exception:
            pass
    photo = _load_logo_photo(64, 64)
    if photo is not None:
        try:
            root.iconphoto(True, photo)
            root._cybersoft_icon = photo
        except Exception:
            pass

APP_VERSION = "4.14.3"
LICENSE_REQUIRED = os.environ.get("CS_REQUIRE_LICENSE", "").strip() == "1"
ACCOUNT_REQUIRED = os.environ.get("CS_REQUIRE_ACCOUNT", "1").strip() != "0"
SCHEDULING_ENABLED = False
# Tiers that run without asking. Standard, Advanced and Deep are handed out
# on request, so the engine itself refuses them, not only the buttons.
ALLOWED_SCAN_PROFILES = ("basic",)
SCAN_ACCESS_MESSAGE = (
    "Standard, Advanced and Deep scans are available on request. "
    "Use 'Request Advanced / Deep' in the app, or ask at "
    "cybersoftshield.com/scan-scopes.html, and we will email you access."
)


class ScanAccessRequired(PermissionError):
    """A scan tier is locked and has to be requested by email first."""


# Tiers that exist but are handed out on request. Anything outside this list is
# an invalid profile and is rejected by the engine's own validation.
REQUESTABLE_SCAN_PROFILES = ("standard", "advanced", "deep", "exhaustive")


def require_scan_access(profile: str) -> str:
    """Refuse a locked tier before any network or file work starts."""
    selected = (profile or "basic").strip().lower()
    if selected in REQUESTABLE_SCAN_PROFILES and selected not in ALLOWED_SCAN_PROFILES:
        raise ScanAccessRequired(SCAN_ACCESS_MESSAGE)
    return selected
DEFAULT_SERVER_URL = os.environ.get("CS_SHIELD_URL", "https://cybersoftshield.com")  # used only for "Check for Updates"
CONFIG_DIR = pathlib.Path.home() / ".cybersoft-shield"
SCHEDULES_FILE = CONFIG_DIR / "schedules.json"
ASSETS_FILE = CONFIG_DIR / "assets.json"
PREFS_FILE = CONFIG_DIR / "preferences.json"
REPORTS_DIR = CONFIG_DIR / "reports"
HISTORY_DIR = CONFIG_DIR / "history"
PROJECT_FORMAT = "cybersoft-shield-project"
PROJECT_VERSION = 1

# The three scan tiers shown in the desktop apps. Legacy names are still
# accepted so old scheduled jobs, CLI calls and saved projects keep working.
SCAN_PROFILES = ("basic", "standard", "deep")
PROFILE_LABELS = {"basic": "Basic", "standard": "Standard", "deep": "Deep"}
_PROFILE_ALIASES = {"advanced": "deep", "was": "deep", "vmdr": "deep", "full": "deep"}


def normalize_scan_profile(profile: str | None = None, advanced: bool = False) -> str:
    """Map a profile name (including legacy ones) to basic, standard, deep or exhaustive."""
    prof = (profile or "").strip().lower()
    if not prof:
        prof = "deep" if advanced else "basic"
    return _PROFILE_ALIASES.get(prof, prof)


# Bounds for the crawl & audit controls on the scan page. Every value is clamped
# so a hand-edited preferences file can never start an unbounded crawl.
DEFAULT_CRAWL_OPTIONS = {"max_pages": 20, "max_depth": 2, "max_requests": 500,
                         "max_discovery_paths": 250, "wordlist": "common"}
CRAWL_OPTION_BOUNDS = {"max_pages": (1, 200), "max_depth": (1, 5),
                      "max_requests": (50, 5000), "max_discovery_paths": (0, 2000)}


def normalize_crawl_options(options: dict | None = None) -> dict:
    """Merge saved crawl settings with defaults and clamp them to safe bounds."""
    opts = dict(DEFAULT_CRAWL_OPTIONS)
    if isinstance(options, dict):
        for key in DEFAULT_CRAWL_OPTIONS:
            if key not in options:
                continue
            try:
                if key == "wordlist":
                    opts[key] = str(options[key]).strip() or DEFAULT_CRAWL_OPTIONS[key]
                else:
                    opts[key] = int(options[key])
            except (TypeError, ValueError):
                continue
    for key, (low, high) in CRAWL_OPTION_BOUNDS.items():
        opts[key] = min(max(low, opts[key]), high)
    return opts


DEFAULT_PREFERENCES = {"theme": "light", "server_url": DEFAULT_SERVER_URL, "confirm_exit": True,
                       "crawl_options": {}}


def load_preferences(path: pathlib.Path | None = None) -> dict:
    """Read saved preferences, falling back to defaults for missing or invalid values."""
    prefs = dict(DEFAULT_PREFERENCES)
    try:
        stored = json.loads((path or PREFS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return prefs
    if isinstance(stored, dict):
        if stored.get("theme") in ("light", "dark"):
            prefs["theme"] = stored["theme"]
        if isinstance(stored.get("server_url"), str) and stored["server_url"].strip():
            prefs["server_url"] = stored["server_url"].strip()
        if isinstance(stored.get("confirm_exit"), bool):
            prefs["confirm_exit"] = stored["confirm_exit"]
        if isinstance(stored.get("crawl_options"), dict):
            prefs["crawl_options"] = normalize_crawl_options(stored["crawl_options"])
    return prefs


def save_preferences(prefs: dict, path: pathlib.Path | None = None) -> pathlib.Path:
    """Persist only known preferences, creating the config folder when needed."""
    clean = {key: prefs.get(key, DEFAULT_PREFERENCES[key]) for key in DEFAULT_PREFERENCES}
    target = path or PREFS_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(clean, indent=2), encoding="utf-8")
    return target


def _history_dir(directory: pathlib.Path | None = None) -> pathlib.Path:
    return pathlib.Path(directory) if directory else HISTORY_DIR


def _profile_summary(entry: dict) -> dict:
    report = entry.get("report") or {}
    return {
        "id": entry.get("id"),
        "name": entry.get("name"),
        "target": entry.get("target") or report.get("target"),
        "mode": entry.get("mode") or report.get("mode"),
        "created_at": entry.get("created_at"),
        "findings": entry.get("findings", len(report.get("findings") or [])),
        "risk_score": entry.get("risk_score", report.get("risk_score")),
    }


def save_scan_profile(report: dict, name: str | None = None,
                      directory: pathlib.Path | None = None) -> dict:
    """Store one finished scan as a profile in the local history and return its summary."""
    if not isinstance(report, dict):
        raise ValueError("A scan report is required.")
    folder = _history_dir(directory)
    folder.mkdir(parents=True, exist_ok=True)
    created = datetime.now(timezone.utc)
    profile_id = created.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    target = str(report.get("target") or "unknown target")
    mode = str(report.get("mode") or "unknown")
    entry = {
        "id": profile_id,
        "name": (name or f"{target} · {PROFILE_LABELS.get(mode, mode.title())} · "
                 f"{created.astimezone().strftime('%Y-%m-%d %H:%M')}"),
        "target": target,
        "mode": mode,
        "created_at": created.isoformat(),
        "findings": len(report.get("findings") or []),
        "risk_score": report.get("risk_score"),
        "report": report,
    }
    (folder / f"{profile_id}.json").write_text(json.dumps(entry, indent=2), encoding="utf-8")
    return _profile_summary(entry)


def list_scan_profiles(directory: pathlib.Path | None = None) -> list[dict]:
    """Summaries of saved scan profiles, newest first. Never loads secrets (none are stored)."""
    folder = _history_dir(directory)
    if not folder.exists():
        return []
    rows = []
    for path in folder.glob("*.json"):
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(entry, dict) and entry.get("report") is not None:
            rows.append(_profile_summary(entry))
    return sorted(rows, key=lambda row: row.get("created_at") or "", reverse=True)


def load_scan_profile(profile_id: str, directory: pathlib.Path | None = None) -> dict:
    """Load one saved profile (summary plus the full report)."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", str(profile_id or "")):
        raise ValueError("Invalid profile id.")
    path = _history_dir(directory) / f"{profile_id}.json"
    entry = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(entry, dict) or entry.get("report") is None:
        raise ValueError("That file is not a scan profile.")
    return entry


def delete_scan_profile(profile_id: str, directory: pathlib.Path | None = None) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", str(profile_id or "")):
        return False
    path = _history_dir(directory) / f"{profile_id}.json"
    try:
        path.unlink()
        return True
    except OSError:
        return False


def clear_scan_history(directory: pathlib.Path | None = None) -> int:
    folder = _history_dir(directory)
    removed = 0
    if not folder.exists():
        return 0
    for path in folder.glob("*.json"):
        try:
            path.unlink()
            removed += 1
        except OSError:
            continue
    return removed


def save_scan_project(entries: list[dict], output_path: str | pathlib.Path) -> pathlib.Path:
    """Write a Burp-style project file holding many scan profiles."""
    target = pathlib.Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    project = {
        "format": PROJECT_FORMAT,
        "version": PROJECT_VERSION,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "profiles": entries,
    }
    target.write_text(json.dumps(project, indent=2), encoding="utf-8")
    return target


def load_scan_project(input_path: str | pathlib.Path) -> list[dict]:
    """Read a project file and return its profiles (full reports included)."""
    data = json.loads(pathlib.Path(input_path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != PROJECT_FORMAT:
        raise ValueError("That file is not a Cybersoft Shield scan project.")
    profiles = data.get("profiles")
    if not isinstance(profiles, list):
        raise ValueError("The project file has no scan profiles.")
    return [entry for entry in profiles if isinstance(entry, dict) and entry.get("report") is not None]


def import_scan_profiles(entries: list[dict], directory: pathlib.Path | None = None) -> int:
    """Copy project profiles into the local history, keeping ids that are free."""
    folder = _history_dir(directory)
    folder.mkdir(parents=True, exist_ok=True)
    imported = 0
    for entry in entries:
        profile_id = str(entry.get("id") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]+", profile_id) or (folder / f"{profile_id}.json").exists():
            profile_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
        saved = dict(entry)
        saved["id"] = profile_id
        (folder / f"{profile_id}.json").write_text(json.dumps(saved, indent=2), encoding="utf-8")
        imported += 1
    return imported

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CVSS_BY_SEV = {"critical": 9.8, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0.0}

COMMON_PORTS = [
    (20, "FTP-Data"), (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"),
    (53, "DNS"), (67, "DHCP"), (69, "TFTP"), (80, "HTTP"), (88, "Kerberos"),
    (110, "POP3"), (111, "RPCBind"), (123, "NTP"), (135, "MSRPC"), (137, "NetBIOS-NS"),
    (139, "NetBIOS"), (143, "IMAP"), (161, "SNMP"), (389, "LDAP"), (443, "HTTPS"),
    (445, "SMB"), (465, "SMTPS"), (500, "IKE"), (512, "rexec"), (513, "rlogin"),
    (514, "rsh"), (587, "SMTP-Submission"), (593, "HTTP-RPC"), (623, "IPMI"),
    (636, "LDAPS"), (873, "rsync"), (990, "FTPS"), (993, "IMAPS"), (995, "POP3S"),
    (1025, "NFS-or-IIS"), (1080, "SOCKS"), (1433, "MSSQL"), (1434, "MSSQL-UDP"),
    (1521, "Oracle"), (1723, "PPTP"), (1883, "MQTT"), (2049, "NFS"), (2181, "ZooKeeper"),
    (2375, "Docker"), (2376, "Docker-TLS"), (3000, "HTTP-Dev"), (3128, "Squid"),
    (3268, "LDAP-GC"), (3306, "MySQL"), (3389, "RDP"), (4444, "Metasploit"),
    (4505, "SaltStack"), (4506, "SaltStack-Pub"), (5000, "HTTP-Alt"), (5432, "PostgreSQL"),
    (5555, "ADB"), (5601, "Kibana"), (5672, "AMQP"), (5900, "VNC"), (5985, "WinRM-HTTP"),
    (5986, "WinRM-HTTPS"), (6000, "X11"), (6379, "Redis"), (6443, "K8s-API"),
    (7001, "WebLogic"), (7002, "WebLogic-SSL"), (8000, "HTTP-Alt"), (8008, "HTTP-Alt"),
    (8009, "AJP"), (8080, "HTTP-Alt"), (8081, "HTTP-Alt"), (8161, "ActiveMQ"),
    (8443, "HTTPS-Alt"), (8888, "HTTP-Alt"), (9000, "HTTP-Alt"), (9042, "Cassandra"),
    (9090, "HTTP-Alt"), (9092, "Kafka"), (9200, "Elasticsearch"), (9300, "Elasticsearch"),
    (10000, "Webmin"), (11211, "Memcached"), (15672, "RabbitMQ-Mgmt"), (27017, "MongoDB"),
    (27018, "MongoDB"), (50000, "SAP"), (50070, "Hadoop"),
]
RISKY_PORTS = {21, 23, 69, 111, 135, 137, 139, 161, 445, 512, 513, 514, 623, 873,
               1433, 1434, 2049, 2375, 3306, 3389, 4444, 5432, 5555, 5900, 5985, 6379,
               9200, 11211, 27017, 27018}
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 3306, 5432, 6379, 5900, 9200, 11211}


def build_port_inventory(profile: str, explicit_port: int | None = None) -> list[tuple[int, str]]:
    """Ports probed for a scan profile. Exhaustive sweeps every TCP port (1-65535)."""
    prof = (profile or "").lower()
    if prof == "exhaustive":
        known = dict(COMMON_PORTS)
        ports = [(port, known.get(port, "unknown")) for port in range(1, 65536)]
    else:
        ports = list(COMMON_PORTS)
    if explicit_port and all(port != explicit_port for port, _ in ports):
        ports.append((explicit_port, "Target-Port"))
    return ports

CODE_RULES = [
    ("critical", "Hardcoded AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), "Move AWS credentials to IAM roles or environment variables and rotate the key."),
    ("critical", "Private Key Material in Source", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Remove private keys from source repositories and store them in a secrets manager."),
    ("high", "Hardcoded Secret / Password Assignment", re.compile(r"""(?:password|passwd|api_key|apikey|secret_key|jwt_secret)\s*=\s*["'][^"']{6,}["']""", re.I), "Load secrets from environment variables or a vault instead of hardcoding them."),
    ("high", "OS Command Injection Sink (shell=True / os.system)", re.compile(r"""(?:subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\s*\()"""), "Pass argument lists with shell=False and avoid os.system()."),
    ("high", "Unsafe Dynamic Code Execution (eval / exec / pickle)", re.compile(r"""\b(?:eval|exec|pickle\.loads)\s*\("""), "Avoid eval/exec/pickle on untrusted data; use ast.literal_eval or JSON."),
    ("medium", "TLS Verification Disabled (verify=False)", re.compile(r"""verify\s*=\s*False|ssl\._create_unverified_context"""), "Enable strict TLS certificate verification."),
    ("medium", "Potential XSS Sink (innerHTML)", re.compile(r"""\.innerHTML\s*="""), "Escape untrusted values or use textContent instead of raw innerHTML."),
    ("low", "Debug Mode Enabled (DEBUG = True)", re.compile(r"""\bDEBUG\s*=\s*True\b"""), "Ensure DEBUG is disabled in production builds."),
]


def get_device_id() -> str:
    raw = f"{platform.system()}|{platform.node()}|{platform.machine()}|{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def get_device_name() -> str:
    return f"{platform.node() or 'workstation'} ({platform.system()})"


def load_schedules() -> list[dict]:
    if not SCHEDULES_FILE.exists():
        return []
    try:
        data = json.loads(SCHEDULES_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_schedules(rows: list[dict]) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    SCHEDULES_FILE.write_text(json.dumps(rows, indent=2), encoding="utf-8")


def parse_schedule_datetime(date_str: str, time_str: str) -> datetime:
    d_str = (date_str or "").strip()
    t_str = (time_str or "").strip()
    try:
        return datetime.strptime(f"{d_str} {t_str}", "%Y-%m-%d %H:%M")
    except ValueError as exc:
        raise ValueError("Enter Date as YYYY-MM-DD and Time as HH:MM (24-hour).") from exc


def compute_next_run(run_dt: datetime, repeat: str, now: datetime | None = None) -> datetime | None:
    rep = (repeat or "once").lower()
    if rep == "once":
        return None
    ref = now or datetime.now()
    step = timedelta(days=1 if rep == "daily" else 7)
    nxt = run_dt + step
    while nxt <= ref:
        nxt += step
    return nxt


def execute_scheduled_scan(item: dict, save_report: bool = True) -> dict:
    scan_type = normalize_scan_profile(item.get("scan_type", "basic"))
    target = item.get("target", "")
    if scan_type == "zip":
        rep = scan_zip_or_folder(target)
    else:
        require_scan_access(scan_type)
        rep = scan_host(target, profile=scan_type)
    if save_report:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        out_file = REPORTS_DIR / f"scheduled-{item.get('id', 'job')}-{stamp}.html"
        out_file.write_text(render_html_report(rep), encoding="utf-8")
        rep["saved_report_path"] = str(out_file)
    return rep


def _sort_findings(findings: list[dict]) -> list[dict]:
    enriched = []
    for f in findings:
        item = dict(f)
        sev = (item.get("severity") or "info").lower()
        t_low = (item.get("title") or "").lower()
        if "check_id" not in item:
            if "tls" in t_low or "ssl" in t_low or "unencrypted http" in t_low:
                item["check_id"] = "CHK-TLS"
                item.setdefault("category", "TLS / Crypto")
            elif "port" in t_low or "subnet" in t_low or "host" in t_low:
                item["check_id"] = "CHK-NET"
                item.setdefault("category", "Network")
            elif ".env" in t_low or ".git" in t_low or "phpinfo" in t_low or "actuator" in t_low or "swagger" in t_low or "method" in t_low or "cors" in t_low:
                item["check_id"] = "CHK-WEB"
                item.setdefault("category", "Web App")
            elif "firewall" in t_low or "compliance" in t_low or "posture" in t_low:
                item["check_id"] = "CHK-HOST"
                item.setdefault("category", "Host Baseline")
            elif "missing" in t_low or "redirect" in t_low or "cookie" in t_low or "banner" in t_low:
                item["check_id"] = "CHK-HDR"
                item.setdefault("category", "Web App")
            else:
                item["check_id"] = "CHK-SRC"
                item.setdefault("category", "Source Audit")
        item.setdefault("cvss", CVSS_BY_SEV.get(sev, 0.0))
        enriched.append(item)
    return sorted(enriched, key=lambda f: SEV_ORDER.get(f.get("severity", "info"), 99))


def compute_risk_score(findings: list[dict]) -> int:
    """Compute a 0-1000 risk score from finding severities."""
    weights = {"critical": 260, "high": 140, "medium": 65, "low": 25, "info": 5}
    raw = sum(weights.get((f.get("severity") or "info").lower(), 5) for f in findings)
    return min(1000, raw)


def audit_header_policy(host: str, headers: dict) -> list[dict]:
    """Check whether present browser policies are effective, not only present."""
    findings: list[dict] = []
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        directives = {}
        for part in hsts.split(";"):
            key, sep, value = part.strip().partition("=")
            if key:
                directives[key.lower()] = value.strip() if sep else ""
        try:
            max_age = int(directives.get("max-age", ""))
        except ValueError:
            max_age = None
        if max_age is None:
            findings.append({
                "severity": "low", "title": "HSTS max-age missing or invalid",
                "evidence": {"header": "strict-transport-security", "max_age": directives.get("max-age")},
                "recommendation": "Set a valid HSTS max-age after confirming HTTPS works for all intended hostnames.",
            })
        elif max_age < 15_552_000:
            findings.append({
                "severity": "low", "title": "HSTS max-age shorter than six months",
                "evidence": {"max_age_seconds": max_age},
                "recommendation": "Consider a longer max-age after verifying all affected subdomains support HTTPS.",
            })

    csp = headers.get("content-security-policy", "")
    if csp:
        directives = {}
        for part in csp.split(";"):
            values = part.strip().lower().split()
            if values:
                directives[values[0]] = values[1:]
        scripts = directives.get("script-src", directives.get("default-src", []))
        risky = [item for item in scripts if item in ("'unsafe-inline'", "'unsafe-eval'", "*")]
        if risky:
            findings.append({
                "severity": "medium", "title": "CSP permits risky script sources",
                "evidence": {"directive": "script-src" if "script-src" in directives else "default-src", "risky_sources": risky},
                "recommendation": "Replace unsafe script allowances and broad wildcards with explicit sources, nonces, or hashes.",
            })
        if "default-src" not in directives:
            findings.append({
                "severity": "info", "title": "CSP has no default-src fallback",
                "evidence": {"directives": sorted(directives)},
                "recommendation": "Add a restrictive default-src and explicitly allow required resource types.",
            })
        if "object-src" not in directives:
            findings.append({
                "severity": "info", "title": "CSP does not restrict plugin objects",
                "evidence": {"directive_present": False},
                "recommendation": "Set object-src 'none' unless embedded plugin content is required.",
            })

    referrer = (headers.get("referrer-policy") or "").lower()
    policies = {item.strip() for item in referrer.split(",")}
    if policies.intersection({"unsafe-url", "no-referrer-when-downgrade"}):
        findings.append({
            "severity": "low", "title": "Referrer-Policy may disclose full URLs",
            "evidence": {"referrer_policy": referrer},
            "recommendation": "Use a stricter policy such as strict-origin-when-cross-origin if compatible with the application.",
        })

    # Additional directive-quality checks. No new connections: these use only
    # headers already captured by _http_probe. Values are summarized as flags.
    permissions = (headers.get("permissions-policy") or "").lower()
    if permissions and re.search(r"(?:camera|microphone|geolocation|payment|usb)\s*=\s*\*", permissions):
        findings.append({
            "severity": "low", "title": "Permissions-Policy allows sensitive features broadly",
            "evidence": {"wildcard_features": sorted(set(re.findall(r"(camera|microphone|geolocation|payment|usb)\s*=\s*\*", permissions)))},
            "recommendation": "Restrict powerful browser features to the origins that genuinely need them.",
        })
    coop = (headers.get("cross-origin-opener-policy") or "").lower()
    if coop and ("unsafe-none" in coop or coop.strip() == "*"):
        findings.append({
            "severity": "low", "title": "Cross-Origin-Opener-Policy is permissive",
            "evidence": {"coop": "unsafe-none" if "unsafe-none" in coop else "*"},
            "recommendation": "Use same-origin or same-origin-allow-popups to isolate the browsing context where compatible.",
        })
    corp = (headers.get("cross-origin-resource-policy") or "").lower()
    if corp and ("cross-origin" in corp or corp.strip() == "*"):
        findings.append({
            "severity": "low", "title": "Cross-Origin-Resource-Policy allows cross-origin reads",
            "evidence": {"corp": "cross-origin" if "cross-origin" in corp else "*"},
            "recommendation": "Set same-origin unless the resource is intentionally consumable from other sites.",
        })
    if not headers.get("x-permitted-cross-domain-policies"):
        findings.append({
            "severity": "info", "title": "X-Permitted-Cross-Domain-Policies missing",
            "evidence": {"header_present": False},
            "recommendation": "Set X-Permitted-Cross-Domain-Policies: none unless Adobe clients need cross-domain access.",
        })
    return findings


def _redirect_target(host: str, location: str):
    """Scope an HTTPS redirect to the scanned site (same host or its www.
    variant). Returns (host, path) or None for anything out of scope."""
    if not location:
        return None
    try:
        parts = urlparse(location)
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    if parts.scheme != "https" or port != 443:
        return None
    base = host.lower().rstrip(".")
    redir = (parts.hostname or "").lower().rstrip(".")
    allowed = {base, base[4:] if base.startswith("www.") else "www." + base}
    if redir not in allowed:
        return None
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return redir, path


def _follow_web_redirects(host: str, res: dict, max_hops: int = 3, extra_headers: dict | None = None) -> dict:
    """Follow same-site HTTPS redirects so header checks judge the final page."""
    seen = {host.lower()}
    hops = 0
    while hops < max_hops and res and res.get("status_code") in (301, 302, 303, 307, 308):
        nxt = _redirect_target(host, (res.get("headers") or {}).get("location", ""))
        if not nxt or nxt[0] in seen:
            break
        redir_host, path = nxt
        seen.add(redir_host)
        try:
            ip = next(r[4][0] for r in socket.getaddrinfo(redir_host, 443, type=socket.SOCK_STREAM))
            res = _http_probe(redir_host, ip, 443, path=path, use_tls=True, extra_headers=extra_headers)
        except Exception:
            break
        host = redir_host
        hops += 1
    if hops:
        res = dict(res)
        res["redirects_followed"] = hops
    return res


def _parse_target(raw: str) -> tuple[str | None, str, int | None, str]:
    val = (raw or "").strip()
    if not val:
        raise ValueError("Enter a hostname, IP address, or http(s) URL.")
    if "://" in val:
        p = urlparse(val)
        if not p.hostname:
            raise ValueError("Invalid URL.")
        return (p.scheme.lower(), p.hostname.lower().rstrip("."), p.port, p.path or "/")
    host_part, _, path_part = val.partition("/")
    base_path = "/" + path_part if path_part else "/"
    if ":" in host_part and not host_part.startswith("["):
        h, _, port_str = host_part.rpartition(":")
        if port_str.isdigit():
            return (None, h.lower().rstrip("."), int(port_str), base_path)
    return (None, host_part.strip("[]").lower().rstrip("."), None, base_path)


def _http_probe(host: str, ip: str, port: int, path: str = "/", method: str = "GET",
                use_tls: bool | None = None, body: bytes | None = None,
                extra_headers: dict | None = None) -> dict:
    started = time.monotonic()
    if use_tls is None:
        use_tls = port in (443, 8443)
    raw = socket.create_connection((ip, port), timeout=4)
    try:
        raw.settimeout(6)
        sock = raw
        cert_info = {}
        if use_tls:
            try:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw, server_hostname=host)
                cert_info["tls_verified"] = True
            except ssl.SSLCertVerificationError as exc:
                raw.close()
                raw = socket.create_connection((ip, port), timeout=4)
                raw.settimeout(6)
                ctx = ssl._create_unverified_context()
                sock = ctx.wrap_socket(raw, server_hostname=host)
                cert_info["tls_verified"] = False
                cert_info["tls_error"] = type(exc).__name__
            cert = sock.getpeercert() or {}
            exp = cert.get("notAfter")
            if exp:
                ts = ssl.cert_time_to_seconds(exp)
                cert_info["tls_days_left"] = int((ts - datetime.now(timezone.utc).timestamp()) / 86400)
                cert_info["tls_expires_at"] = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            cipher = sock.cipher()
            cert_info["tls_protocol"] = sock.version()
            cert_info["tls_cipher"] = cipher[0] if cipher else None

        host_hdr = host if port in (80, 443) else f"{host}:{port}"
        safe_path = (path or "/").replace("\r", "").replace("\n", "")
        request_headers = {
            "Host": host_hdr,
            "User-Agent": f"CybersoftShield-DesktopVA/{APP_VERSION}",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        for key, value in (extra_headers or {}).items():
            clean_key = str(key).replace("\r", "").replace("\n", "").strip()
            clean_value = str(value).replace("\r", "").replace("\n", "").strip()
            if clean_key and clean_key.lower() not in ("host", "content-length"):
                request_headers[clean_key] = clean_value
        if body is not None:
            request_headers["Content-Length"] = str(len(body))
        head = "\r\n".join(f"{key}: {value}" for key, value in request_headers.items())
        req = (f"{method} {safe_path} HTTP/1.1\r\n{head}\r\n\r\n").encode("ascii", "replace") + (body or b"")
        sock.sendall(req)
        data = b""
        while len(data) < 32768:
            chunk = sock.recv(min(4096, 32768 - len(data)))
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1", "replace").split("\r\n")
        code = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 and lines[0].split()[1].isdigit() else None
        headers = {}
        set_cookies = []
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                lk = k.strip().lower()
                val = v.strip()
                if lk == "set-cookie":
                    set_cookies.append(val)
                headers[lk] = val
        return {
            "port": port, "use_tls": use_tls, "status_code": code, "headers": headers, "set_cookies": set_cookies,
            "body": body.decode("utf-8", "replace"), "latency_ms": int((time.monotonic() - started) * 1000),
            **cert_info,
        }
    finally:
        try:
            raw.close()
        except Exception:
            pass


def build_auth_headers(credentials: dict | None) -> dict:
    """Static request headers for basic, bearer or cookie credentials.

    Secrets stay in memory and are never written into a report or history file.
    """
    creds = credentials or {}
    kind = (creds.get("type") or "none").strip().lower()
    if kind == "basic":
        user = str(creds.get("username") or "")
        password = str(creds.get("password") or "")
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {token}"}
    if kind == "bearer":
        token = str(creds.get("token") or "").strip()
        return {"Authorization": f"Bearer {token}"} if token else {}
    if kind == "cookie":
        cookie = str(creds.get("cookie") or "").strip()
        return {"Cookie": cookie} if cookie else {}
    return {}


def resolve_auth_headers(credentials: dict | None, host: str, ip: str, port: int,
                         use_tls: bool, probe=None) -> tuple[dict, dict]:
    """Return (headers, summary) for a scan. Form login performs one POST.

    The summary contains only the mode and a cookie count, never a secret.
    """
    creds = credentials or {}
    kind = (creds.get("type") or "none").strip().lower()
    if kind in ("", "none"):
        return {}, {"mode": "none", "applied": False}
    if kind != "form":
        headers = build_auth_headers(creds)
        if not headers:
            raise ValueError("Fill in the credential fields for the selected sign-in type.")
        return headers, {"mode": kind, "applied": True}
    probe = probe or _http_probe
    login_url = str(creds.get("login_url") or "").strip()
    if not login_url:
        raise ValueError("Enter the login page URL for form sign-in.")
    parsed = urlparse(login_url if "://" in login_url else "https://" + login_url)
    login_path = parsed.path or "/"
    if parsed.query:
        login_path += "?" + parsed.query
    user_field = str(creds.get("username_field") or "").strip() or "username"
    pass_field = str(creds.get("password_field") or "").strip() or "password"
    body = urlencode({user_field: str(creds.get("username") or ""),
                      pass_field: str(creds.get("password") or "")}).encode("utf-8")
    res = probe(host, ip, port, path=login_path, method="POST", use_tls=use_tls, body=body,
                extra_headers={"Content-Type": "application/x-www-form-urlencoded"})
    cookies = []
    for raw in res.get("set_cookies") or []:
        pair = str(raw).split(";", 1)[0].strip()
        if "=" in pair and pair not in cookies:
            cookies.append(pair)
    if not cookies:
        raise RuntimeError("The login response set no session cookie. Check the login URL and field names, or use a cookie or token instead.")
    success_text = str(creds.get("success_text") or "").strip()
    if success_text and success_text not in (res.get("body") or ""):
        raise RuntimeError("The login response did not contain the expected success text.")
    return {"Cookie": "; ".join(cookies)}, {"mode": "form", "applied": True, "cookies": len(cookies)}


def scan_host(target: str, advanced: bool = False, profile: str | None = None, progress=None,
              credentials: dict | None = None, crawl_options: dict | None = None) -> dict:
    """Scan a web host, LAN IP, or CIDR subnet with a Basic, Standard or Deep tier.

    ``progress(done, total, open_ports)`` is called from the worker thread after
    each batch of probed ports, so a long exhaustive sweep can stay visible.
    """
    started_at = time.monotonic()
    raw_t = (target or "").strip()
    prof = normalize_scan_profile(profile, advanced)
    require_scan_access(prof)
    exhaustive = prof == "exhaustive"
    is_adv = prof in ("standard", "deep", "exhaustive")
    is_deep = prof in ("deep", "exhaustive")

    if "/" in raw_t and "://" not in raw_t:
        try:
            ipaddress.ip_network(raw_t, strict=False)
            return scan_cidr_subnet(raw_t)
        except ValueError:
            pass

    scheme, host, explicit_port, base_path = _parse_target(target)
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        rows = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        raw_ips = sorted({r[4][0] for r in rows})
        ips = [a for a in raw_ips if ":" not in a] + [a for a in raw_ips if ":" in a]
    if not ips:
        raise RuntimeError(f"Could not resolve {host}")
    ip = ips[0]

    findings: list[dict] = []
    checks: list[dict] = []
    https_res = http_res = None
    surface = None
    vuln_intel = None
    email_audit = None
    cms_audit = None
    cms_products: list[dict] = []
    active_scan = None
    crawl_map = None

    # External attack surface: DNS inventory, resolving subdomains and ASN.
    # Passive DNS only; discovered hosts are never connected to.
    try:
        ipaddress.ip_address(host)
        hostname_target = False
    except ValueError:
        hostname_target = True
    if is_deep and hostname_target:
        try:
            surface = discover_surface(host, max_subdomains=120, include_ct=True)
            subdomain_hosts = [row["host"] for row in surface["subdomains"]]
            if subdomain_hosts:
                findings.append({
                    "severity": "info",
                    "title": f"External Attack Surface: {len(subdomain_hosts)} subdomains resolve for {host}",
                    "evidence": {"subdomains": subdomain_hosts[:25],
                                 "addresses": surface["addresses"][:8],
                                 "asn": surface["asn"],
                                 "dns_record_counts": {key: len(value) for key, value in surface["dns"].items() if value}},
                    "recommendation": "Review every exposed asset, retire unused subdomains, and monitor DNS for unexpected changes.",
                })
            checks.append({"check": "attack_surface_discovery", "status": "passed",
                           "detail": f"{len(subdomain_hosts)} subdomains, {len(surface['addresses'])} addresses"})
        except Exception as exc:
            checks.append({"check": "attack_surface_discovery", "status": "failed", "detail": type(exc).__name__})

    # Email posture: DKIM selectors, MTA-STS, TLS-RPT, BIMI and MX SMTP checks.
    # SMTP is read-only (banner, EHLO, STARTTLS); no mail is sent and no AUTH attempted.
    if is_deep and hostname_target:
        try:
            mx_hosts = []
            for value in ((surface or {}).get("dns", {}).get("MX") or []):
                parts = str(value).split()
                mx = (parts[-1] if parts else "").rstrip(".").lower()
                if mx and mx not in mx_hosts:
                    mx_hosts.append(mx)
            email_audit = audit_email_infrastructure(host, None, mx_hosts=mx_hosts,
                                                     smtp=True, timeout=2.0)
            findings.extend(email_audit["findings"])
            checks.append({"check": "email_infrastructure", "status": "passed",
                           "detail": f"{len(email_audit['posture'].get('dkim') or [])} DKIM selectors, "
                                     f"{len(mx_hosts)} MX hosts"})
        except Exception as exc:
            checks.append({"check": "email_infrastructure", "status": "failed", "detail": type(exc).__name__})

    if explicit_port is not None:
        use_tls = (scheme == "https") or (scheme is None and explicit_port in (443, 8443))
        targets_to_probe = [(explicit_port, "https" if use_tls else "http", use_tls)]
    elif scheme == "http":
        targets_to_probe = [(80, "http", False), (443, "https", True)]
    else:
        targets_to_probe = [(443, "https", True), (80, "http", False)]

    auth_headers: dict = {}
    auth_summary = {"mode": "none", "applied": False}
    if credentials and (credentials.get("type") or "none").strip().lower() not in ("", "none"):
        auth_port, _auth_label, auth_tls = targets_to_probe[0]
        if ((credentials.get("type") or "").lower() == "form"
                and str(credentials.get("login_url") or "").lower().startswith("https://")):
            auth_port, _auth_label, auth_tls = next((t for t in targets_to_probe if t[2]),
                                                    (auth_port, _auth_label, auth_tls))
        try:
            auth_headers, auth_summary = resolve_auth_headers(credentials, host, ip, auth_port, auth_tls)
            checks.append({"check": "authentication", "status": "passed",
                           "detail": f"{auth_summary['mode']} credentials applied"})
        except Exception as exc:
            checks.append({"check": "authentication", "status": "failed", "detail": str(exc)[:200]})

    def probe(*args, **kwargs):
        extra = dict(kwargs.pop("extra_headers", None) or {})
        extra.update(auth_headers)
        return _http_probe(*args, extra_headers=extra, **kwargs)

    for port, label, use_tls in targets_to_probe:
        try:
            res = probe(host, ip, port, path=base_path, use_tls=use_tls)
            checks.append({"check": f"{label}_probe:{port}", "status": "passed", "detail": f"HTTP {res['status_code']} ({res['latency_ms']} ms)"})
            if use_tls:
                https_res = res
                days = res.get("tls_days_left")
                if res.get("tls_verified") is False:
                    findings.append({"severity": "high", "title": "TLS certificate validation failed", "evidence": {"error": res.get("tls_error"), "port": port}, "recommendation": "Install a valid certificate issued by a trusted CA and verify the full certificate chain."})
                if days is not None and days < 0:
                    findings.append({"severity": "critical", "title": "TLS certificate expired", "evidence": {"expires_at": res.get("tls_expires_at"), "days_expired": abs(days), "port": port}, "recommendation": "Renew the certificate and verify the complete chain."})
                elif days is not None and 0 <= days <= 14:
                    findings.append({"severity": "high", "title": "TLS certificate nearing expiry", "evidence": {"expires_at": res.get("tls_expires_at"), "days_remaining": days, "port": port}, "recommendation": "Renew the certificate and configure expiry monitoring."})
            else:
                http_res = res
        except Exception as exc:
            checks.append({"check": f"{label}_probe:{port}", "status": "failed", "detail": type(exc).__name__})

    web_res = https_res or http_res
    if web_res:
        web_res = _follow_web_redirects(host, web_res, extra_headers=auth_headers)
        if https_res:
            https_res = web_res
    if http_res and https_res and http_res.get("status_code") in (200, 301, 302, 307, 308):
        loc = http_res.get("headers", {}).get("location", "")
        if not loc.lower().startswith("https://"):
            findings.append({
                "severity": "medium",
                "title": "HTTP endpoint does not clearly redirect to HTTPS",
                "evidence": {"http_status": http_res.get("status_code"), "location": loc, "port": http_res["port"]},
                "recommendation": "Redirect HTTP requests to HTTPS and ensure cookies are Secure.",
            })
    elif http_res and not https_res:
        findings.append({
            "severity": "medium",
            "title": "Unencrypted HTTP Service (TLS/HTTPS Not Enabled)",
            "evidence": {"port": http_res["port"], "status_code": http_res.get("status_code")},
            "recommendation": "Serve traffic over HTTPS with TLS 1.2/1.3 and redirect HTTP to HTTPS.",
        })

    if web_res:
        hdrs = web_res.get("headers", {})
        findings.extend(audit_header_policy(host, hdrs))
        header_rules = [
            ("content-security-policy", "Content Security Policy missing", "low", "Define a restrictive Content-Security-Policy appropriate for the application."),
            ("x-frame-options", "X-Frame-Options missing", "low", "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors) to prevent clickjacking."),
            ("x-content-type-options", "X-Content-Type-Options missing", "low", "Set X-Content-Type-Options: nosniff."),
            ("permissions-policy", "Permissions-Policy missing", "info", "Define a Permissions-Policy header to restrict browser features like camera and geolocation."),
            ("referrer-policy", "Referrer-Policy missing", "info", "Set a Referrer-Policy suitable for the site's privacy requirements."),
        ]
        if https_res:
            header_rules.insert(0, ("strict-transport-security", "HTTP Strict Transport Security missing", "medium", "After confirming HTTPS is deployed correctly, configure an appropriate HSTS policy."))
        for h, title, sev, rec in header_rules:
            csp_frame_protection = h == "x-frame-options" and "frame-ancestors" in (hdrs.get("content-security-policy", "").lower())
            if h not in hdrs and not csp_frame_protection:
                findings.append({"severity": sev, "title": title, "evidence": {"missing_header": h, "port": web_res["port"]}, "recommendation": rec})

        if is_adv:
            for leak_hdr in ("server", "x-powered-by"):
                if leak_hdr in hdrs:
                    findings.append({
                        "severity": "info",
                        "title": f"Technology Banner Exposed ({leak_hdr.title()}: {hdrs[leak_hdr]})",
                        "evidence": {"header": leak_hdr, "value": hdrs[leak_hdr]},
                        "recommendation": f"Suppress or generalize the {leak_hdr} response header.",
                    })
            if hdrs.get("access-control-allow-origin") == "*":
                findings.append({
                    "severity": "info",
                    "title": "Wildcard CORS policy observed",
                    "evidence": {"header": "access-control-allow-origin", "value": "*", "credentials": hdrs.get("access-control-allow-credentials", "false")},
                    "recommendation": "Use wildcard CORS only for intentionally public resources; allowlist origins for private data. A wildcard alone does not prove sensitive data exposure.",
                })
            for ck in web_res.get("set_cookies", []):
                low_ck = ck.lower()
                missing = []
                if "httponly" not in low_ck:
                    missing.append("HttpOnly")
                if https_res and "secure" not in low_ck:
                    missing.append("Secure")
                if "samesite" not in low_ck:
                    missing.append("SameSite")
                if missing:
                    findings.append({
                        "severity": "medium",
                        "title": "Cookie Missing Security Flags",
                        "evidence": {"cookie_name": ck.split("=", 1)[0].strip(), "missing": missing},
                        "recommendation": "Set HttpOnly, Secure, and SameSite (Lax or Strict) attributes on session cookies.",
                    })
                    break
            acao = hdrs.get("access-control-allow-origin", "")
            acac = (hdrs.get("access-control-allow-credentials", "") or "").lower()
            if acao and acao != "*" and acac == "true":
                findings.append({
                    "severity": "medium",
                    "title": "CORS allows credentials from a specific origin",
                    "evidence": {"allow_origin": acao, "allow_credentials": acac},
                    "recommendation": "Confirm the allowed origin is trusted; combine credentialed CORS only with strict origin allowlists.",
                })
            if https_res and https_res.get("tls_protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
                findings.append({
                    "severity": "high",
                    "title": f"Deprecated TLS Protocol Negotiated ({https_res.get('tls_protocol')})",
                    "evidence": {"protocol": https_res.get("tls_protocol"), "cipher": https_res.get("tls_cipher")},
                    "recommendation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                })
            cipher_name = (https_res.get("tls_cipher") or "").lower() if https_res else ""
            weak_tokens = ("rc4", "3des", "des-cbc", "md5", "null", "anon", "export", "seal", "idea", "seed")
            matched_weak = [t for t in weak_tokens if t in cipher_name]
            if matched_weak:
                findings.append({
                    "severity": "high",
                    "title": "Weak TLS cipher suite negotiated",
                    "evidence": {"cipher": https_res.get("tls_cipher"), "weak_indicators": matched_weak},
                    "recommendation": "Disable legacy cipher suites and prefer AEAD suites such as AES-GCM or ChaCha20-Poly1305.",
                })

    def run_active_web_checks() -> None:
        """Bounded crawl and audit of the responding web service (all tiers)."""
        nonlocal active_scan, crawl_map
        if not web_res:
            return
        probe_port = web_res["port"]
        probe_tls = bool(web_res.get("use_tls"))
        try:
            crawl_opts = normalize_crawl_options(crawl_options)
            try:
                active_words = load_wordlist(crawl_opts["wordlist"])
            except Exception:
                active_words = None
            active_scheme = "https" if probe_tls else "http"
            active_netloc = host if probe_port in (80, 443) else f"{host}:{probe_port}"
            active_base = f"{active_scheme}://{active_netloc}{base_path or '/'}"

            def _active_fetch(url: str, method: str = "GET", headers: dict | None = None,
                              body: bytes | None = None) -> dict:
                parsed_url = urlparse(url)
                req_path = parsed_url.path or "/"
                if parsed_url.query:
                    req_path += "?" + parsed_url.query
                probe_res = probe(host, ip, probe_port, path=req_path, method=method,
                                  use_tls=probe_tls, body=body, extra_headers=headers)
                return {"status": probe_res.get("status_code"), "headers": probe_res.get("headers", {}),
                        "body": probe_res.get("body", ""), "error": None}

            active = run_active_assessment(_active_fetch, active_base, max_pages=crawl_opts["max_pages"],
                                           max_depth=crawl_opts["max_depth"], max_params=8,
                                           max_requests=crawl_opts["max_requests"],
                                           wordlist=active_words,
                                           max_discovery_paths=crawl_opts["max_discovery_paths"])
            findings.extend(active["findings"])
            active_scan = active["summary"]
            raw_crawl = active.get("crawl") or {}
            crawl_map = {
                "settings": dict(crawl_opts),
                "pages": [{key: page.get(key) for key in
                           ("url", "status", "content_type", "length", "depth", "error")}
                          for page in (raw_crawl.get("pages") or [])][:100],
                "discovered_urls": (raw_crawl.get("discovered_urls") or [])[:100],
                "parameters": (raw_crawl.get("parameters") or [])[:100],
                "robots": active_scan.get("robots") or {},
                "limitations": active_scan.get("limitations") or [],
            }
            checks.append({"check": "active_web_assessment", "status": "passed",
                           "detail": f"{active_scan['pages_crawled']} pages, "
                                     f"{active_scan['parameters_tested']} parameters, "
                                     f"{((active_scan.get('discovery') or {}).get('paths_found', 0))} hidden paths, "
                                     f"{active_scan['requests_made']} requests"})
        except Exception as exc:
            checks.append({"check": "active_web_assessment", "status": "failed", "detail": type(exc).__name__})

    open_ports = []
    active_scan = None
    ports_probed = 0
    if is_adv:
        port_list = build_port_inventory(prof, explicit_port)
        ports_probed = len(port_list)
        af = socket.AF_INET6 if ":" in ip else socket.AF_INET

        def _probe_port(item: tuple[int, str]):
            port, svc = item
            s = socket.socket(af, socket.SOCK_STREAM)
            s.settimeout(0.6)
            try:
                if s.connect_ex((ip, port)) == 0:
                    banner = ""
                    if port in BANNER_PORTS:
                        try:
                            s.settimeout(0.5)
                            banner = s.recv(128).decode("utf-8", "replace").strip()
                        except Exception:
                            pass
                    return {"port": port, "service": svc, "banner": banner}
            except OSError:
                return None
            finally:
                s.close()
            return None

        workers = scan_workers(len(port_list), ceiling=96 if exhaustive else 16)
        batch_size = 512 if exhaustive else max(1, len(port_list))
        for start in range(0, len(port_list), batch_size):
            chunk = port_list[start:start + batch_size]
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for res_p in pool.map(_probe_port, chunk):
                    if res_p:
                        open_ports.append(res_p)
                        if res_p["port"] in RISKY_PORTS:
                            findings.append({
                                "severity": "high",
                                "title": f"Sensitive Port {res_p['port']} ({res_p['service']}) Open",
                                "evidence": {"ip": ip, "port": res_p["port"], "banner": res_p["banner"]},
                                "recommendation": f"Restrict {res_p['service']} port {res_p['port']} via firewall rules.",
                            })
            if progress:
                try:
                    progress(min(start + batch_size, len(port_list)), len(port_list), len(open_ports))
                except Exception:
                    pass

        if web_res and is_deep:
            probe_port = web_res["port"]
            probe_tls = bool(web_res.get("use_tls"))
            try:
                opt_res = probe(host, ip, probe_port, path=base_path, method="OPTIONS", use_tls=probe_tls)
                allow_hdr = opt_res.get("headers", {}).get("allow", "")
                risky_m = [m for m in ("TRACE", "PUT", "DELETE") if m in allow_hdr.upper()]
                if risky_m:
                    findings.append({
                        "severity": "medium",
                        "title": f"Unsafe HTTP Methods Allowed ({', '.join(risky_m)})",
                        "evidence": {"allow": allow_hdr, "port": probe_port},
                        "recommendation": "Disable unnecessary HTTP methods (TRACE/PUT/DELETE) on web servers.",
                    })
            except Exception:
                pass
            was_paths = [
                ("/.env", "critical", "Exposed .env Configuration File"),
                ("/.git/HEAD", "high", "Exposed .git/HEAD Metadata"),
                ("/.git/config", "high", "Exposed .git/config Metadata"),
                ("/phpinfo.php", "medium", "Exposed phpinfo.php Diagnostics"),
                ("/server-status", "medium", "Exposed Apache /server-status Endpoint"),
                ("/actuator/env", "high", "Exposed Spring Boot /actuator/env Endpoint"),
                ("/actuator/health", "info", "Public Spring Boot /actuator/health"),
                ("/swagger.json", "info", "Public OpenAPI /swagger.json Specification"),
                ("/.DS_Store", "low", "Exposed macOS .DS_Store"),
                ("/wp-json/wp/v2/users", "medium", "WordPress REST API User Enumeration"),
            ]
            for path, sev, title in was_paths:
                try:
                    pr = probe(host, ip, probe_port, path=path, use_tls=probe_tls)
                    body_low = pr["body"].lower()
                    body = pr["body"]
                    if path == "/.env":
                        valid_content = "<html" not in body[:500].lower() and len(re.findall(r"(?m)^[A-Z_][A-Z0-9_]{1,63}=.{1,}$", body)) >= 2
                    elif path == "/.git/HEAD":
                        valid_content = bool(re.match(r"^ref: refs/(?:heads|tags)/[A-Za-z0-9._/-]+\s*$", body.strip(), re.I))
                    elif path == "/.git/config":
                        valid_content = "[core]" in body_low and "repositoryformatversion" in body_low
                    elif path == "/phpinfo.php":
                        valid_content = "php version" in body_low and "phpinfo()" in body_low
                    elif path == "/server-status":
                        valid_content = "server version" in body_low and "server uptime" in body_low
                    elif path == "/actuator/env":
                        valid_content = "propertysources" in body_low and "activeprofiles" in body_low
                    elif path == "/actuator/health":
                        valid_content = '"status"' in body_low and any(k in body_low for k in ('"up"', '"down"', '"out_of_service"'))
                    elif path == "/.DS_Store":
                        valid_content = body[:8] == "\x00\x00\x00\x01Bud1"
                    elif path == "/wp-json/wp/v2/users":
                        valid_content = body.strip().startswith("[") and '"id"' in body_low and '"slug"' in body_low
                    else:
                        valid_content = "swagger" in body_low or "openapi" in body_low
                    if pr["status_code"] == 200 and valid_content:
                        findings.append({"severity": sev, "title": title, "evidence": {"path": path, "status": 200, "port": probe_port}, "recommendation": f"Block public access to {path}."})
                except Exception:
                    pass

            # Remote webshell exposure: a short, bounded list of common shell
            # names is fetched and only reported when the body carries a known
            # webshell marker. Nothing is uploaded, executed or modified.
            shell_paths = ("/shell.php", "/cmd.php", "/c99.php", "/r57.php",
                           "/wso.php", "/b374k.php", "/upload.php")
            shell_markers = ("filesman", "wso ", "c99shell", "r57shell", "b374k",
                             "phpspy", "eval($_", "shell_exec($_")
            for shell_path in shell_paths:
                try:
                    shell_res = probe(host, ip, probe_port, path=shell_path, use_tls=probe_tls)
                    shell_body = (shell_res.get("body") or "").lower()
                    shell_hits = [marker for marker in shell_markers if marker in shell_body]
                    if shell_res.get("status_code") == 200 and shell_hits:
                        findings.append({
                            "severity": "critical",
                            "title": f"Possible webshell exposed at {shell_path}",
                            "evidence": {"path": shell_path, "status": 200,
                                         "markers": shell_hits, "port": probe_port},
                            "recommendation": "Treat this as a compromise: isolate the host, preserve logs, remove the file and rotate credentials.",
                        })
                except Exception:
                    pass

            # Exchange front-end exposure (never authenticates, never sends mail).
            try:
                exchange_base = (f"{'https' if probe_tls else 'http'}://{host}"
                                 + ("" if probe_port in (80, 443) else f":{probe_port}"))

                def _exchange_fetch(url: str, method: str = "GET", headers: dict | None = None,
                                    body: bytes | None = None) -> dict:
                    parsed_url = urlparse(url)
                    probe_res = probe(host, ip, probe_port, path=parsed_url.path or "/",
                                            method=method, use_tls=probe_tls, body=body,
                                            extra_headers=headers)
                    return {"status": probe_res.get("status_code"), "headers": probe_res.get("headers", {}),
                            "body": probe_res.get("body", ""), "error": None}

                exchange = probe_exchange(_exchange_fetch, exchange_base)
                findings.extend(exchange_findings(exchange, host))
                if email_audit is not None:
                    email_audit["exchange"] = exchange
                cms = audit_cms(_exchange_fetch, exchange_base,
                                root_body=web_res.get("body", ""),
                                root_headers=web_res.get("headers", {}), max_requests=10)
                findings.extend(cms["findings"])
                cms_products = cms["products"]
                cms_audit = {key: value for key, value in cms.items() if key != "findings"}
            except Exception:
                pass

            # Vulnerability intelligence: banner products -> CPE -> NVD, EPSS, KEV.
            try:
                products = extract_products(web_res.get("headers", {}), web_res.get("body", "")) + cms_products
                if products:
                    intel = assess_products(products, max_products=3, min_cvss=4.0)
                    findings.extend(intel["findings"])
                    vuln_intel = {"products": intel["products"], "cves": intel["cves"],
                                  "kev_checked": intel["kev_checked"], "epss_checked": intel["epss_checked"]}
                    checks.append({"check": "vulnerability_intelligence", "status": "passed",
                                   "detail": f"{len(intel['cves'])} CVEs matched, {len(intel['findings'])} reported"})
            except Exception as exc:
                checks.append({"check": "vulnerability_intelligence", "status": "failed", "detail": type(exc).__name__})

            run_active_web_checks()

    if not is_adv:
        run_active_web_checks()

    if not web_res and not open_ports:
        findings.append({
            "severity": "info",
            "title": f"No Responding HTTP/HTTPS Service on {host}" + (f":{explicit_port}" if explicit_port else ""),
            "evidence": {"ip": ip, "checks": checks},
            "recommendation": "Verify the target host/port is running and reachable from this machine.",
        })

    sorted_f = _sort_findings(findings)
    return {
        "mode": prof,
        "scan_tier": PROFILE_LABELS.get(prof, prof.title()),
        "authentication": {"mode": auth_summary.get("mode", "none"),
                           "applied": bool(auth_summary.get("applied"))},
        "target": f"{host}:{explicit_port}" if explicit_port else host,
        "ip": ip,
        "tls_expires_at": (https_res or {}).get("tls_expires_at"),
        "tls_protocol": (https_res or {}).get("tls_protocol"),
        "open_ports": open_ports,
        "active_scan": active_scan,
        "crawl_map": crawl_map,
        "surface": surface,
        "vuln_intel": vuln_intel,
        "email": ({key: value for key, value in email_audit.items() if key != "findings"}
                  if email_audit else None),
        "cms": cms_audit,
        "checks": checks,
        "risk_score": compute_risk_score(sorted_f),
        "findings": sorted_f,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "coverage": {
            "scan_profile": prof,
            "ports_probed": ports_probed,
            "open_ports": len(open_ports),
            "http_probes": sum(1 for c in checks if "_probe:" in str(c.get("check", ""))),
            "pages_crawled": (active_scan or {}).get("pages_crawled", 0),
            "parameters_tested": (active_scan or {}).get("parameters_tested", 0),
            "paths_discovered": ((active_scan or {}).get("discovery") or {}).get("paths_found", 0),
            "subdomains_discovered": len((surface or {}).get("subdomains") or []),
            "cves_matched": len((vuln_intel or {}).get("cves") or []),
            "dkim_selectors": len(((email_audit or {}).get("posture") or {}).get("dkim") or []),
            "cms_dependencies": len((cms_audit or {}).get("dependencies") or []),
            "active_requests": (active_scan or {}).get("requests_made", 0),
            "elapsed_seconds": round(time.monotonic() - started_at, 1),
        },
    }


def scan_cidr_subnet(cidr: str) -> dict:
    """Subnet host discovery and port audit (up to 256 hosts, 100% offline)."""
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    # Slice the lazy host iterator before converting to a list. Materializing a /16 or
    # larger first can allocate millions of addresses on the operator's workstation.
    hosts = [str(ip) for ip in islice(net.hosts(), 256)] or [str(net.network_address)]
    probe_ports = [(21, "FTP"), (22, "SSH"), (23, "Telnet"), (80, "HTTP"), (139, "NetBIOS"),
                   (443, "HTTPS"), (445, "SMB"), (1433, "MSSQL"), (3306, "MySQL"),
                   (3389, "RDP"), (5432, "PostgreSQL"), (5900, "VNC"), (6379, "Redis"),
                   (8080, "HTTP-Alt"), (27017, "MongoDB")]
    discovered: list[dict] = []
    findings: list[dict] = []

    def _check_host(ip_str: str):
        open_p = []
        af = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
        for port, svc in probe_ports:
            s = socket.socket(af, socket.SOCK_STREAM)
            s.settimeout(0.25)
            try:
                if s.connect_ex((ip_str, port)) == 0:
                    open_p.append({"port": port, "service": svc})
            except OSError:
                pass
            finally:
                s.close()
        return (ip_str, open_p)

    with ThreadPoolExecutor(max_workers=scan_workers(len(hosts), ceiling=24)) as pool:
        for ip_str, open_p in pool.map(_check_host, hosts):
            if open_p:
                discovered.append({"ip": ip_str, "open_ports": open_p})
                for pinfo in open_p:
                    if pinfo["port"] in RISKY_PORTS:
                        findings.append({
                            "severity": "high",
                            "title": f"Subnet Host {ip_str} Exposes Sensitive Port {pinfo['port']} ({pinfo['service']})",
                            "evidence": {"ip": ip_str, "port": pinfo["port"], "service": pinfo["service"]},
                            "recommendation": f"Restrict {pinfo['service']} on {ip_str} via network ACLs.",
                        })

    if not discovered:
        findings.append({
            "severity": "info",
            "title": f"No Live Hosts Found on Subnet {net}",
            "evidence": {"hosts_probed": len(hosts)},
            "recommendation": "Verify subnet mask and local network reachability.",
        })

    sorted_f = _sort_findings(findings)
    return {
        "mode": "vmdr_subnet_discovery",
        "target": str(net),
        "hosts_probed": len(hosts),
        "discovered_hosts": discovered,
        "open_ports": [p for h in discovered for p in h["open_ports"]],
        "risk_score": compute_risk_score(sorted_f),
        "findings": sorted_f,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


def scan_local_compliance() -> dict:
    """Local host posture & baseline audit (100% offline)."""
    import subprocess

    findings: list[dict] = []
    local_ports = []
    for port, svc in COMMON_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                local_ports.append({"port": port, "service": svc})
                if port in RISKY_PORTS:
                    findings.append({
                        "severity": "medium",
                        "title": f"Local Host Listening on Sensitive Port {port} ({svc})",
                        "evidence": {"host": "127.0.0.1", "port": port, "service": svc},
                        "recommendation": f"Confirm {svc} is bound to localhost only or restricted by host firewall.",
                    })
        except OSError:
            pass
        finally:
            s.close()

    fw_state = "Unknown"
    if platform.system() == "Windows":
        try:
            out = subprocess.check_output(["netsh", "advfirewall", "show", "allprofiles", "state"], text=True, timeout=4, errors="replace")
            if "OFF" in out.upper():
                fw_state = "Partially Disabled"
                findings.append({
                    "severity": "high",
                    "title": "CIS Host Compliance: Windows Firewall Profile Disabled",
                    "evidence": {"output": out.strip()[:200]},
                    "recommendation": "Enable Windows Defender Firewall across Domain, Private, and Public profiles.",
                })
            else:
                fw_state = "Enabled (All Profiles)"
        except Exception:
            fw_state = "Unavailable"

    if not findings:
        findings.append({
            "severity": "info",
            "title": "Host Compliance Baseline Passed (No High-Risk Local Listeners)",
            "evidence": {"os": platform.platform(), "firewall": fw_state},
            "recommendation": "Continue periodic host posture audits.",
        })

    sorted_f = _sort_findings(findings)
    report = {
        "mode": "policy_compliance_audit",
        "target": f"{get_device_name()} ({platform.platform()})",
        "device_id": get_device_id(),
        "firewall_state": fw_state,
        "open_ports": local_ports,
        "risk_score": compute_risk_score(sorted_f),
        "findings": sorted_f,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        ASSETS_FILE.write_text(json.dumps({
            "hostname": get_device_name(),
            "device_id": get_device_id(),
            "os": platform.platform(),
            "firewall": fw_state,
            "open_ports": local_ports,
            "risk_score": report["risk_score"],
            "last_audited": report["scanned_at"],
        }, indent=2), encoding="utf-8")
    except Exception:
        pass
    return report


def report_variant(report: dict, variant: str = "with_recommendations") -> dict:
    """Create a presentation-only copy of scan results for a VAPT report style."""
    import copy
    aliases = {"1": "scan_only", "scan only": "scan_only", "scan_only": "scan_only",
               "2": "with_recommendations", "with recommendation": "with_recommendations",
               "with recommendations": "with_recommendations", "with_recommendations": "with_recommendations",
               "3": "without_recommendations", "without recommendation": "without_recommendations",
               "without recommendations": "without_recommendations", "without_recommendations": "without_recommendations"}
    mode = aliases.get((variant or "2").strip().lower())
    if not mode:
        raise ValueError("Choose scan_only, with_recommendations, or without_recommendations.")
    result = copy.deepcopy(report)
    result["report_style"] = mode
    result["coverage_ledger"] = build_coverage_ledger(report)
    for finding in result.get("findings", []):
        if mode == "scan_only":
            finding.pop("evidence", None)
            finding.pop("recommendation", None)
        elif mode == "without_recommendations":
            finding.pop("recommendation", None)
    return result


def render_csv_report(report: dict, variant: str = "with_recommendations") -> str:
    report = report_variant(report, variant) if variant else report
    import csv
    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    headers = ["Check", "Severity", "CVSS", "Category", "Title"]
    style = report.get("report_style", "with_recommendations")
    if style != "scan_only":
        if style == "with_recommendations":
            headers.append("Recommendation")
        headers.append("Evidence")
    writer.writerow(headers)
    for f in report.get("findings", []):
        row = [f.get("check_id", ""), (f.get("severity") or "").upper(), f.get("cvss", ""),
               f.get("category", ""), f.get("title", "")]
        if style == "with_recommendations":
            row.append(f.get("recommendation", ""))
        if style != "scan_only":
            row.append(json.dumps(f.get("evidence", {})))
        writer.writerow(row)
    return buf.getvalue()


def save_report_file(report: dict, fmt: str, output_path: str | pathlib.Path,
                    variant: str = "with_recommendations") -> pathlib.Path:
    """Write one complete report and confirm the selected file exists afterward."""
    kind = (fmt or "").upper()
    path = pathlib.Path(output_path).expanduser()
    if kind not in {"PDF", "HTML", "CSV", "JSON"}:
        raise ValueError("Choose PDF, HTML, CSV, or JSON for the report format.")
    path.parent.mkdir(parents=True, exist_ok=True)
    if kind == "PDF":
        path.write_bytes(render_pdf_report(report, variant))
    elif kind == "HTML":
        path.write_text(render_html_report(report, variant), encoding="utf-8")
    elif kind == "CSV":
        path.write_text(render_csv_report(report, variant), encoding="utf-8-sig", newline="")
    else:
        path.write_text(json.dumps(report_variant(report, variant), indent=2, ensure_ascii=False), encoding="utf-8")
    if not path.is_file() or path.stat().st_size == 0:
        raise OSError(f"The report file was not created: {path}")
    return path


def _bundle_evidence(report: dict, limit: int = 200) -> list[dict]:
    """Keep the proof for each finding, trimmed so a bundle stays small."""
    rows = []
    for finding in (report.get("findings") or [])[:limit]:
        if not isinstance(finding, dict):
            continue
        rows.append({
            "check_id": finding.get("check_id"),
            "title": finding.get("title"),
            "severity": finding.get("severity"),
            "cvss": finding.get("cvss"),
            "confidence": finding.get("confidence"),
            "evidence": finding.get("evidence"),
        })
    return rows


def save_report_bundle(report: dict, output_path: str | pathlib.Path,
                       variant: str = "with_recommendations",
                       source_files: list[str | pathlib.Path] | None = None) -> pathlib.Path:
    """Write one signed-by-hash ZIP with every report format, evidence and manifest.

    The manifest records the SHA-256 of each member so a customer can confirm
    that the report they received is the report that was produced. ``source_files``
    is optional and only included when the customer supplied the code.
    """
    path = pathlib.Path(output_path).expanduser()
    if path.suffix.lower() != ".zip":
        path = path.with_suffix(".zip")
    path.parent.mkdir(parents=True, exist_ok=True)
    variant_report = report_variant(report, variant)
    ledger = variant_report.get("coverage_ledger") or build_coverage_ledger(report)
    members = {
        "report.html": render_html_report(report, variant).encode("utf-8"),
        "report.pdf": render_pdf_report(report, variant),
        "report.json": json.dumps(variant_report, indent=2, ensure_ascii=False).encode("utf-8"),
        "report.csv": render_csv_report(report, variant).encode("utf-8-sig"),
        "coverage.md": render_coverage_markdown(ledger).encode("utf-8"),
        "evidence.json": json.dumps(_bundle_evidence(report), indent=2, ensure_ascii=False).encode("utf-8"),
    }
    source_notes = []
    if source_files:
        included_bytes = 0
        for item in source_files[:200]:
            src = pathlib.Path(item).expanduser()
            if not src.is_file():
                continue
            size = src.stat().st_size
            if size > 5 * 1024 * 1024 or included_bytes + size > 50 * 1024 * 1024:
                source_notes.append(f"Skipped {src.name}: size limit.")
                continue
            included_bytes += size
            members[f"source/{src.name}"] = src.read_bytes()

    manifest = {
        "tool": "CyberSoft Shield Desktop VA",
        "version": APP_VERSION,
        "target": report.get("target"),
        "mode": report.get("mode"),
        "scanned_at": report.get("scanned_at"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "report_style": variant_report.get("report_style"),
        "coverage": ledger.get("summary"),
        "findings": len(report.get("findings") or []),
        "source_files_included": sum(1 for name in members if name.startswith("source/")),
        "source_notes": source_notes,
        "files": {name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
                  for name, data in sorted(members.items())},
    }
    manifest["integrity"] = hashlib.sha256(
        "".join(f"{name}:{info['sha256']}\n" for name, info in manifest["files"].items()).encode("ascii")
    ).hexdigest()
    members["manifest.json"] = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    if not path.is_file() or path.stat().st_size == 0:
        raise OSError(f"The report bundle was not created: {path}")
    return path


def scan_zip_or_folder(target_path: str, profile: str = "basic") -> dict:
    """Run the shared bounded offline source audit against a ZIP or source folder."""
    cleaned = (target_path or "").strip()
    if not cleaned:
        raise ValueError("Select a .zip file or a source folder first.")
    selected = require_scan_access(profile)
    path = pathlib.Path(cleaned).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Path not found: {target_path}")
    if path.is_file() and path.suffix.lower() == ".zip":
        return scan_source_zip(path, profile=selected)
    if path.is_dir():
        return scan_source_folder(path, profile=selected)
    raise ValueError("Select a .zip file or a source directory.")

def render_html_report(report: dict, variant: str = "with_recommendations") -> str:
    report = report_variant(report, variant) if variant else report
    findings = report.get("findings", [])
    counts = {sev: sum(1 for f in findings if (f.get("severity") or "").lower() == sev)
              for sev in ("critical", "high", "medium", "low", "info")}
    include_evidence = report.get("report_style") != "scan_only"
    include_recommendation = report.get("report_style") == "with_recommendations"
    headers = "<th>Severity</th><th>Finding</th>"
    if include_evidence:
        headers += "<th>Evidence</th>"
    if include_recommendation:
        headers += "<th>Recommendation</th>"
    rows_list = []
    severity_class = {"critical": "critical", "high": "high", "medium": "medium",
                      "low": "low", "info": "info"}
    for f in findings:
        sev = (f.get("severity") or "info").lower()
        cells = [f"<td><span class='sev {severity_class.get(sev, 'info')}'>{html.escape(sev.upper())}</span></td>",
                 f"<td class='finding'>{html.escape(str(f.get('title', '')))}</td>"]
        if include_evidence:
            cells.append(f"<td><pre>{html.escape(json.dumps(f.get('evidence', {}), indent=2))}</pre></td>")
        if include_recommendation:
            cells.append(f"<td>{html.escape(str(f.get('recommendation', '')))}</td>")
        rows_list.append("<tr>" + "".join(cells) + "</tr>")
    colspan = 2 + int(include_evidence) + int(include_recommendation)
    rows = "".join(rows_list) or f"<tr><td colspan='{colspan}' class='empty'>No findings detected.</td></tr>"
    logo = _report_logo_data_uri()
    style_name = {"scan_only": "Scan Only", "with_recommendations": "With Recommendations",
                  "without_recommendations": "Without Recommendations"}.get(report.get("report_style"), "VAPT")
    target = html.escape(str(report.get("target", "N/A")))
    mode = html.escape(str(report.get("mode", "N/A")))
    scanned = html.escape(str(report.get("scanned_at", "N/A")))
    cov = report.get("coverage")
    cov = cov if isinstance(cov, dict) else {}
    cov_bits = []
    if cov.get("ports_probed"):
        cov_bits.append(f"<span><b>Ports probed:</b> {int(cov['ports_probed']):,}</span>")
    if "open_ports" in cov:
        cov_bits.append(f"<span><b>Open ports:</b> {int(cov.get('open_ports', 0))}</span>")
    if cov.get("active_requests"):
        cov_bits.append(f"<span><b>Web requests:</b> {int(cov['active_requests'])}</span>")
    if cov.get("pages_crawled"):
        cov_bits.append(f"<span><b>Pages crawled:</b> {int(cov['pages_crawled'])}</span>")
    if cov.get("paths_discovered"):
        cov_bits.append(f"<span><b>Hidden paths:</b> {int(cov['paths_discovered'])}</span>")
    if cov.get("subdomains_discovered"):
        cov_bits.append(f"<span><b>Subdomains:</b> {int(cov['subdomains_discovered'])}</span>")
    if cov.get("cves_matched"):
        cov_bits.append(f"<span><b>CVEs matched:</b> {int(cov['cves_matched'])}</span>")
    if cov.get("dkim_selectors"):
        cov_bits.append(f"<span><b>DKIM selectors:</b> {int(cov['dkim_selectors'])}</span>")
    if cov.get("cms_dependencies"):
        cov_bits.append(f"<span><b>CMS dependencies:</b> {int(cov['cms_dependencies'])}</span>")
    if cov.get("elapsed_seconds"):
        cov_bits.append(f"<span><b>Duration:</b> {cov['elapsed_seconds']}s</span>")
    coverage_meta = "".join(cov_bits)
    ledger = report.get("coverage_ledger")
    ledger = ledger if isinstance(ledger, dict) else build_coverage_ledger(report)
    ledger_summary = ledger.get("summary") or {}
    status_color = {"tested": "#0f7b4f", "partial": "#9a5b00", "not_tested": "#a20f2b"}
    ledger_rows = "".join(
        f"<tr><td class='finding'>{html.escape(str(row.get('asset', '')))}</td>"
        f"<td>{int(row.get('tested', 0)):,}</td><td>{int(row.get('untested', 0)):,}</td>"
        f"<td><b style='color:{status_color.get(row.get('status'), '#52627c')}'>"
        f"{html.escape(STATUS_LABELS.get(row.get('status'), str(row.get('status') or '')))}</b></td>"
        f"<td>{html.escape(str(row.get('reason') or '-'))}</td></tr>"
        for row in (ledger.get("rows") or [])
    )
    ledger_panel = ""
    if ledger_rows:
        ledger_panel = f"""<section class="panel" style="margin:16px 0">
<div class="panel-head"><h2>Coverage ledger</h2><span class="style">{int(ledger_summary.get('assets_tested', 0)):,} of {int(ledger_summary.get('assets_total', 0)):,} assets tested ({int(ledger_summary.get('percent_tested', 0))}%)</span></div>
<table><thead><tr><th>Asset group</th><th>Tested</th><th>Not tested</th><th>Status</th><th>Reason</th></tr></thead><tbody>{ledger_rows}</tbody></table></section>"""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CyberSoft Shield | Vulnerability Assessment Report</title>
<style>
:root{{--navy:#101c3a;--blue:#2459d3;--ink:#17233b;--muted:#64748b;--paper:#f3f6fc;--line:#dce4f1}}
*{{box-sizing:border-box}}body{{font-family:Inter,'Segoe UI',Arial,sans-serif;max-width:1180px;margin:0 auto;padding:28px 22px 44px;color:var(--ink);background:var(--paper)}}
.hero{{display:flex;align-items:center;gap:18px;background:linear-gradient(120deg,#101c3a,#1e4fb8);color:white;padding:24px 28px;border-radius:18px;box-shadow:0 12px 32px #142b5b22}}
.logo{{width:96px;height:96px;object-fit:contain;flex:0 0 auto;filter:drop-shadow(0 3px 10px rgba(0,0,0,.4))}}.hero-text{{min-width:0}}.wordmark{{font-size:19px;font-weight:900;letter-spacing:.16em;color:#fff;margin:0 0 8px}}h1{{font-size:25px;margin:0 0 6px}}.sub{{color:#d8e5ff;font-size:13px}}
.meta{{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0}}.meta span{{background:white;border:1px solid var(--line);border-radius:9px;padding:9px 12px;font-size:12px}}
.cards{{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;margin:16px 0 20px}}
.card{{background:white;border:1px solid var(--line);border-radius:12px;padding:13px 15px;box-shadow:0 3px 12px #16294d08}}
.card b{{display:block;font-size:23px}}.card small{{font-size:10px;font-weight:800;letter-spacing:.08em}}
.critical{{color:#a20f2b}}.high{{color:#d04435}}.medium{{color:#b76b08}}.low{{color:#2371c7}}.info{{color:#64748b}}
.panel{{background:white;border:1px solid var(--line);border-radius:14px;overflow:hidden;box-shadow:0 5px 20px #142b5b0a}}
.panel-head{{padding:16px 18px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;gap:12px;align-items:center}}
.panel-head h2{{font-size:16px;margin:0}}.style{{font-size:11px;color:#1d4ed8;background:#eaf1ff;border-radius:99px;padding:6px 10px;font-weight:800}}
table{{width:100%;border-collapse:collapse}}th,td{{padding:13px 14px;text-align:left;vertical-align:top;border-bottom:1px solid #edf1f7;font-size:13px}}
th{{background:#f7f9fd;color:#52627c;font-size:10px;letter-spacing:.08em;text-transform:uppercase}}tr:last-child td{{border-bottom:0}}
.sev{{display:inline-block;min-width:76px;text-align:center;padding:5px 8px;border-radius:99px;font-size:10px;font-weight:900;letter-spacing:.04em}}
.sev.critical{{background:#fee2e7;color:#a20f2b}}.sev.high{{background:#ffebe7;color:#b83227}}.sev.medium{{background:#fff2d9;color:#9a5b00}}.sev.low{{background:#e5f1ff;color:#1c5da8}}.sev.info{{background:#edf1f6;color:#52627c}}
.finding{{font-weight:650;min-width:190px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;font-size:11px;color:#52627c;max-width:430px}}
.empty{{text-align:center;color:var(--muted);padding:36px}}footer{{text-align:center;color:#8491a7;font-size:11px;margin-top:18px}}
@media(max-width:760px){{body{{padding:12px}}.hero{{padding:18px;gap:14px;align-items:flex-start}}h1{{font-size:17px;line-height:1.25;margin:0 0 5px}}.wordmark{{font-size:13px;letter-spacing:.12em;margin:0 0 6px}}.sub{{font-size:12px}}.logo{{width:72px;height:72px}}.cards{{grid-template-columns:repeat(2,1fr)}}.panel{{overflow-x:auto}}table{{min-width:650px}}}}
@media print{{body{{background:white;padding:0}}.hero,.panel,.card{{box-shadow:none}}}}
</style></head><body>
<header class="hero"><img class="logo" src="{logo}" alt="CyberSoft Shield emblem"><div class="hero-text">
<p class="wordmark">CYBERSOFT SHIELD</p>
<h1>Vulnerability Assessment & Penetration Testing Report</h1>
<div class="sub">Security Assessment · {style_name}</div></div></header>
<div class="meta"><span><b>Target:</b> {target}</span><span><b>Profile:</b> {mode}</span><span><b>Scanned:</b> {scanned}</span>{coverage_meta}</div>
<section class="cards">
<div class="card critical"><small>CRITICAL</small><b>{counts['critical']}</b></div>
<div class="card high"><small>HIGH</small><b>{counts['high']}</b></div>
<div class="card medium"><small>MEDIUM</small><b>{counts['medium']}</b></div>
<div class="card low"><small>LOW</small><b>{counts['low']}</b></div>
<div class="card info"><small>INFO</small><b>{counts['info']}</b></div>
</section>
{ledger_panel}
<section class="panel"><div class="panel-head"><h2>Scan findings</h2><span class="style">{len(findings)} FINDINGS</span></div>
<table><thead><tr>{headers}</tr></thead><tbody>{rows}</tbody></table></section>
<footer>Confidential security assessment · Generated by CyberSoft Shield · Validate findings before remediation decisions</footer>
</body></html>"""


def _pdf_escape(text: str) -> str:
    clean = text.encode("latin-1", "replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_pdf_report(report: dict, variant: str = "with_recommendations") -> bytes:
    """Generate a branded, colour PDF VAPT report using vector graphics and standard PDF fonts."""
    report = report_variant(report, variant) if variant else report
    import textwrap

    findings = report.get("findings", [])
    counts = {sev: sum(1 for f in findings if (f.get("severity") or "").lower() == sev)
              for sev in ("critical", "high", "medium", "low", "info")}
    style_name = {"scan_only": "SCAN ONLY", "with_recommendations": "WITH RECOMMENDATIONS",
                  "without_recommendations": "WITHOUT RECOMMENDATIONS"}.get(report.get("report_style"), "VAPT REPORT")

    def esc(txt):
        return _pdf_escape(str(txt))

    def text_op(txt, x, y, size=9, bold=False, rgb=(0.12, 0.17, 0.27)):
        font = "F2" if bold else "F1"
        return f"{rgb[0]} {rgb[1]} {rgb[2]} rg BT /{font} {size} Tf {x} {y} Td ({esc(txt)}) Tj ET"

    def rect(x, y, w, h, rgb):
        return f"{rgb[0]} {rgb[1]} {rgb[2]} rg {x} {y} {w} {h} re f"

    sev_colors = {"critical": (0.64, 0.06, 0.17), "high": (0.78, 0.18, 0.13),
                  "medium": (0.72, 0.42, 0.03), "low": (0.10, 0.37, 0.70),
                  "info": (0.35, 0.41, 0.50)}
    lines = []
    if not findings:
        lines.append(("info", "No findings detected.", "", ""))
    for idx, f in enumerate(findings, 1):
        sev = (f.get("severity") or "info").lower()
        title_lines = textwrap.wrap(f"{idx}. {f.get('title', '')}", width=84) or [f"{idx}. Finding"]
        lines.append((sev, title_lines[0], "title", ""))
        for extra in title_lines[1:]:
            lines.append((sev, extra, "title", ""))
        if report.get("report_style") == "with_recommendations":
            for part in textwrap.wrap(f"Recommendation: {f.get('recommendation', '')}", width=94):
                lines.append(("detail", part, "detail", ""))
        if report.get("report_style") != "scan_only":
            ev = json.dumps(f.get("evidence", {}), ensure_ascii=True)
            for part in textwrap.wrap(f"Evidence: {ev[:420]}", width=94):
                lines.append(("detail", part, "detail", ""))
        lines.append(("space", "", "", ""))

    pages_ops = []
    # Pack by actual vertical space instead of a fixed number of rows. This prevents
    # long evidence/recommendation blocks from being cut off at the bottom of a page.
    chunks = []
    current_chunk = []
    used_height = 0
    for line in lines:
        kind = line[0]
        line_height = 7 if kind == "space" else (12 if kind == "detail" else 17)
        if current_chunk and used_height + line_height > 535:
            chunks.append(current_chunk)
            current_chunk = []
            used_height = 0
        current_chunk.append(line)
        used_height += line_height
    if current_chunk or not chunks:
        chunks.append(current_chunk)
    for page_no, chunk in enumerate(chunks, 1):
        ops = []
        # Page background and premium navy/blue header with a vector shield logo.
        ops.append(rect(0, 0, 612, 792, (0.985, 0.991, 1.0)))
        ops.append(rect(0, 704, 612, 88, (0.055, 0.105, 0.22)))
        ops.append(rect(0, 700, 612, 4, (0.15, 0.36, 0.83)))
        # Genuine-style shield emblem: navy field, bright blue rim, CS mark and globe.
        ops.append("q 0.04 0.09 0.19 rg 40 726 m 55 738 l 70 726 l 68 708 l 55 697 l 42 708 h f Q")
        ops.append("q 0.10 0.58 0.96 rg 40 726 m 55 738 l 70 726 l 69 721 l 55 733 l 41 721 h f Q")
        ops.append("q 0.95 0.97 1 rg 46 714 l 55 721 l 55 731 l 48 726 h f Q")
        ops.append("q 0.20 0.78 0.98 rg 55 720 l 66 714 l 66 722 l 55 728 h f Q")
        ops.append("q 0.25 0.72 0.95 rg 55 711 l 64 706 l 64 712 l 55 717 h f Q")
        ops.append("q 0.35 0.85 1 rg 53 716 m 58 716 l 58 721 l 53 721 h f Q")
        ops.append(text_op("CYBERSOFT SHIELD", 82, 752, 9, True, (0.75, 0.84, 1.0)))
        ops.append(text_op("VULNERABILITY ASSESSMENT REPORT", 82, 731, 13, True, (1, 1, 1)))
        ops.append(text_op(style_name, 82, 713, 8, True, (0.72, 0.82, 1.0)))
        # Metadata and severity score cards.
        if page_no == 1:
            ops.append(text_op(f"Target: {report.get('target', 'N/A')}"[:90], 42, 680, 9, True))
            ops.append(text_op(f"Profile: {report.get('mode', 'N/A')}   |   Scanned: {report.get('scanned_at', 'N/A')}"[:105], 42, 664, 8))
            x = 42
            for label, key, color in [
                ("CRITICAL", "critical", sev_colors["critical"]), ("HIGH", "high", sev_colors["high"]),
                ("MEDIUM", "medium", sev_colors["medium"]), ("LOW", "low", sev_colors["low"]),
                ("INFO", "info", sev_colors["info"])
            ]:
                ops.append(rect(x, 625, 98, 27, (0.94, 0.96, 0.99)))
                ops.append(text_op(f"{label}: {counts[key]}", x+7, 635, 8, True, color))
                x += 105
            ledger_summary = (build_coverage_ledger(report).get("summary") or {})
            ops.append(text_op(
                f"Coverage: {ledger_summary.get('assets_tested', 0)} of {ledger_summary.get('assets_total', 0)} assets tested "
                f"({ledger_summary.get('percent_tested', 0)}%), {ledger_summary.get('assets_untested', 0)} not tested"[:105],
                42, 610, 8, False, (0.30, 0.36, 0.46)))
            y = 590
        else:
            ops.append(text_op(f"Target: {report.get('target', 'N/A')}"[:100], 42, 680, 9, True))
            y = 650
        for kind, txt, role, _ in chunk:
            if kind == "space":
                y -= 7
                continue
            if y < 55:
                break
            if kind == "detail":
                ops.append(text_op(txt, 56, y, 8, False, (0.30, 0.36, 0.46)))
                y -= 12
            else:
                color = sev_colors.get(kind, (0.12, 0.17, 0.27))
                ops.append(rect(42, y-4, 3, 15, color))
                ops.append(text_op(txt, 54, y, 9, True, color))
                y -= 17
        ops.append(rect(42, 38, 528, 1, (0.84, 0.88, 0.94)))
        ops.append(text_op("CONFIDENTIAL  |  Generated by CyberSoft Shield", 42, 23, 7, False, (0.42, 0.49, 0.60)))
        ops.append(text_op(f"Page {page_no} of {len(chunks)}", 515, 23, 7, False, (0.42, 0.49, 0.60)))
        pages_ops.append(ops)

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"", b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n"
    ]
    page_ids = [5 + i * 2 for i in range(len(pages_ops))]
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[1] = f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("ascii")
    for i, ops in enumerate(pages_ops):
        pid, cid = 5 + i*2, 6 + i*2
        stream = "\n".join(ops).encode("latin-1", "replace")
        objects.append(f"{pid} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /ProcSet [/PDF /Text] /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {cid} 0 R >>\nendobj\n".encode("ascii"))
        objects.append(f"{cid} 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n")
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out)); out.extend(obj)
    xref = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def launch_gui() -> None:
    if platform.system() == "Windows":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    THEMES = {
        "light": {
            "bg": "#eef4fc", "card": "#ffffff", "card2": "#e6effc", "border": "#cbddf6",
            "sidebar": "#e3edfb", "side_border": "#c3d7f4", "side_hover": "#d9e7fb",
            "side_active": "#cfe0fc", "side_bar": "#1d4ed8", "side_fg": "#334155",
            "side_hi": "#0f296b", "side_muted": "#5b7091",
            "fg": "#0f172a", "muted": "#475569", "accent": "#1d4ed8", "accent_hover": "#1e40af",
            "accent_fg": "#ffffff", "badge_bg": "#dbeafe", "badge_fg": "#1e40af",
            "input_bg": "#f8fbff", "code_bg": "#f2f7fe", "code_fg": "#0f172a",
            "tree_bg": "#ffffff", "tree_fg": "#0f172a", "tree_head": "#e6effc",
        },
        "dark": {
            "bg": "#080d1a", "card": "#0f172a", "card2": "#16223b", "border": "#1e2f4f",
            "sidebar": "#0b1222", "side_border": "#1a2845", "side_hover": "#121e38",
            "side_active": "#16284c", "side_bar": "#3b82f6", "side_fg": "#94a3b8",
            "side_hi": "#e0ecff", "side_muted": "#64748b",
            "fg": "#f1f5f9", "muted": "#94a3b8", "accent": "#2563eb", "accent_hover": "#3b82f6",
            "accent_fg": "#ffffff", "badge_bg": "#172554", "badge_fg": "#93c5fd",
            "input_bg": "#091020", "code_bg": "#080e1c", "code_fg": "#cbd5e1",
            "tree_bg": "#0f172a", "tree_fg": "#f1f5f9", "tree_head": "#15223d",
        },
    }

    root = tk.Tk()
    apply_app_icon(root)
    root.title(f"Cybersoft Shield Vulnerability Scanner  v{APP_VERSION}")
    root.geometry("1160x800")
    root.minsize(960, 660)

    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")

    def _about_va():
        messagebox.showinfo("About", f"Cybersoft Shield Vulnerability Scanner v{APP_VERSION}\n\nStay Aware. Defend with Care.\n\nLocal web, network, and source security scanning.\nSign in with Google to use the app. Scans run on this computer.")

    def _open_license_dialog():
        if license_support is None:
            messagebox.showinfo("Account", "The sign-in module is not included in this build.")
            return
        win = tk.Toplevel(root)
        win.title("Account & license")
        win.geometry("600x620")
        win.transient(root)
        status = tk.StringVar()
        account_status = tk.StringVar()

        def show_status():
            summary = license_support.cached_summary()
            if summary["active"]:
                expires = ""
                if summary["period_end"]:
                    expires = " · expires " + datetime.fromtimestamp(summary["period_end"]).strftime("%Y-%m-%d")
                status.set(f"Active · {str(summary['plan']).upper()}{expires} · this device is activated")
            elif summary["activated"]:
                status.set(f"Activated, but {summary['reason'].lower()}.")
            else:
                status.set("No license key. Your Google account is enough to use the free Basic scans.")

        def show_account():
            acc = license_support.account_summary()
            if acc["signed_in"]:
                if acc.get("is_guest"):
                    until = ""
                    if acc.get("guest_expires_at"):
                        until = " · expires " + datetime.fromtimestamp(acc["guest_expires_at"]).strftime("%H:%M")
                    account_status.set(f"Guest session {acc['email']}{until}")
                else:
                    account_status.set(f"Signed in as {acc['email']}")
            elif acc.get("guest_expired"):
                account_status.set("Guest session expired. Start a new guest session or sign in with Google.")
            else:
                account_status.set("Not signed in. Sign in with Google or continue as a guest to run scans.")

        def do_google_signin():
            server = server_var.get()
            account_status.set("Starting sign-in…")

            def worker():
                try:
                    start = license_support.start_device_signin(server)
                except Exception as exc:
                    message = str(exc)
                    root.after(0, lambda: account_status.set(message))
                    return
                code = start.get("user_code") or ""
                url = start.get("verification_url") or ""
                interval = max(2, int(start.get("interval") or 3))
                deadline = time.time() + float(start.get("expires_in") or 600)
                root.after(0, lambda: account_status.set(f"In the browser, sign in and approve code {code}."))
                try:
                    webbrowser.open(url)
                except Exception:
                    pass
                while time.time() < deadline:
                    time.sleep(interval)
                    try:
                        result = license_support.poll_device_signin(server, start.get("device_code") or "")
                    except Exception as exc:
                        message = str(exc)
                        root.after(0, lambda: account_status.set(message))
                        return
                    if result.get("status") == "approved":
                        root.after(0, lambda: (show_account(), refresh_license_banner()))
                        return
                root.after(0, lambda: account_status.set("Sign-in expired. Try again."))

            threading.Thread(target=worker, daemon=True).start()

        def do_guest_signin():
            server = server_var.get()
            account_status.set("Starting guest session…")

            def worker():
                try:
                    result = license_support.start_guest_signin(server)
                except Exception as exc:
                    message = str(exc)
                    root.after(0, lambda: account_status.set(message))
                    return
                minutes = result.get("expires_in_minutes") or 60
                root.after(0, lambda: (show_account(), refresh_license_banner()))
                root.after(0, lambda: messagebox.showinfo(
                    "Guest session",
                    f"Guest session started. It has full access and expires automatically in {minutes} minutes.",
                ))

            threading.Thread(target=worker, daemon=True).start()

        def do_sign_out():
            acc = license_support.account_summary()
            question = ("End this guest session on this device?" if acc.get("is_guest")
                        else "Sign out of the Google account on this device?")
            if not messagebox.askyesno("Sign out", question):
                return
            try:
                license_support.account_sign_out(server_var.get())
            except Exception as exc:
                account_status.set(str(exc))
                return
            show_account()
            refresh_license_banner()

        tk.Label(win, text="Account", font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x", padx=18, pady=(16, 4))
        tk.Label(win, textvariable=account_status, anchor="w", justify="left", wraplength=545).pack(fill="x", padx=18)
        account_buttons = tk.Frame(win)
        account_buttons.pack(fill="x", padx=18, pady=(8, 4))
        tk.Button(account_buttons, text="Sign in with Google", command=do_google_signin).pack(side="left")
        tk.Button(account_buttons, text="Continue as guest", command=do_guest_signin).pack(side="left", padx=8)
        tk.Button(account_buttons, text="Sign out", command=do_sign_out).pack(side="left")
        tk.Frame(win, height=1, bd=1, relief="sunken").pack(fill="x", padx=18, pady=(10, 4))
        tk.Label(win, text="License (optional)", font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x", padx=18, pady=(6, 6))
        tk.Label(win, textvariable=status, anchor="w", justify="left", wraplength=530).pack(fill="x", padx=18)
        tk.Label(win, text=f"This device: {license_support.device_id()}", anchor="w", font=("Consolas", 8)).pack(fill="x", padx=18, pady=(8, 0))
        tk.Label(win, text="License key", anchor="w").pack(fill="x", padx=18, pady=(12, 2))
        key_var = tk.StringVar()
        key_entry = tk.Entry(win, textvariable=key_var, font=("Consolas", 11))
        key_entry.pack(fill="x", padx=18, ipady=5)
        tk.Label(win, text="Server: " + (server_var.get() or ""), anchor="w", fg="#666").pack(fill="x", padx=18, pady=(6, 0))
        buttons = tk.Frame(win)
        buttons.pack(fill="x", padx=18, pady=14)

        def run_action(action, label):
            status.set(label)
            def worker():
                try:
                    action()
                except Exception as exc:
                    message = str(exc)
                    root.after(0, lambda: status.set(message))
                    return
                def done():
                    refresh_license_banner()
                    show_status()
                root.after(0, done)
            threading.Thread(target=worker, daemon=True).start()

        def do_activate():
            run_action(lambda: license_support.activate(server_var.get(), key_var.get()), "Activating…")

        def do_refresh():
            run_action(lambda: license_support.refresh(server_var.get()), "Checking with the license server…")

        def do_deactivate():
            if not messagebox.askyesno("Deactivate", "Free this device's seat? You can activate another device afterwards."):
                return
            run_action(lambda: license_support.deactivate(server_var.get()), "Deactivating…")

        tk.Button(buttons, text="Activate", command=do_activate).pack(side="left")
        tk.Button(buttons, text="Check now", command=do_refresh).pack(side="left", padx=8)
        tk.Button(buttons, text="Deactivate this device", command=do_deactivate).pack(side="left")
        tk.Button(buttons, text="Close", command=win.destroy).pack(side="right")
        show_status()
        show_account()

    menubar = tk.Menu(root)
    filem = tk.Menu(menubar, tearoff=0)
    filem.add_command(label="New session", accelerator="Ctrl+N", command=lambda: new_session())
    filem.add_command(label="Open report…", accelerator="Ctrl+O", command=lambda: open_report())
    filem.add_separator()
    filem.add_command(label="Save report as JSON…", accelerator="Ctrl+S", command=lambda: save_current_json())
    filem.add_command(label="Save report bundle (ZIP)…", command=lambda: export_bundle("with_recommendations"))
    filem.add_separator()
    filem.add_command(label="Open scan project…", command=lambda: open_project())
    filem.add_command(label="Save scan project…", command=lambda: save_project())
    filem.add_separator()
    filem.add_command(label="Preferences…", accelerator="Ctrl+,", command=lambda: open_preferences())
    filem.add_separator()
    filem.add_command(label="Exit", accelerator="Ctrl+Q", command=lambda: request_exit())
    menubar.add_cascade(label="File", menu=filem)

    editm = tk.Menu(menubar, tearoff=0)
    editm.add_command(label="Copy", accelerator="Ctrl+C", command=lambda: edit_copy())
    editm.add_command(label="Paste", accelerator="Ctrl+V", command=lambda: edit_paste())
    editm.add_separator()
    editm.add_command(label="Find…", accelerator="Ctrl+F", command=lambda: open_find())
    editm.add_command(label="Select all details", command=lambda: select_all_details())
    menubar.add_cascade(label="Edit", menu=editm)

    viewm = tk.Menu(menubar, tearoff=0)
    viewm.add_command(label="Toggle light/dark theme", accelerator="Ctrl+T", command=lambda: theme_btn.invoke())
    viewm.add_command(label="Full screen", accelerator="F11", command=lambda: toggle_fullscreen())
    viewm.add_separator()
    viewm.add_command(label="Clear current results", command=lambda: new_session())
    viewm.add_command(label="Scan history & projects", command=lambda: show_page("history"))
    menubar.add_cascade(label="View", menu=viewm)

    helpm = tk.Menu(menubar, tearoff=0)
    helpm.add_command(label="Account & license…", command=_open_license_dialog)
    helpm.add_command(label="Check for updates", command=lambda: check_updates(False))
    helpm.add_separator()
    helpm.add_command(label="Keyboard shortcuts", command=lambda: show_shortcuts())
    helpm.add_command(label="Documentation", command=lambda: open_docs())
    helpm.add_command(label="About", command=_about_va)
    menubar.add_cascade(label="Help", menu=helpm)
    root.config(menu=menubar)

    titlebar = tk.Frame(root, bg="#0a1422", padx=14, pady=7)
    titlebar.pack(side="top", fill="x")
    title_box = tk.Frame(titlebar, bg="#0a1422")
    title_box.pack(side="left")
    tk.Label(title_box, text="Cybersoft Shield  |  Vulnerability Scanner", bg="#0a1422", fg="#e7eefb", font=("Segoe UI", 10, "bold"), anchor="w").pack(anchor="w")
    tk.Label(title_box, text="STAY AWARE. DEFEND WITH CARE.", bg="#0a1422", fg="#9fb0c9", font=("Segoe UI", 7, "bold"), anchor="w").pack(anchor="w")
    tk.Label(titlebar, text=f"v{APP_VERSION}  ·  local scan engine", bg="#0a1422", fg="#69d6b0", font=("Segoe UI", 9)).pack(side="right")

    prefs = load_preferences()
    current_theme = [prefs["theme"]]
    last_report: dict | None = None
    server_var = tk.StringVar(value=prefs["server_url"])
    lic_status_var = tk.StringVar()
    side_mode_var = tk.StringVar()
    summary_var = tk.StringVar(value="Ready — Enter a URL/LAN IP or select a ZIP/source folder.")

    def pal() -> dict:
        return THEMES[current_theme[0]]

    def refresh_license_banner() -> None:
        if license_support is None:
            lic_status_var.set("FREE  ·  Basic scans  ·  Sign-in module missing")
            side_mode_var.set("FREE · BASIC")
            return
        acc = license_support.account_summary()
        if acc["signed_in"]:
            if acc.get("is_guest"):
                lic_status_var.set(f"GUEST SESSION  ·  {acc['email']}  ·  Basic scans")
                side_mode_var.set("GUEST · BASIC")
            else:
                lic_status_var.set(f"SIGNED IN  ·  {acc['email']}  ·  Basic scans")
                side_mode_var.set("SIGNED IN · BASIC")
        else:
            lic_status_var.set("NOT SIGNED IN  ·  Sign in with Google or continue as guest: Help > Account & license")
            side_mode_var.set("SIGN IN · BASIC")

    def request_scan_access(feature: str) -> None:
        if license_support is None:
            messagebox.showinfo("Request access", "The sign-in module is not included in this build.")
            return
        labels = {
            "standard-scan": "Standard web scan",
            "deep-scan": "Deep web scan",
            "source-audit": "Advanced source audit",
            "zip-audit": "Deeper ZIP audit",
        }
        win = tk.Toplevel(root)
        win.title("Request access")
        win.transient(root)
        tk.Label(win, text="Request access", font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x", padx=18, pady=(14, 4))
        tk.Label(win, text="Ask for: " + labels.get(feature, feature), anchor="w").pack(fill="x", padx=18)
        tk.Label(win, text="Leave your email and we will contact you. Your address is only used to reply to you.",
                 anchor="w", justify="left", wraplength=420, fg="#64748b").pack(fill="x", padx=18, pady=(0, 8))
        acc = license_support.account_summary()
        default_email = acc.get("email") or ""
        if acc.get("is_guest") or default_email.endswith("@guest.cybersoftshield.com"):
            default_email = ""
        email_var = tk.StringVar(value=default_email)
        tk.Entry(win, textvariable=email_var, width=46).pack(fill="x", padx=18, ipady=4)
        tk.Label(win, text="What do you want to scan? (optional)", anchor="w").pack(fill="x", padx=18, pady=(8, 0))
        note_var = tk.StringVar()
        tk.Entry(win, textvariable=note_var, width=46).pack(fill="x", padx=18, ipady=4)
        status_var = tk.StringVar()
        tk.Label(win, textvariable=status_var, anchor="w", justify="left", wraplength=420, fg="#64748b").pack(fill="x", padx=18, pady=(6, 0))
        row = tk.Frame(win)
        row.pack(fill="x", padx=18, pady=12)

        def submit():
            email = email_var.get().strip()
            if not email:
                status_var.set("Enter your email address.")
                return
            status_var.set("Sending...")
            send_btn.configure(state="disabled")

            def worker():
                try:
                    license_support.request_access(server_var.get(), email, feature, note_var.get().strip())
                except Exception as exc:
                    message = str(exc)
                    root.after(0, lambda: (status_var.set(message), send_btn.configure(state="normal")))
                    return

                def done():
                    messagebox.showinfo("Request sent", f"Request sent. We will contact you at {email}.")
                    win.destroy()

                root.after(0, done)

            threading.Thread(target=worker, daemon=True).start()

        send_btn = tk.Button(row, text="Send request", command=submit)
        send_btn.pack(side="left")
        tk.Button(row, text="Cancel", command=win.destroy).pack(side="left", padx=8)

    def _license_blocks_scan() -> bool:
        if ACCOUNT_REQUIRED and license_support is not None:
            if not license_support.account_summary()["signed_in"]:
                _open_license_dialog()
                messagebox.showwarning("Sign-in required", "Sign in with Google or continue as a guest to run scans.")
                return True
        if not LICENSE_REQUIRED or license_support is None:
            return False
        if license_support.cached_summary()["active"]:
            return False
        _open_license_dialog()
        messagebox.showwarning("Activation required", "Activate a license for this device to run scans.")
        return True

    # Root layout: Left Sidebar + 1px Divider + Right Workspace
    sidebar = tk.Frame(root, width=288)
    sidebar.pack(side="left", fill="y")
    sidebar.pack_propagate(False)

    side_divider = tk.Frame(root, width=1)
    side_divider.pack(side="left", fill="y")

    right_area = tk.Frame(root)
    right_area.pack(side="right", fill="both", expand=True)

    # Sidebar brand header
    brand_box = tk.Frame(sidebar, padx=16, pady=18)
    brand_box.pack(fill="x")
    brand_row = tk.Frame(brand_box)
    brand_row.pack(fill="x")
    brand_badge = tk.Label(brand_row, text="CS", font=("Segoe UI", 10, "bold"), width=3, pady=4)
    brand_logo_photo = _load_logo_photo(58, 40)
    if brand_logo_photo is not None:
        brand_badge.configure(image=brand_logo_photo, text="", width=0, pady=0)
        brand_badge._logo = brand_logo_photo
    brand_badge.pack(side="left", padx=(0, 10))
    brand_text = tk.Frame(brand_row)
    brand_text.pack(side="left", fill="x", expand=True)
    brand_title = tk.Label(brand_text, text="CYBERSOFT SHIELD", font=("Segoe UI", 10, "bold"), anchor="w")
    brand_title.pack(fill="x")
    brand_sub = tk.Label(brand_text, text="ENTERPRISE", font=("Segoe UI", 7, "bold"), anchor="w")
    brand_sub.pack(fill="x")

    brand_sep = tk.Frame(sidebar, height=1)
    brand_sep.pack(fill="x", padx=14, pady=(0, 12))

    nav_items: dict[str, tuple[tk.Frame, tk.Frame, tk.Button]] = {}
    nav_sec_labels: list[tk.Label] = []
    pages: dict[str, tk.Frame] = {}
    active_page = ["scan"]

    def show_page(key: str) -> None:
        active_page[0] = key
        for frame in pages.values():
            frame.pack_forget()
        pages[key].pack(fill="both", expand=True)
        p = pal()
        for k, (row, bar, btn) in nav_items.items():
            is_act = k == key
            bg = p["side_active"] if is_act else p["sidebar"]
            fg = p["side_hi"] if is_act else p["side_fg"]
            row.configure(bg=bg)
            bar.configure(bg=p["side_bar"] if is_act else bg)
            btn.configure(bg=bg, fg=fg, activebackground=p["side_hover"], activeforeground=p["side_hi"])

    def _add_nav_section(title: str) -> None:
        lbl = tk.Label(sidebar, text=title, font=("Segoe UI", 7, "bold"), anchor="w", padx=18, pady=4)
        lbl.pack(fill="x", pady=(6, 2))
        nav_sec_labels.append(lbl)

    def _add_nav_item(key: str, icon: str, label: str) -> None:
        row = tk.Frame(sidebar, cursor="hand2")
        row.pack(fill="x", padx=10, pady=2)
        bar = tk.Frame(row, width=4)
        bar.pack(side="left", fill="y", pady=4)
        btn = tk.Button(
            row, text=f"  {icon}   {label}", anchor="w", relief="flat", bd=0,
            font=("Segoe UI", 9, "bold"), padx=10, pady=9, cursor="hand2",
            command=lambda k=key: show_page(k),
        )
        btn.pack(side="left", fill="x", expand=True)

        def on_enter(_e):
            if active_page[0] != key:
                p = pal()
                row.configure(bg=p["side_hover"])
                bar.configure(bg=p["side_hover"])
                btn.configure(bg=p["side_hover"], fg=p["side_hi"])

        def on_leave(_e):
            if active_page[0] != key:
                p = pal()
                row.configure(bg=p["sidebar"])
                bar.configure(bg=p["sidebar"])
                btn.configure(bg=p["sidebar"], fg=p["side_fg"])

        for w in (row, btn):
            w.bind("<Enter>", on_enter)
            w.bind("<Leave>", on_leave)

        nav_items[key] = (row, bar, btn)

    _add_nav_section("ASSESSMENT TOOLS")
    _add_nav_item("scan", "◉", "Web & Network Scanner")
    _add_nav_item("zip", "◈", "ZIP & Source Audit")
    _add_nav_item("assets", "⛨", "Asset & Compliance")
    _add_nav_item("retest", "↺", "Retest & Verify Fixes")
    _add_nav_item("history", "▤", "Scan History & Projects")
    _add_nav_section("SYSTEM")
    _add_nav_item("about", "★", "Updates & About")

    side_foot = tk.Frame(sidebar, padx=14, pady=14)
    side_foot.pack(side="bottom", fill="x")

    side_status_card = tk.Frame(side_foot, padx=10, pady=9, bd=0, highlightthickness=1)
    side_status_card.pack(fill="x", pady=(0, 10))
    side_mode_lbl = tk.Label(side_status_card, textvariable=side_mode_var, font=("Segoe UI", 8, "bold"), anchor="w")
    side_mode_lbl.pack(fill="x")
    side_dev_lbl = tk.Label(side_status_card, text=f"Host: {get_device_name()}", font=("Segoe UI", 8), anchor="w")
    side_dev_lbl.pack(fill="x", pady=(2, 0))

    def _apply_downloaded_update(base_url: str, latest: str, info: dict) -> None:
        selection = update_support.asset_for(info)
        if not selection:
            raise RuntimeError("No update is available for this platform. Download the latest app from cybersoftshield.com/download.html.")
        path, expected, filename = selection

        def progress(done: int, total: int) -> None:
            text = f"Downloading {int(done * 100 / total)}%" if total else f"Downloaded {done // (1024 * 1024)} MB"
            root.after(0, lambda t=text: (upd_btn.configure(text=t), summary_var.set(f"Downloading update v{latest}...")))

        downloaded = update_support.download(base_url, path, expected, progress)
        message = update_support.install(downloaded, info, "va", filename)
        root.after(0, lambda: (messagebox.showinfo("Update Ready", f"v{latest}: {message}"), root.destroy()))

    def check_updates(silent: bool = False) -> None:
        if update_support is None:
            if not silent:
                messagebox.showinfo("Updates", "Updates are not available in this source build.\n\nDownload the latest app from cybersoftshield.com/download.html.")
            return
        if silent:
            last_check = int(update_support.load_state("va").get("last_check") or 0)
            if time.time() - last_check < 86400:
                return
        upd_btn.configure(state="disabled", text="Checking...")
        base_url = server_var.get().strip().rstrip("/")

        def worker():
            try:
                info = update_support.fetch_version_info(base_url)
                latest = update_support.app_version(info)
                has_update = update_support.is_newer(latest, APP_VERSION)
                update_support.save_state("va", last_check=int(time.time()))

                def on_result():
                    upd_btn.configure(state="normal", text="↻   Check for Updates")
                    if not has_update:
                        if not silent:
                            messagebox.showinfo("Up to Date", f"You are running the latest build (v{APP_VERSION}).")
                        return
                    if silent and update_support.load_state("va").get("skipped_version") == latest:
                        return
                    notes = info.get("notes", "")
                    if not messagebox.askyesno("Update Available", f"New version v{latest} is available (you have v{APP_VERSION}).\n\n{notes}\n\nDownload and install now?"):
                        update_support.save_state("va", skipped_version=latest)
                        return
                    upd_btn.configure(state="disabled", text="Updating...")
                    summary_var.set(f"Downloading update v{latest}...")

                    def dl_worker():
                        try:
                            _apply_downloaded_update(base_url, latest, info)
                        except Exception as exc:
                            err_msg = str(exc)
                            root.after(0, lambda: (upd_btn.configure(state="normal", text="↻   Check for Updates"), summary_var.set("Update failed."), messagebox.showerror("Update Failed", err_msg)))

                    threading.Thread(target=dl_worker, daemon=True).start()

                root.after(0, on_result)
            except Exception as exc:
                err = str(exc)

                def on_error():
                    upd_btn.configure(state="normal", text="↻   Check for Updates")
                    if not silent:
                        messagebox.showwarning("Update Check Failed", f"Could not check for updates (server: {base_url}).\n\n{err}\n\nYou can also download the latest build from cybersoftshield.com/download.html or the GitHub releases page.")

                root.after(0, on_error)

        threading.Thread(target=worker, daemon=True).start()
    upd_btn = tk.Button(side_foot, text="↻   Check for Updates", relief="flat", bd=0, font=("Segoe UI", 9, "bold"), pady=8, cursor="hand2", command=check_updates)
    upd_btn.pack(fill="x")
    side_ver = tk.Label(side_foot, text=f"v{APP_VERSION} · Free · Offline Engine", font=("Segoe UI", 8), anchor="center")
    side_ver.pack(fill="x", pady=(8, 0))

    # Top Header Bar inside right_area
    header = tk.Frame(right_area, padx=20, pady=12)
    header.pack(fill="x")
    lic_lbl = tk.Label(header, textvariable=lic_status_var, font=("Segoe UI", 9, "bold"), anchor="w")
    lic_lbl.pack(side="left", fill="x", expand=True)

    theme_btn = tk.Button(header, text="Dark Mode", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=4, cursor="hand2")
    theme_btn.pack(side="right")

    main_container = tk.Frame(right_area, padx=20, pady=12)
    main_container.pack(fill="both", expand=True)

    # KPI Cards Strip helper
    kpi_counts = {s: tk.StringVar(value="0") for s in ("trurisk", "critical", "high", "medium", "low", "extra")}
    kpi_labels_meta = [
        ("trurisk", "RISK / 1000", "#1d4ed8"),
        ("critical", "CRITICAL", "#dc2626"), ("high", "HIGH", "#ea580c"),
        ("medium", "MEDIUM", "#ca8a04"), ("low", "LOW", "#2563eb"),
        ("extra", "PORTS / FILES", "#059669"),
    ]

    themed_widgets: list[tuple[str, tk.Widget]] = []

    def reg(kind: str, w: tk.Widget):
        themed_widgets.append((kind, w))
        return w

    def _build_kpi_row(parent) -> tk.Frame:
        row = reg("bg", tk.Frame(parent))
        row.pack(fill="x", pady=(0, 10))
        for idx, (k, title, accent) in enumerate(kpi_labels_meta):
            card = reg("card", tk.Frame(row, bd=1, relief="solid", padx=10, pady=8))
            card.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 6, 0))
            lbl_t = reg("muted", tk.Label(card, text=title, font=("Segoe UI", 8, "bold"), anchor="w"))
            lbl_t.pack(fill="x")
            lbl_v = tk.Label(card, textvariable=kpi_counts[k], font=("Segoe UI", 16, "bold"), fg=accent, anchor="w")
            lbl_v.pack(fill="x")
            reg("card_fg_keep", lbl_v)
        return row

    def _build_results_panel(parent) -> tuple[ttk.Treeview, scrolledtext.ScrolledText, list[dict]]:
        _build_kpi_row(parent)
        tcard = reg("card", tk.Frame(parent, bd=1, relief="solid", padx=2, pady=2))
        tcard.pack(fill="both", expand=True, pady=(0, 10))
        cols = ("check_id", "severity", "cvss", "finding", "recommendation")
        tree = ttk.Treeview(tcard, columns=cols, show="headings", height=10)
        tree.heading("check_id", text="Check")
        tree.heading("severity", text="Severity")
        tree.heading("cvss", text="CVSS")
        tree.heading("finding", text="Finding")
        tree.heading("recommendation", text="Recommendation")
        tree.column("check_id", width=90, anchor="center", stretch=False)
        tree.column("severity", width=85, anchor="center", stretch=False)
        tree.column("cvss", width=55, anchor="center", stretch=False)
        tree.column("finding", width=340, anchor="w")
        tree.column("recommendation", width=310, anchor="w")
        tree.tag_configure("critical", background="#fef2f2", foreground="#991b1b")
        tree.tag_configure("high", background="#fff7ed", foreground="#9a3412")
        tree.tag_configure("medium", background="#fefce8", foreground="#854d0e")
        tree.tag_configure("low", background="#eff6ff", foreground="#1e40af")
        tree.tag_configure("info", background="#f8fafc", foreground="#334155")

        vsb = ttk.Scrollbar(tcard, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        reg("label", tk.Label(parent, text="Selected Finding Evidence & Proof", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
        detail = scrolledtext.ScrolledText(parent, height=7, font=("Consolas", 9), relief="solid", bd=1)
        detail.pack(fill="x", pady=(4, 8))
        reg("code", detail)
        findings_ref: list[dict] = []

        def on_select(_evt=None):
            sel = tree.selection()
            if not sel:
                return
            idx = int(sel[0])
            if 0 <= idx < len(findings_ref):
                detail.delete("1.0", "end")
                detail.insert("end", json.dumps(findings_ref[idx], indent=2))

        tree.bind("<<TreeviewSelect>>", on_select)
        return tree, detail, findings_ref

    def _populate_results(tree: ttk.Treeview, detail: scrolledtext.ScrolledText, findings_ref: list[dict], report: dict) -> None:
        tree.delete(*tree.get_children())
        detail.delete("1.0", "end")
        findings_ref.clear()
        findings = report.get("findings", [])
        findings_ref.extend(findings)
        for idx, f in enumerate(findings):
            sev = (f.get("severity") or "info").lower()
            tree.insert("", "end", iid=str(idx), values=(
                f.get("check_id", "Check-0000"), sev.upper(), f.get("cvss", "0.0"), f.get("title", ""), f.get("recommendation", "")
            ), tags=(sev,))
        if findings:
            tree.selection_set("0")
            detail.insert("end", json.dumps(findings[0], indent=2))
        else:
            detail.insert("end", json.dumps(report, indent=2))
        kpi_counts["trurisk"].set(str(report.get("risk_score", compute_risk_score(findings))))
        for s in ("critical", "high", "medium", "low"):
            kpi_counts[s].set(str(sum(1 for f in findings if f.get("severity") == s)))
        extra_val = len(report.get("open_ports", [])) if "open_ports" in report else report.get("files_scanned", 0)
        kpi_counts["extra"].set(str(extra_val))
        if str(report.get("mode", "")).startswith("zip_source_"):
            coverage = report.get("coverage", "unknown")
            summary_var.set(f"Source ZIP audit {coverage}: {report.get('files_scanned', 0)} files scanned, {report.get('files_skipped', 0)} skipped, {len(findings)} finding(s)")
        else:
            cov = report.get("coverage")
            cov = cov if isinstance(cov, dict) else {}
            depth = f" | {cov.get('ports_probed', 0):,} ports probed" if cov.get("ports_probed") else ""
            depth += f", {cov.get('active_requests', 0)} web requests" if cov.get("active_requests") else ""
            depth += f" | {cov.get('elapsed_seconds', 0)}s" if cov.get("elapsed_seconds") else ""
            summary_var.set(f"Completed scan on {report.get('target')} | Risk {kpi_counts['trurisk'].get()}/1000 | {len(findings)} finding(s){depth}")

    def export_report(fmt: str, variant: str) -> None:
        if not last_report:
            messagebox.showinfo("No Report", "Run a scan first.")
            return
        config = {
            "PDF": (".pdf", [("PDF Report", "*.pdf")]),
            "HTML": (".html", [("HTML Report", "*.html")]),
            "CSV": (".csv", [("CSV Report", "*.csv")]),
            "JSON": (".json", [("JSON Report", "*.json")]),
        }
        extension, filetypes = config[fmt]
        safe_target = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(last_report.get("target", "scan")))[:48]
        fp = filedialog.asksaveasfilename(
            title=f"Export {fmt} VAPT report",
            initialfile=f"CyberSoftShield_{safe_target}_{variant}{extension}",
            initialdir=str(pathlib.Path.home()),
            defaultextension=extension,
            filetypes=filetypes,
        )
        if not fp:
            return
        try:
            saved_path = save_report_file(last_report, fmt, fp, variant)
            messagebox.showinfo("Export complete", f"{fmt} VAPT report saved successfully:\n{saved_path}")
        except Exception as exc:
            messagebox.showerror("Export failed", f"Could not export report: {type(exc).__name__}: {exc}")

    def export_bundle(variant: str) -> None:
        if not last_report:
            messagebox.showinfo("No Report", "Run a scan first.")
            return
        safe_target = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(last_report.get("target", "scan")))[:48]
        fp = filedialog.asksaveasfilename(
            title="Save the full report bundle",
            initialfile=f"CyberSoftShield_{safe_target}_{variant}_bundle.zip",
            initialdir=str(pathlib.Path.home()),
            defaultextension=".zip",
            filetypes=[("ZIP bundle", "*.zip")],
        )
        if not fp:
            return
        try:
            saved_path = save_report_bundle(last_report, fp, variant)
            messagebox.showinfo("Bundle saved",
                                f"Report bundle saved with HTML, PDF, JSON, CSV, evidence and manifest:\n{saved_path}")
        except Exception as exc:
            messagebox.showerror("Bundle failed", f"Could not save the report bundle: {type(exc).__name__}: {exc}")

    def build_export_menu(parent, button):
        menu = tk.Menu(parent, tearoff=0, font=("Segoe UI", 9))
        report_styles = [
            ("Scan only", "scan_only"),
            ("With recommendations", "with_recommendations"),
            ("Without recommendations", "without_recommendations"),
        ]
        for fmt in ("PDF", "HTML", "CSV", "JSON"):
            submenu = tk.Menu(menu, tearoff=0, font=("Segoe UI", 9))
            for label, variant in report_styles:
                submenu.add_command(label=label, command=lambda f=fmt, v=variant: export_report(f, v))
            menu.add_cascade(label=fmt, menu=submenu)
        bundle_menu = tk.Menu(menu, tearoff=0, font=("Segoe UI", 9))
        for label, variant in report_styles:
            bundle_menu.add_command(label=label, command=lambda v=variant: export_bundle(v))
        menu.add_cascade(label="Report bundle (ZIP)", menu=bundle_menu)
        def show_menu():
            try:
                menu.tk_popup(button.winfo_rootx(), button.winfo_rooty() + button.winfo_height())
            finally:
                menu.grab_release()
        button.configure(command=show_menu)
        return menu

    # Page 1: Web & Local Network VA
    p1 = reg("bg", tk.Frame(main_container))
    pages["scan"] = p1
    reg("heading", tk.Label(p1, text="Web & Local Network Vulnerability Assessment", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p1, text="Scan public websites, localhost, or private LAN hosts (192.168.x.x / 10.x.x.x) — works 100% offline.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    ctrl1 = reg("card", tk.Frame(p1, bd=1, relief="solid", padx=14, pady=12))
    ctrl1.pack(fill="x", pady=(0, 12))
    target_var = tk.StringVar(value="http://127.0.0.1:3000")
    mode_var = tk.StringVar(value="basic")
    reg("label", tk.Label(ctrl1, text="Target URL, Hostname, or LAN IP", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
    r1_in = reg("card_inner", tk.Frame(ctrl1))
    r1_in.pack(fill="x", pady=(4, 8))
    e1 = reg("input", tk.Entry(r1_in, textvariable=target_var, font=("Consolas", 10), relief="solid", bd=1))
    e1.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 10))
    run_btn1 = reg("btn_primary", tk.Button(r1_in, text="Run Scan", relief="flat", bd=0, font=("Segoe UI", 10, "bold"), padx=18, pady=7, cursor="hand2"))
    run_btn1.pack(side="right")

    r1_mode = reg("card_inner", tk.Frame(ctrl1))
    r1_mode.pack(fill="x")

    def choose_scan_profile(value: str) -> None:
        mode_var.set(value)
        if value not in ALLOWED_SCAN_PROFILES:
            mode_var.set("basic")
            request_scan_access("standard-scan" if value == "standard" else "deep-scan")

    for val, label in (("basic", "Basic (web baseline)"),
                       ("standard", "Standard (request)"),
                       ("deep", "Deep (request)")):
        reg("radio", tk.Radiobutton(r1_mode, text=label, variable=mode_var, value=val,
                                   command=lambda v=val: choose_scan_profile(v),
                                   font=("Segoe UI", 9))).pack(side="left", padx=(0, 8))
    reg("btn_sec", tk.Button(r1_mode, text="Request Standard / Deep", relief="flat", bd=1,
                             font=("Segoe UI", 9), padx=10, pady=4, cursor="hand2",
                             command=lambda: request_scan_access("standard-scan"))).pack(side="left", padx=(0, 8))
    credentials_state: dict = {}
    credentials_label = tk.StringVar(value="No credentials")
    export_menu_button = reg("btn_sec", tk.Button(
        r1_mode, text="Download / Export  ▾", relief="flat", bd=1,
        font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2"
    ))
    export_menu_button.pack(side="right")
    export_menu = build_export_menu(r1_mode, export_menu_button)

    # Crawl & audit controls: they bound the active web engine (crawl, hidden-path
    # discovery, parameter checks) and are saved between runs.
    r1_crawl = reg("card_inner", tk.Frame(ctrl1))
    r1_crawl.pack(fill="x", pady=(6, 0))
    saved_crawl = normalize_crawl_options(prefs.get("crawl_options"))
    crawl_pages_var = tk.StringVar(value=str(saved_crawl["max_pages"]))
    crawl_depth_var = tk.StringVar(value=str(saved_crawl["max_depth"]))
    crawl_requests_var = tk.StringVar(value=str(saved_crawl["max_requests"]))
    crawl_paths_var = tk.StringVar(value=str(saved_crawl["max_discovery_paths"]))
    try:
        wordlist_choices = tuple(name for name in available_wordlists() if name != "subdomains") or ("common",)
    except Exception:
        wordlist_choices = ("common",)
    crawl_wordlist_var = tk.StringVar(
        value=saved_crawl["wordlist"] if saved_crawl["wordlist"] in wordlist_choices else wordlist_choices[0])
    reg("label", tk.Label(r1_crawl, text="Crawl & audit", font=("Segoe UI", 9, "bold"))).pack(side="left", padx=(0, 4))
    for label, var, low, high, width in (
            ("Pages", crawl_pages_var, 1, 200, 5),
            ("Depth", crawl_depth_var, 1, 5, 4),
            ("Requests", crawl_requests_var, 50, 5000, 6),
            ("Hidden paths", crawl_paths_var, 0, 2000, 6)):
        reg("muted", tk.Label(r1_crawl, text=label, font=("Segoe UI", 8))).pack(side="left", padx=(6, 2))
        tk.Spinbox(r1_crawl, from_=low, to=high, width=width, textvariable=var,
                   font=("Segoe UI", 9)).pack(side="left")
    reg("muted", tk.Label(r1_crawl, text="Wordlist", font=("Segoe UI", 8))).pack(side="left", padx=(10, 2))
    ttk.Combobox(r1_crawl, textvariable=crawl_wordlist_var, values=wordlist_choices,
                 state="readonly", width=10).pack(side="left")

    r1_cred = reg("card_inner", tk.Frame(ctrl1))
    r1_cred.pack(fill="x", pady=(6, 0))
    cred_btn = reg("btn_sec", tk.Button(r1_cred, text="Credentials…", relief="flat", bd=1,
                                       font=("Segoe UI", 9, "bold"), padx=10, pady=4, cursor="hand2"))
    cred_btn.pack(side="left", padx=(0, 8))
    reg("muted", tk.Label(r1_cred, textvariable=credentials_label, font=("Segoe UI", 8))).pack(side="left")

    def open_credentials() -> None:
        win = tk.Toplevel(root)
        win.title("Scan credentials")
        win.transient(root)
        types = {"None": "none", "Basic auth": "basic", "Bearer token": "bearer",
                 "Cookie": "cookie", "Form login": "form"}
        type_var = tk.StringVar(value=next((label for label, key in types.items()
                                           if key == credentials_state.get("type", "none")), "None"))
        fields = {
            "username": tk.StringVar(value=credentials_state.get("username", "")),
            "password": tk.StringVar(value=credentials_state.get("password", "")),
            "token": tk.StringVar(value=credentials_state.get("token", "")),
            "cookie": tk.StringVar(value=credentials_state.get("cookie", "")),
            "login_url": tk.StringVar(value=credentials_state.get("login_url", "")),
            "username_field": tk.StringVar(value=credentials_state.get("username_field", "")),
            "password_field": tk.StringVar(value=credentials_state.get("password_field", "")),
            "success_text": tk.StringVar(value=credentials_state.get("success_text", "")),
        }
        tk.Label(win, text="Scan credentials", font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x", padx=18, pady=(14, 2))
        tk.Label(win, text="Optional, for protected pages. They are used for this scan only and are never saved or written into a report.",
                 anchor="w", justify="left", wraplength=570, fg="#64748b").pack(fill="x", padx=18, pady=(0, 8))
        type_row = tk.Frame(win)
        type_row.pack(fill="x", padx=18, pady=(0, 6))
        tk.Label(type_row, text="Sign-in type", font=("Segoe UI", 9, "bold")).pack(side="left")
        ttk.Combobox(type_row, textvariable=type_var, values=list(types), state="readonly", width=16).pack(side="left", padx=8)
        field_rows = [
            ("Username", "username", False),
            ("Password", "password", True),
            ("Bearer token", "token", True),
            ("Cookie header", "cookie", True),
            ("Login page URL (form login)", "login_url", False),
            ("Username field (form, default username)", "username_field", False),
            ("Password field (form, default password)", "password_field", False),
            ("Text shown after a successful login (optional)", "success_text", False),
        ]
        btns = tk.Frame(win)
        btns.pack(fill="x", padx=18, pady=(8, 14), side="bottom")
        body = tk.Frame(win)
        body.pack(fill="both", expand=True, padx=(18, 8), pady=(4, 0))
        canvas = tk.Canvas(body, borderwidth=0, highlightthickness=0, bg=win.cget("bg"))
        scrollbar = ttk.Scrollbar(body, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas)
        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas_window = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(canvas_window, width=e.width))
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        def _on_wheel(event) -> None:
            canvas.yview_scroll(-1 * (event.delta // 120), "units")

        canvas.bind("<MouseWheel>", _on_wheel)
        inner.bind("<MouseWheel>", _on_wheel)
        for label, key, secret in field_rows:
            tk.Label(inner, text=label, anchor="w").pack(fill="x", pady=(6, 1))
            entry = tk.Entry(inner, textvariable=fields[key], font=("Consolas", 10), show="*" if secret else "")
            entry.pack(fill="x", ipady=4)
            entry.bind("<MouseWheel>", _on_wheel)

        def save_credentials() -> None:
            kind = types.get(type_var.get(), "none")
            values = {key: var.get().strip() for key, var in fields.items()}
            values["type"] = kind
            credentials_state.clear()
            if kind != "none":
                credentials_state.update(values)
            if kind == "none":
                credentials_label.set("No credentials")
            else:
                who = values.get("username") or values.get("login_url") or "session"
                credentials_label.set(f"{type_var.get()} · {who}")
            win.destroy()

        def clear_credentials() -> None:
            credentials_state.clear()
            credentials_label.set("No credentials")
            win.destroy()

        tk.Button(btns, text="Save", command=save_credentials).pack(side="right")
        tk.Button(btns, text="Clear", command=clear_credentials).pack(side="right", padx=(0, 8))
        tk.Button(btns, text="Cancel", command=win.destroy).pack(side="right", padx=(0, 8))

        # Fit the window to its content, cap it to the screen, then centre it on the app.
        win.update_idletasks()
        desired = win.winfo_reqheight() - canvas.winfo_reqheight() + inner.winfo_reqheight()
        width = 640
        height = min(desired + 8, win.winfo_screenheight() - 120)
        x = root.winfo_rootx() + max(0, (root.winfo_width() - width) // 2)
        y = root.winfo_rooty() + max(0, (root.winfo_height() - height) // 2)
        win.geometry(f"{width}x{height}+{x}+{y}")
        win.minsize(520, 380)

    cred_btn.configure(command=open_credentials)

    pbar1_slot = reg("bg", tk.Frame(p1))
    pbar1_slot.pack(fill="x")
    pbar1 = ttk.Progressbar(pbar1_slot, mode="indeterminate")
    tree1, detail1, fref1 = _build_results_panel(p1)

    def run_net_scan() -> None:
        nonlocal last_report
        if _license_blocks_scan():
            return
        prof = mode_var.get()
        if prof not in ALLOWED_SCAN_PROFILES:
            prof = "basic"
        adv = False
        target_str = target_var.get().strip()
        if not target_str:
            messagebox.showwarning("Target Required", "Enter a URL, hostname, LAN IP, or CIDR subnet (e.g. 192.168.1.0/24).")
            return
        crawl_settings = normalize_crawl_options({
            "max_pages": crawl_pages_var.get(),
            "max_depth": crawl_depth_var.get(),
            "max_requests": crawl_requests_var.get(),
            "max_discovery_paths": crawl_paths_var.get(),
            "wordlist": crawl_wordlist_var.get(),
        })
        prefs["crawl_options"] = crawl_settings
        try:
            save_preferences(prefs)
        except Exception:
            pass
        run_btn1.configure(state="disabled", text="Scanning...")
        summary_var.set(f"Scanning {target_str} ({prof.upper()})...")
        pbar1.pack(fill="x", pady=(0, 8))
        pbar1.start(12)

        def worker():
            nonlocal last_report
            try:
                def on_progress(done: int, total: int, opened: int) -> None:
                    root.after(0, lambda: summary_var.set(f"Exhaustive sweep: {done:,} / {total:,} ports probed, {opened} open..."))
                res = scan_host(target_str, advanced=adv, profile=prof, progress=on_progress,
                                credentials=dict(credentials_state) or None,
                                crawl_options=crawl_settings)
                last_report = res
                record_scan(res)
                root.after(0, lambda: (pbar1.stop(), pbar1.pack_forget(), run_btn1.configure(state="normal", text="Run Scan"), _populate_results(tree1, detail1, fref1, res)))
            except Exception as exc:
                err_msg = str(exc)
                root.after(0, lambda: (pbar1.stop(), pbar1.pack_forget(), run_btn1.configure(state="normal", text="Run Scan"), summary_var.set("Scan failed."), messagebox.showerror("Scan Error", err_msg)))

        threading.Thread(target=worker, daemon=True).start()

    run_btn1.configure(command=run_net_scan)
    e1.bind("<Return>", lambda _e: run_net_scan())

    # Page 2: ZIP / Source Deep Audit
    p2 = reg("bg", tk.Frame(main_container))
    pages["zip"] = p2
    reg("heading", tk.Label(p2, text="ZIP Archive & Source Code Deep Audit", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p2, text="Inspect source .zip archives or project folders offline for hardcoded secrets, private keys, and code vulnerabilities.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    ctrl2 = reg("card", tk.Frame(p2, bd=1, relief="solid", padx=14, pady=12))
    ctrl2.pack(fill="x", pady=(0, 12))
    zip_var = tk.StringVar()
    r2_in = reg("card_inner", tk.Frame(ctrl2))
    r2_in.pack(fill="x")
    e2 = reg("input", tk.Entry(r2_in, textvariable=zip_var, font=("Consolas", 10), relief="solid", bd=1))
    e2.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
    reg("btn_sec", tk.Button(r2_in, text="Select .zip", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2", command=lambda: zip_var.set(filedialog.askopenfilename(filetypes=[("ZIP Archives", "*.zip")]) or zip_var.get()))).pack(side="left", padx=3)
    reg("btn_sec", tk.Button(r2_in, text="Select Folder", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2", command=lambda: zip_var.set(filedialog.askdirectory() or zip_var.get()))).pack(side="left", padx=3)
    zip_profile_var = tk.StringVar(value="basic")
    zip_profile = ttk.Combobox(r2_in, textvariable=zip_profile_var, values=("basic",), state="readonly", width=10)
    zip_profile.pack(side="left", padx=(6, 0))
    reg("btn_sec", tk.Button(r2_in, text="Request deeper audit", relief="flat", bd=1,
                            font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2",
                            command=lambda: request_scan_access("source-audit"))).pack(side="left", padx=(6, 0))
    run_btn2 = reg("btn_primary", tk.Button(r2_in, text="Run Audit", relief="flat", bd=0, font=("Segoe UI", 10, "bold"), padx=16, pady=6, cursor="hand2"))
    run_btn2.pack(side="left", padx=(6, 0))

    r2_foot = reg("card_inner", tk.Frame(ctrl2))
    r2_foot.pack(fill="x", pady=(8, 0))
    zip_export_btn = reg("btn_sec", tk.Button(r2_foot, text="Download / Export  ▾", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2"))
    zip_export_btn.pack(side="right")
    zip_export_menu = build_export_menu(r2_foot, zip_export_btn)

    pbar2_slot = reg("bg", tk.Frame(p2))
    pbar2_slot.pack(fill="x")
    pbar2 = ttk.Progressbar(pbar2_slot, mode="indeterminate")
    tree2, detail2, fref2 = _build_results_panel(p2)

    def run_zip_scan() -> None:
        nonlocal last_report
        if _license_blocks_scan():
            return
        zp = zip_var.get().strip()
        if not zp:
            messagebox.showwarning("Path Required", "Select a .zip archive or source folder first.")
            return
        run_btn2.configure(state="disabled", text="Auditing...")
        summary_var.set(f"Auditing {zp}...")
        pbar2.pack(fill="x", pady=(0, 8))
        pbar2.start(12)

        def worker():
            nonlocal last_report
            try:
                res = scan_zip_or_folder(zp, profile=zip_profile_var.get())
                last_report = res
                record_scan(res)
                root.after(0, lambda: (pbar2.stop(), pbar2.pack_forget(), run_btn2.configure(state="normal", text="Run Audit"), _populate_results(tree2, detail2, fref2, res)))
            except Exception as exc:
                err_msg = str(exc)
                root.after(0, lambda: (pbar2.stop(), pbar2.pack_forget(), run_btn2.configure(state="normal", text="Run Audit"), summary_var.set("Audit failed."), messagebox.showerror("Audit Error", err_msg)))

        threading.Thread(target=worker, daemon=True).start()

    run_btn2.configure(command=run_zip_scan)
    e2.bind("<Return>", lambda _e: run_zip_scan())

    # Page 3: Asset Inventory & Policy Compliance (Qualys VMDR/PC)
    p_assets = reg("bg", tk.Frame(main_container))
    pages["assets"] = p_assets
    reg("heading", tk.Label(p_assets, text="Asset Inventory & Host Baseline", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p_assets, text="Audit local host posture, Windows Firewall, listening ports, and Risk score — 100% offline.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    acard = reg("card", tk.Frame(p_assets, bd=1, relief="solid", padx=14, pady=12))
    acard.pack(fill="x", pady=(0, 12))
    arow = reg("card_inner", tk.Frame(acard))
    arow.pack(fill="x")
    reg("label", tk.Label(arow, text=f"Local Asset: {get_device_name()}  ·  {platform.platform()}", font=("Segoe UI", 9, "bold"), anchor="w")).pack(side="left", fill="x", expand=True)
    run_btn_assets = reg("btn_primary", tk.Button(arow, text="Run Host Compliance Audit", relief="flat", bd=0, font=("Segoe UI", 9, "bold"), padx=14, pady=6, cursor="hand2"))
    run_btn_assets.pack(side="right")
    assets_export_btn = reg("btn_sec", tk.Button(arow, text="Download / Export  ▾", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2"))
    assets_export_btn.pack(side="right", padx=(0, 6))
    assets_export_menu = build_export_menu(arow, assets_export_btn)

    tree_assets, detail_assets, fref_assets = _build_results_panel(p_assets)

    def run_assets_audit() -> None:
        nonlocal last_report
        if _license_blocks_scan():
            return
        run_btn_assets.configure(state="disabled", text="Auditing...")
        summary_var.set("Running local CIS / host compliance audit...")

        def worker():
            nonlocal last_report
            try:
                res = scan_local_compliance()
                last_report = res
                record_scan(res)
                root.after(0, lambda: (run_btn_assets.configure(state="normal", text="Run Host Compliance Audit"), _populate_results(tree_assets, detail_assets, fref_assets, res)))
            except Exception as exc:
                err_msg = str(exc)
                root.after(0, lambda: (run_btn_assets.configure(state="normal", text="Run Host Compliance Audit"), messagebox.showerror("Compliance Error", err_msg)))

        threading.Thread(target=worker, daemon=True).start()

    run_btn_assets.configure(command=run_assets_audit)

    # Page 4: Scheduled Scans (Date & Time)
    p_sched = reg("bg", tk.Frame(main_container))
    pages["schedule"] = p_sched
    reg("heading", tk.Label(p_sched, text="Scheduled Vulnerability Scans", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p_sched, text="Schedule automated Web, LAN, or ZIP/Source scans by date and time (runs offline while app is open).", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    scard = reg("card", tk.Frame(p_sched, bd=1, relief="solid", padx=14, pady=12))
    scard.pack(fill="x", pady=(0, 12))

    default_dt = datetime.now() + timedelta(minutes=5)
    sched_target_var = tk.StringVar(value="http://127.0.0.1:3000")
    sched_type_var = tk.StringVar(value="basic")
    sched_date_var = tk.StringVar(value=default_dt.strftime("%Y-%m-%d"))
    sched_time_var = tk.StringVar(value=default_dt.strftime("%H:%M"))
    sched_repeat_var = tk.StringVar(value="once")

    reg("label", tk.Label(scard, text="Target URL, LAN IP, or ZIP/Folder Path", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
    sr1 = reg("card_inner", tk.Frame(scard))
    sr1.pack(fill="x", pady=(4, 8))
    reg("input", tk.Entry(sr1, textvariable=sched_target_var, font=("Consolas", 10), relief="solid", bd=1)).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
    reg("btn_sec", tk.Button(sr1, text="Pick .zip", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2", command=lambda: sched_target_var.set(filedialog.askopenfilename(filetypes=[("ZIP Archives", "*.zip")]) or sched_target_var.get()))).pack(side="left", padx=2)

    sr2 = reg("card_inner", tk.Frame(scard))
    sr2.pack(fill="x", pady=(0, 8))
    reg("label", tk.Label(sr2, text="Date (YYYY-MM-DD):", font=("Segoe UI", 9, "bold"))).pack(side="left")
    reg("input", tk.Entry(sr2, textvariable=sched_date_var, width=13, font=("Consolas", 10), relief="solid", bd=1)).pack(side="left", ipady=5, padx=(6, 14))
    reg("label", tk.Label(sr2, text="Time (HH:MM):", font=("Segoe UI", 9, "bold"))).pack(side="left")
    reg("input", tk.Entry(sr2, textvariable=sched_time_var, width=8, font=("Consolas", 10), relief="solid", bd=1)).pack(side="left", ipady=5, padx=(6, 14))
    reg("label", tk.Label(sr2, text="Repeat:", font=("Segoe UI", 9, "bold"))).pack(side="left")
    for rval, rlbl in [("once", "Once"), ("daily", "Daily"), ("weekly", "Weekly")]:
        reg("radio", tk.Radiobutton(sr2, text=rlbl, variable=sched_repeat_var, value=rval, font=("Segoe UI", 9))).pack(side="left", padx=4)

    sr3 = reg("card_inner", tk.Frame(scard))
    sr3.pack(fill="x")
    reg("label", tk.Label(sr3, text="Scan Mode:", font=("Segoe UI", 9, "bold"))).pack(side="left", padx=(0, 8))

    def choose_sched_profile(value: str) -> None:
        sched_type_var.set(value)
        if value not in ALLOWED_SCAN_PROFILES:
            sched_type_var.set("basic")
            request_scan_access("standard-scan" if value == "standard" else "deep-scan")

    for stval, stlbl in [("basic", "Basic"), ("standard", "Standard (request)"), ("deep", "Deep (request)")]:
        reg("radio", tk.Radiobutton(sr3, text=stlbl, variable=sched_type_var, value=stval,
                                   command=lambda v=stval: choose_sched_profile(v),
                                   font=("Segoe UI", 9))).pack(side="left", padx=6)

    sched_tcard = reg("card", tk.Frame(p_sched, bd=1, relief="solid", padx=2, pady=2))
    sched_tcard.pack(fill="both", expand=True, pady=(0, 10))
    scols = ("id", "target", "type", "next_run", "repeat", "status", "result")
    sched_tree = ttk.Treeview(sched_tcard, columns=scols, show="headings", height=10)
    for cname, chead, cw in [("id", "ID", 70), ("target", "Target", 240), ("type", "Type", 90), ("next_run", "Scheduled Date & Time", 150), ("repeat", "Repeat", 75), ("status", "Status", 90), ("result", "Last Run / Report", 210)]:
        sched_tree.heading(cname, text=chead)
        sched_tree.column(cname, width=cw, anchor="w" if cname in ("target", "result") else "center")
    sched_vsb = ttk.Scrollbar(sched_tcard, orient="vertical", command=sched_tree.yview)
    sched_tree.configure(yscrollcommand=sched_vsb.set)
    sched_tree.pack(side="left", fill="both", expand=True)
    sched_vsb.pack(side="right", fill="y")

    def _refresh_sched_tree() -> None:
        sched_tree.delete(*sched_tree.get_children())
        for row in load_schedules():
            sched_tree.insert("", "end", iid=row["id"], values=(
                row["id"], row["target"], row["scan_type"].upper(), row["next_run"], row["repeat"].title(), row["status"].title(), row.get("last_summary", "Pending"),
            ))

    def add_schedule() -> None:
        tgt = sched_target_var.get().strip()
        if not tgt:
            messagebox.showwarning("Target Required", "Enter a target URL, LAN IP, or ZIP/folder path.")
            return
        stype = sched_type_var.get()
        try:
            dt = parse_schedule_datetime(sched_date_var.get(), sched_time_var.get())
        except ValueError as exc:
            messagebox.showerror("Invalid Date / Time", str(exc))
            return
        rows = load_schedules()
        job = {
            "id": uuid.uuid4().hex[:6].upper(),
            "target": tgt,
            "scan_type": stype,
            "next_run": dt.strftime("%Y-%m-%d %H:%M"),
            "repeat": sched_repeat_var.get(),
            "status": "scheduled",
            "last_summary": "Waiting",
        }
        rows.append(job)
        save_schedules(rows)
        _refresh_sched_tree()
        summary_var.set(f"Scheduled {stype.upper()} scan for {tgt} at {job['next_run']} ({job['repeat']}).")

    def _run_sched_job(job_id: str) -> None:
        rows = load_schedules()
        idx = next((i for i, r in enumerate(rows) if r["id"] == job_id), None)
        if idx is None:
            return
        job = dict(rows[idx])
        rows[idx]["status"] = "running"
        save_schedules(rows)
        _refresh_sched_tree()
        summary_var.set(f"Running scheduled scan {job['id']} on {job['target']}...")

        def worker():
            nonlocal last_report
            try:
                res = execute_scheduled_scan(job, save_report=True)
                last_report = res
                cnt = len(res.get("findings", []))
                msg = f"{cnt} finding(s) · HTML saved"
                status_val = "scheduled"
            except Exception as exc:
                msg = f"Error: {exc}"
                status_val = "error"

            def finish():
                cur = load_schedules()
                for r in cur:
                    if r["id"] == job_id:
                        try:
                            cur_dt = datetime.strptime(r["next_run"], "%Y-%m-%d %H:%M")
                        except ValueError:
                            cur_dt = datetime.now()
                        nxt = compute_next_run(cur_dt, r.get("repeat", "once"))
                        if nxt and status_val != "error":
                            r["next_run"] = nxt.strftime("%Y-%m-%d %H:%M")
                            r["status"] = "scheduled"
                        else:
                            r["status"] = "completed" if status_val == "scheduled" else "error"
                        r["last_summary"] = msg
                save_schedules(cur)
                _refresh_sched_tree()
                summary_var.set(f"Scheduled scan {job_id}: {msg}")

            root.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    def run_selected_sched() -> None:
        sel = sched_tree.selection()
        if not sel:
            messagebox.showinfo("Select Job", "Select a scheduled scan from the list.")
            return
        _run_sched_job(sel[0])

    def delete_selected_sched() -> None:
        sel = sched_tree.selection()
        if not sel:
            return
        rows = [r for r in load_schedules() if r["id"] not in sel]
        save_schedules(rows)
        _refresh_sched_tree()

    reg("btn_primary", tk.Button(sr3, text="Schedule Scan", relief="flat", bd=0, font=("Segoe UI", 9, "bold"), padx=14, pady=5, cursor="hand2", command=add_schedule)).pack(side="right")
    s_actions = reg("bg", tk.Frame(p_sched))
    s_actions.pack(fill="x")
    reg("btn_sec", tk.Button(s_actions, text="Run Selected Now", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2", command=run_selected_sched)).pack(side="left", padx=(0, 8))
    reg("btn_sec", tk.Button(s_actions, text="Delete Selected", relief="flat", bd=1, font=("Segoe UI", 9), padx=12, pady=5, cursor="hand2", command=delete_selected_sched)).pack(side="left")
    schedule_export_btn = reg("btn_sec", tk.Button(s_actions, text="Download / Export  ▾", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2"))
    schedule_export_btn.pack(side="right")
    schedule_export_menu = build_export_menu(s_actions, schedule_export_btn)

    def _tick_scheduler() -> None:
        if not SCHEDULING_ENABLED:
            return
        now = datetime.now()
        for r in load_schedules():
            if r.get("status") == "scheduled":
                try:
                    due = datetime.strptime(r["next_run"], "%Y-%m-%d %H:%M")
                    if due <= now:
                        _run_sched_job(r["id"])
                except ValueError:
                    pass
        root.after(15000, _tick_scheduler)

    # Page 5: Retest & Verify Fixes
    p_retest = reg("bg", tk.Frame(main_container))
    pages["retest"] = p_retest
    reg("heading", tk.Label(p_retest, text="Retest & Verify Fixes", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p_retest, text="Compare an earlier JSON report with a fresh re-scan: each finding is marked still reproducible, fixed, or cannot confirm, with the original evidence kept.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    rcard = reg("card", tk.Frame(p_retest, bd=1, relief="solid", padx=14, pady=12))
    rcard.pack(fill="x", pady=(0, 12))
    prev_report_var = tk.StringVar()
    curr_report_var = tk.StringVar()
    retest_state: dict = {"previous": None, "current": None, "result": None, "entries": [], "verdicts": {}}

    def _pick_json(var: tk.StringVar) -> None:
        fp = filedialog.askopenfilename(title="Choose a JSON report", filetypes=[("JSON report", "*.json"), ("All files", "*.*")])
        if fp:
            var.set(fp)

    for rlabel, rvar in (("Previous report (JSON)", prev_report_var), ("Re-scan report (JSON, optional)", curr_report_var)):
        reg("label", tk.Label(rcard, text=rlabel, font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
        rrow = reg("card_inner", tk.Frame(rcard))
        rrow.pack(fill="x", pady=(4, 8))
        reg("input", tk.Entry(rrow, textvariable=rvar, font=("Consolas", 10), relief="solid", bd=1)).pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        reg("btn_sec", tk.Button(rrow, text="Browse", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=6, cursor="hand2", command=lambda v=rvar: _pick_json(v))).pack(side="left")

    ractions = reg("bg", tk.Frame(p_retest))
    ractions.pack(fill="x", pady=(0, 8))
    run_retest_btn = reg("btn_primary", tk.Button(ractions, text="Run Retest", relief="flat", bd=0, font=("Segoe UI", 9, "bold"), padx=14, pady=5, cursor="hand2"))
    run_retest_btn.pack(side="left", padx=(0, 8))
    export_retest_btn = reg("btn_sec", tk.Button(ractions, text="Export Markdown", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2"))
    export_retest_btn.pack(side="left", padx=(0, 8))
    for rstatus, rtext in (("fixed", "Mark Fixed"), ("still_reproducible", "Still Reproducible"), ("cannot_confirm", "Cannot Confirm")):
        reg("btn_sec", tk.Button(ractions, text=rtext, relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=5, cursor="hand2", command=lambda s=rstatus: _set_verdict(s))).pack(side="left", padx=2)

    rtree_card = reg("card", tk.Frame(p_retest, bd=1, relief="solid", padx=2, pady=2))
    rtree_card.pack(fill="both", expand=True, pady=(0, 10))
    rcols = ("status", "severity", "check", "finding")
    rtree = ttk.Treeview(rtree_card, columns=rcols, show="headings", height=10)
    for cname, chead, cw in [("status", "Status", 150), ("severity", "Severity", 80), ("check", "Check", 90), ("finding", "Finding", 480)]:
        rtree.heading(cname, text=chead)
        rtree.column(cname, width=cw, anchor="w" if cname == "finding" else "center")
    rtree.tag_configure("fixed", background="#f0fdf4", foreground="#166534")
    rtree.tag_configure("still_reproducible", background="#fef2f2", foreground="#991b1b")
    rtree.tag_configure("cannot_confirm", background="#f8fafc", foreground="#334155")
    rtree_vsb = ttk.Scrollbar(rtree_card, orient="vertical", command=rtree.yview)
    rtree.configure(yscrollcommand=rtree_vsb.set)
    rtree.pack(side="left", fill="both", expand=True)
    rtree_vsb.pack(side="right", fill="y")

    reg("label", tk.Label(p_retest, text="Selected Finding Detail", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
    rdetail = scrolledtext.ScrolledText(p_retest, height=7, font=("Consolas", 9), relief="solid", bd=1)
    rdetail.pack(fill="x", pady=(4, 8))
    reg("code", rdetail)

    def _populate_retest(result: dict) -> None:
        rtree.delete(*rtree.get_children())
        rdetail.delete("1.0", "end")
        retest_state["entries"] = result.get("entries") or []
        labels = {"still_reproducible": "STILL REPRODUCIBLE", "fixed": "FIXED", "cannot_confirm": "CANNOT CONFIRM"}
        for idx, entry in enumerate(retest_state["entries"]):
            status = entry.get("status", "cannot_confirm")
            rtree.insert("", "end", iid=str(idx), values=(
                labels.get(status, status), (entry.get("severity") or "").upper(),
                entry.get("check_id") or "", entry.get("title") or "",
            ), tags=(status,))
        if retest_state["entries"]:
            rtree.selection_set("0")
            rdetail.insert("end", json.dumps(retest_state["entries"][0], indent=2))
        summary = result.get("summary") or {}
        summary_var.set(f"Retest: {summary.get('fixed', 0)} fixed | {summary.get('still_reproducible', 0)} still reproducible | "
                        f"{summary.get('cannot_confirm', 0)} cannot confirm | {summary.get('new_total', 0)} new")

    def _read_json(path_text: str):
        if not path_text.strip():
            return None
        return json.loads(pathlib.Path(path_text.strip()).read_text(encoding="utf-8"))

    def _rerun_with_verdicts() -> None:
        if retest_state["previous"] is None:
            return
        result = build_retest(retest_state["previous"], retest_state["current"], retest_state["verdicts"])
        retest_state["result"] = result
        _populate_retest(result)

    def run_retest() -> None:
        try:
            previous = _read_json(prev_report_var.get())
            current = _read_json(curr_report_var.get())
        except Exception as exc:
            messagebox.showerror("Report Error", f"Could not read a report: {type(exc).__name__}: {exc}")
            return
        if not previous:
            messagebox.showwarning("Previous Report Required", "Choose the earlier JSON report first.")
            return
        retest_state["previous"], retest_state["current"] = previous, current
        _rerun_with_verdicts()

    def _set_verdict(status: str) -> None:
        sel = rtree.selection()
        if not sel:
            messagebox.showinfo("Select Finding", "Select a finding in the list first.")
            return
        idx = int(sel[0])
        if idx >= len(retest_state["entries"]):
            return
        retest_state["verdicts"][retest_state["entries"][idx]["key"]] = status
        _rerun_with_verdicts()

    def export_retest() -> None:
        if not retest_state["result"]:
            messagebox.showinfo("No Retest", "Run a retest first.")
            return
        fp = filedialog.asksaveasfilename(title="Save retest report", initialfile="retest-report.md",
                                          defaultextension=".md", filetypes=[("Markdown", "*.md"), ("Text", "*.txt")])
        if not fp:
            return
        pathlib.Path(fp).write_text(render_retest_markdown(retest_state["result"]), encoding="utf-8")
        messagebox.showinfo("Saved", f"Retest report saved:\n{fp}")

    def _on_retest_select(_evt=None) -> None:
        sel = rtree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if 0 <= idx < len(retest_state["entries"]):
            rdetail.delete("1.0", "end")
            rdetail.insert("end", json.dumps(retest_state["entries"][idx], indent=2))

    rtree.bind("<<TreeviewSelect>>", _on_retest_select)
    run_retest_btn.configure(command=run_retest)
    export_retest_btn.configure(command=export_retest)

    # Page: Scan history & saved projects (Burp-style)
    p_hist = reg("bg", tk.Frame(main_container))
    pages["history"] = p_hist
    reg("heading", tk.Label(p_hist, text="Scan History & Projects", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p_hist, text="Every finished scan is kept in a local profile on this computer. Open one, delete it, or save several as one project file you can move to another machine.", font=("Segoe UI", 9), anchor="w", justify="left", wraplength=900)).pack(fill="x", pady=(2, 12))

    hbtns = reg("card", tk.Frame(p_hist, bd=1, relief="solid", padx=10, pady=8))
    hbtns.pack(fill="x", pady=(0, 10))
    hdetail = scrolledtext.ScrolledText(p_hist, height=6, font=("Consolas", 9), relief="solid", bd=1)
    reg("code", hdetail)

    hcard = reg("card", tk.Frame(p_hist, bd=1, relief="solid", padx=2, pady=2))
    hcard.pack(fill="both", expand=True, pady=(0, 10))
    hcols = ("created", "target", "mode", "findings", "risk")
    htree = ttk.Treeview(hcard, columns=hcols, show="headings", height=9)
    for cname, chead, cw in [("created", "Saved", 135), ("target", "Target", 300), ("mode", "Profile", 90),
                            ("findings", "Findings", 80), ("risk", "Risk", 70)]:
        htree.heading(cname, text=chead)
        htree.column(cname, width=cw, anchor="w" if cname == "target" else "center")
    hvsb = ttk.Scrollbar(hcard, orient="vertical", command=htree.yview)
    htree.configure(yscrollcommand=hvsb.set)
    htree.pack(side="left", fill="both", expand=True)
    hvsb.pack(side="right", fill="y")
    reg("label", tk.Label(p_hist, text="Selected Profile Summary", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x")
    hdetail.pack(fill="x", pady=(4, 8))

    def _selected_profile_id() -> str | None:
        sel = htree.selection()
        return sel[0] if sel else None

    def refresh_history() -> None:
        htree.delete(*htree.get_children())
        rows = list_scan_profiles()
        for row in rows:
            stamp = str(row.get("created_at") or "").replace("T", " ")[:16]
            htree.insert("", "end", iid=str(row["id"]), values=(
                stamp, row.get("target") or "", row.get("mode") or "",
                row.get("findings", 0), row.get("risk_score") or 0))
        if active_page[0] == "history":
            summary_var.set(f"{len(rows)} saved scan profile(s) on this computer.")

    def record_scan(report: dict) -> None:
        try:
            save_scan_profile(report)
        except Exception:
            return
        root.after(0, refresh_history)

    def open_profile(profile_id: str | None = None) -> None:
        nonlocal last_report
        pid = profile_id or _selected_profile_id()
        if not pid:
            messagebox.showinfo("Scan history", "Select a saved scan first.")
            return
        try:
            entry = load_scan_profile(pid)
        except Exception as exc:
            messagebox.showerror("Scan history", f"Could not open that profile: {type(exc).__name__}: {exc}")
            return
        last_report = entry["report"]
        show_page("scan")
        _populate_results(tree1, detail1, fref1, last_report)

    def delete_profile() -> None:
        pid = _selected_profile_id()
        if not pid:
            messagebox.showinfo("Scan history", "Select a saved scan first.")
            return
        if not messagebox.askyesno("Delete profile", "Delete the selected scan profile from this computer?"):
            return
        delete_scan_profile(pid)
        refresh_history()

    def clear_history() -> None:
        if not messagebox.askyesno("Clear history", "Delete every saved scan profile? This cannot be undone.\n\nSaved project files are not touched."):
            return
        removed = clear_scan_history()
        refresh_history()
        messagebox.showinfo("Scan history", f"Removed {removed} profile(s).")

    def save_project() -> None:
        rows = list_scan_profiles()
        if not rows:
            messagebox.showinfo("Save project", "Run a scan first, then save the history as a project.")
            return
        fp = filedialog.asksaveasfilename(title="Save scan project", initialfile="cybershield-project.cssproj",
                                          defaultextension=".cssproj",
                                          filetypes=[("Cybersoft Shield project", "*.cssproj"), ("JSON", "*.json")])
        if not fp:
            return
        try:
            entries = [load_scan_profile(row["id"]) for row in rows]
            save_scan_project(entries, fp)
            summary_var.set(f"Project saved with {len(entries)} profile(s): {fp}")
        except Exception as exc:
            messagebox.showerror("Save project", f"Could not save the project: {type(exc).__name__}: {exc}")

    def open_project() -> None:
        fp = filedialog.askopenfilename(title="Open a scan project",
                                        filetypes=[("Cybersoft Shield project", "*.cssproj"), ("JSON", "*.json"), ("All files", "*.*")])
        if not fp:
            return
        try:
            entries = load_scan_project(fp)
            imported = import_scan_profiles(entries)
        except Exception as exc:
            messagebox.showerror("Open project", f"Could not read the project: {type(exc).__name__}: {exc}")
            return
        refresh_history()
        messagebox.showinfo("Open project", f"Imported {imported} profile(s) into the local history.")

    def on_history_select(_evt=None) -> None:
        pid = _selected_profile_id()
        if not pid:
            return
        try:
            entry = load_scan_profile(pid)
        except Exception:
            return
        report = entry.get("report") or {}
        hdetail.delete("1.0", "end")
        hdetail.insert("end", json.dumps({key: entry.get(key) for key in
                                          ("id", "name", "target", "mode", "created_at", "findings", "risk_score")},
                                         indent=2))
        hdetail.insert("end", "\n\nTop findings:\n" + "\n".join(
            f"- [{(f.get('severity') or 'info').upper()}] {f.get('title', '')}"
            for f in (report.get("findings") or [])[:8]) or "- none")

    reg("btn_primary", tk.Button(hbtns, text="Open", relief="flat", bd=0, font=("Segoe UI", 9, "bold"), padx=14, pady=5, cursor="hand2", command=lambda: open_profile())).pack(side="left", padx=(0, 6))
    reg("btn_sec", tk.Button(hbtns, text="Delete", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=5, cursor="hand2", command=delete_profile)).pack(side="left", padx=3)
    reg("btn_sec", tk.Button(hbtns, text="Clear all", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=5, cursor="hand2", command=clear_history)).pack(side="left", padx=3)
    reg("btn_sec", tk.Button(hbtns, text="Save project…", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=5, cursor="hand2", command=save_project)).pack(side="left", padx=3)
    reg("btn_sec", tk.Button(hbtns, text="Open project…", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=5, cursor="hand2", command=open_project)).pack(side="left", padx=3)
    reg("btn_sec", tk.Button(hbtns, text="Refresh", relief="flat", bd=1, font=("Segoe UI", 9), padx=10, pady=5, cursor="hand2", command=refresh_history)).pack(side="right")
    htree.bind("<<TreeviewSelect>>", on_history_select)
    htree.bind("<Double-1>", lambda _e: open_profile())
    refresh_history()

    # Page 4: Updates & About
    p3 = reg("bg", tk.Frame(main_container))
    pages["about"] = p3
    reg("heading", tk.Label(p3, text="Updates & About", font=("Segoe UI", 16, "bold"), anchor="w")).pack(fill="x")
    reg("muted", tk.Label(p3, text="Cybersoft Shield Desktop runs free by default. If this deployment sells licenses, activate one under Help > License activation to bind it to this device.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(2, 12))

    lcard = reg("card", tk.Frame(p3, bd=1, relief="solid", padx=20, pady=18))
    lcard.pack(fill="x")
    reg("label", tk.Label(lcard, text=f"Version {APP_VERSION}   ·   {get_device_name()}", font=("Consolas", 9, "bold"), anchor="w")).pack(fill="x", pady=(0, 10))
    reg("label", tk.Label(lcard, text="Update server URL (https:// required, except localhost)", font=("Segoe UI", 9, "bold"), anchor="w")).pack(fill="x", pady=(6, 2))
    reg("input", tk.Entry(lcard, textvariable=server_var, font=("Consolas", 10), relief="solid", bd=1)).pack(fill="x", ipady=6)
    reg("muted", tk.Label(lcard, text="Only scan systems you own or have written permission to test.", font=("Segoe UI", 9), anchor="w")).pack(fill="x", pady=(12, 0))

    liccard = reg("card", tk.Frame(p3, bd=1, relief="solid", padx=20, pady=18))
    liccard.pack(fill="x", pady=(12, 0))
    reg("label", tk.Label(liccard, text="License", font=("Segoe UI", 10, "bold"), anchor="w")).pack(fill="x", pady=(0, 6))
    reg("muted", tk.Label(liccard, textvariable=lic_status_var, anchor="w", justify="left", wraplength=720)).pack(fill="x")
    reg("btn_sec", tk.Button(liccard, text="Account & sign-in", relief="flat", bd=1, font=("Segoe UI", 9, "bold"), padx=12, pady=5, cursor="hand2", command=_open_license_dialog)).pack(anchor="w", pady=(10, 0))

    # Bottom status bar
    status_bar = reg("card", tk.Label(right_area, textvariable=summary_var, anchor="w", padx=16, pady=6, font=("Segoe UI", 9)))
    status_bar.pack(fill="x", side="bottom")

    def apply_desktop_theme() -> None:
        p = pal()
        root.configure(bg=p["bg"])
        right_area.configure(bg=p["bg"])
        main_container.configure(bg=p["bg"])
        sidebar.configure(bg=p["sidebar"])
        side_divider.configure(bg=p["side_border"])
        brand_box.configure(bg=p["sidebar"])
        brand_row.configure(bg=p["sidebar"])
        brand_text.configure(bg=p["sidebar"])
        brand_badge.configure(bg=p["sidebar"] if brand_logo_photo else p["accent"], fg=p["accent_fg"])
        brand_title.configure(bg=p["sidebar"], fg=p["side_hi"])
        brand_sub.configure(bg=p["sidebar"], fg=p["side_muted"])
        brand_sep.configure(bg=p["side_border"])
        for lbl in nav_sec_labels:
            lbl.configure(bg=p["sidebar"], fg=p["side_muted"])
        side_foot.configure(bg=p["sidebar"])
        side_status_card.configure(bg=p["card"], highlightbackground=p["side_border"])
        side_mode_lbl.configure(bg=p["card"], fg=p["accent"])
        side_dev_lbl.configure(bg=p["card"], fg=p["muted"])
        side_ver.configure(bg=p["sidebar"], fg=p["side_muted"])
        upd_btn.configure(bg=p["badge_bg"], fg=p["badge_fg"], activebackground=p["side_active"], activeforeground=p["side_hi"])
        header.configure(bg=p["card"], highlightbackground=p["border"], highlightthickness=1)
        lic_lbl.configure(bg=p["card"], fg=p["fg"])
        theme_btn.configure(bg=p["card2"], fg=p["fg"], highlightbackground=p["border"], text="Light Mode" if current_theme[0] == "dark" else "Dark Mode")

        style.configure("Treeview", background=p["tree_bg"], fieldbackground=p["tree_bg"], foreground=p["tree_fg"], rowheight=28, font=("Segoe UI", 9), borderwidth=0)
        style.configure("Treeview.Heading", background=p["tree_head"], foreground=p["fg"], font=("Segoe UI", 9, "bold"), relief="flat")
        sev_tags = {
            "light": {
                "critical": ("#fef2f2", "#991b1b"), "high": ("#fff7ed", "#9a3412"),
                "medium": ("#fefce8", "#854d0e"), "low": ("#eff6ff", "#1e40af"), "info": ("#f8fafc", "#334155"),
            },
            "dark": {
                "critical": ("#2a1215", "#fca5a5"), "high": ("#2c1810", "#fdba74"),
                "medium": ("#26200d", "#fde047"), "low": ("#10203a", "#93c5fd"), "info": ("#131d31", "#cbd5e1"),
            },
        }[current_theme[0]]
        for t in (tree1, tree2, tree_assets):
            for sev_name, (tbg, tfg) in sev_tags.items():
                t.tag_configure(sev_name, background=tbg, foreground=tfg)

        for kind, w in themed_widgets:
            if kind == "bg":
                w.configure(bg=p["bg"])
            elif kind == "card":
                w.configure(bg=p["card"], highlightbackground=p["border"], highlightthickness=1, bd=0)
            elif kind == "card_inner":
                w.configure(bg=p["card"])
            elif kind == "heading":
                w.configure(bg=p["bg"], fg=p["fg"])
            elif kind == "muted":
                parent_bg = p["card"] if w.master not in (p1, p2, p_assets, p_sched, p3) else p["bg"]
                w.configure(bg=parent_bg, fg=p["muted"])
            elif kind == "label":
                parent_bg = p["bg"] if w.master in (p1, p2, p_assets, p_sched, p3) else p["card"]
                w.configure(bg=parent_bg, fg=p["fg"])
            elif kind == "card_fg_keep":
                w.configure(bg=p["card"])
            elif kind == "input":
                w.configure(bg=p["input_bg"], fg=p["fg"], insertbackground=p["fg"], highlightbackground=p["border"], highlightthickness=1, bd=0)
            elif kind == "code":
                w.configure(bg=p["code_bg"], fg=p["code_fg"], insertbackground=p["fg"], highlightbackground=p["border"], highlightthickness=1, bd=0)
            elif kind == "btn_primary":
                w.configure(bg=p["accent"], fg=p["accent_fg"], activebackground=p["accent_hover"], activeforeground=p["accent_fg"])
            elif kind == "btn_sec":
                w.configure(bg=p["card2"], fg=p["fg"], highlightbackground=p["border"], highlightthickness=1)
            elif kind == "radio":
                w.configure(bg=p["card"], fg=p["fg"], selectcolor=p["card2"], activebackground=p["card"])
        show_page(active_page[0])

    def toggle_theme() -> None:
        current_theme[0] = "dark" if current_theme[0] == "light" else "light"
        apply_desktop_theme()

    theme_btn.configure(command=toggle_theme)

    # ---- Menu actions (defined here so every page and widget exists) ----
    active_views = {
        "scan": (tree1, detail1, fref1), "zip": (tree2, detail2, fref2),
        "assets": (tree_assets, detail_assets, fref_assets),
        "schedule": (sched_tree, None, None), "retest": (rtree, rdetail, None),
    }
    fullscreen = [False]

    def _active_view():
        return active_views.get(active_page[0], (None, None, None))

    def new_session() -> None:
        nonlocal last_report
        tree, detail, ref = _active_view()
        if tree is not None:
            tree.delete(*tree.get_children())
        if detail is not None:
            detail.delete("1.0", "end")
        if isinstance(ref, list):
            ref.clear()
        if active_page[0] == "retest":
            retest_state.update({"previous": None, "current": None, "result": None, "entries": [], "verdicts": {}})
        last_report = None
        summary_var.set("New session. Run a scan or open a saved JSON report.")

    def open_report() -> None:
        nonlocal last_report
        fp = filedialog.askopenfilename(title="Open a saved report",
                                       filetypes=[("JSON report", "*.json"), ("All files", "*.*")])
        if not fp:
            return
        try:
            data = json.loads(pathlib.Path(fp).read_text(encoding="utf-8"))
        except Exception as exc:
            messagebox.showerror("Open report", f"Could not read the report: {type(exc).__name__}: {exc}")
            return
        if not isinstance(data, dict) or "findings" not in data:
            messagebox.showwarning("Open report", "That file is not a CyberSoft Shield JSON report.")
            return
        last_report = data
        if active_page[0] not in ("scan", "zip", "assets"):
            show_page("scan")
        tree, detail, ref = _active_view()
        _populate_results(tree, detail, ref, data)
        summary_var.set(f"Opened {pathlib.Path(fp).name} · {data.get('target', 'unknown target')} · "
                        f"{len(data.get('findings') or [])} finding(s)")

    def save_current_json() -> None:
        if not last_report:
            messagebox.showinfo("No Report", "Run a scan or open a report first.")
            return
        fp = filedialog.asksaveasfilename(title="Save report as JSON", initialfile="cybersoft-report.json",
                                          defaultextension=".json", filetypes=[("JSON report", "*.json")])
        if not fp:
            return
        try:
            saved = save_report_file(last_report, "JSON", fp, "with_recommendations")
            summary_var.set(f"Report saved: {saved}")
        except Exception as exc:
            messagebox.showerror("Save failed", f"Could not save the report: {type(exc).__name__}: {exc}")

    def request_exit() -> None:
        if prefs.get("confirm_exit") and not messagebox.askyesno("Exit", "Close CyberSoft Shield Desktop?"):
            return
        root.destroy()

    def toggle_fullscreen() -> None:
        fullscreen[0] = not fullscreen[0]
        root.attributes("-fullscreen", fullscreen[0])

    def open_docs() -> None:
        webbrowser.open("https://cybersoftshield.com/download.html")

    def show_shortcuts() -> None:
        messagebox.showinfo("Keyboard shortcuts",
                            "Ctrl+N  New session\nCtrl+O  Open report\nCtrl+S  Save report as JSON\n"
                            "Ctrl+F  Find\nCtrl+T  Toggle theme\nCtrl+,  Preferences\n"
                            "Ctrl+Q  Exit\nF11     Full screen")

    def select_all_details() -> None:
        _tree, detail, _ref = _active_view()
        if detail is not None:
            detail.tag_add("sel", "1.0", "end-1c")
            detail.focus_set()

    def _focused_text():
        widget = root.focus_get()
        if widget is not None and widget.winfo_class() in ("Entry", "TEntry", "Text"):
            return widget
        return None

    def edit_copy() -> None:
        widget = _focused_text()
        if widget is not None:
            try:
                widget.event_generate("<<Copy>>")
                return
            except tk.TclError:
                pass
        tree, detail, _ref = _active_view()
        text = ""
        if tree is not None and tree.selection():
            text = "\t".join(str(v) for v in tree.item(tree.selection()[0], "values"))
        elif detail is not None:
            try:
                text = detail.get("sel.first", "sel.last")
            except tk.TclError:
                text = detail.get("1.0", "end-1c")
        if text:
            root.clipboard_clear()
            root.clipboard_append(text)
            summary_var.set("Copied to clipboard.")

    def edit_paste() -> None:
        widget = _focused_text()
        if widget is not None:
            widget.event_generate("<<Paste>>")

    def open_find() -> None:
        tree, detail, _ref = _active_view()
        win = tk.Toplevel(root)
        win.title("Find")
        win.geometry("480x160")
        win.transient(root)
        query = tk.StringVar()
        match_case = tk.BooleanVar(value=False)
        state = {"text_index": "1.0", "tree_index": 0}

        def find_next() -> None:
            needle = query.get()
            if not needle:
                return
            if detail is not None and detail.get("1.0", "end-1c").strip():
                detail.tag_remove("find_match", "1.0", "end")
                pos = detail.search(needle, state["text_index"], stopindex="end", nocase=not match_case.get())
                if not pos:
                    pos = detail.search(needle, "1.0", stopindex="end", nocase=not match_case.get())
                if pos:
                    end = f"{pos}+{len(needle)}c"
                    detail.tag_add("find_match", pos, end)
                    detail.tag_config("find_match", background="#fde68a", foreground="#111827")
                    detail.see(pos)
                    state["text_index"] = end
                else:
                    state["text_index"] = "1.0"
                    messagebox.showinfo("Find", "No more matches.", parent=win)
            elif tree is not None:
                rows = tree.get_children()
                for offset in range(len(rows)):
                    index = (state["tree_index"] + offset) % len(rows)
                    values = " ".join(str(v) for v in tree.item(rows[index], "values"))
                    if needle.lower() in values.lower():
                        tree.selection_set(rows[index])
                        tree.see(rows[index])
                        state["tree_index"] = index + 1
                        return
                messagebox.showinfo("Find", "No matches in the result list.", parent=win)

        tk.Label(win, text="Find in the current results:", anchor="w").pack(fill="x", padx=12, pady=(10, 2))
        entry = tk.Entry(win, textvariable=query)
        entry.pack(fill="x", padx=12, ipady=4)
        row = tk.Frame(win)
        row.pack(fill="x", padx=12, pady=10)
        tk.Checkbutton(row, text="Match case", variable=match_case).pack(side="left")
        tk.Button(row, text="Find next", command=find_next).pack(side="right", padx=(8, 0))
        tk.Button(row, text="Close", command=win.destroy).pack(side="right")
        entry.bind("<Return>", lambda _e: find_next())
        entry.focus_set()

    def open_preferences() -> None:
        win = tk.Toplevel(root)
        win.title("Preferences")
        win.geometry("540x320")
        win.transient(root)
        theme_var = tk.StringVar(value=current_theme[0])
        confirm_var = tk.BooleanVar(value=bool(prefs.get("confirm_exit", True)))
        url_var = tk.StringVar(value=server_var.get())
        tk.Label(win, text="Preferences", font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x", padx=18, pady=(16, 10))
        tk.Label(win, text="Appearance", anchor="w", font=("Segoe UI", 9, "bold")).pack(fill="x", padx=18)
        theme_row = tk.Frame(win)
        theme_row.pack(fill="x", padx=18, pady=(2, 10))
        tk.Radiobutton(theme_row, text="Light", variable=theme_var, value="light").pack(side="left", padx=(0, 12))
        tk.Radiobutton(theme_row, text="Dark", variable=theme_var, value="dark").pack(side="left")
        tk.Checkbutton(win, text="Ask before exiting", variable=confirm_var).pack(anchor="w", padx=18, pady=(0, 10))
        tk.Label(win, text="Server URL (updates and licensing)", anchor="w", font=("Segoe UI", 9, "bold")).pack(fill="x", padx=18)
        tk.Entry(win, textvariable=url_var, font=("Consolas", 10)).pack(fill="x", padx=18, ipady=5, pady=(2, 4))
        tk.Label(win, text="These settings are stored in your user profile on this computer.",
                 anchor="w", fg="#64748b").pack(fill="x", padx=18)
        buttons = tk.Frame(win)
        buttons.pack(fill="x", padx=18, pady=16, side="bottom")

        def save() -> None:
            prefs["theme"] = theme_var.get()
            prefs["confirm_exit"] = bool(confirm_var.get())
            prefs["server_url"] = url_var.get().strip() or DEFAULT_SERVER_URL
            try:
                save_preferences(prefs)
            except Exception as exc:
                messagebox.showerror("Preferences", f"Could not save: {type(exc).__name__}: {exc}", parent=win)
                return
            server_var.set(prefs["server_url"])
            if prefs["theme"] != current_theme[0]:
                toggle_theme()
            win.destroy()
            summary_var.set("Preferences saved.")

        tk.Button(buttons, text="Save", command=save).pack(side="right")
        tk.Button(buttons, text="Cancel", command=win.destroy).pack(side="right", padx=(0, 8))

    for sequence, action in (("<Control-n>", new_session), ("<Control-o>", open_report),
                             ("<Control-s>", save_current_json), ("<Control-f>", open_find),
                             ("<Control-t>", toggle_theme), ("<Control-q>", request_exit),
                             ("<Control-comma>", open_preferences), ("<F11>", toggle_fullscreen)):
        root.bind_all(sequence, lambda _event, fn=action: (fn(), "break")[1])

    refresh_license_banner()

    def _license_startup_check():
        if license_support is None or not license_support.cached_summary()["activated"]:
            return
        def worker():
            try:
                license_support.refresh()
            except Exception:
                pass
            root.after(0, refresh_license_banner)
        threading.Thread(target=worker, daemon=True).start()

    root.after(1200, _license_startup_check)
    _refresh_sched_tree()
    apply_desktop_theme()
    # Ask about a new build shortly after launch, at most once a day, never offline.
    root.after(3500, lambda: check_updates(silent=True))
    root.mainloop()


if __name__ == "__main__":
    if "--cli" in sys.argv:
        target = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:3000"
        print(json.dumps(scan_host(target, profile="basic"), indent=2))
    else:
        launch_gui()
