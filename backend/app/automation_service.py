"""Persistent, owner-controlled scheduled monitoring for explicitly allowlisted assets."""
from __future__ import annotations
import hashlib, json, logging, os, smtplib, sqlite3, threading, time
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from app.scanner import run_safe_assessment
from app.config import settings
from app.ai_orchestrator import run_agentic_analysis

log = logging.getLogger("cybersoft.automation")
_DB = settings.automation_db
_TOKEN = settings.automation_token
_ALLOWED = tuple(x.strip().lower().lstrip(".") for x in settings.automation_allowed_domains.split(",") if x.strip())
_LOCK = threading.RLock()
_STOP = threading.Event()
_THREAD: threading.Thread | None = None
_RUNNING_JOBS: set[str] = set()


def enabled() -> bool:
    # Vercel functions are ephemeral; do not pretend an in-process scheduler or local SQLite is durable there.
    return bool(_TOKEN and _ALLOWED and not os.getenv("VERCEL"))


def allowed_target(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in _ALLOWED)


def _connect():
    path = Path(_DB)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=15000")
    return con


def init_db():
    with _connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS jobs (
          id TEXT PRIMARY KEY, hostname TEXT NOT NULL, scope TEXT NOT NULL,
          interval_hours INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL, next_run REAL NOT NULL, last_run TEXT,
          last_status TEXT, last_fingerprint TEXT,
          uptime_interval_minutes INTEGER NOT NULL DEFAULT 5, next_uptime_run REAL NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS runs (
          id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL,
          started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
          status TEXT NOT NULL, findings_count INTEGER NOT NULL,
          critical_count INTEGER NOT NULL, high_count INTEGER NOT NULL,
          result_json TEXT NOT NULL,
          FOREIGN KEY(job_id) REFERENCES jobs(id)
        );
        CREATE INDEX IF NOT EXISTS idx_jobs_due ON jobs(enabled, next_run);
        CREATE INDEX IF NOT EXISTS idx_runs_job ON runs(job_id, id DESC);
        CREATE TABLE IF NOT EXISTS uptime_checks (
          id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL,
          checked_at TEXT NOT NULL, available INTEGER NOT NULL,
          status_code INTEGER, latency_ms INTEGER, tls_days_left INTEGER,
          dns_fingerprint TEXT, error_type TEXT,
          FOREIGN KEY(job_id) REFERENCES jobs(id)
        );
        CREATE INDEX IF NOT EXISTS idx_uptime_job ON uptime_checks(job_id, id DESC);
        CREATE TABLE IF NOT EXISTS incidents (
          id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL,
          opened_at TEXT NOT NULL, resolved_at TEXT, kind TEXT NOT NULL,
          severity TEXT NOT NULL, summary TEXT NOT NULL, evidence_json TEXT NOT NULL,
          FOREIGN KEY(job_id) REFERENCES jobs(id)
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_job ON incidents(job_id, id DESC);
        """)
        # Backward-compatible migration for databases created by 4.4.1.
        columns = {row[1] for row in con.execute("PRAGMA table_info(jobs)").fetchall()}
        if "uptime_interval_minutes" not in columns:
            con.execute("ALTER TABLE jobs ADD COLUMN uptime_interval_minutes INTEGER NOT NULL DEFAULT 5")
        if "next_uptime_run" not in columns:
            con.execute("ALTER TABLE jobs ADD COLUMN next_uptime_run REAL NOT NULL DEFAULT 0")
        con.execute("UPDATE jobs SET next_uptime_run=? WHERE next_uptime_run=0", (time.time(),))


def create_job(hostname: str, scope: str, interval_hours: int, run_now: bool = False,
               uptime_interval_minutes: int = 5) -> dict:
    import uuid
    now = time.time()
    job = {"id": uuid.uuid4().hex, "hostname": hostname, "scope": scope,
           "interval_hours": interval_hours, "uptime_interval_minutes": uptime_interval_minutes,
           "enabled": True, "created_at": datetime.now(timezone.utc).isoformat(),
           "next_run": now if run_now else now + interval_hours * 3600,
           "next_uptime_run": now,
           "last_run": None, "last_status": None}
    with _connect() as con:
        count = con.execute("SELECT COUNT(*) FROM jobs WHERE enabled=1").fetchone()[0]
        if count >= 25:
            raise ValueError("Automation is limited to 25 active monitored assets.")
        con.execute("""INSERT INTO jobs(id,hostname,scope,interval_hours,enabled,created_at,next_run,
                    uptime_interval_minutes,next_uptime_run) VALUES(?,?,?,?,?,?,?,?,?)""",
                    (job["id"], hostname, scope, interval_hours, 1, job["created_at"], job["next_run"],
                     uptime_interval_minutes, job["next_uptime_run"]))
    return job


def list_jobs() -> list[dict]:
    with _connect() as con:
        rows = con.execute("SELECT id,hostname,scope,interval_hours,uptime_interval_minutes,enabled,created_at,next_run,next_uptime_run,last_run,last_status FROM jobs ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def get_job(job_id: str):
    with _connect() as con:
        row = con.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    return dict(row) if row else None


def set_job_enabled(job_id: str, state: bool) -> bool:
    with _connect() as con:
        if state:
            row = con.execute("SELECT enabled FROM jobs WHERE id=?", (job_id,)).fetchone()
            if not row:
                return False
            active = con.execute("SELECT COUNT(*) FROM jobs WHERE enabled=1").fetchone()[0]
            if not row[0] and active >= 25:
                raise ValueError("Automation is limited to 25 active monitored assets.")
        cur = con.execute("UPDATE jobs SET enabled=?, next_run=? WHERE id=?",
                          (1 if state else 0, time.time(), job_id))
    return cur.rowcount > 0


def list_runs(job_id: str, limit: int = 20) -> list[dict]:
    with _connect() as con:
        rows = con.execute("SELECT id,job_id,started_at,finished_at,status,findings_count,critical_count,high_count FROM runs WHERE job_id=? ORDER BY id DESC LIMIT ?",
                            (job_id, limit)).fetchall()
    return [dict(r) for r in rows]



def _uptime_probe(hostname: str) -> dict:
    """Bounded HTTP/TLS availability check against validated public DNS results."""
    from app.scanner import resolve_public, _probe
    try:
        addresses = resolve_public(hostname)
    except Exception as exc:
        return {"available": False, "status_code": None, "latency_ms": None,
                "tls_days_left": None, "dns_fingerprint": None, "addresses": [],
                "protocol": None, "error_type": type(exc).__name__}
    dns_fingerprint = hashlib.sha256(",".join(addresses).encode()).hexdigest()
    errors = []
    for port in (443, 80):
        try:
            result = _probe(hostname, addresses[0], port, verify_tls=True)
            code = result.get("status_code")
            available = code is not None and int(code) < 500
            return {"available": available, "status_code": code,
                    "latency_ms": result.get("latency_ms"),
                    "tls_days_left": result.get("tls_days_left"),
                    "dns_fingerprint": dns_fingerprint, "addresses": addresses,
                    "protocol": "https" if port == 443 else "http",
                    "error_type": None if available else "http_server_error"}
        except Exception as exc:
            errors.append(type(exc).__name__)
    return {"available": False, "status_code": None, "latency_ms": None,
            "tls_days_left": None, "dns_fingerprint": dns_fingerprint,
            "addresses": addresses, "protocol": None,
            "error_type": errors[-1] if errors else "unreachable"}


def _record_uptime(job: dict, probe: dict) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    job_id = job["id"]
    new_incidents = []
    with _connect() as con:
        previous = con.execute(
            "SELECT available,dns_fingerprint,tls_days_left FROM uptime_checks WHERE job_id=? ORDER BY id DESC LIMIT 1",
            (job_id,)).fetchone()
        con.execute("""INSERT INTO uptime_checks
            (job_id,checked_at,available,status_code,latency_ms,tls_days_left,dns_fingerprint,error_type)
            VALUES(?,?,?,?,?,?,?,?)""",
            (job_id, now, int(probe["available"]), probe.get("status_code"),
             probe.get("latency_ms"), probe.get("tls_days_left"),
             probe.get("dns_fingerprint"), probe.get("error_type")))
        if not probe["available"] and (not previous or previous["available"]):
            con.execute("""INSERT INTO incidents(job_id,opened_at,kind,severity,summary,evidence_json)
                VALUES(?,?,?,?,?,?)""",
                (job_id, now, "availability", "high",
                 f"{job['hostname']} is not responding to HTTP(S) health checks.",
                 json.dumps({k: probe.get(k) for k in ("status_code","latency_ms","error_type","protocol")})))
            new_incidents.append({"kind": "availability", "severity": "high", "summary": f"{job['hostname']} is not responding to HTTP(S) health checks."})
        elif probe["available"] and previous and not previous["available"]:
            con.execute("UPDATE incidents SET resolved_at=? WHERE job_id=? AND kind='availability' AND resolved_at IS NULL",
                        (now, job_id))
        if previous and previous["dns_fingerprint"] and previous["dns_fingerprint"] != probe.get("dns_fingerprint"):
            con.execute("""INSERT INTO incidents(job_id,opened_at,kind,severity,summary,evidence_json)
                VALUES(?,?,?,?,?,?)""",
                (job_id, now, "dns_change", "medium",
                 f"Public DNS records changed for {job['hostname']}.",
                 json.dumps({"previous_fingerprint": previous["dns_fingerprint"],
                             "current_fingerprint": probe.get("dns_fingerprint"),
                             "addresses": probe.get("addresses", [])})))
            new_incidents.append({"kind": "dns_change", "severity": "medium", "summary": f"Public DNS records changed for {job['hostname']}."})
        days = probe.get("tls_days_left")
        if days is not None and days <= 14:
            open_tls = con.execute("SELECT 1 FROM incidents WHERE job_id=? AND kind='tls_expiry' AND resolved_at IS NULL",
                                   (job_id,)).fetchone()
            if not open_tls:
                con.execute("""INSERT INTO incidents(job_id,opened_at,kind,severity,summary,evidence_json)
                    VALUES(?,?,?,?,?,?)""",
                    (job_id, now, "tls_expiry", "high" if days <= 7 else "medium",
                     f"TLS certificate for {job['hostname']} expires in {days} days.",
                     json.dumps({"tls_days_left": days})))
                new_incidents.append({"kind": "tls_expiry", "severity": "high" if days <= 7 else "medium", "summary": f"TLS certificate for {job['hostname']} expires in {days} days."})
        elif days is not None and days > 14:
            con.execute("UPDATE incidents SET resolved_at=? WHERE job_id=? AND kind='tls_expiry' AND resolved_at IS NULL",
                        (now, job_id))
        con.execute("DELETE FROM uptime_checks WHERE job_id=? AND id NOT IN (SELECT id FROM uptime_checks WHERE job_id=? ORDER BY id DESC LIMIT 500)",
                    (job_id, job_id))
    return {"checked_at": now, **probe, "new_incidents": new_incidents}


def uptime_history(job_id: str, limit: int = 100) -> list[dict]:
    with _connect() as con:
        rows = con.execute("""SELECT checked_at,available,status_code,latency_ms,tls_days_left,error_type
            FROM uptime_checks WHERE job_id=? ORDER BY id DESC LIMIT ?""", (job_id, limit)).fetchall()
    return [dict(r) for r in rows]


def list_incidents(job_id: str | None = None, limit: int = 100) -> list[dict]:
    with _connect() as con:
        if job_id:
            rows = con.execute("""SELECT id,job_id,opened_at,resolved_at,kind,severity,summary,evidence_json
                FROM incidents WHERE job_id=? ORDER BY id DESC LIMIT ?""", (job_id, limit)).fetchall()
        else:
            rows = con.execute("""SELECT id,job_id,opened_at,resolved_at,kind,severity,summary,evidence_json
                FROM incidents ORDER BY id DESC LIMIT ?""", (limit,)).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        try: item["evidence"] = json.loads(item.pop("evidence_json"))
        except Exception: item["evidence"] = {}
        result.append(item)
    return result

def _notify(job: dict, run: dict, new_urgent: list[dict]):
    host = settings.smtp_host.strip()
    recipient = settings.alert_email.strip()
    sender = settings.smtp_from.strip()
    if not (host and recipient and sender):
        return False
    msg = EmailMessage()
    alert_type = "monitoring alert" if run.get("scope") == "uptime" else "security finding"
    msg["Subject"] = f"[CyberShield] {len(new_urgent)} new {alert_type}(s) on {job['hostname']}"
    msg["From"] = sender
    msg["To"] = recipient
    lines = [f"CyberShield detected new {alert_type}(s) on {job['hostname']}.", "",
             f"Scan completed: {run['finished_at']}", f"Scope: {job['scope']}", ""]
    for f in new_urgent[:20]:
        lines.extend([f"[{f.get('severity','').upper()}] {f.get('title','Finding')}",
                      str(f.get("recommendation", "Review the evidence and remediate."))[:1000], ""])
    lines.append("AI output is advisory. Verify evidence before taking action.")
    msg.set_content("\n".join(lines))
    port = settings.smtp_port
    user = settings.smtp_user
    password = settings.smtp_password
    with smtplib.SMTP(host, port, timeout=12) as smtp:
        smtp.ehlo()
        if settings.smtp_starttls:
            smtp.starttls()
            smtp.ehlo()
        if user:
            smtp.login(user, password)
        smtp.send_message(msg)
    return True


def _execute_job(job_id: str) -> dict:
    job = get_job(job_id)
    if not job or not job["enabled"]:
        raise ValueError("Monitoring job is not active.")
    if not allowed_target(job["hostname"]):
        raise ValueError("Target is no longer in the configured automation allowlist.")
    started = datetime.now(timezone.utc).isoformat()
    try:
        redteam = None
        if job["scope"] == "redteam":
            # A scheduled red-team run uses the full playbook: advanced checks,
            # ATT&CK mapping, paths, coverage and the advisory AI review.
            from app.redteam_agent import run_playbook
            redteam = run_playbook(job["hostname"], "red_team_agent", force_advanced=True)
            scan = {"hostname": job["hostname"],
                    "findings": redteam.get("findings", []),
                    "risk": redteam.get("risk"),
                    "attack_paths": redteam.get("attack_paths"),
                    "coverage": redteam.get("coverage"),
                    "redteam_run_id": redteam.get("run_id")}
            findings = scan["findings"]
        else:
            scan = run_safe_assessment(job["hostname"])
            findings = scan.get("findings", [])
            if job["scope"] == "deep":
                from app.va_deep import run_deep_va
                scan = run_deep_va(job["hostname"], "standard-scan", scan)
                findings = scan.get("findings", [])
        ai = None if redteam else run_agentic_analysis(job["hostname"], job["scope"], scan)
        result = {"hostname": job["hostname"], "scope": job["scope"], "scan": scan,
                  "agentic_assessment": ai, "automated": True}
        fingerprint = hashlib.sha256(json.dumps(sorted(f.get("fingerprint") or f.get("title", "") for f in findings)).encode()).hexdigest()
        previous = job.get("last_fingerprint")
        old_titles = set()
        if previous:
            with _connect() as con:
                row = con.execute("SELECT result_json FROM runs WHERE job_id=? AND status='completed' ORDER BY id DESC LIMIT 1", (job_id,)).fetchone()
            if row:
                try:
                    old_titles = {f.get("fingerprint") or f.get("title") for f in json.loads(row[0]).get("scan", {}).get("findings", [])}
                except Exception:
                    pass
        new_urgent = [f for f in findings if f.get("severity", "").lower() in ("critical", "high") and (f.get("fingerprint") or f.get("title")) not in old_titles]
        finished = datetime.now(timezone.utc).isoformat()
        urgent = sum(1 for f in findings if f.get("severity", "").lower() == "critical")
        high = sum(1 for f in findings if f.get("severity", "").lower() == "high")
        with _connect() as con:
            con.execute("INSERT INTO runs(job_id,started_at,finished_at,status,findings_count,critical_count,high_count,result_json) VALUES(?,?,?,?,?,?,?,?)",
                        (job_id, started, finished, "completed", len(findings), urgent, high, json.dumps(result, default=str)))
            con.execute("UPDATE jobs SET next_run=?,last_run=?,last_status=?,last_fingerprint=? WHERE id=?",
                        (time.time() + job["interval_hours"] * 3600, finished, "completed", fingerprint, job_id))
            # Keep the most recent 100 runs per asset to bound local storage growth.
            con.execute("DELETE FROM runs WHERE job_id=? AND id NOT IN (SELECT id FROM runs WHERE job_id=? ORDER BY id DESC LIMIT 100)",
                        (job_id, job_id))
        email_sent = False
        if new_urgent:
            try:
                email_sent = bool(_notify(job, {"finished_at": finished}, new_urgent))
            except Exception:
                log.exception("Alert notification failed for job %s", job_id)
        return {"job_id": job_id, "status": "completed", "findings": len(findings),
                "critical": urgent, "high": high, "new_urgent_findings": len(new_urgent),
                "email_alert_sent": email_sent, "finished_at": finished}
    except Exception as exc:
        finished = datetime.now(timezone.utc).isoformat()
        log.exception("Automated scan failed for job %s", job_id)
        with _connect() as con:
            con.execute("INSERT INTO runs(job_id,started_at,finished_at,status,findings_count,critical_count,high_count,result_json) VALUES(?,?,?,?,?,?,?,?)",
                        (job_id, started, finished, "failed", 0, 0, 0, json.dumps({"error": type(exc).__name__})))
            con.execute("UPDATE jobs SET next_run=?,last_run=?,last_status=? WHERE id=?",
                        (time.time() + min(job["interval_hours"], 6) * 3600, finished, "failed", job_id))
        return {"job_id": job_id, "status": "failed", "error": type(exc).__name__, "finished_at": finished}



def execute_job(job_id: str) -> dict:
    """Prevent scheduler/manual-trigger races from running the same asset concurrently."""
    with _LOCK:
        if job_id in _RUNNING_JOBS:
            return {"job_id": job_id, "status": "already_running"}
        _RUNNING_JOBS.add(job_id)
    try:
        return _execute_job(job_id)
    finally:
        with _LOCK:
            _RUNNING_JOBS.discard(job_id)



_RUNNING_UPTIME_JOBS: set[str] = set()


def execute_uptime_job(job_id: str) -> dict:
    """Run only the lightweight availability/TLS/DNS probe; independent of full VA cadence."""
    with _LOCK:
        if job_id in _RUNNING_UPTIME_JOBS:
            return {"job_id": job_id, "status": "already_running"}
        _RUNNING_UPTIME_JOBS.add(job_id)
    try:
        job = get_job(job_id)
        if not job or not job["enabled"]:
            return {"job_id": job_id, "status": "disabled"}
        if not allowed_target(job["hostname"]):
            raise ValueError("Target is no longer in the configured automation allowlist.")
        probe = _record_uptime(job, _uptime_probe(job["hostname"]))
        with _connect() as con:
            con.execute("UPDATE jobs SET next_uptime_run=? WHERE id=?",
                        (time.time() + job["uptime_interval_minutes"] * 60, job_id))
        incidents = probe.get("new_incidents", [])
        email_sent = False
        if incidents:
            try:
                email_sent = bool(_notify(job, {"finished_at": probe["checked_at"], "scope": "uptime"},
                    [{"severity": x["severity"], "title": x["kind"], "recommendation": x["summary"]} for x in incidents]))
            except Exception:
                log.exception("Uptime incident notification failed for job %s", job_id)
        return {"job_id": job_id, "status": "completed", "available": probe["available"],
                "status_code": probe.get("status_code"), "latency_ms": probe.get("latency_ms"),
                "tls_days_left": probe.get("tls_days_left"), "new_incidents": len(incidents),
                "email_alert_sent": email_sent, "checked_at": probe["checked_at"]}
    except Exception as exc:
        log.exception("Uptime monitor failed for job %s", job_id)
        with _connect() as con:
            con.execute("UPDATE jobs SET next_uptime_run=? WHERE id=?", (time.time() + 300, job_id))
        return {"job_id": job_id, "status": "failed", "error": type(exc).__name__}
    finally:
        with _LOCK:
            _RUNNING_UPTIME_JOBS.discard(job_id)


def run_due_uptime_once():
    with _connect() as con:
        due = [r[0] for r in con.execute(
            "SELECT id FROM jobs WHERE enabled=1 AND next_uptime_run<=? ORDER BY next_uptime_run LIMIT 10",
            (time.time(),)).fetchall()]
    return [execute_uptime_job(job_id) for job_id in due]

def run_due_jobs_once():
    with _connect() as con:
        due = [r[0] for r in con.execute("SELECT id FROM jobs WHERE enabled=1 AND next_run<=? ORDER BY next_run LIMIT 2", (time.time(),)).fetchall()]
    return [execute_job(job_id) for job_id in due]


def _worker():
    while not _STOP.is_set():
        try:
            run_due_uptime_once()
            run_due_jobs_once()
        except Exception:
            log.exception("Automation scheduler cycle failed")
        _STOP.wait(15)


def start_worker():
    global _THREAD
    if not enabled():
        log.warning("Automation scheduler disabled: set token and allowed domains")
        return
    init_db()
    if _THREAD and _THREAD.is_alive():
        return
    _STOP.clear()
    _THREAD = threading.Thread(target=_worker, name="cybershield-scheduler", daemon=True)
    _THREAD.start()


def stop_worker():
    _STOP.set()
    if _THREAD and _THREAD.is_alive():
        _THREAD.join(timeout=3)
