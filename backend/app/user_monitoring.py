"""Per-user website monitoring with Telegram and optional email notifications."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import socket
import sqlite3
import ssl
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlencode

import httpx

from app import db
from app import two_factor
from app.config import settings
from app.scanner import UnsafeTarget, normalize_hostname, resolve_public, run_safe_assessment, _probe, _probe_get, detect_cms
from app.asset_snapshot import SNAPSHOT_PORTS, build_snapshot, diff_snapshots

SESSION_COOKIE = "monitor_session"
OAUTH_STATE_COOKIE = "monitor_oauth_state"
OAUTH_NEXT_COOKIE = "monitor_oauth_next"
OAUTH_STATE_MINUTES = 10
SESSION_DAYS = 30
GUEST_EMAIL_DOMAIN = "guest.cybersoftshield.com"
MAGIC_MINUTES = 15
PASSWORD_RESET_MINUTES = 30
PASSWORD_MIN_LENGTH = 12
# OWASP's current floor for PBKDF2-HMAC-SHA256. Stored hashes keep their own
# count, so older passwords still verify.
PASSWORD_ITERATIONS = 600_000
DEVICE_CODE_MINUTES = 10
DEVICE_POLL_SECONDS = 3
TWO_FACTOR_MINUTES = 10
TWO_FACTOR_MAX_ATTEMPTS = 5
RECOVERY_CODE_COUNT = 10
TELEGRAM_LINK_MINUTES = 10
MAX_MONITORS_PER_USER = 25
CHECKS = {"up_down", "ssl_expiry", "content_changed", "dns_change", "scheduled_scan", "response_slow", "asset_change"}
NOTIFICATION_CHANNELS = {"telegram", "email", "both", "off"}
SSL_REMINDER_DAYS = (90, 30, 14, 7, 1)
SLOW_RESPONSE_MS_DEFAULT = 3000
VERIFY_TXT_PREFIX = "_cybershield-challenge"
VERIFY_VALUE_PREFIX = "cybershield-verify="
DOMAIN_CODE_MINUTES = 15
DOMAIN_CODE_MAX_ATTEMPTS = 5
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")

_DB = settings.automation_db
_LOCK = threading.RLock()
_STOP = threading.Event()
_THREAD: threading.Thread | None = None
_LOGIN_RATE: dict[str, list[float]] = {}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _connect():
    return db.connect(_DB)


def init_db():
    with _connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS user_monitoring_users (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL,
          verified_at TEXT,
          notification_channel TEXT NOT NULL DEFAULT 'email',
          telegram_chat_id TEXT,
          telegram_link_code TEXT,
          telegram_link_expires_at REAL,
          telegram_verified_at TEXT
        );
        CREATE TABLE IF NOT EXISTS user_monitoring_magic_links (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL,
          expires_at REAL NOT NULL,
          used_at TEXT,
          FOREIGN KEY(user_id) REFERENCES user_monitoring_users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_magic_expiry
          ON user_monitoring_magic_links(expires_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_password_resets (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL,
          expires_at REAL NOT NULL,
          used_at TEXT,
          FOREIGN KEY(user_id) REFERENCES user_monitoring_users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_reset_expiry
          ON user_monitoring_password_resets(expires_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_recovery_codes (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          code_hash TEXT NOT NULL,
          created_at TEXT NOT NULL,
          used_at TEXT,
          FOREIGN KEY(user_id) REFERENCES user_monitoring_users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_recovery_user
          ON user_monitoring_recovery_codes(user_id);
        CREATE TABLE IF NOT EXISTS user_monitoring_2fa_challenges (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL,
          expires_at REAL NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          used_at TEXT,
          FOREIGN KEY(user_id) REFERENCES user_monitoring_users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_2fa_expiry
          ON user_monitoring_2fa_challenges(expires_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_auth_attempts (
          id TEXT PRIMARY KEY,
          key TEXT NOT NULL,
          created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_auth_attempts
          ON user_monitoring_auth_attempts(key, created_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_sessions (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL,
          expires_at REAL NOT NULL,
          FOREIGN KEY(user_id) REFERENCES user_monitoring_users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_session_expiry
          ON user_monitoring_sessions(expires_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_monitors (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          name TEXT NOT NULL,
          hostname TEXT NOT NULL,
          check_path TEXT NOT NULL DEFAULT '/',
          checks_json TEXT NOT NULL DEFAULT '[]',
          interval_minutes INTEGER NOT NULL DEFAULT 40,
          scan_interval_hours INTEGER NOT NULL DEFAULT 168,
          response_threshold_ms INTEGER NOT NULL DEFAULT 3000,
          enabled INTEGER NOT NULL DEFAULT 1,
          confirmed_authorised INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL,
          last_checked_at TEXT,
          next_check_at REAL NOT NULL,
          next_scan_at REAL NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          last_error TEXT,
          ssl_days_left INTEGER,
          ssl_expires_at TEXT,
          content_fingerprint TEXT,
          dns_fingerprint TEXT,
          scan_fingerprint TEXT,
          last_latency_ms INTEGER,
          FOREIGN KEY(user_id) REFERENCES user_monitoring_users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_due
          ON user_monitoring_monitors(enabled,next_check_at);
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_scan_due
          ON user_monitoring_monitors(enabled,next_scan_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_incidents (
          id TEXT PRIMARY KEY,
          monitor_id TEXT NOT NULL,
          user_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          severity TEXT NOT NULL,
          summary TEXT NOT NULL,
          evidence_json TEXT NOT NULL DEFAULT '{}',
          opened_at TEXT NOT NULL,
          resolved_at TEXT,
          notification_status TEXT NOT NULL DEFAULT 'pending',
          notification_detail TEXT NOT NULL DEFAULT '',
          FOREIGN KEY(monitor_id) REFERENCES user_monitoring_monitors(id),
          FOREIGN KEY(user_id) REFERENCES user_monitoring_users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_incidents_monitor
          ON user_monitoring_incidents(monitor_id,id DESC);
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_incidents_user
          ON user_monitoring_incidents(user_id,id DESC);
        CREATE TABLE IF NOT EXISTS user_monitoring_asset_snapshots (
          monitor_id TEXT PRIMARY KEY,
          snapshot_json TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          FOREIGN KEY(monitor_id) REFERENCES user_monitoring_monitors(id)
        );
        CREATE TABLE IF NOT EXISTS user_monitoring_domain_codes (
          monitor_id TEXT PRIMARY KEY,
          email TEXT NOT NULL,
          code_hash TEXT NOT NULL,
          created_at TEXT NOT NULL,
          expires_at REAL NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          FOREIGN KEY(monitor_id) REFERENCES user_monitoring_monitors(id)
        );
        CREATE TABLE IF NOT EXISTS user_monitoring_device_codes (
          id TEXT PRIMARY KEY,
          device_hash TEXT NOT NULL UNIQUE,
          user_code TEXT NOT NULL UNIQUE,
          user_id TEXT,
          created_at TEXT NOT NULL,
          expires_at REAL NOT NULL,
          approved_at TEXT,
          consumed_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_device_expiry
          ON user_monitoring_device_codes(expires_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_scan_usage (
          user_id TEXT PRIMARY KEY,
          scans INTEGER NOT NULL DEFAULT 0,
          first_scan_at TEXT NOT NULL,
          last_scan_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES user_monitoring_users(id)
        );
        CREATE TABLE IF NOT EXISTS user_monitoring_access_requests (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL,
          feature TEXT NOT NULL,
          note TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_access_created
          ON user_monitoring_access_requests(created_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_admin_audit (
          id TEXT PRIMARY KEY,
          admin_email TEXT NOT NULL,
          action TEXT NOT NULL,
          target TEXT NOT NULL DEFAULT '',
          detail TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_admin_audit_created
          ON user_monitoring_admin_audit(created_at);
        CREATE TABLE IF NOT EXISTS user_monitoring_downloads (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL DEFAULT '',
          email TEXT NOT NULL DEFAULT '',
          platform TEXT NOT NULL DEFAULT '',
          file TEXT NOT NULL DEFAULT '',
          ip TEXT NOT NULL DEFAULT '',
          user_agent TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_user_monitoring_downloads_created
          ON user_monitoring_downloads(created_at);
        """)
        _migrate_columns(con)


def _table_columns(con, table: str) -> set[str]:
    return {row[1] for row in con.execute(f"PRAGMA table_info({table})")}


def _add_columns(con, table: str, columns: dict[str, str]) -> list[str]:
    existing = _table_columns(con, table)
    added = []
    for name, ddl in columns.items():
        if name not in existing:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
            added.append(name)
    return added


def _migrate_columns(con):
    added = _add_columns(con, "user_monitoring_monitors", {
        "verification_token": "TEXT",
        "verified_at": "TEXT",
        "verification_method": "TEXT",
    })
    if "verified_at" in added:
        # Monitors created before verification existed were already explicitly authorised.
        con.execute(
            "UPDATE user_monitoring_monitors SET verified_at=created_at, verification_method='legacy' WHERE verified_at IS NULL"
        )
    _add_columns(con, "user_monitoring_users", {
        "plan": "TEXT NOT NULL DEFAULT 'free'",
        "plan_status": "TEXT NOT NULL DEFAULT 'inactive'",
        "plan_period_end": "REAL",
        "stripe_customer_id": "TEXT",
        "stripe_subscription_id": "TEXT",
        "guest_expires_at": "REAL",
        "password_hash": "TEXT",
        "role": "TEXT NOT NULL DEFAULT 'user'",
        "disabled_at": "TEXT",
        "totp_secret": "TEXT",
        "totp_enabled_at": "TEXT",
        "totp_last_step": "INTEGER NOT NULL DEFAULT 0",
    })


def _public_user(row: sqlite3.Row | dict) -> dict:
    data = dict(row)
    return {
        "id": data["id"],
        "email": data["email"],
        "created_at": data["created_at"],
        "notification_channel": data["notification_channel"],
        "telegram_connected": bool(data.get("telegram_chat_id")),
        "telegram_verified_at": data.get("telegram_verified_at"),
        "is_guest": bool(data.get("guest_expires_at")),
        "guest_expires_at": data.get("guest_expires_at"),
        "role": data.get("role") or "user",
        "disabled": bool(data.get("disabled_at")),
        "two_factor": bool(data.get("totp_enabled_at")),
        "is_admin": (
            not data.get("guest_expires_at")
            and not data.get("disabled_at")
            and (
                (data.get("email") or "").strip().lower() in admin_allowed_emails()
                or (data.get("role") or "user").strip().lower() == "admin"
            )
        ),
    }


def _monitor_out(row: sqlite3.Row | dict) -> dict:
    checks = json.loads(row["checks_json"] or "[]")
    return {
        "id": row["id"],
        "name": row["name"],
        "hostname": row["hostname"],
        "check_path": row["check_path"],
        "checks": checks,
        "interval_minutes": row["interval_minutes"],
        "scan_interval_hours": row["scan_interval_hours"],
        "response_threshold_ms": row["response_threshold_ms"],
        "enabled": bool(row["enabled"]),
        "created_at": row["created_at"],
        "last_checked_at": row["last_checked_at"],
        "next_check_at": row["next_check_at"],
        "next_scan_at": row["next_scan_at"],
        "status": row["status"],
        "last_error": row["last_error"],
        "ssl_days_left": row["ssl_days_left"],
        "ssl_expires_at": row["ssl_expires_at"],
        "last_latency_ms": row["last_latency_ms"],
        "verified": bool(row["verified_at"]),
        "verified_at": row["verified_at"],
        "verification_method": row["verification_method"],
        "verification": {
            "dns_name": f"{VERIFY_TXT_PREFIX}.{row['hostname']}",
            "dns_value": f"{VERIFY_VALUE_PREFIX}{row['verification_token']}" if row["verification_token"] else None,
            "email_domain": row["hostname"],
        },
    }


def _incident_out(row: sqlite3.Row | dict) -> dict:
    try:
        evidence = json.loads(row["evidence_json"] or "{}")
    except Exception:
        evidence = {}
    try:
        notification_detail = json.loads(row["notification_detail"] or "[]")
    except Exception:
        notification_detail = []
    return {
        "id": row["id"],
        "monitor_id": row["monitor_id"],
        "kind": row["kind"],
        "severity": row["severity"],
        "summary": row["summary"],
        "evidence": evidence,
        "opened_at": row["opened_at"],
        "resolved_at": row["resolved_at"],
        "notification_status": row["notification_status"],
        "notification_detail": notification_detail,
    }


def _valid_email(value: str) -> bool:
    value = value.strip().lower()
    return len(value) <= 320 and bool(EMAIL_RE.fullmatch(value))


AUTH_ATTEMPT_LIMIT = 3
AUTH_ATTEMPT_WINDOW_SECONDS = 15 * 60


def _rate_limited(key: str) -> bool:
    """Count recent attempts for a key in memory and in the shared database.

    The database part matters on serverless hosting, where each instance has
    its own memory and an in-memory counter alone would be easy to bypass.
    """
    now = time.time()
    window_start = now - AUTH_ATTEMPT_WINDOW_SECONDS
    attempts = [x for x in _LOGIN_RATE.get(key, []) if x > window_start]
    _LOGIN_RATE[key] = attempts
    if len(attempts) >= AUTH_ATTEMPT_LIMIT:
        return True
    try:
        with _connect() as con:
            con.execute("DELETE FROM user_monitoring_auth_attempts WHERE created_at<?", (window_start,))
            row = con.execute(
                "SELECT COUNT(*) AS n FROM user_monitoring_auth_attempts WHERE key=? AND created_at>?",
                (key, window_start),
            ).fetchone()
            if int(row["n"] if row else 0) >= AUTH_ATTEMPT_LIMIT:
                return True
            con.execute(
                "INSERT INTO user_monitoring_auth_attempts(id,key,created_at) VALUES(?,?,?)",
                (uuid.uuid4().hex, key, now),
            )
    except Exception:  # never let the limiter itself block sign-in
        pass
    attempts.append(now)
    return False


def _send_email(recipient: str, subject: str, body: str, reply_to: str = "") -> bool:
    host = settings.smtp_host.strip()
    sender = settings.smtp_from.strip()
    if not (host and sender and recipient.strip()):
        return False
    if settings.smtp_user.strip() and not settings.smtp_password.strip():
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient
    if reply_to.strip():
        msg["Reply-To"] = reply_to.strip()
    msg.set_content(body)
    try:
        with smtplib.SMTP(host, settings.smtp_port, timeout=12) as smtp:
            smtp.ehlo()
            if settings.smtp_starttls:
                smtp.starttls()
                smtp.ehlo()
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)
        return True
    except Exception:
        return False


def telegram_configured() -> bool:
    return bool(settings.telegram_bot_token.strip())


def email_configured() -> bool:
    if not (settings.smtp_host.strip() and settings.smtp_from.strip()):
        return False
    return not settings.smtp_user.strip() or bool(settings.smtp_password.strip())


def send_telegram(chat_id: str, text: str) -> bool:
    token = settings.telegram_bot_token.strip()
    if not (token and chat_id.strip() and text.strip()):
        return False
    try:
        response = httpx.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True},
            timeout=12,
        )
        response.raise_for_status()
        body = response.json()
        return body.get("ok") is True
    except Exception:
        return False


def request_magic_link(email: str) -> dict:
    init_db()
    email = email.strip().lower()
    if not _valid_email(email):
        raise ValueError("Enter a valid email address.")
    if _rate_limited(email):
        raise ValueError("Too many login requests. Wait a few minutes and try again.")

    user_id = uuid.uuid4().hex
    admin_account = email in admin_allowed_emails()
    with _connect() as con:
        existing = con.execute("SELECT id, role FROM user_monitoring_users WHERE email=?", (email,)).fetchone()
        if existing:
            user_id = existing["id"]
            admin_account = admin_account or (existing["role"] or "user").strip().lower() == "admin"
        else:
            con.execute(
                "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
                (user_id, email, _now_iso(), "email"),
            )
        token = secrets.token_urlsafe(32)
        con.execute(
            """INSERT INTO user_monitoring_magic_links
               (id,user_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?)""",
            (uuid.uuid4().hex, user_id, _sha(token), _now_iso(), time.time() + MAGIC_MINUTES * 60),
        )

    base = (settings.frontend_origin or "http://localhost:3000").rstrip("/")
    page = "admin" if admin_account else "monitor"
    link = f"{base}/{page}.html?magic={token}"
    where = "your admin dashboard" if admin_account else "website monitoring"
    body = (
        f"Sign in to {where}\n\n"
        f"Use this one-time link: {link}\n\n"
        f"It expires in {MAGIC_MINUTES} minutes. If you did not request it, ignore this email."
    )
    email_sent = _send_email(email, "Sign in to website monitoring", body)
    result: dict[str, Any] = {"ok": True, "email_sent": email_sent, "expires_in_minutes": MAGIC_MINUTES}
    if not email_sent and settings.app_env != "production":
        result["development_link"] = link
    return result


def verify_magic_link(token: str) -> tuple[dict, str]:
    init_db()
    token = token.strip()
    if not token:
        raise ValueError("Missing login link token.")
    token_hash = _sha(token)
    now = time.time()
    with _connect() as con:
        link = con.execute(
            """SELECT * FROM user_monitoring_magic_links
               WHERE token_hash=? AND used_at IS NULL AND expires_at>?""",
            (token_hash, now),
        ).fetchone()
        if not link:
            raise ValueError("This login link is invalid, expired, or already used.")
        user = con.execute("SELECT * FROM user_monitoring_users WHERE id=?", (link["user_id"],)).fetchone()
        if not user:
            raise ValueError("User not found.")
        if user["disabled_at"]:
            raise ValueError("This account is disabled. Contact the administrator.")
        con.execute("UPDATE user_monitoring_magic_links SET used_at=? WHERE id=?", (_now_iso(), link["id"]))
    return _create_session(link["user_id"])


class SecondFactorRequired(Exception):
    """The first factor was correct, but a two-factor code is still needed."""

    def __init__(self, user: dict, challenge: str):
        super().__init__("Two-factor code required.")
        self.user = user
        self.challenge = challenge


def _new_2fa_challenge(con, user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    con.execute("DELETE FROM user_monitoring_2fa_challenges WHERE expires_at<?", (now - 86400,))
    con.execute(
        """INSERT INTO user_monitoring_2fa_challenges
           (id,user_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?)""",
        (uuid.uuid4().hex, user_id, _sha(token), _now_iso(), now + TWO_FACTOR_MINUTES * 60),
    )
    return token


def _create_session(user_id: str, ttl_seconds: int | None = None, second_factor_checked: bool = False) -> tuple[dict, str]:
    session_token = secrets.token_urlsafe(32)
    challenge = ""
    with _connect() as con:
        existing = con.execute(
            "SELECT disabled_at, totp_enabled_at FROM user_monitoring_users WHERE id=?", (user_id,)
        ).fetchone()
        if existing and existing["disabled_at"]:
            raise ValueError("This account is disabled. Contact the administrator.")
        if existing and existing["totp_enabled_at"] and not second_factor_checked:
            challenge = _new_2fa_challenge(con, user_id)
            user = con.execute("SELECT * FROM user_monitoring_users WHERE id=?", (user_id,)).fetchone()
        else:
            con.execute(
                """INSERT INTO user_monitoring_sessions
                   (id,user_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?)""",
                (uuid.uuid4().hex, user_id, _sha(session_token), _now_iso(), time.time() + (ttl_seconds or SESSION_DAYS * 86400)),
            )
            con.execute("UPDATE user_monitoring_users SET verified_at=? WHERE id=?", (_now_iso(), user_id))
            user = con.execute("SELECT * FROM user_monitoring_users WHERE id=?", (user_id,)).fetchone()
    if not user:
        raise ValueError("User not found.")
    if challenge:
        raise SecondFactorRequired(_public_user(user), challenge)
    return _public_user(user), session_token


def _hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt}${digest.hex()}"


def _check_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt, expected = (stored or "").split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), expected)


# A well-formed hash with an impossible value: checked for unknown emails so the
# response time does not reveal whether an account exists.
_DUMMY_PASSWORD_HASH = "pbkdf2_sha256$%d$%s$%s" % (PASSWORD_ITERATIONS, "00" * 16, "00" * 32)


def _check_password_strength(password: str):
    password = password or ""
    if len(password) < PASSWORD_MIN_LENGTH:
        raise ValueError("Use a password of at least %d characters." % PASSWORD_MIN_LENGTH)
    if len(password) > 200:
        raise ValueError("Use a password of at most 200 characters.")


def password_login(email: str, password: str) -> tuple[dict, str]:
    """Sign in with an email and the password an admin set for that account."""
    init_db()
    email = (email or "").strip().lower()
    if not _valid_email(email):
        raise ValueError("Enter a valid email address.")
    if _rate_limited("password:" + email):
        raise ValueError("Too many login attempts. Wait a few minutes and try again.")
    with _connect() as con:
        row = con.execute("SELECT * FROM user_monitoring_users WHERE email=?", (email,)).fetchone()
    stored = row["password_hash"] if row and row["password_hash"] else _DUMMY_PASSWORD_HASH
    correct = _check_password(password or "", stored)
    if not row or not row["password_hash"] or not correct:
        raise ValueError("Email or password is not correct.")
    if row["guest_expires_at"] and row["guest_expires_at"] <= time.time():
        raise ValueError("This guest account has expired.")
    if row["disabled_at"]:
        raise ValueError("This account is disabled. Contact the administrator.")
    return _create_session(row["id"])


def request_password_reset(email: str) -> dict:
    """Email a one-time password reset link.

    The answer is the same whether or not the account exists, so the form
    cannot be used to find out who has an account here.
    """
    init_db()
    email = (email or "").strip().lower()
    if not _valid_email(email):
        raise ValueError("Enter a valid email address.")
    if _rate_limited("reset:" + email):
        raise ValueError("Too many reset requests. Wait a few minutes and try again.")
    token = secrets.token_urlsafe(32)
    with _connect() as con:
        con.execute("DELETE FROM user_monitoring_password_resets WHERE expires_at<?", (time.time() - 86400,))
        user = con.execute(
            "SELECT id, disabled_at, role FROM user_monitoring_users WHERE email=?", (email,)
        ).fetchone()
        if user and not user["disabled_at"]:
            con.execute(
                "UPDATE user_monitoring_password_resets SET used_at=? WHERE user_id=? AND used_at IS NULL",
                (_now_iso(), user["id"]),
            )
            con.execute(
                """INSERT INTO user_monitoring_password_resets
                   (id,user_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?)""",
                (uuid.uuid4().hex, user["id"], _sha(token), _now_iso(),
                 time.time() + PASSWORD_RESET_MINUTES * 60),
            )
    result = {
        "ok": True,
        "message": "If that email has an account, a reset link was sent.",
    }
    if user and not user["disabled_at"]:
        base = (settings.frontend_origin or "http://localhost:3000").rstrip("/")
        admin_account = (
            email in admin_allowed_emails()
            or (user["role"] or "user").strip().lower() == "admin"
        )
        page = "admin" if admin_account else "monitor"
        link = f"{base}/{page}.html?reset={token}"
        body = (
            "Reset your CyberShield password\n\n"
            f"Open this one-time link to choose a new password: {link}\n\n"
            f"It expires in {PASSWORD_RESET_MINUTES} minutes. If you did not ask for it, "
            "ignore this email and your password stays the same."
        )
        result["email_sent"] = _send_email(email, "Reset your CyberShield password", body)
        if not result["email_sent"] and settings.app_env != "production":
            result["development_link"] = link
    else:
        result["email_sent"] = False
    return result


def reset_password(token: str, new_password: str) -> tuple[dict, str]:
    """Use a one-time reset token to set a new password and sign the user in."""
    init_db()
    token = (token or "").strip()
    if not token:
        raise ValueError("Missing reset token.")
    _check_password_strength(new_password)
    now = time.time()
    with _connect() as con:
        link = con.execute(
            """SELECT * FROM user_monitoring_password_resets
               WHERE token_hash=? AND used_at IS NULL AND expires_at>?""",
            (_sha(token), now),
        ).fetchone()
        if not link:
            raise ValueError("This reset link is invalid, expired, or already used.")
        user = con.execute("SELECT * FROM user_monitoring_users WHERE id=?", (link["user_id"],)).fetchone()
        if not user:
            raise ValueError("This reset link is invalid, expired, or already used.")
        if user["disabled_at"]:
            raise ValueError("This account is disabled. Contact the administrator.")
        con.execute("UPDATE user_monitoring_password_resets SET used_at=? WHERE id=?", (_now_iso(), link["id"]))
        con.execute(
            "UPDATE user_monitoring_users SET password_hash=? WHERE id=?",
            (_hash_password(new_password), user["id"]),
        )
        # A reset also signs out every other device that used the old password.
        con.execute("DELETE FROM user_monitoring_sessions WHERE user_id=?", (user["id"],))
    return _create_session(user["id"])


def _verify_second_factor(con, user_id: str, code: str) -> bool:
    """Check a TOTP code or a one-time recovery code and burn what was used."""
    row = con.execute(
        "SELECT totp_secret, totp_enabled_at, totp_last_step FROM user_monitoring_users WHERE id=?",
        (user_id,),
    ).fetchone()
    if not row or not row["totp_enabled_at"]:
        return False
    code = (code or "").strip()
    step = two_factor.verify(row["totp_secret"], code, last_step=row["totp_last_step"] or 0)
    if step is not None:
        updated = con.execute(
            "UPDATE user_monitoring_users SET totp_last_step=? WHERE id=? AND totp_last_step<?",
            (step, user_id, step),
        )
        if updated.rowcount:
            return True
    normalized = two_factor.normalize_recovery_code(code)
    if len(normalized) < 8:
        return False
    recovery = con.execute(
        "SELECT id FROM user_monitoring_recovery_codes WHERE user_id=? AND code_hash=? AND used_at IS NULL",
        (user_id, _sha(normalized)),
    ).fetchone()
    if not recovery:
        return False
    con.execute("UPDATE user_monitoring_recovery_codes SET used_at=? WHERE id=?", (_now_iso(), recovery["id"]))
    return True


def complete_two_factor(challenge: str, code: str) -> tuple[dict, str]:
    """Exchange a first-factor challenge plus a second factor for a session."""
    init_db()
    token = (challenge or "").strip()
    if not token:
        raise ValueError("Missing sign-in request. Sign in again.")
    now = time.time()
    failure = ""
    with _connect() as con:
        row = con.execute(
            """SELECT * FROM user_monitoring_2fa_challenges
               WHERE token_hash=? AND used_at IS NULL AND expires_at>?""",
            (_sha(token), now),
        ).fetchone()
        if not row:
            raise ValueError("This sign-in request expired. Sign in again.")
        if int(row["attempts"] or 0) >= TWO_FACTOR_MAX_ATTEMPTS:
            raise ValueError("Too many incorrect codes. Sign in again.")
        user_id = ""
        if _verify_second_factor(con, row["user_id"], code):
            con.execute("UPDATE user_monitoring_2fa_challenges SET used_at=? WHERE id=?", (_now_iso(), row["id"]))
            user_id = row["user_id"]
        else:
            con.execute("UPDATE user_monitoring_2fa_challenges SET attempts=attempts+1 WHERE id=?", (row["id"],))
            failure = "That code is not correct."
    if failure:
        raise ValueError(failure)
    return _create_session(user_id, second_factor_checked=True)


def two_factor_status(user_id: str) -> dict:
    init_db()
    with _connect() as con:
        row = con.execute("SELECT totp_enabled_at FROM user_monitoring_users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise ValueError("Account not found.")
        remaining = con.execute(
            "SELECT COUNT(*) AS n FROM user_monitoring_recovery_codes WHERE user_id=? AND used_at IS NULL",
            (user_id,),
        ).fetchone()["n"]
    return {"enabled": bool(row["totp_enabled_at"]), "recovery_codes_remaining": int(remaining or 0)}


def start_two_factor_setup(user_id: str) -> dict:
    """Create a pending secret and the QR/otpauth data. Nothing is enforced yet."""
    init_db()
    with _connect() as con:
        row = con.execute("SELECT email, totp_enabled_at FROM user_monitoring_users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise ValueError("Account not found.")
        if row["totp_enabled_at"]:
            raise ValueError("Two-factor authentication is already on. Turn it off first to set it up again.")
        secret = two_factor.generate_secret()
        con.execute(
            "UPDATE user_monitoring_users SET totp_secret=?, totp_last_step=0 WHERE id=?", (secret, user_id)
        )
    uri = two_factor.provisioning_uri(secret, row["email"])
    return {"secret": secret, "otpauth_uri": uri, "qr": two_factor.qr_data_uri(uri)}


def enable_two_factor(user_id: str, code: str) -> dict:
    """Confirm the setup with a code, then return one-time recovery codes."""
    init_db()
    codes = two_factor.new_recovery_codes(RECOVERY_CODE_COUNT)
    with _connect() as con:
        row = con.execute(
            "SELECT totp_secret, totp_enabled_at FROM user_monitoring_users WHERE id=?", (user_id,)
        ).fetchone()
        if not row:
            raise ValueError("Account not found.")
        if row["totp_enabled_at"]:
            raise ValueError("Two-factor authentication is already on.")
        if not row["totp_secret"]:
            raise ValueError("Start the two-factor setup first.")
        step = two_factor.verify(row["totp_secret"], code, last_step=0)
        if step is None:
            raise ValueError("That code is not correct. Check the app and try again.")
        con.execute(
            "UPDATE user_monitoring_users SET totp_enabled_at=?, totp_last_step=0 WHERE id=?",
            (_now_iso(), user_id),
        )
        con.execute("DELETE FROM user_monitoring_recovery_codes WHERE user_id=?", (user_id,))
        for recovery in codes:
            con.execute(
                "INSERT INTO user_monitoring_recovery_codes(id,user_id,code_hash,created_at) VALUES(?,?,?,?)",
                (uuid.uuid4().hex, user_id, _sha(two_factor.normalize_recovery_code(recovery)), _now_iso()),
            )
    return {"enabled": True, "recovery_codes": codes}


def disable_two_factor(user_id: str, code: str) -> dict:
    """Turn two-factor off, but only with a valid code or recovery code."""
    init_db()
    failure = ""
    with _connect() as con:
        row = con.execute("SELECT totp_enabled_at FROM user_monitoring_users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise ValueError("Account not found.")
        if not row["totp_enabled_at"]:
            raise ValueError("Two-factor authentication is not on.")
        if _verify_second_factor(con, user_id, code):
            con.execute(
                "UPDATE user_monitoring_users SET totp_secret=NULL, totp_enabled_at=NULL, totp_last_step=0 WHERE id=?",
                (user_id,),
            )
            con.execute("DELETE FROM user_monitoring_recovery_codes WHERE user_id=?", (user_id,))
        else:
            failure = "That code is not correct."
    if failure:
        raise ValueError(failure)
    return {"enabled": False}


def google_configured() -> bool:
    return bool(settings.google_client_id.strip() and settings.google_client_secret.strip())


def google_redirect_uri() -> str:
    return f"{(settings.frontend_origin or '').rstrip('/')}/api/user-monitoring/auth/google/callback"


def google_authorization_url(state: str) -> str:
    params = {
        "client_id": settings.google_client_id.strip(),
        "redirect_uri": google_redirect_uri(),
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "access_type": "online",
        "prompt": "select_account",
    }
    return f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}"


def sign_in_with_google(code: str, state: str, expected_state: str) -> tuple[dict, str]:
    """Exchange an OAuth code, read the verified Google email, and open a session."""
    if not google_configured():
        raise ValueError("Google sign-in is not configured.")
    if not (state and expected_state and hmac.compare_digest(state, expected_state)):
        raise ValueError("Invalid or expired Google sign-in request. Try again.")
    try:
        exchange = httpx.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": settings.google_client_id.strip(),
                "client_secret": settings.google_client_secret.strip(),
                "redirect_uri": google_redirect_uri(),
                "grant_type": "authorization_code",
            },
            timeout=15,
        )
        exchange.raise_for_status()
        access_token = exchange.json().get("access_token")
        if not access_token:
            raise ValueError("Google did not return an access token.")
        info = httpx.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=15,
        )
        info.raise_for_status()
        profile = info.json()
    except httpx.HTTPError as exc:
        raise ValueError("Google sign-in failed. Try again.") from exc
    email = str(profile.get("email") or "").strip().lower()
    if profile.get("email_verified") is not True or not _valid_email(email):
        raise ValueError("This Google account has no verified email address.")
    with _connect() as con:
        row = con.execute("SELECT id, disabled_at FROM user_monitoring_users WHERE email=?", (email,)).fetchone()
        if row:
            if row["disabled_at"]:
                raise ValueError("This account is disabled. Contact the administrator.")
            user_id = row["id"]
        else:
            user_id = uuid.uuid4().hex
            con.execute(
                "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel) VALUES(?,?,?,?)",
                (user_id, email, _now_iso(), "email"),
            )
    return _create_session(user_id)


def guest_access_enabled() -> bool:
    return bool(settings.guest_access_enabled)


def guest_session_seconds() -> int:
    return max(int(settings.guest_session_minutes), 1) * 60


def is_guest(user: dict | None) -> bool:
    return bool(user) and bool(user.get("guest_expires_at"))


def admin_allowed_emails() -> set[str]:
    raw = (settings.admin_emails or "").split(",")
    return {value.strip().lower() for value in raw if value.strip()}


def is_admin(user: dict | None) -> bool:
    """A signed-in, non-guest, non-disabled account is an admin by env list or stored role."""
    if not user or user.get("is_guest") or user.get("disabled"):
        return False
    if (user.get("email") or "").strip().lower() in admin_allowed_emails():
        return True
    return (user.get("role") or "user").strip().lower() == "admin"


def cleanup_expired_guests() -> int:
    """Delete guest accounts whose window has passed, together with their data."""
    now = time.time()
    with _connect() as con:
        rows = con.execute(
            "SELECT id FROM user_monitoring_users WHERE guest_expires_at IS NOT NULL AND guest_expires_at<=?",
            (now,),
        ).fetchall()
    for row in rows:
        delete_account(row["id"])
    return len(rows)


def create_guest_account(ttl_minutes: int | None = None) -> tuple[dict, str]:
    """Create a temporary account with full access, no email, password or Google account."""
    if not guest_access_enabled():
        raise ValueError("Guest access is not available.")
    init_db()
    cleanup_expired_guests()
    ttl_seconds = guest_session_seconds() if ttl_minutes is None else max(int(ttl_minutes), 1) * 60
    email = f"guest-{secrets.token_hex(8)}@{GUEST_EMAIL_DOMAIN}"
    user_id = uuid.uuid4().hex
    with _connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_users(id,email,created_at,notification_channel,guest_expires_at) VALUES(?,?,?,?,?)",
            (user_id, email, _now_iso(), "off", time.time() + ttl_seconds),
        )
    return _create_session(user_id, ttl_seconds)


ACCESS_REQUEST_FEATURES = {
    "standard-scan": "Standard web scan",
    "advanced-scan": "Advanced web scan",
    "deep-scan": "Deep scan",
    "va-engagement": "VA engagement (vulnerability assessment)",
    "vapt-engagement": "VAPT engagement (assessment + penetration test)",
    "source-audit": "Source code audit",
    "zip-audit": "ZIP / source archive audit",
}


def create_access_request(email: str, feature: str, note: str = "") -> dict:
    """Store a request for a deeper scan and notify the operator privately.

    Only the requester's own address is echoed back. The operator address comes
    from server settings and is never returned to the caller.
    """
    init_db()
    email = (email or "").strip().lower()
    if not _valid_email(email):
        raise ValueError("Enter a valid email address.")
    key = (feature or "").strip().lower()
    label = ACCESS_REQUEST_FEATURES.get(key)
    if not label:
        raise ValueError("Choose what you want access to.")
    note = (note or "").strip()[:1000]
    with _connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_access_requests(id,email,feature,note,created_at) VALUES(?,?,?,?,?)",
            (uuid.uuid4().hex, email, key, note, _now_iso()),
        )
    owner = (settings.alert_email or settings.smtp_from or "").strip()
    email_sent = False
    if owner and email_configured():
        body = (
            "New access request\n\n"
            f"Requester: {email}\n"
            f"Feature: {label}\n"
            f"Note: {note or '(none)'}\n"
            f"Time: {_now_iso()}\n\n"
            "Reply to this email to reach the requester directly."
        )
        email_sent = _send_email(owner, f"Access request: {label} ({email})", body, reply_to=email)
    return {"ok": True, "email_sent": email_sent, "feature": label}


def _new_user_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    raw = "".join(secrets.choice(alphabet) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def start_device_code() -> dict:
    """Create a short code the desktop app shows and the signed-in website approves."""
    init_db()
    device_code = secrets.token_urlsafe(32)
    user_code = _new_user_code()
    now = time.time()
    with _connect() as con:
        con.execute("DELETE FROM user_monitoring_device_codes WHERE expires_at<=?", (now,))
        con.execute(
            "INSERT INTO user_monitoring_device_codes(id,device_hash,user_code,created_at,expires_at) VALUES(?,?,?,?,?)",
            (uuid.uuid4().hex, _sha(device_code), user_code, _now_iso(), now + DEVICE_CODE_MINUTES * 60),
        )
    origin = (settings.frontend_origin or "").rstrip("/")
    return {
        "device_code": device_code,
        "user_code": user_code,
        "verification_url": f"{origin}/monitor.html?{urlencode({'device': user_code})}",
        "expires_in": DEVICE_CODE_MINUTES * 60,
        "interval": DEVICE_POLL_SECONDS,
    }


def approve_device_code(user_code: str, user_id: str) -> dict:
    init_db()
    code = (user_code or "").strip().upper()
    now = time.time()
    with _connect() as con:
        row = con.execute(
            """SELECT * FROM user_monitoring_device_codes
               WHERE user_code=? AND consumed_at IS NULL AND expires_at>?""",
            (code, now),
        ).fetchone()
        if not row:
            raise ValueError("This sign-in code is invalid or expired. Start sign-in again in the desktop app.")
        if row["approved_at"]:
            raise ValueError("This sign-in code was already approved.")
        con.execute(
            "UPDATE user_monitoring_device_codes SET user_id=?, approved_at=? WHERE id=?",
            (user_id, _now_iso(), row["id"]),
        )
        email = con.execute("SELECT email FROM user_monitoring_users WHERE id=?", (user_id,)).fetchone()["email"]
    return {"approved": True, "email": email}


def poll_device_code(device_code: str) -> dict:
    init_db()
    if not device_code:
        raise ValueError("Missing sign-in code. Start sign-in again in the desktop app.")
    now = time.time()
    with _connect() as con:
        row = con.execute(
            "SELECT * FROM user_monitoring_device_codes WHERE device_hash=?", (_sha(device_code),)
        ).fetchone()
        if not row:
            raise ValueError("Unknown sign-in request. Start again in the desktop app.")
        if row["expires_at"] <= now:
            raise ValueError("This sign-in request expired. Start again in the desktop app.")
        if row["consumed_at"]:
            raise ValueError("This sign-in request was already used. Start again in the desktop app.")
        if not row["approved_at"]:
            return {"status": "pending", "interval": DEVICE_POLL_SECONDS}
        con.execute("UPDATE user_monitoring_device_codes SET consumed_at=? WHERE id=?", (_now_iso(), row["id"]))
        user_id = row["user_id"]
    # The desktop code was approved from an already authenticated (and, if
    # required, two-factor verified) session, so no second code is asked here.
    user, session_token = _create_session(user_id, second_factor_checked=True)
    return {"status": "approved", "session_token": session_token, "user": user}


def user_from_session(session_token: str) -> dict | None:
    if not session_token:
        return None
    init_db()
    with _connect() as con:
        row = con.execute(
            """SELECT u.* FROM user_monitoring_sessions s
               JOIN user_monitoring_users u ON u.id=s.user_id
               WHERE s.token_hash=? AND s.expires_at>?
                 AND u.disabled_at IS NULL
                 AND (u.guest_expires_at IS NULL OR u.guest_expires_at>?)""",
            (_sha(session_token), time.time(), time.time()),
        ).fetchone()
    return _public_user(row) if row else None


def destroy_session(session_token: str):
    if not session_token:
        return
    with _connect() as con:
        con.execute("DELETE FROM user_monitoring_sessions WHERE token_hash=?", (_sha(session_token),))


def destroy_other_sessions(user_id: str, keep_token: str):
    """End every session of an account except the one that keeps working now."""
    with _connect() as con:
        con.execute(
            "DELETE FROM user_monitoring_sessions WHERE user_id=? AND token_hash<>?",
            (user_id, _sha(keep_token or "")),
        )


def scans_used(user_id: str) -> int:
    init_db()
    with _connect() as con:
        row = con.execute(
            "SELECT scans FROM user_monitoring_scan_usage WHERE user_id=?", (user_id,)
        ).fetchone()
    return int(row["scans"]) if row else 0


def reserve_scan(user_id: str, limit: int) -> bool:
    """Atomically take one scan from the account's allowance. False when it is used up."""
    init_db()
    now = _now_iso()
    con = _connect()
    try:
        # One guarded upsert instead of read-then-write: the row lock makes it
        # atomic on Postgres, and SQLite's own lock serializes it locally.
        cur = con.execute(
            """INSERT INTO user_monitoring_scan_usage(user_id, scans, first_scan_at, last_scan_at)
               VALUES(?, 1, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET scans=user_monitoring_scan_usage.scans+1, last_scan_at=excluded.last_scan_at
               WHERE user_monitoring_scan_usage.scans < ?""",
            (user_id, now, now, limit),
        )
        if cur.rowcount == 0:
            con.rollback()
            return False
        con.commit()
        return True
    finally:
        con.close()


def refund_scan(user_id: str):
    with _connect() as con:
        con.execute(
            "UPDATE user_monitoring_scan_usage SET scans=MAX(scans-1, 0) WHERE user_id=?", (user_id,)
        )


def delete_account(user_id: str):
    with _connect() as con:
        con.execute(
            "DELETE FROM user_monitoring_domain_codes WHERE monitor_id IN "
            "(SELECT id FROM user_monitoring_monitors WHERE user_id=?)",
            (user_id,),
        )
        con.execute("DELETE FROM user_monitoring_incidents WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_monitors WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_magic_links WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_password_resets WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_recovery_codes WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_2fa_challenges WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_sessions WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_scan_usage WHERE user_id=?", (user_id,))
        if db.table_exists(con, "redteam_runs"):
            con.execute("DELETE FROM redteam_runs WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_users WHERE id=?", (user_id,))


def set_notification_channel(user_id: str, channel: str) -> dict:
    if channel not in NOTIFICATION_CHANNELS:
        raise ValueError("Choose Telegram, email, both, or off.")
    with _connect() as con:
        con.execute("UPDATE user_monitoring_users SET notification_channel=? WHERE id=?", (channel, user_id))
        row = con.execute("SELECT * FROM user_monitoring_users WHERE id=?", (user_id,)).fetchone()
    return _public_user(row)


def _verification_required() -> bool:
    return bool(settings.monitoring_require_domain_verification)


def _plan_required() -> bool:
    return bool(
        settings.monitoring_require_plan
        or (settings.stripe_secret_key.strip() and settings.stripe_price_id_monitoring.strip())
    )


def user_plan(user_id: str) -> dict:
    init_db()
    with _connect() as con:
        row = con.execute(
            "SELECT plan,plan_status,plan_period_end FROM user_monitoring_users WHERE id=?", (user_id,)
        ).fetchone()
    plan = (row["plan"] if row else "free") or "free"
    status = (row["plan_status"] if row else "inactive") or "inactive"
    period_end = row["plan_period_end"] if row else None
    active = (
        plan != "free"
        and status in ("active", "trialing")
        and (period_end is None or float(period_end) > time.time())
    )
    return {
        "plan": plan,
        "status": status,
        "active": active,
        "access": active or not _plan_required(),
        "billing_required": _plan_required(),
        "period_end": period_end,
    }


def _plan_allows(user_id: str) -> bool:
    return bool(user_plan(user_id)["access"])


def set_user_plan(user_id: str, plan: str, status: str, period_end: float | None = None,
                  customer_id: str | None = None, subscription_id: str | None = None) -> dict:
    init_db()
    with _connect() as con:
        con.execute(
            """UPDATE user_monitoring_users
               SET plan=?,plan_status=?,plan_period_end=?,
                   stripe_customer_id=COALESCE(?,stripe_customer_id),
                   stripe_subscription_id=COALESCE(?,stripe_subscription_id)
               WHERE id=?""",
            (plan, status, period_end, customer_id, subscription_id, user_id),
        )
    return user_plan(user_id)


def find_user_by_stripe_customer(customer_id: str) -> str | None:
    if not customer_id:
        return None
    with _connect() as con:
        row = con.execute(
            "SELECT id FROM user_monitoring_users WHERE stripe_customer_id=?", (customer_id,)
        ).fetchone()
    return row["id"] if row else None


def _domain_matches(hostname: str, email_domain: str) -> bool:
    host = hostname.strip().lower().removeprefix("www.")
    domain = email_domain.strip().lower().removeprefix("www.")
    return bool(host and domain) and (host == domain or host.endswith("." + domain) or domain.endswith("." + host))


def _dns_txt_values(name: str) -> list[str]:
    try:
        import dns.resolver
    except Exception:
        return []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = resolver.timeout = 5
    values = []
    try:
        answers = resolver.resolve(name, "TXT", lifetime=5)
    except Exception:
        return []
    for answer in answers:
        strings = getattr(answer, "strings", None)
        if strings is not None:
            values.append(b"".join(strings).decode("utf-8", "replace"))
        else:
            values.append(str(answer).strip('"'))
    return values


def _mark_monitor_verified(monitor_id: str, user_id: str, method: str) -> dict:
    with _connect() as con:
        cur = con.execute(
            """UPDATE user_monitoring_monitors
               SET verified_at=?,verification_method=?,verification_token=NULL,next_check_at=?
               WHERE id=? AND user_id=?""",
            (_now_iso(), method, time.time(), monitor_id, user_id),
        )
        if cur.rowcount == 0:
            raise ValueError("Website not found.")
        con.execute("DELETE FROM user_monitoring_domain_codes WHERE monitor_id=?", (monitor_id,))
        row = con.execute("SELECT * FROM user_monitoring_monitors WHERE id=?", (monitor_id,)).fetchone()
    return _monitor_out(row)


def verify_monitor_dns(monitor_id: str, user_id: str) -> dict:
    monitor = get_monitor(monitor_id, user_id)
    if not monitor:
        raise ValueError("Website not found.")
    if monitor["verified_at"]:
        return _monitor_out(monitor)
    token = monitor["verification_token"]
    if not token:
        raise ValueError("This website has no pending verification. Add it again.")
    expected = f"{VERIFY_VALUE_PREFIX}{token}"
    values = _dns_txt_values(f"{VERIFY_TXT_PREFIX}.{monitor['hostname']}")
    if not any(value.strip() == expected for value in values):
        raise ValueError(
            f"TXT record not found yet. Add {VERIFY_TXT_PREFIX}.{monitor['hostname']} = {expected}, "
            "wait for DNS propagation, then try again."
        )
    return _mark_monitor_verified(monitor_id, user_id, "dns")


def send_domain_verification_email(monitor_id: str, user_id: str, email: str) -> dict:
    monitor = get_monitor(monitor_id, user_id)
    if not monitor:
        raise ValueError("Website not found.")
    if monitor["verified_at"]:
        raise ValueError("This website is already verified.")
    email = (email or "").strip().lower()
    if not _valid_email(email):
        raise ValueError("Enter a valid email address.")
    if not _domain_matches(monitor["hostname"], email.rsplit("@", 1)[1]):
        raise ValueError("Use an email address at the website's own domain, or verify with a DNS record.")
    code = f"{secrets.randbelow(1_000_000):06d}"
    with _connect() as con:
        con.execute(
            """INSERT INTO user_monitoring_domain_codes(monitor_id,email,code_hash,created_at,expires_at,attempts)
               VALUES(?,?,?,?,?,0)
               ON CONFLICT(monitor_id) DO UPDATE SET
                 email=excluded.email,code_hash=excluded.code_hash,created_at=excluded.created_at,
                 expires_at=excluded.expires_at,attempts=0""",
            (monitor_id, email, _sha(f"{monitor_id}:{code}"), _now_iso(), time.time() + DOMAIN_CODE_MINUTES * 60),
        )
    body = (
        f"Verify ownership of {monitor['hostname']}\n\n"
        f"Your verification code is: {code}\n\n"
        f"It expires in {DOMAIN_CODE_MINUTES} minutes. If you did not request it, ignore this email."
    )
    sent = _send_email(email, f"Verify {monitor['hostname']} for website monitoring", body)
    result: dict[str, Any] = {"ok": True, "email_sent": sent, "expires_in_minutes": DOMAIN_CODE_MINUTES}
    if not sent and settings.app_env != "production":
        result["development_code"] = code
    return result


def confirm_domain_verification_email(monitor_id: str, user_id: str, code: str) -> dict:
    monitor = get_monitor(monitor_id, user_id)
    if not monitor:
        raise ValueError("Website not found.")
    if monitor["verified_at"]:
        return _monitor_out(monitor)
    code = (code or "").strip()
    if not code.isdigit() or len(code) != 6:
        raise ValueError("Enter the six-digit code from the email.")
    with _connect() as con:
        row = con.execute(
            "SELECT * FROM user_monitoring_domain_codes WHERE monitor_id=?", (monitor_id,)
        ).fetchone()
        if not row or float(row["expires_at"]) < time.time():
            raise ValueError("The verification code expired. Request a new one.")
        if int(row["attempts"]) >= DOMAIN_CODE_MAX_ATTEMPTS:
            raise ValueError("Too many attempts. Request a new code.")
        if not hmac.compare_digest(row["code_hash"], _sha(f"{monitor_id}:{code}")):
            con.execute("UPDATE user_monitoring_domain_codes SET attempts=attempts+1 WHERE monitor_id=?", (monitor_id,))
            raise ValueError("Incorrect verification code.")
    return _mark_monitor_verified(monitor_id, user_id, "email")


def _defer_monitor(monitor_id: str, minutes: int = 10):
    with _connect() as con:
        con.execute("UPDATE user_monitoring_monitors SET next_check_at=? WHERE id=?", (time.time() + minutes * 60, monitor_id))


def _validate_request_target(raw_path: str) -> str:
    raw_path = (raw_path or "/").strip() or "/"
    if "\r" in raw_path or "\n" in raw_path or raw_path.startswith("//"):
        raise ValueError("Invalid page path.")
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path
    if len(raw_path) > 1000:
        raise ValueError("Page path is too long.")
    return raw_path


def _normalize_monitor_target(value: str) -> tuple[str, str]:
    raw = (value or "").strip()
    if not raw:
        raise ValueError("Enter a website URL.")
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// or https:// URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URL are not allowed.")
    if not parsed.hostname:
        raise ValueError("Enter a valid website URL.")
    try:
        if parsed.port:
            raise ValueError("Custom ports are not supported.")
    except ValueError as exc:
        raise ValueError("Custom or invalid ports are not supported.") from exc
    hostname = normalize_hostname(parsed.hostname)
    query = f"?{parsed.query}" if parsed.query else ""
    check_path = _validate_request_target((parsed.path or "/") + query)
    return hostname, check_path


def create_monitor(user_id: str, name: str, target: str, checks: list[str], interval_minutes: int = 40,
                   scan_interval_hours: int = 168, response_threshold_ms: int = 3000,
                   confirmed_authorised: bool = False) -> dict:
    init_db()
    if not confirmed_authorised:
        raise ValueError("Confirm that you own this website or are authorized to monitor it.")
    try:
        hostname, check_path = _normalize_monitor_target(target)
    except UnsafeTarget as exc:
        raise ValueError(str(exc)) from exc
    checks = list(dict.fromkeys(checks))
    invalid = [x for x in checks if x not in CHECKS]
    if invalid or not checks:
        raise ValueError("Choose at least one valid check.")
    interval_minutes = max(1, min(int(interval_minutes), 1440))
    scan_interval_hours = max(1, min(int(scan_interval_hours), 720))
    response_threshold_ms = max(100, min(int(response_threshold_ms), 60000))
    name = (name or hostname).strip()[:120] or hostname
    now = time.time()
    monitor_id = uuid.uuid4().hex
    verification_token = secrets.token_hex(16)
    with _connect() as con:
        count = con.execute("SELECT COUNT(*) FROM user_monitoring_monitors WHERE user_id=?", (user_id,)).fetchone()[0]
        if count >= MAX_MONITORS_PER_USER:
            raise ValueError(f"Free experience limit: {MAX_MONITORS_PER_USER} websites per account.")
        con.execute(
            """INSERT INTO user_monitoring_monitors(
                 id,user_id,name,hostname,check_path,checks_json,interval_minutes,scan_interval_hours,
                 response_threshold_ms,enabled,confirmed_authorised,created_at,next_check_at,next_scan_at,status,
                 verification_token
               ) VALUES(?,?,?,?,?,?,?,?,?,1,1,?,?,?,'pending',?)""",
            (
                monitor_id, user_id, name, hostname, check_path, json.dumps(checks), interval_minutes,
                scan_interval_hours, response_threshold_ms, _now_iso(), now, now + scan_interval_hours * 3600,
                verification_token,
            ),
        )
        row = con.execute("SELECT * FROM user_monitoring_monitors WHERE id=?", (monitor_id,)).fetchone()
    return _monitor_out(row)


def list_monitors(user_id: str) -> list[dict]:
    init_db()
    with _connect() as con:
        rows = con.execute(
            "SELECT * FROM user_monitoring_monitors WHERE user_id=? ORDER BY created_at DESC", (user_id,)
        ).fetchall()
    return [_monitor_out(row) for row in rows]


def get_monitor(monitor_id: str, user_id: str) -> dict | None:
    with _connect() as con:
        row = con.execute(
            "SELECT * FROM user_monitoring_monitors WHERE id=? AND user_id=?", (monitor_id, user_id)
        ).fetchone()
    return dict(row) if row else None


def set_monitor_enabled(monitor_id: str, user_id: str, enabled: bool) -> bool:
    with _connect() as con:
        cur = con.execute(
            "UPDATE user_monitoring_monitors SET enabled=?,next_check_at=? WHERE id=? AND user_id=?",
            (1 if enabled else 0, time.time(), monitor_id, user_id),
        )
    return cur.rowcount > 0


def delete_monitor(monitor_id: str, user_id: str) -> bool:
    with _connect() as con:
        con.execute("DELETE FROM user_monitoring_domain_codes WHERE monitor_id=?", (monitor_id,))
        con.execute("DELETE FROM user_monitoring_incidents WHERE monitor_id=? AND user_id=?", (monitor_id, user_id))
        cur = con.execute("DELETE FROM user_monitoring_monitors WHERE id=? AND user_id=?", (monitor_id, user_id))
    return cur.rowcount > 0


def list_incidents(user_id: str, monitor_id: str | None = None, limit: int = 100) -> list[dict]:
    init_db()
    with _connect() as con:
        if monitor_id:
            rows = con.execute(
                """SELECT * FROM user_monitoring_incidents
                   WHERE user_id=? AND monitor_id=? ORDER BY id DESC LIMIT ?""",
                (user_id, monitor_id, max(1, min(limit, 250))),
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT * FROM user_monitoring_incidents WHERE user_id=? ORDER BY id DESC LIMIT ?",
                (user_id, max(1, min(limit, 250))),
            ).fetchall()
    return [_incident_out(row) for row in rows]


def resolve_incident(user_id: str, incident_id: int | str) -> bool:
    with _connect() as con:
        cur = con.execute(
            """UPDATE user_monitoring_incidents SET resolved_at=?
               WHERE id=? AND user_id=? AND resolved_at IS NULL""",
            (_now_iso(), str(incident_id), user_id),
        )
    return cur.rowcount > 0


def _notification_message(monitor: dict, incident: dict) -> str:
    base = (settings.frontend_origin or "").rstrip("/")
    incident_url = f"{base}/monitor.html#incidents" if base else ""
    lines = [
        incident["summary"],
        "",
        f"Website: {monitor['hostname']}",
        f"Page: {monitor.get('check_path') or '/'}",
        f"Type: {incident['kind'].replace('_', ' ')}",
        f"Severity: {incident['severity']}",
        f"Time: {incident['opened_at']}",
    ]
    if incident_url:
        lines.extend(["", incident_url])
    return "\n".join(lines)


def _notify(monitor_id: str, incident_id: str):
    with _connect() as con:
        monitor_row = con.execute("SELECT * FROM user_monitoring_monitors WHERE id=?", (monitor_id,)).fetchone()
        incident_row = con.execute("SELECT * FROM user_monitoring_incidents WHERE id=?", (incident_id,)).fetchone()
        user_row = con.execute("SELECT * FROM user_monitoring_users WHERE id=?", (monitor_row["user_id"],)).fetchone() if monitor_row else None
    if not monitor_row or not incident_row or not user_row:
        return
    monitor = dict(monitor_row)
    incident = _incident_out(incident_row)
    channel = user_row["notification_channel"] or "telegram"
    if channel == "off":
        status, detail = "skipped", []
    else:
        text = _notification_message(monitor, incident)
        subject = f"[Monitoring] {incident['kind'].replace('_', ' ')}: {monitor['hostname']}"
        results = []
        if channel in ("telegram", "both"):
            if user_row["telegram_chat_id"]:
                sent = send_telegram(user_row["telegram_chat_id"], text)
                results.append({"channel": "telegram", "sent": sent, "error": None if sent else "delivery_failed_or_not_configured"})
            else:
                results.append({"channel": "telegram", "sent": False, "error": "telegram_not_connected"})
        if channel in ("email", "both"):
            sent = _send_email(user_row["email"], subject, text)
            results.append({"channel": "email", "sent": sent, "error": None if sent else "delivery_failed_or_not_configured"})
        status = "sent" if any(x["sent"] for x in results) else "failed"
        detail = results
    with _connect() as con:
        con.execute(
            "UPDATE user_monitoring_incidents SET notification_status=?,notification_detail=? WHERE id=?",
            (status, json.dumps(detail), incident_id),
        )


def _create_incident(monitor: dict, kind: str, severity: str, summary: str, evidence: dict | None = None,
                     resolved_at: str | None = None) -> str:
    incident_id = uuid.uuid4().hex
    opened_at = _now_iso()
    with _connect() as con:
        con.execute(
            """INSERT INTO user_monitoring_incidents(
                 id,monitor_id,user_id,kind,severity,summary,evidence_json,opened_at,resolved_at
               ) VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                incident_id, monitor["id"], monitor["user_id"], kind, severity, summary,
                json.dumps(evidence or {}, default=str), opened_at, resolved_at,
            ),
        )
    _notify(monitor["id"], incident_id)
    return incident_id


def _has_open_incident(monitor_id: str, kind: str) -> bool:
    with _connect() as con:
        row = con.execute(
            """SELECT 1 FROM user_monitoring_incidents
               WHERE monitor_id=? AND kind=? AND resolved_at IS NULL LIMIT 1""",
            (monitor_id, kind),
        ).fetchone()
    return bool(row)


def _resolve_kind(monitor_id: str, kind: str):
    with _connect() as con:
        con.execute(
            """UPDATE user_monitoring_incidents SET resolved_at=?
               WHERE monitor_id=? AND kind=? AND resolved_at IS NULL""",
            (_now_iso(), monitor_id, kind),
        )


def _ssl_incident_exists(monitor_id: str, kind: str, stage: int, expires_at: str | None) -> bool:
    with _connect() as con:
        rows = con.execute(
            "SELECT evidence_json FROM user_monitoring_incidents WHERE monitor_id=? AND kind=?",
            (monitor_id, kind),
        ).fetchall()
    for row in rows:
        try:
            evidence = json.loads(row["evidence_json"] or "{}")
        except Exception:
            evidence = {}
        if evidence.get("stage") == stage and evidence.get("expires_at") == expires_at:
            return True
    return False


def _ssl_severity(stage: int, expired: bool = False) -> str:
    if expired:
        return "critical"
    if stage <= 1:
        return "high"
    if stage <= 14:
        return "high"
    return "medium"


def _process_ssl_expiry(monitor: dict, days: int, expires_at: str | None):
    hostname = monitor["hostname"]
    if days < 0:
        if not _ssl_incident_exists(monitor["id"], "ssl_expired", 0, expires_at):
            _create_incident(
                monitor,
                "ssl_expired",
                "critical",
                f"SSL certificate for {hostname} has expired.",
                {"stage": 0, "expires_at": expires_at, "tls_days_left": days, "recommendation": "Renew and reinstall the certificate."},
            )
    else:
        _resolve_kind(monitor["id"], "ssl_expired")
        for stage in SSL_REMINDER_DAYS:
            if days > stage:
                continue
            if _ssl_incident_exists(monitor["id"], "ssl_expiry", stage, expires_at):
                continue
            _create_incident(
                monitor,
                "ssl_expiry",
                _ssl_severity(stage),
                f"SSL certificate for {hostname} expires in {days} days. {stage}-day reminder.",
                {"stage": stage, "expires_at": expires_at, "tls_days_left": days, "recommendation": "Renew and reinstall the certificate before expiry."},
            )
    if days > 90:
        _resolve_kind(monitor["id"], "ssl_expiry")


def _probe_availability(hostname: str, ip: str, request_path: str) -> tuple[bool, int | None, int | None]:
    errors = []
    for verify_tls in (True, False):
        try:
            result = _probe(hostname, ip, 443, verify_tls=verify_tls, request_path=request_path)
            code = result.get("status_code")
            if code is not None:
                return code < 500, code, result.get("latency_ms")
        except (OSError, ssl.SSLError, ssl.SSLCertVerificationError, TimeoutError) as exc:
            errors.append(type(exc).__name__)
    try:
        result = _probe(hostname, ip, 80, verify_tls=False, request_path=request_path)
        code = result.get("status_code")
        if code is not None:
            return code < 500, code, result.get("latency_ms")
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        errors.append(type(exc).__name__)
    return False, None, None


def _check_ssl_certificate(hostname: str, ip: str, request_path: str) -> tuple[int | None, str | None]:
    try:
        result = _probe(hostname, ip, 443, verify_tls=False, request_path=request_path)
    except (OSError, ssl.SSLError, TimeoutError):
        return None, None
    days = result.get("tls_days_left")
    expires_at = result.get("tls_expires_at")
    return (int(days) if days is not None else None), expires_at


def _normalize_content(raw: str) -> str:
    raw = re.sub(r"<!--.*?-->", "", raw or "", flags=re.DOTALL)
    raw = re.sub(r"<(script|style)\b[^>]*>.*?</\1\s*>", "", raw, flags=re.DOTALL | re.IGNORECASE)
    raw = re.sub(r"\s(?:nonce|data-nonce|data-request-id)=(['\"]).*?\1", "", raw, flags=re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", raw).strip()


def _fetch_page_content(hostname: str, ip: str, request_path: str) -> str:
    for port in (443, 80):
        try:
            result = _probe_get(hostname, ip, port, verify_tls=False, request_path=request_path)
            if result.get("status_code") is not None and result.get("status_code") < 500:
                return result.get("body", "")
        except (OSError, ssl.SSLError, TimeoutError):
            continue
    return ""


def _scan_findings(monitor: dict) -> tuple[str, list[dict], str, int]:
    hostname = monitor["hostname"]
    scan = run_safe_assessment(hostname)
    findings = scan.get("findings", []) or []
    finding_fingerprints = sorted(str(f.get("fingerprint") or f.get("title") or "") for f in findings)
    aggregate = _sha(json.dumps(finding_fingerprints, sort_keys=True))
    severities = {str(f.get("severity", "")).lower() for f in findings}
    severity = "critical" if "critical" in severities else "high" if "high" in severities else "medium"
    trimmed = [
        {
            "title": str(f.get("title") or "Finding")[:300],
            "severity": str(f.get("severity") or "info").lower(),
            "recommendation": str(f.get("recommendation") or "Review evidence.")[:1000],
        }
        for f in findings[:20]
    ]
    return aggregate, trimmed, severity, len(findings)


def _load_asset_snapshot(monitor_id: str) -> dict | None:
    with _connect() as con:
        row = con.execute("SELECT snapshot_json FROM user_monitoring_asset_snapshots WHERE monitor_id=?",
                          (monitor_id,)).fetchone()
    if not row:
        return None
    try:
        value = json.loads(row["snapshot_json"])
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _save_asset_snapshot(monitor_id: str, snapshot: dict):
    with _connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_asset_snapshots(monitor_id,snapshot_json,updated_at) VALUES(?,?,?) "
            "ON CONFLICT(monitor_id) DO UPDATE SET snapshot_json=excluded.snapshot_json, updated_at=excluded.updated_at",
            (monitor_id, json.dumps(snapshot, sort_keys=True), _now_iso()),
        )


def _open_ports(host: str, ports=SNAPSHOT_PORTS, timeout: float = 0.8) -> list[int]:
    def probe(port: int):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return port
        except OSError:
            return None

    with ThreadPoolExecutor(max_workers=10) as pool:
        return [port for port in pool.map(probe, ports) if port]


def _collect_asset_snapshot(monitor: dict, addresses: list[str], ip: str) -> dict:
    """Observe DNS, subdomains, ports and technology markers for one monitor."""
    hostname = monitor["hostname"]
    request_path = monitor.get("check_path") or "/"
    mail_servers: list[str] = []
    name_servers: list[str] = []
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = resolver.timeout = 2
        for record_type, bucket in (("MX", mail_servers), ("NS", name_servers)):
            try:
                bucket.extend(record.to_text().strip(".")[:200]
                              for record in resolver.resolve(hostname, record_type, lifetime=2))
            except Exception:
                pass
    except Exception:
        pass
    subdomains: list[str] = []
    try:
        from app.surface import discover_subdomains
        subdomains = [row["host"] for row in
                      discover_subdomains(hostname, max_candidates=20, workers=6)][:25]
    except Exception:
        pass
    technologies: list[str] = []
    for port in (443, 80):
        try:
            result = _probe_get(hostname, ip, port, verify_tls=False, request_path=request_path)
        except Exception:
            continue
        if result.get("status_code") is None:
            continue
        cms = detect_cms(result.get("headers") or {}, result.get("body") or "")
        technologies.append(str(cms.get("name") or ""))
        technologies.extend(str(item) for item in (cms.get("technologies") or []))
        if cms.get("server"):
            technologies.append(str(cms["server"]).split("/")[0])
        break
    return build_snapshot(addresses=addresses, mx=mail_servers, ns=name_servers,
                          subdomains=subdomains, open_ports=_open_ports(hostname),
                          technologies=[item for item in technologies if item])


def _check_monitor(monitor_id: str):
    monitor = None
    with _connect() as con:
        row = con.execute("SELECT * FROM user_monitoring_monitors WHERE id=? AND enabled=1", (monitor_id,)).fetchone()
        if row:
            monitor = dict(row)
            monitor["checks"] = json.loads(monitor.pop("checks_json") or "[]")
            monitor["user_id"] = monitor["user_id"]
    if not monitor:
        return
    if _verification_required() and not monitor.get("verified_at"):
        _defer_monitor(monitor_id, int(monitor["interval_minutes"]))
        return
    if not _plan_allows(monitor["user_id"]):
        _defer_monitor(monitor_id, 10)
        return
    checks = set(monitor["checks"])
    hostname = monitor["hostname"]
    request_path = monitor.get("check_path") or "/"
    checked_at = _now_iso()
    error = None
    available = False
    status_code = None
    latency_ms = None
    try:
        addresses = resolve_public(hostname)
        ip = addresses[0]
        available, status_code, latency_ms = _probe_availability(hostname, ip, request_path)

        dns_fingerprint = _sha(",".join(addresses))
        if "dns_change" in checks:
            previous_dns = monitor.get("dns_fingerprint")
            if previous_dns and previous_dns != dns_fingerprint:
                _create_incident(
                    monitor,
                    "dns_change",
                    "medium",
                    f"Public DNS records changed for {hostname}.",
                    {"previous_fingerprint": previous_dns, "current_fingerprint": dns_fingerprint},
                )

        if "up_down" in checks:
            if not available and not _has_open_incident(monitor_id, "availability"):
                _create_incident(
                    monitor,
                    "availability",
                    "high",
                    f"{hostname} is not responding to HTTP(S) health checks.",
                    {"status_code": status_code, "check_path": request_path, "recommendation": "Check hosting, DNS, server logs, and recent changes."},
                )
            elif available:
                was_down = _has_open_incident(monitor_id, "availability")
                _resolve_kind(monitor_id, "availability")
                if was_down:
                    _create_incident(
                        monitor,
                        "availability_recovered",
                        "info",
                        f"{hostname} is responding again.",
                        {"check_path": request_path, "status_code": status_code, "latency_ms": latency_ms},
                        resolved_at=_now_iso(),
                    )

        if "response_slow" in checks:
            threshold = int(monitor.get("response_threshold_ms") or SLOW_RESPONSE_MS_DEFAULT)
            slow = available and latency_ms is not None and latency_ms > threshold
            if slow and not _has_open_incident(monitor_id, "response_slow"):
                _create_incident(
                    monitor,
                    "response_slow",
                    "medium",
                    f"{hostname} responded slowly.",
                    {"latency_ms": latency_ms, "threshold_ms": threshold, "status_code": status_code},
                )
            elif not slow:
                _resolve_kind(monitor_id, "response_slow")

        if "ssl_expiry" in checks:
            ssl_days_left, ssl_expires_at = _check_ssl_certificate(hostname, ip, request_path)
        else:
            ssl_days_left, ssl_expires_at = None, None
        if ssl_days_left is not None and "ssl_expiry" in checks:
            _process_ssl_expiry(monitor, ssl_days_left, ssl_expires_at)

        content_fingerprint = monitor.get("content_fingerprint")
        if "content_changed" in checks:
            content = _fetch_page_content(hostname, ip, request_path)
            if content:
                normalized = _normalize_content(content)
                current_fingerprint = _sha(normalized)
                if content_fingerprint and content_fingerprint != current_fingerprint:
                    _create_incident(
                        monitor,
                        "content_changed",
                        "medium",
                        f"Page content changed on {hostname}{request_path}.",
                        {"previous_fingerprint": content_fingerprint, "current_fingerprint": current_fingerprint, "check_path": request_path},
                    )
                content_fingerprint = current_fingerprint

        if "asset_change" in checks:
            current_snapshot = _collect_asset_snapshot(monitor, addresses, ip)
            previous_snapshot = _load_asset_snapshot(monitor_id)
            for change in diff_snapshots(previous_snapshot, current_snapshot):
                if not _has_open_incident(monitor_id, change["kind"]):
                    _create_incident(monitor, change["kind"], change["severity"],
                                     change["summary"], change["evidence"])
            _save_asset_snapshot(monitor_id, current_snapshot)
    except Exception as exc:
        error = type(exc).__name__
        if "up_down" in checks and not available and not _has_open_incident(monitor_id, "availability"):
            _create_incident(
                monitor,
                "availability",
                "high",
                f"{hostname} is not responding to HTTP(S) health checks.",
                {"error_type": error, "check_path": request_path, "recommendation": "Check DNS, hosting, TLS, and server logs."},
            )
        ssl_days_left = monitor.get("ssl_days_left")
        ssl_expires_at = monitor.get("ssl_expires_at")
        content_fingerprint = monitor.get("content_fingerprint")
        dns_fingerprint = monitor.get("dns_fingerprint")
    else:
        pass

    updates = {
        "last_checked_at": checked_at,
        "next_check_at": time.time() + int(monitor["interval_minutes"]) * 60,
        "status": "up" if available else "down",
        "last_error": error,
        "last_latency_ms": latency_ms,
    }
    if "ssl_expiry" in checks and ssl_days_left is not None:
        updates["ssl_days_left"] = ssl_days_left
        updates["ssl_expires_at"] = ssl_expires_at
    if "content_changed" in checks:
        updates["content_fingerprint"] = content_fingerprint
    if "dns_change" in checks:
        updates["dns_fingerprint"] = dns_fingerprint
    assignments = ",".join(f"{key}=?" for key in updates)
    with _connect() as con:
        con.execute(
            f"UPDATE user_monitoring_monitors SET {assignments} WHERE id=?",
            (*updates.values(), monitor_id),
        )


def _run_scheduled_scan(monitor_id: str):
    monitor = None
    with _connect() as con:
        row = con.execute("SELECT * FROM user_monitoring_monitors WHERE id=? AND enabled=1", (monitor_id,)).fetchone()
        if row:
            monitor = dict(row)
            monitor["checks"] = json.loads(monitor.pop("checks_json") or "[]")
    if not monitor:
        return
    if _verification_required() and not monitor.get("verified_at"):
        with _connect() as con:
            con.execute("UPDATE user_monitoring_monitors SET next_scan_at=? WHERE id=?", (time.time() + 3600, monitor_id))
        return
    if not _plan_allows(monitor["user_id"]):
        with _connect() as con:
            con.execute("UPDATE user_monitoring_monitors SET next_scan_at=? WHERE id=?", (time.time() + 3600, monitor_id))
        return
    try:
        aggregate, findings, severity, total_findings = _scan_findings(monitor)
        previous = monitor.get("scan_fingerprint")
        if previous != aggregate and findings:
            _create_incident(
                monitor,
                "scheduled_scan",
                severity,
                f"Scheduled scan found {total_findings} issue(s) on {monitor['hostname']}.",
                {"findings": findings, "total_findings": total_findings, "recommendation": "Review evidence and remediate according to risk."},
            )
        with _connect() as con:
            con.execute(
                """UPDATE user_monitoring_monitors
                   SET scan_fingerprint=?,next_scan_at=? WHERE id=?""",
                (aggregate, time.time() + int(monitor["scan_interval_hours"]) * 3600, monitor_id),
            )
    except Exception as exc:
        _create_incident(
            monitor,
            "monitoring_error",
            "medium",
            f"Scheduled security scan could not complete for {monitor['hostname']}.",
            {"error_type": type(exc).__name__},
        )
        with _connect() as con:
            con.execute(
                "UPDATE user_monitoring_monitors SET next_scan_at=? WHERE id=?",
                (time.time() + 3600, monitor_id),
            )


def run_monitor_now(monitor_id: str, user_id: str) -> bool:
    monitor = get_monitor(monitor_id, user_id)
    if not monitor:
        return False
    if _verification_required() and not monitor.get("verified_at"):
        raise ValueError("Verify that you own this website before running checks.")
    if not _plan_allows(user_id):
        raise ValueError("An active monitoring plan is required. Open Billing to subscribe.")
    _check_monitor(monitor_id)
    checks = json.loads(monitor["checks_json"] or "[]")
    if "scheduled_scan" in checks:
        _run_scheduled_scan(monitor_id)
    return True


def run_due_once():
    init_db()
    now = time.time()
    with _LOCK:
        with _connect() as con:
            due = [r[0] for r in con.execute(
                "SELECT id FROM user_monitoring_monitors WHERE enabled=1 AND next_check_at<=? ORDER BY next_check_at LIMIT 25",
                (now,),
            ).fetchall()]
            scan_due = con.execute(
                "SELECT id,checks_json FROM user_monitoring_monitors WHERE enabled=1 AND next_scan_at<=? ORDER BY next_scan_at LIMIT 10",
                (now,),
            ).fetchall()
        for monitor_id in due:
            _check_monitor(monitor_id)
        for row in scan_due:
            try:
                checks = json.loads(row["checks_json"] or "[]")
            except Exception:
                checks = []
            if "scheduled_scan" in checks:
                _run_scheduled_scan(row["id"])


def _worker():
    while not _STOP.is_set():
        try:
            run_due_once()
        except Exception:
            pass
        _STOP.wait(15)


def record_download(user: dict | None, platform: str, file: str = "", ip: str = "", user_agent: str = ""):
    """Remember one signed-in desktop download so the admin panel can count them."""
    if not user or not user.get("email"):
        return
    with _connect() as con:
        con.execute(
            """INSERT INTO user_monitoring_downloads (id,user_id,email,platform,file,ip,user_agent,created_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (uuid.uuid4().hex, user.get("id", ""), user.get("email", ""), (platform or "")[:40],
             (file or "")[:120], (ip or "")[:60], (user_agent or "")[:300], _now_iso()),
        )


def _audit_admin(admin_email: str, action: str, target: str = "", detail: str = ""):
    with _connect() as con:
        con.execute(
            "INSERT INTO user_monitoring_admin_audit (id,admin_email,action,target,detail,created_at) VALUES(?,?,?,?,?,?)",
            (uuid.uuid4().hex, (admin_email or "").strip().lower(), action, target, detail, _now_iso()),
        )


def _admin_user(user_id: str) -> dict:
    with _connect() as con:
        row = con.execute("SELECT * FROM user_monitoring_users WHERE id=?", (user_id,)).fetchone()
    if not row:
        raise ValueError("Account not found.")
    return dict(row)


def _admins_remaining(con, exclude_user_id: str) -> int:
    """Count accounts that could still open the panel if one account changed."""
    rows = con.execute(
        """SELECT email FROM user_monitoring_users
           WHERE role='admin' AND disabled_at IS NULL AND guest_expires_at IS NULL""",
    ).fetchall()
    emails = {row["email"].strip().lower() for row in rows} | admin_allowed_emails()
    excluded = con.execute(
        "SELECT email FROM user_monitoring_users WHERE id=?", (exclude_user_id,)
    ).fetchone()
    if excluded:
        emails.discard(excluded["email"].strip().lower())
    return len(emails)


def admin_reset_two_factor(admin_email: str, user_id: str) -> dict:
    """Turn off two-factor for an account that lost its phone or codes."""
    row = _admin_user(user_id)
    with _connect() as con:
        con.execute(
            "UPDATE user_monitoring_users SET totp_secret=NULL, totp_enabled_at=NULL, totp_last_step=0 WHERE id=?",
            (user_id,),
        )
        con.execute("DELETE FROM user_monitoring_recovery_codes WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM user_monitoring_2fa_challenges WHERE user_id=?", (user_id,))
    _audit_admin(admin_email, "reset_two_factor", row["email"])
    return {"email": row["email"], "two_factor": False}


def admin_set_user_disabled(admin_email: str, user_id: str, disabled: bool = True) -> dict:
    """Suspend or restore an account. Suspending revokes every session at once."""
    row = _admin_user(user_id)
    email = row["email"]
    if email.strip().lower() == (admin_email or "").strip().lower():
        raise ValueError("You cannot disable your own account.")
    if email.strip().lower() in admin_allowed_emails():
        raise ValueError("An admin listed in ADMIN_EMAILS cannot be disabled from the panel.")
    with _connect() as con:
        if disabled and (row.get("role") or "user") == "admin" and _admins_remaining(con, user_id) < 1:
            raise ValueError("The last admin account cannot be disabled.")
        con.execute(
            "UPDATE user_monitoring_users SET disabled_at=? WHERE id=?",
            (_now_iso() if disabled else None, user_id),
        )
        revoked = con.execute(
            "DELETE FROM user_monitoring_sessions WHERE user_id=?", (user_id,)
        ).rowcount if disabled else 0
    _audit_admin(admin_email, "disable_account" if disabled else "enable_account", email,
                 "sessions revoked: %d" % revoked if disabled else "")
    return {"email": email, "disabled": bool(disabled), "revoked": revoked}


def admin_set_user_role(admin_email: str, user_id: str, role: str = "user") -> dict:
    """Promote or demote an account. The stored role only adds to ADMIN_EMAILS."""
    role = (role or "").strip().lower()
    if role not in ("user", "admin"):
        raise ValueError("Role must be 'user' or 'admin'.")
    row = _admin_user(user_id)
    email = row["email"]
    if email.strip().lower() == (admin_email or "").strip().lower():
        raise ValueError("You cannot change your own admin role.")
    if email.strip().lower() in admin_allowed_emails() and role != "admin":
        raise ValueError("This account is an admin through ADMIN_EMAILS; change it there.")
    with _connect() as con:
        if role == "user" and (row.get("role") or "user") == "admin" and _admins_remaining(con, user_id) < 1:
            raise ValueError("The last admin account cannot be demoted.")
        con.execute("UPDATE user_monitoring_users SET role=? WHERE id=?", (role, user_id))
    _audit_admin(admin_email, "set_role", email, role)
    return {"email": email, "role": role}


def admin_set_scans(admin_email: str, user_id: str, scans: int = 0) -> dict:
    """Set an account's used-scan counter (0 resets it, a higher number grants scans)."""
    row = _admin_user(user_id)
    scans = max(0, int(scans))
    now = _now_iso()
    with _connect() as con:
        cur = con.execute("UPDATE user_monitoring_scan_usage SET scans=? WHERE user_id=?", (scans, user_id))
        if cur.rowcount == 0:
            con.execute(
                "INSERT INTO user_monitoring_scan_usage (user_id,scans,first_scan_at,last_scan_at) VALUES(?,?,?,?)",
                (user_id, scans, now, now),
            )
    _audit_admin(admin_email, "set_scans", row["email"], str(scans))
    return {"email": row["email"], "scans": scans}


def admin_sign_out_user(admin_email: str, user_id: str) -> dict:
    """Revoke every session of one account, so all its devices must sign in again."""
    row = _admin_user(user_id)
    with _connect() as con:
        cur = con.execute("DELETE FROM user_monitoring_sessions WHERE user_id=?", (user_id,))
    _audit_admin(admin_email, "sign_out_user", row["email"], str(cur.rowcount))
    return {"email": row["email"], "revoked": cur.rowcount}


def admin_delete_user(admin_email: str, user_id: str) -> dict:
    """Delete an account with all its data. Admin accounts are protected."""
    row = _admin_user(user_id)
    email = row["email"]
    if email.strip().lower() in admin_allowed_emails() or (row.get("role") or "user") == "admin":
        raise ValueError("An admin account cannot be deleted from the panel. Demote it first.")
    delete_account(user_id)
    _audit_admin(admin_email, "delete_account", email)
    return {"deleted": True, "email": email}


def admin_create_account(admin_email: str, email: str, password: str = "", guest_minutes: int = 0) -> dict:
    """Create an account by hand, optionally with a password and a guest expiry."""
    init_db()
    email = (email or "").strip().lower()
    if not _valid_email(email):
        raise ValueError("Enter a valid email address.")
    password = password or ""
    if password:
        _check_password_strength(password)
    guest_minutes = max(0, min(int(guest_minutes or 0), 60 * 24 * 30))
    user_id = uuid.uuid4().hex
    with _connect() as con:
        if con.execute("SELECT id FROM user_monitoring_users WHERE email=?", (email,)).fetchone():
            raise ValueError("An account with this email already exists.")
        con.execute(
            """INSERT INTO user_monitoring_users
               (id,email,created_at,notification_channel,password_hash,guest_expires_at)
               VALUES(?,?,?,?,?,?)""",
            (user_id, email, _now_iso(), "email", _hash_password(password) if password else None,
             time.time() + guest_minutes * 60 if guest_minutes else None),
        )
    detail = ", ".join(filter(None, [
        "password set" if password else "",
        "guest for %d minutes" % guest_minutes if guest_minutes else "",
    ]))
    _audit_admin(admin_email, "create_account", email, detail)
    return {"id": user_id, "email": email, "is_guest": bool(guest_minutes), "has_password": bool(password)}


def admin_set_password(admin_email: str, user_id: str, password: str) -> dict:
    row = _admin_user(user_id)
    _check_password_strength(password)
    with _connect() as con:
        con.execute(
            "UPDATE user_monitoring_users SET password_hash=? WHERE id=?",
            (_hash_password(password), user_id),
        )
        revoked = 0
        if row["email"].strip().lower() != (admin_email or "").strip().lower():
            revoked = con.execute(
                "DELETE FROM user_monitoring_sessions WHERE user_id=?", (user_id,)
            ).rowcount
    _audit_admin(admin_email, "set_password", row["email"], "sessions revoked: %d" % revoked)
    return {"email": row["email"], "revoked": revoked}


def admin_clear_password(admin_email: str, user_id: str) -> dict:
    row = _admin_user(user_id)
    with _connect() as con:
        con.execute("UPDATE user_monitoring_users SET password_hash=NULL WHERE id=?", (user_id,))
    _audit_admin(admin_email, "clear_password", row["email"])
    return {"email": row["email"]}


def admin_set_monitor_enabled(admin_email: str, monitor_id: str, enabled: bool) -> dict:
    with _connect() as con:
        row = con.execute(
            "SELECT hostname FROM user_monitoring_monitors WHERE id=?", (monitor_id,)
        ).fetchone()
        if not row:
            raise ValueError("Monitored site not found.")
        con.execute(
            "UPDATE user_monitoring_monitors SET enabled=? WHERE id=?",
            (1 if enabled else 0, monitor_id),
        )
    _audit_admin(admin_email, "monitor_resume" if enabled else "monitor_pause", row["hostname"])
    return {"hostname": row["hostname"], "enabled": bool(enabled)}


def admin_delete_monitor(admin_email: str, monitor_id: str) -> dict:
    with _connect() as con:
        row = con.execute(
            "SELECT hostname FROM user_monitoring_monitors WHERE id=?", (monitor_id,)
        ).fetchone()
        if not row:
            raise ValueError("Monitored site not found.")
        con.execute("DELETE FROM user_monitoring_incidents WHERE monitor_id=?", (monitor_id,))
        con.execute("DELETE FROM user_monitoring_domain_codes WHERE monitor_id=?", (monitor_id,))
        con.execute("DELETE FROM user_monitoring_asset_snapshots WHERE monitor_id=?", (monitor_id,))
        con.execute("DELETE FROM user_monitoring_monitors WHERE id=?", (monitor_id,))
    _audit_admin(admin_email, "delete_monitor", row["hostname"])
    return {"deleted": True, "hostname": row["hostname"]}


def admin_resolve_incident(admin_email: str, incident_id: str) -> dict:
    with _connect() as con:
        row = con.execute(
            "SELECT summary FROM user_monitoring_incidents WHERE id=?", (str(incident_id),)
        ).fetchone()
        if not row:
            raise ValueError("Incident not found.")
        cur = con.execute(
            "UPDATE user_monitoring_incidents SET resolved_at=? WHERE id=? AND resolved_at IS NULL",
            (_now_iso(), str(incident_id)),
        )
    _audit_admin(admin_email, "resolve_incident", row["summary"])
    return {"resolved": cur.rowcount > 0, "summary": row["summary"]}


def admin_delete_access_request(admin_email: str, request_id: str) -> dict:
    with _connect() as con:
        row = con.execute(
            "SELECT email,feature FROM user_monitoring_access_requests WHERE id=?", (request_id,)
        ).fetchone()
        if not row:
            raise ValueError("Access request not found.")
        con.execute("DELETE FROM user_monitoring_access_requests WHERE id=?", (request_id,))
    _audit_admin(admin_email, "delete_access_request", f"{row['email']} ({row['feature']})")
    return {"deleted": True}


def admin_revoke_session(admin_email: str, session_id: str) -> dict:
    with _connect() as con:
        row = con.execute(
            """SELECT u.email FROM user_monitoring_sessions s
               LEFT JOIN user_monitoring_users u ON u.id=s.user_id WHERE s.id=?""",
            (session_id,),
        ).fetchone()
        if not row:
            raise ValueError("Session not found.")
        con.execute("DELETE FROM user_monitoring_sessions WHERE id=?", (session_id,))
    _audit_admin(admin_email, "revoke_session", row["email"] or "")
    return {"revoked": True}


def admin_cleanup_guests(admin_email: str) -> dict:
    removed = cleanup_expired_guests()
    _audit_admin(admin_email, "cleanup_guests", "", str(removed))
    return {"removed": removed}


def admin_clear_login_links(admin_email: str) -> dict:
    with _connect() as con:
        cur = con.execute("DELETE FROM user_monitoring_magic_links WHERE used_at IS NULL")
    _audit_admin(admin_email, "clear_login_links", "", str(cur.rowcount))
    return {"cleared": cur.rowcount}


def admin_snapshot(limit: int = 100) -> dict:
    """Read-only overview of every stored record for the admin panel.

    It returns counts, accounts, monitored sites, incidents, access requests and
    sessions. It never includes secrets such as SMTP passwords or bot tokens.
    """
    init_db()
    limit = max(1, min(int(limit), 250))
    now = time.time()
    with _connect() as con:
        def count(sql: str, params: tuple = ()) -> int:
            row = con.execute(sql, params).fetchone()
            return int(row[0] or 0) if row else 0

        redteam_table = db.table_exists(con, "redteam_runs")

        totals = {
            "accounts": count("SELECT COUNT(*) FROM user_monitoring_users WHERE guest_expires_at IS NULL"),
            "guests": count("SELECT COUNT(*) FROM user_monitoring_users WHERE guest_expires_at IS NOT NULL"),
            "active_sessions": count("SELECT COUNT(*) FROM user_monitoring_sessions WHERE expires_at>?", (now,)),
            "pending_login_links": count(
                "SELECT COUNT(*) FROM user_monitoring_magic_links WHERE used_at IS NULL AND expires_at>?", (now,)
            ),
            "monitors": count("SELECT COUNT(*) FROM user_monitoring_monitors"),
            "monitors_enabled": count("SELECT COUNT(*) FROM user_monitoring_monitors WHERE enabled=1"),
            "incidents_open": count("SELECT COUNT(*) FROM user_monitoring_incidents WHERE resolved_at IS NULL"),
            "incidents_total": count("SELECT COUNT(*) FROM user_monitoring_incidents"),
            "access_requests": count("SELECT COUNT(*) FROM user_monitoring_access_requests"),
            "scans_used": count("SELECT COALESCE(SUM(scans),0) FROM user_monitoring_scan_usage"),
            "admin_actions": count("SELECT COUNT(*) FROM user_monitoring_admin_audit"),
            "disabled_accounts": count("SELECT COUNT(*) FROM user_monitoring_users WHERE disabled_at IS NOT NULL"),
            "two_factor_accounts": count("SELECT COUNT(*) FROM user_monitoring_users WHERE totp_enabled_at IS NOT NULL"),
            "redteam_runs": count("SELECT COUNT(*) FROM redteam_runs") if redteam_table else 0,
            "downloads": count("SELECT COUNT(*) FROM user_monitoring_downloads"),
            "downloads_unique": count("SELECT COUNT(DISTINCT email) FROM user_monitoring_downloads"),
        }
        user_rows = con.execute(
            """SELECT u.id, u.email, u.created_at, u.verified_at, u.notification_channel, u.plan, u.plan_status,
                      u.plan_period_end, u.guest_expires_at, u.telegram_chat_id, u.telegram_verified_at,
                      u.role, u.disabled_at, u.totp_enabled_at,
                      (u.password_hash IS NOT NULL) AS has_password,
                      (SELECT COUNT(*) FROM user_monitoring_monitors m WHERE m.user_id=u.id) AS monitors,
                      (SELECT COUNT(*) FROM user_monitoring_incidents i WHERE i.user_id=u.id AND i.resolved_at IS NULL) AS open_incidents,
                      (SELECT COUNT(*) FROM user_monitoring_sessions s WHERE s.user_id=u.id AND s.expires_at>?) AS active_sessions,
                      (SELECT COALESCE(scans,0) FROM user_monitoring_scan_usage su WHERE su.user_id=u.id) AS scans,
                      (SELECT MAX(created_at) FROM user_monitoring_sessions s2 WHERE s2.user_id=u.id) AS last_seen
               FROM user_monitoring_users u ORDER BY u.created_at DESC LIMIT ?""",
            (now, limit),
        ).fetchall()
        redteam_counts = {}
        if redteam_table:
            redteam_counts = {
                row["user_id"]: row["n"]
                for row in con.execute(
                    "SELECT user_id, COUNT(*) AS n FROM redteam_runs GROUP BY user_id")
            }
        monitor_rows = con.execute(
            """SELECT m.id, m.name, m.hostname, m.status, m.enabled, m.interval_minutes, m.scan_interval_hours,
                      m.last_checked_at, m.next_check_at, m.ssl_days_left, m.last_error, m.last_latency_ms, u.email
               FROM user_monitoring_monitors m LEFT JOIN user_monitoring_users u ON u.id=m.user_id
               ORDER BY m.created_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        incident_rows = con.execute(
            """SELECT i.id, i.kind, i.severity, i.summary, i.opened_at, i.resolved_at, i.notification_status,
                      i.notification_detail, m.hostname, u.email
               FROM user_monitoring_incidents i
               LEFT JOIN user_monitoring_monitors m ON m.id=i.monitor_id
               LEFT JOIN user_monitoring_users u ON u.id=i.user_id
               ORDER BY i.opened_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        request_rows = con.execute(
            "SELECT id, email, feature, note, created_at FROM user_monitoring_access_requests ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        session_rows = con.execute(
            """SELECT s.id, s.created_at, s.expires_at, u.email
               FROM user_monitoring_sessions s LEFT JOIN user_monitoring_users u ON u.id=s.user_id
               ORDER BY s.created_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        audit_rows = con.execute(
            """SELECT admin_email, action, target, detail, created_at
               FROM user_monitoring_admin_audit ORDER BY created_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        download_rows = con.execute(
            """SELECT email, platform, file, ip, created_at
               FROM user_monitoring_downloads ORDER BY created_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()

    return {
        "generated_at": _now_iso(),
        "totals": totals,
        "configuration": {
            "environment": settings.app_env,
            "frontend_origin": settings.frontend_origin,
            "operator_email": (settings.alert_email or settings.smtp_from or "").strip(),
            "admin_emails": sorted(admin_allowed_emails()),
            "email_configured": email_configured(),
            "google_login_configured": google_configured(),
            "telegram_configured": telegram_configured(),
            "guest_access_enabled": guest_access_enabled(),
            "scheduler": scheduler_state(),
            "temporary_storage": not durable_storage(),
        },
        "users": [
            {
                "id": row["id"],
                "email": row["email"],
                "created_at": row["created_at"],
                "verified": bool(row["verified_at"]),
                "plan": row["plan"] or "free",
                "plan_status": row["plan_status"] or "inactive",
                "plan_period_end": row["plan_period_end"],
                "is_guest": bool(row["guest_expires_at"]),
                "guest_expires_at": row["guest_expires_at"],
                "notification_channel": row["notification_channel"],
                "telegram_connected": bool(row["telegram_chat_id"]),
                "telegram_verified_at": row["telegram_verified_at"],
                "has_password": bool(row["has_password"]),
                "monitors": row["monitors"],
                "open_incidents": row["open_incidents"],
                "active_sessions": row["active_sessions"],
                "scans": row["scans"],
                "role": row["role"] or "user",
                "disabled": bool(row["disabled_at"]),
                "disabled_at": row["disabled_at"],
                "two_factor": bool(row["totp_enabled_at"]),
                "redteam_runs": redteam_counts.get(row["id"], 0),
                "last_seen": row["last_seen"],
            }
            for row in user_rows
        ],
        "monitors": [
            {
                "id": row["id"],
                "name": row["name"],
                "hostname": row["hostname"],
                "owner": row["email"],
                "status": row["status"],
                "enabled": bool(row["enabled"]),
                "interval_minutes": row["interval_minutes"],
                "scan_interval_hours": row["scan_interval_hours"],
                "last_checked_at": row["last_checked_at"],
                "next_check_at": row["next_check_at"],
                "ssl_days_left": row["ssl_days_left"],
                "last_latency_ms": row["last_latency_ms"],
                "last_error": row["last_error"],
            }
            for row in monitor_rows
        ],
        "incidents": [
            {
                "id": row["id"],
                "kind": row["kind"],
                "severity": row["severity"],
                "summary": row["summary"],
                "opened_at": row["opened_at"],
                "resolved_at": row["resolved_at"],
                "notification_status": row["notification_status"],
                "notification_detail": row["notification_detail"],
                "hostname": row["hostname"],
                "owner": row["email"],
            }
            for row in incident_rows
        ],
        "access_requests": [
            {
                "id": row["id"],
                "email": row["email"],
                "feature": ACCESS_REQUEST_FEATURES.get(row["feature"], row["feature"]),
                "note": row["note"],
                "created_at": row["created_at"],
            }
            for row in request_rows
        ],
        "sessions": [
            {
                "id": row["id"],
                "email": row["email"],
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
                "active": row["expires_at"] > now,
            }
            for row in session_rows
        ],
        "audit": [
            {
                "admin_email": row["admin_email"],
                "action": row["action"],
                "target": row["target"],
                "detail": row["detail"],
                "created_at": row["created_at"],
            }
            for row in audit_rows
        ],
        "downloads": [
            {
                "email": row["email"],
                "platform": row["platform"],
                "file": row["file"],
                "ip": row["ip"],
                "created_at": row["created_at"],
            }
            for row in download_rows
        ],
    }


def enabled() -> bool:
    return not bool(os.environ.get("VERCEL"))


def scheduler_state() -> str:
    """How due checks get triggered in this environment."""
    if os.environ.get("VERCEL"):
        return "vercel_cron" if os.environ.get("CRON_SECRET", "").strip() else "disabled_on_vercel"
    return "running" if enabled() else "disabled"


def durable_storage() -> bool:
    """True when data survives a restart: shared Postgres, or any non-serverless host."""
    return db.is_postgres() or not bool(__import__("os").environ.get("VERCEL"))


def start_worker():
    global _THREAD
    if bool(__import__("os").environ.get("VERCEL")):
        return
    init_db()
    if _THREAD and _THREAD.is_alive():
        return
    _STOP.clear()
    _THREAD = threading.Thread(target=_worker, name="cybershield-user-monitoring", daemon=True)
    _THREAD.start()


def stop_worker():
    _STOP.set()
    if _THREAD and _THREAD.is_alive():
        _THREAD.join(timeout=3)


def create_telegram_link(user_id: str) -> dict:
    code = secrets.token_hex(4).upper()
    expires_at = time.time() + TELEGRAM_LINK_MINUTES * 60
    with _connect() as con:
        con.execute(
            "UPDATE user_monitoring_users SET telegram_link_code=?,telegram_link_expires_at=? WHERE id=?",
            (code, expires_at, user_id),
        )
    bot_username = __import__("os").environ.get("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@")
    return {"code": code, "expires_in_minutes": TELEGRAM_LINK_MINUTES, "bot_username": bot_username or None}


def disconnect_telegram(user_id: str):
    with _connect() as con:
        con.execute(
            """UPDATE user_monitoring_users
               SET telegram_chat_id=NULL,telegram_verified_at=NULL,telegram_link_code=NULL,telegram_link_expires_at=NULL
               WHERE id=?""",
            (user_id,),
        )


def handle_telegram_update(update: dict) -> bool:
    message = update.get("message") or update.get("edited_message") or {}
    chat = message.get("chat") or {}
    chat_id = str(chat.get("id") or "")
    text = str(message.get("text") or "").strip()
    if not chat_id or not text:
        return False
    match = re.fullmatch(r"/start(?:@[A-Za-z0-9_]+)?\s+([A-Za-z0-9]+)", text)
    if not match:
        return False
    code = match.group(1).upper()
    with _connect() as con:
        user = con.execute(
            """SELECT id FROM user_monitoring_users
               WHERE telegram_link_code=? AND telegram_link_expires_at>?""",
            (code, time.time()),
        ).fetchone()
        if not user:
            return False
        con.execute(
            """UPDATE user_monitoring_users
               SET telegram_chat_id=?,telegram_verified_at=?,telegram_link_code=NULL,telegram_link_expires_at=NULL
               WHERE id=?""",
            (chat_id, _now_iso(), user["id"]),
        )
    return True


def verify_telegram_webhook_secret(provided: str) -> bool:
    expected = settings.telegram_webhook_secret.strip()
    if not expected:
        return True
    return hmac.compare_digest(provided or "", expected)


def register_telegram_webhook() -> bool:
    token = settings.telegram_bot_token.strip()
    base = (settings.frontend_origin or "").rstrip("/")
    if not (token and base.startswith("https://")):
        return False
    payload = {"url": f"{base}/api/user-monitoring/telegram/webhook"}
    secret = settings.telegram_webhook_secret.strip()
    if secret:
        payload["secret_token"] = secret
    try:
        response = httpx.post(f"https://api.telegram.org/bot{token}/setWebhook", json=payload, timeout=12)
        response.raise_for_status()
        return response.json().get("ok") is True
    except Exception:
        return False
