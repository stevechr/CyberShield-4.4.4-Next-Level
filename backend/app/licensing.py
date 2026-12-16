"""Seat-limited desktop licenses bound to a stable device identity.

A license key is shown once at issue time and only its hash is stored. Each
activation gets an opaque token (also stored hashed) tied to one device id.
The server is the authority: a cloned app on another machine has a different
device id and cannot take a seat that is not free.
"""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
import uuid
from pathlib import Path

from app.config import settings

KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
KEY_GROUPS = 4
KEY_GROUP_LENGTH = 4
STALE_ACTIVATION_DAYS = 14
TOKEN_PREFIX = "cs_act_"

_DB = settings.automation_db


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
        CREATE TABLE IF NOT EXISTS desktop_licenses (
          id TEXT PRIMARY KEY,
          key_hash TEXT NOT NULL UNIQUE,
          plan TEXT NOT NULL DEFAULT 'pro',
          seats INTEGER NOT NULL DEFAULT 1,
          status TEXT NOT NULL DEFAULT 'active',
          period_end REAL NOT NULL,
          note TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS desktop_activations (
          id TEXT PRIMARY KEY,
          license_id TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          device_id TEXT NOT NULL,
          device_name TEXT NOT NULL DEFAULT '',
          platform TEXT NOT NULL DEFAULT '',
          activated_at TEXT NOT NULL,
          last_seen_at REAL NOT NULL,
          revoked_at TEXT,
          UNIQUE(license_id, device_id),
          FOREIGN KEY(license_id) REFERENCES desktop_licenses(id)
        );
        CREATE INDEX IF NOT EXISTS idx_desktop_activations_license
          ON desktop_activations(license_id,revoked_at);
        """)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _new_key() -> str:
    groups = [
        "".join(secrets.choice(KEY_ALPHABET) for _ in range(KEY_GROUP_LENGTH))
        for _ in range(KEY_GROUPS)
    ]
    return "CS-" + "-".join(groups)


def normalize_key(raw: str) -> str:
    cleaned = "".join(ch for ch in (raw or "").upper() if ch.isalnum())
    if cleaned.startswith("CS"):
        cleaned = cleaned[2:]
    if len(cleaned) != KEY_GROUPS * KEY_GROUP_LENGTH or any(ch not in KEY_ALPHABET for ch in cleaned):
        raise ValueError("Invalid license key format.")
    return "CS-" + "-".join(
        cleaned[i:i + KEY_GROUP_LENGTH] for i in range(0, len(cleaned), KEY_GROUP_LENGTH)
    )


def issue_license(plan: str = "pro", seats: int = 1, period_days: int = 365, note: str = "") -> dict:
    init_db()
    plan = (plan or "pro").strip().lower()[:40]
    seats = max(1, min(int(seats), 50))
    period_days = max(1, min(int(period_days), 3650))
    key = _new_key()
    license_id = uuid.uuid4().hex
    period_end = time.time() + period_days * 86400
    with _connect() as con:
        con.execute(
            """INSERT INTO desktop_licenses(id,key_hash,plan,seats,status,period_end,note,created_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (license_id, _hash(normalize_key(key)), plan, seats, "active", period_end, note[:200], _now_iso()),
        )
    return {
        "license_id": license_id,
        "key": key,
        "plan": plan,
        "seats": seats,
        "period_end": period_end,
    }


def _license_for_key(con, key: str):
    try:
        normalized = normalize_key(key)
    except ValueError:
        return None
    return con.execute(
        "SELECT * FROM desktop_licenses WHERE key_hash=?", (_hash(normalized),)
    ).fetchone()


def _activation_out(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "device_id": row["device_id"],
        "device_name": row["device_name"],
        "platform": row["platform"],
        "activated_at": row["activated_at"],
        "last_seen_at": row["last_seen_at"],
        "revoked_at": row["revoked_at"],
    }


def _license_out(row: sqlite3.Row) -> dict:
    active = row["status"] == "active" and float(row["period_end"]) > time.time()
    return {
        "id": row["id"],
        "plan": row["plan"],
        "seats": row["seats"],
        "status": row["status"],
        "active": active,
        "period_end": row["period_end"],
        "note": row["note"],
        "created_at": row["created_at"],
    }


def _require_usable_license(license_row) -> None:
    if not license_row:
        raise ValueError("License key not found.")
    if license_row["status"] != "active":
        raise ValueError("This license is not active.")
    if float(license_row["period_end"]) <= time.time():
        raise ValueError("This license has expired.")


def activate_license(key: str, device_id: str, device_name: str = "", platform: str = "") -> dict:
    init_db()
    device_id = (device_id or "").strip()
    if not (8 <= len(device_id) <= 200):
        raise ValueError("A valid device id is required.")
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    now = time.time()
    with _connect() as con:
        license_row = _license_for_key(con, key)
        _require_usable_license(license_row)
        existing = con.execute(
            "SELECT * FROM desktop_activations WHERE license_id=? AND device_id=?",
            (license_row["id"], device_id),
        ).fetchone()
        if existing and not existing["revoked_at"]:
            con.execute(
                "UPDATE desktop_activations SET token_hash=?,last_seen_at=?,device_name=?,platform=? WHERE id=?",
                (_hash(token), now, device_name[:120], platform[:120], existing["id"]),
            )
            activation_id = existing["id"]
        else:
            used = con.execute(
                "SELECT COUNT(*) FROM desktop_activations WHERE license_id=? AND revoked_at IS NULL",
                (license_row["id"],),
            ).fetchone()[0]
            if used >= int(license_row["seats"]):
                stale = con.execute(
                    """SELECT * FROM desktop_activations
                       WHERE license_id=? AND revoked_at IS NULL AND last_seen_at<?
                       ORDER BY last_seen_at ASC LIMIT 1""",
                    (license_row["id"], now - STALE_ACTIVATION_DAYS * 86400),
                ).fetchone()
                if not stale:
                    raise ValueError(
                        "All seats are in use. Deactivate another device first, or contact support."
                    )
                con.execute(
                    "UPDATE desktop_activations SET revoked_at=? WHERE id=?",
                    (_now_iso(), stale["id"]),
                )
            activation_id = uuid.uuid4().hex
            if existing:
                con.execute(
                    """UPDATE desktop_activations
                       SET token_hash=?,device_name=?,platform=?,activated_at=?,last_seen_at=?,revoked_at=NULL
                       WHERE id=?""",
                    (_hash(token), device_name[:120], platform[:120], _now_iso(), now, existing["id"]),
                )
                activation_id = existing["id"]
            else:
                con.execute(
                    """INSERT INTO desktop_activations
                       (id,license_id,token_hash,device_id,device_name,platform,activated_at,last_seen_at)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (activation_id, license_row["id"], _hash(token), device_id,
                     device_name[:120], platform[:120], _now_iso(), now),
                )
        license_info = _license_out(license_row)
    return {
        "activation_token": token,
        "license": license_info,
        "activation": {"id": activation_id, "device_id": device_id},
    }


def _activation_for_token(con, token: str):
    if not token:
        return None
    return con.execute(
        "SELECT * FROM desktop_activations WHERE token_hash=?", (_hash(token),)
    ).fetchone()


def heartbeat(token: str, device_id: str) -> dict:
    init_db()
    now = time.time()
    with _connect() as con:
        activation = _activation_for_token(con, token)
        if not activation or activation["revoked_at"]:
            raise ValueError("This device is not activated.")
        if activation["device_id"] != (device_id or "").strip():
            raise ValueError("This activation belongs to another device.")
        license_row = con.execute(
            "SELECT * FROM desktop_licenses WHERE id=?", (activation["license_id"],)
        ).fetchone()
        _require_usable_license(license_row)
        con.execute("UPDATE desktop_activations SET last_seen_at=? WHERE id=?", (now, activation["id"]))
        license_info = _license_out(license_row)
    return {"license": license_info, "device_id": activation["device_id"]}


def deactivate(token: str, device_id: str) -> bool:
    init_db()
    with _connect() as con:
        activation = _activation_for_token(con, token)
        if not activation or activation["revoked_at"]:
            return False
        if activation["device_id"] != (device_id or "").strip():
            return False
        con.execute(
            "UPDATE desktop_activations SET revoked_at=? WHERE id=?", (_now_iso(), activation["id"])
        )
    return True


def license_status(token: str, device_id: str) -> dict:
    init_db()
    with _connect() as con:
        activation = _activation_for_token(con, token)
        if not activation or activation["revoked_at"] or activation["device_id"] != (device_id or "").strip():
            raise ValueError("This device is not activated.")
        license_row = con.execute(
            "SELECT * FROM desktop_licenses WHERE id=?", (activation["license_id"],)
        ).fetchone()
        _require_usable_license(license_row)
        return {"license": _license_out(license_row), "activation": _activation_out(activation)}


def list_activations(license_id: str) -> list[dict]:
    init_db()
    with _connect() as con:
        rows = con.execute(
            "SELECT * FROM desktop_activations WHERE license_id=? ORDER BY activated_at DESC",
            (license_id,),
        ).fetchall()
    return [_activation_out(row) for row in rows]


def admin_overview(limit: int = 100) -> dict:
    """Read-only view of desktop licenses and activated devices for the admin panel."""
    init_db()
    limit = max(1, min(int(limit), 250))
    with _connect() as con:
        licenses = con.execute("SELECT COUNT(*) FROM desktop_licenses").fetchone()[0]
        active_licenses = con.execute(
            "SELECT COUNT(*) FROM desktop_licenses WHERE status='active'"
        ).fetchone()[0]
        activations = con.execute(
            "SELECT COUNT(*) FROM desktop_activations WHERE revoked_at IS NULL"
        ).fetchone()[0]
        rows = con.execute(
            """SELECT a.device_name, a.platform, a.activated_at, a.last_seen_at, a.revoked_at,
                      l.plan, l.seats, l.status, l.note
               FROM desktop_activations a LEFT JOIN desktop_licenses l ON l.id=a.license_id
               ORDER BY a.last_seen_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return {
        "licenses": licenses,
        "active_licenses": active_licenses,
        "activations": activations,
        "devices": [
            {
                "device_name": row["device_name"] or "unknown",
                "platform": row["platform"],
                "plan": row["plan"] or "",
                "seats": row["seats"],
                "license_status": row["status"] or "",
                "note": row["note"] or "",
                "activated_at": row["activated_at"],
                "last_seen_at": row["last_seen_at"],
                "revoked": bool(row["revoked_at"]),
            }
            for row in rows
        ],
    }
