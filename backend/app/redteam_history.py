"""Saved red-team runs: history, ownership and retention.

Runs live in the same SQLite database as the monitoring accounts, keyed by the
signed-in user, so a saved run and its evidence are private to its owner. The
deployment's storage may be ephemeral, in which case history resets with the
instance; the report endpoints keep working for as long as the row exists.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from app import user_monitoring as accounts

MAX_RUNS_PER_USER = 50
MAX_LIST_LIMIT = 100


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect():
    return accounts._connect()


def init_db():
    with _connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS redteam_runs (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          hostname TEXT NOT NULL,
          playbook TEXT NOT NULL,
          playbook_name TEXT NOT NULL,
          created_at TEXT NOT NULL,
          risk_rating TEXT,
          findings_count INTEGER NOT NULL DEFAULT 0,
          paths_count INTEGER NOT NULL DEFAULT 0,
          parent_run_id TEXT,
          retest_json TEXT,
          result_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_redteam_runs_user
          ON redteam_runs(user_id, created_at DESC);
        """)


def _summary(row) -> dict:
    return {
        "id": row["id"],
        "hostname": row["hostname"],
        "playbook": row["playbook"],
        "playbook_name": row["playbook_name"],
        "created_at": row["created_at"],
        "risk_rating": row["risk_rating"],
        "findings_count": row["findings_count"],
        "paths_count": row["paths_count"],
        "parent_run_id": row["parent_run_id"],
        "has_retest": bool(row["retest_json"]),
    }


def save_run(user_id: str, hostname: str, playbook_id: str, playbook_name: str,
             result: dict, parent_run_id: str | None = None,
             retest: dict | None = None) -> dict:
    """Store one run for its owner and keep only the newest runs per user."""
    if not user_id:
        raise ValueError("A signed-in user is required to save a run.")
    run_id = str((result or {}).get("run_id") or "")
    if not run_id:
        raise ValueError("The result has no run_id.")
    init_db()
    risk = str(((result.get("risk") or {}).get("rating")) or "")
    findings = len(result.get("findings") or [])
    paths = len(result.get("attack_paths") or [])
    payload = json.dumps(result, ensure_ascii=True, default=str)
    retest_json = json.dumps(retest, ensure_ascii=True, default=str) if retest else None
    with _connect() as con:
        con.execute(
            """INSERT INTO redteam_runs
               (id,user_id,hostname,playbook,playbook_name,created_at,risk_rating,
                findings_count,paths_count,parent_run_id,retest_json,result_json)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO NOTHING""",
            (run_id, user_id, hostname, playbook_id, playbook_name, _now_iso(), risk,
             findings, paths, parent_run_id, retest_json, payload),
        )
        con.execute(
            """DELETE FROM redteam_runs WHERE user_id=? AND id NOT IN (
                 SELECT id FROM redteam_runs WHERE user_id=?
                 ORDER BY created_at DESC LIMIT ?)""",
            (user_id, user_id, MAX_RUNS_PER_USER),
        )
        row = con.execute(
            "SELECT * FROM redteam_runs WHERE id=? AND user_id=?", (run_id, user_id)
        ).fetchone()
    return _summary(row)


def list_runs(user_id: str, limit: int = MAX_RUNS_PER_USER) -> list[dict]:
    if not user_id:
        return []
    init_db()
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = MAX_RUNS_PER_USER
    limit = max(1, min(limit, MAX_LIST_LIMIT))
    with _connect() as con:
        rows = con.execute(
            "SELECT * FROM redteam_runs WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
    return [_summary(row) for row in rows]


def get_run(user_id: str, run_id: str) -> dict | None:
    """Return a saved run with its full result, only for its owner."""
    if not user_id or not run_id:
        return None
    init_db()
    with _connect() as con:
        row = con.execute(
            "SELECT * FROM redteam_runs WHERE id=? AND user_id=?", (run_id, user_id)
        ).fetchone()
    if row is None:
        return None
    data = _summary(row)
    data["result"] = json.loads(row["result_json"])
    data["retest"] = json.loads(row["retest_json"]) if row["retest_json"] else None
    return data


def delete_run(user_id: str, run_id: str) -> bool:
    if not user_id or not run_id:
        return False
    init_db()
    with _connect() as con:
        cursor = con.execute(
            "DELETE FROM redteam_runs WHERE id=? AND user_id=?", (run_id, user_id)
        )
        return cursor.rowcount > 0
