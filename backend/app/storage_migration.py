"""Copy the local SQLite data into the configured Postgres (Supabase) database.

Run once when switching a deployment to durable storage:

    SUPABASE_DATABASE_URL=postgresql://... python -m app.storage_migration --sqlite ./data/cybershield-automation.sqlite3

It creates the Postgres schema with the services' own ``init_db`` functions and
copies every table row by row with ``ON CONFLICT DO NOTHING``, so it is safe to
run again: existing rows are never overwritten. Identity counters are advanced
afterwards so new INSERTs do not collide with copied ids.
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from app import db


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _columns(con, table: str) -> list[str]:
    rows = con.execute(f"PRAGMA table_info({_quote(table)})").fetchall()
    return [row[1] for row in rows]


def _source_tables(con) -> list[str]:
    rows = con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY rowid"
    ).fetchall()
    return [row[0] for row in rows]


def _ensure_schema(target) -> None:
    if not db.is_postgres():
        return
    from app import automation_service, licensing, redteam_history, user_monitoring

    for module in (user_monitoring, automation_service, licensing, redteam_history):
        module.init_db()
    # init_db opens its own connections; make sure our copy sees the schema.
    target.commit()


def _reset_identity(target, table: str) -> None:
    if not db.is_postgres():
        return
    try:
        target.execute(
            "SELECT setval(pg_get_serial_sequence(?, 'id'), "
            f"COALESCE((SELECT MAX(id) FROM {_quote(table)}), 1))",
            (table,),
        )
        target.commit()
    except Exception:  # noqa: BLE001 - only tables with an identity id have a sequence
        target.rollback()


def copy_sqlite_to_postgres(sqlite_path: str, target=None, dry_run: bool = False) -> dict:
    """Copy every shared table. ``target`` is injectable for tests."""
    path = Path(sqlite_path)
    if not path.exists():
        raise FileNotFoundError(f"SQLite database not found: {path}")
    source = sqlite3.connect(str(path))
    owns_target = target is None
    if target is None:
        if not db.is_postgres():
            raise RuntimeError("Set SUPABASE_DATABASE_URL (or DATABASE_URL) to the Postgres database first.")
        target = db.connect(str(path))
    report: dict[str, dict] = {}
    try:
        _ensure_schema(target)
        for table in _source_tables(source):
            source_columns = _columns(source, table)
            target_columns = set(_columns(target, table))
            if not target_columns:
                report[table] = {"source": None, "copied": 0, "skipped": "table not in target schema"}
                continue
            columns = [c for c in source_columns if c in target_columns]
            rows = source.execute(
                f"SELECT {', '.join(_quote(c) for c in columns)} FROM {_quote(table)}"
            ).fetchall()
            if dry_run or not rows:
                report[table] = {"source": len(rows), "copied": 0, "dry_run": dry_run}
                continue
            placeholders = ", ".join("?" for _ in columns)
            statement = (
                f"INSERT INTO {_quote(table)} ({', '.join(_quote(c) for c in columns)}) "
                f"VALUES ({placeholders}) ON CONFLICT DO NOTHING"
            )
            copied = 0
            for start in range(0, len(rows), 200):
                chunk = rows[start:start + 200]
                cursor = target.executemany(statement, chunk)
                copied += max(cursor.rowcount, 0)
            target.commit()
            _reset_identity(target, table)
            report[table] = {"source": len(rows), "copied": copied}
        return report
    finally:
        source.close()
        if owns_target:
            target.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Copy the local SQLite data into Supabase Postgres.")
    parser.add_argument("--sqlite", default="./data/cybershield-automation.sqlite3")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = copy_sqlite_to_postgres(args.sqlite, dry_run=args.dry_run)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"Migration failed: {exc}", file=sys.stderr)
        return 1
    total = sum(entry.get("copied") or 0 for entry in report.values())
    for table, entry in report.items():
        detail = entry.get("skipped") or f"{entry['source']} rows, {entry['copied']} copied"
        print(f"  {table}: {detail}")
    print(f"{'Would copy' if args.dry_run else 'Copied'} {total} rows across {len(report)} tables.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
