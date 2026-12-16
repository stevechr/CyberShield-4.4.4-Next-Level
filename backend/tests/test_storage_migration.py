"""The SQLite-to-Postgres cutover tool, tested against SQLite on both ends."""
from __future__ import annotations

import sqlite3

import pytest

from app import storage_migration

SCHEMA = """
CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL);
CREATE TABLE notes (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, body TEXT);
"""


def _make_source(path):
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    con.execute("INSERT INTO users VALUES ('u1', 'one@example.com')")
    con.execute("INSERT INTO users VALUES ('u2', 'two@example.com')")
    con.execute("INSERT INTO notes VALUES ('n1', 'u1', 'hello')")
    con.commit()
    con.close()


def _make_target(path):
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    # A row that already exists must never be overwritten.
    con.execute("INSERT INTO users VALUES ('u1', 'kept@example.com')")
    con.commit()
    return con


def test_copy_is_additive_and_idempotent(tmp_path):
    source = tmp_path / "source.sqlite3"
    _make_source(source)
    target = _make_target(tmp_path / "target.sqlite3")

    report = storage_migration.copy_sqlite_to_postgres(str(source), target=target)
    assert report["users"] == {"source": 2, "copied": 1}
    assert report["notes"] == {"source": 1, "copied": 1}
    assert target.execute("SELECT email FROM users WHERE id='u1'").fetchone()[0] == "kept@example.com"
    assert target.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 2

    again = storage_migration.copy_sqlite_to_postgres(str(source), target=target)
    assert again["users"]["copied"] == 0
    assert again["notes"]["copied"] == 0


def test_tables_missing_from_the_target_are_reported_not_fatal(tmp_path):
    source = tmp_path / "source.sqlite3"
    _make_source(source)
    target = sqlite3.connect(tmp_path / "target.sqlite3")
    target.executescript("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL);")
    report = storage_migration.copy_sqlite_to_postgres(str(source), target=target)
    assert report["notes"]["skipped"] == "table not in target schema"
    assert report["users"]["copied"] == 2


def test_dry_run_writes_nothing(tmp_path):
    source = tmp_path / "source.sqlite3"
    _make_source(source)
    target = _make_target(tmp_path / "target.sqlite3")
    report = storage_migration.copy_sqlite_to_postgres(str(source), target=target, dry_run=True)
    assert report["users"]["source"] == 2
    assert target.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


def test_missing_source_file_is_a_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        storage_migration.copy_sqlite_to_postgres(str(tmp_path / "nope.sqlite3"))
