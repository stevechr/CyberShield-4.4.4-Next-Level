"""The SQLite/Postgres compatibility layer, tested without a live server."""
from __future__ import annotations

import sqlite3

import pytest

from app import db


# ---------------------------------------------------------------------------
# Translation
# ---------------------------------------------------------------------------

def test_placeholders_inside_quotes_are_left_alone():
    sql = "SELECT * FROM t WHERE note = 'why?' AND id = ?"
    assert db.prepare(sql) == "SELECT * FROM t WHERE note = 'why?' AND id = %s"


def test_pragma_journal_and_timeout_are_noops():
    assert db.prepare("PRAGMA journal_mode=WAL") is None
    assert db.prepare("PRAGMA busy_timeout=15000") is None


def test_table_exists_works_on_sqlite(tmp_path, monkeypatch):
    monkeypatch.delenv("SUPABASE_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    con = db.connect(str(tmp_path / "check.sqlite3"))
    con.execute("CREATE TABLE present (id TEXT)")
    assert db.table_exists(con, "present") is True
    assert db.table_exists(con, "missing") is False
    con.close()


def test_pragma_table_info_becomes_information_schema():
    sql = db.prepare("PRAGMA table_info(jobs)")
    assert "information_schema.columns" in sql
    assert "table_name = 'jobs'" in sql
    assert sql.index("ordinal_position") < sql.index("column_name")
    # Quoted identifiers (the migration tool quotes table names) work too.
    assert "table_name = 'jobs'" in db.prepare('PRAGMA table_info("jobs")')


def test_ddl_types_are_mapped():
    sql = db.prepare(
        "CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "score REAL, payload BLOB, seen_at DATETIME)"
    )
    assert "BIGSERIAL PRIMARY KEY" in sql
    assert "AUTOINCREMENT" not in sql.upper()
    assert "DOUBLE PRECISION" in sql
    assert "BYTEA" in sql
    assert "TIMESTAMP" in sql


def test_two_argument_max_and_min_become_greatest_and_least():
    assert "GREATEST(scans-1, 0)" in db.prepare(
        "UPDATE usage SET scans=MAX(scans-1, 0) WHERE user_id=?"
    )
    assert "LEAST(a, b)" in db.prepare("SELECT MIN(a, b) FROM t")
    # Aggregate forms stay untouched.
    assert "MAX(created_at)" in db.prepare("SELECT MAX(created_at) FROM sessions")


def test_insert_or_ignore_gets_conflict_clause():
    sql = db.prepare("INSERT OR IGNORE INTO t(id) VALUES(?)")
    assert sql.startswith("INSERT INTO t")
    assert sql.endswith("ON CONFLICT DO NOTHING")


def test_literal_percent_is_escaped_only_with_params():
    sql = db.prepare("SELECT * FROM t WHERE name LIKE '%' || ? || '%'", ("x",))
    assert sql == "SELECT * FROM t WHERE name LIKE '%%' || %s || '%%'"
    assert db.prepare("SELECT * FROM t WHERE name LIKE '%x%'") == "SELECT * FROM t WHERE name LIKE '%x%'"


def test_begin_immediate_is_a_noop():
    assert db.prepare("BEGIN IMMEDIATE") is None


def test_split_statements_respects_quotes_and_comments():
    script = """
    -- first table
    CREATE TABLE a (id TEXT);
    CREATE TABLE b (note TEXT DEFAULT 'semi;colon');
    /* trailing; comment */
    CREATE INDEX i ON b(note);
    """
    statements = db._split_statements(script)
    assert len(statements) == 3
    assert "semi;colon" in statements[1]


# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------

def test_row_reads_by_index_name_and_dict():
    row = db.PgRow(("abc", 3), ["id", "count"])
    assert row[0] == "abc"
    assert row["count"] == 3
    assert dict(row) == {"id": "abc", "count": 3}
    assert list(row) == ["abc", 3]
    assert row == ("abc", 3)


# ---------------------------------------------------------------------------
# Connection wrapper over a fake driver
# ---------------------------------------------------------------------------

class _FakeCursor:
    def __init__(self, log, results):
        self._log = log
        self._results = results
        self.description = None
        self.rowcount = 0
        self._rows = []

    def execute(self, statement, params=None):
        self._log.append((statement, params))
        self._rows = self._results.get(statement.strip(), [])
        if self._rows:
            self.description = [(f"c{i}",) for i in range(len(self._rows[0]))]
        self.rowcount = len(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class _FakeConnection:
    def __init__(self, results=None):
        self.log = []
        self.results = results or {}
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    def cursor(self):
        return _FakeCursor(self.log, self.results)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


@pytest.fixture
def fake_pg(monkeypatch):
    db._STATE.connections = {}
    opened = []

    def open_pg(url):
        raw = _FakeConnection(results={
            "SELECT %s AS value": [(1,)],
        })
        opened.append(raw)
        return raw

    monkeypatch.setattr(db, "_open_pg", open_pg)
    monkeypatch.setenv("SUPABASE_DATABASE_URL", "postgresql://u:p@example.test:5432/postgres")
    yield opened
    db._STATE.connections = {}


def test_execute_translates_and_wraps_rows(fake_pg):
    con = db.connect("ignored.sqlite3")
    row = con.execute("SELECT ? AS value", (1,)).fetchone()
    assert row[0] == 1
    statement, params = fake_pg[0].log[0]
    assert statement == "SELECT %s AS value"
    assert params == (1,)


def test_booleans_arrive_as_integers(fake_pg):
    con = db.connect("ignored.sqlite3")
    con.execute("UPDATE t SET enabled=? WHERE id=?", (True, "x"))
    _, params = fake_pg[0].log[0]
    assert params == (1, "x")


def test_no_params_is_an_empty_tuple_not_none(fake_pg):
    # pg8000 calls len(args), so None would raise TypeError.
    con = db.connect("ignored.sqlite3")
    con.execute("SELECT 1")
    _, params = fake_pg[0].log[0]
    assert params == ()


def test_dead_cached_connection_is_replaced_once(monkeypatch):
    db._STATE.connections = {}
    attempts = []

    class FlakyCursor(_FakeCursor):
        def execute(self, statement, params=None):
            attempts.append(statement)
            if len(attempts) == 1:
                raise OSError("connection reset by peer")
            super().execute(statement, params)

    class FlakyConnection(_FakeConnection):
        def cursor(self):
            return FlakyCursor(self.log, {})

    opened = []

    def open_pg(url):
        raw = FlakyConnection()
        opened.append(raw)
        return raw

    monkeypatch.setattr(db, "_open_pg", open_pg)
    monkeypatch.setenv("SUPABASE_DATABASE_URL", "postgresql://u:p@example.test/postgres")
    try:
        con = db.connect("ignored.sqlite3")
        con.execute("SELECT 1")
        assert len(attempts) == 2  # failed once, retried once
        assert len(opened) == 2    # second, healthy connection
        assert db._STATE.connections["postgresql://u:p@example.test/postgres"] is opened[1]
    finally:
        db._STATE.connections = {}


def test_context_manager_commits_and_keeps_connection(fake_pg):
    with db.connect("ignored.sqlite3") as con:
        con.execute("SELECT 1")
    raw = fake_pg[0]
    assert raw.commits == 1 and not raw.closed
    assert db.connect("ignored.sqlite3")._raw is raw  # reused, no new handshake
    assert len(fake_pg) == 1


def test_context_manager_rolls_back_on_error(fake_pg):
    with pytest.raises(ValueError):
        with db.connect("ignored.sqlite3"):
            raise ValueError("boom")
    assert fake_pg[0].rollbacks == 1


def test_explicit_close_discards_cached_connection(fake_pg):
    con = db.connect("ignored.sqlite3")
    con.close()
    assert fake_pg[0].closed
    db.connect("ignored.sqlite3")
    assert len(fake_pg) == 2


def test_executescript_swallows_concurrent_ddl_races(monkeypatch):
    db._STATE.connections = {}
    raw = _FakeConnection()
    monkeypatch.setattr(db, "_open_pg", lambda url: raw)
    monkeypatch.setenv("SUPABASE_DATABASE_URL", "postgresql://u:p@example.test/postgres")
    con = db.connect("ignored.sqlite3")

    class RaceCursor(_FakeCursor):
        def execute(self, statement, params=None):
            super().execute(statement, params)
            if "CREATE TABLE" in statement:
                raise Exception('duplicate key value violates unique constraint "pg_type_typname_nsp_index"')

    monkeypatch.setattr(raw, "cursor", lambda: RaceCursor(raw.log, {}))
    # A duplicate-table race is benign...
    con.executescript("CREATE TABLE IF NOT EXISTS t (id TEXT); CREATE INDEX i ON t(id);")
    # ...but a real error still stops the script.
    class FailingCursor(RaceCursor):
        def execute(self, statement, params=None):
            super().execute(statement, params)
            if "CREATE INDEX" in statement:
                raise Exception("syntax error at or near nonsense")
    monkeypatch.setattr(raw, "cursor", lambda: FailingCursor(raw.log, {}))
    with pytest.raises(Exception, match="syntax error"):
        con.executescript("CREATE INDEX i ON t(id);")
    db._STATE.connections = {}


def test_sqlite_remains_the_default(monkeypatch, tmp_path):
    monkeypatch.delenv("SUPABASE_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    con = db.connect(str(tmp_path / "local.sqlite3"))
    assert isinstance(con, sqlite3.Connection)
    con.execute("CREATE TABLE t (id TEXT PRIMARY KEY)")
    con.execute("INSERT INTO t VALUES (?)", ("x",))
    row = con.execute("SELECT * FROM t").fetchone()
    assert row["id"] == "x"
    con.close()


def test_sslmode_follows_libpq_semantics():
    import ssl

    assert db._ssl_context("disable") is None
    require = db._ssl_context("require")
    assert require.verify_mode == ssl.CERT_NONE and require.check_hostname is False
    full = db._ssl_context("verify-full")
    assert full.verify_mode == ssl.CERT_REQUIRED and full.check_hostname is True


def test_is_postgres_reads_both_variables(monkeypatch):
    monkeypatch.delenv("SUPABASE_DATABASE_URL", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgres://u:p@h:5432/db")
    assert db.is_postgres()
    monkeypatch.setenv("SUPABASE_DATABASE_URL", "postgresql://u:p@h/db")
    assert db.is_postgres()
    monkeypatch.setenv("SUPABASE_DATABASE_URL", "sqlite:///local.db")
    monkeypatch.delenv("DATABASE_URL")
    assert not db.is_postgres()
