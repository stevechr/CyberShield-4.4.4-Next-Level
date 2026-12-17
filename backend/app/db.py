"""One database entry point for SQLite (local) and Postgres (Supabase).

Every service used to open its own SQLite connection. They now call
``connect(path)`` instead:

* with no ``SUPABASE_DATABASE_URL``/``DATABASE_URL`` set, nothing changes: an
  embedded SQLite file is opened exactly as before;
* with a Postgres URL set, the same SQL runs on Postgres through a small
  compatibility layer that translates the SQLite dialect the services were
  written in (``?`` placeholders, ``PRAGMA`` statements, ``INSERT OR IGNORE``,
  the two-argument ``MAX``/``MIN``, SQLite column types) and returns rows that
  can be read by index and by column name.

The translation is deliberately narrow: it covers the constructs this code
base actually uses, and anything outside it is left untouched so Postgres
reports the real error instead of a wrong rewrite.
"""
from __future__ import annotations

import os
import re
import sqlite3
import ssl
import threading
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

_POSTGRES_PREFIXES = ("postgres://", "postgresql://")
_STATE = threading.local()

# A connection is kept per thread so a request does not pay a TLS handshake
# for every query. ``with connect(...)`` commits or rolls back and keeps it,
# exactly like sqlite3's context manager; ``close()`` really closes it.
def database_url() -> str:
    return (os.environ.get("SUPABASE_DATABASE_URL") or os.environ.get("DATABASE_URL") or "").strip()


def is_postgres() -> bool:
    return database_url().lower().startswith(_POSTGRES_PREFIXES)


def connect(db_path: str):
    """Open the configured database. SQLite path is ignored on Postgres."""
    if is_postgres():
        return _connect_postgres(database_url())
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=15000")
    return con


def table_exists(con, name: str) -> bool:
    """True when a table exists, on SQLite and on Postgres.

    Code that asks sqlite_master directly breaks on Postgres, which has no such
    catalog, so use this helper instead.
    """
    if is_postgres():
        row = con.execute(
            """SELECT 1 FROM information_schema.tables
               WHERE table_name=? AND table_schema NOT IN ('pg_catalog','information_schema')""",
            (name,),
        ).fetchone()
    else:
        row = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
        ).fetchone()
    return row is not None


# ---------------------------------------------------------------------------
# SQLite-to-Postgres translation (pure functions, unit tested)
# ---------------------------------------------------------------------------

def _split_statements(script: str) -> list[str]:
    """Split a script on ``;`` while respecting quotes and comments."""
    statements: list[str] = []
    current: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(script):
        ch = script[i]
        nxt = script[i + 1] if i + 1 < len(script) else ""
        if quote:
            current.append(ch)
            if ch == quote:
                if nxt == quote:  # doubled quote stays inside the literal
                    current.append(nxt)
                    i += 1
                else:
                    quote = None
        elif ch in ("'", '"'):
            quote = ch
            current.append(ch)
        elif ch == "-" and nxt == "-":
            end = script.find("\n", i)
            i = len(script) if end == -1 else end
            continue
        elif ch == "/" and nxt == "*":
            end = script.find("*/", i + 2)
            i = len(script) if end == -1 else end + 2
            continue
        elif ch == ";":
            statement = "".join(current).strip()
            if statement:
                statements.append(statement)
            current = []
        else:
            current.append(ch)
        i += 1
    tail = "".join(current).strip()
    if tail:
        statements.append(tail)
    return statements


def _translate_placeholders(sql: str) -> str:
    """Turn SQLite ``?`` markers into ``%s``, ignoring quoted text."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(sql):
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < len(sql) else ""
        if quote:
            out.append(ch)
            if ch == quote:
                if nxt == quote:
                    out.append(nxt)
                    i += 1
                else:
                    quote = None
        elif ch in ("'", '"'):
            quote = ch
            out.append(ch)
        elif ch == "?":
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _translate_ddl(sql: str) -> str:
    """Map SQLite column types onto Postgres ones for CREATE/ALTER."""
    if not re.match(r"\s*(CREATE|ALTER|DROP)\b", sql, re.I):
        return sql
    out = re.sub(r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b", "BIGSERIAL PRIMARY KEY", sql, flags=re.I)
    out = re.sub(r"\bAUTOINCREMENT\b", "", out, flags=re.I)
    out = re.sub(r"\bDATETIME\b", "TIMESTAMP", out, flags=re.I)
    out = re.sub(r"\bBLOB\b", "BYTEA", out, flags=re.I)
    # SQLite REAL is an 8-byte float; Postgres REAL is 4 bytes and would cut
    # epoch timestamps. DOUBLE PRECISION keeps the same precision.
    out = re.sub(r"\bREAL\b", "DOUBLE PRECISION", out, flags=re.I)
    return out


def _translate_functions(sql: str) -> str:
    """SQLite's two-argument MAX/MIN are Postgres GREATEST/LEAST."""
    out = re.sub(r"\bMAX\(\s*([^(),]+?)\s*,\s*([^()]+?)\s*\)", r"GREATEST(\1, \2)", sql, flags=re.I)
    out = re.sub(r"\bMIN\(\s*([^(),]+?)\s*,\s*([^()]+?)\s*\)", r"LEAST(\1, \2)", out, flags=re.I)
    return out


def _translate_insert_modifiers(sql: str) -> str:
    if re.match(r"\s*INSERT\s+OR\s+IGNORE\b", sql, re.I):
        out = re.sub(r"^\s*INSERT\s+OR\s+IGNORE\b", "INSERT", sql, count=1, flags=re.I)
        if "ON CONFLICT" not in out.upper():
            out = out.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        return out
    return sql


def _pragma_to_select(sql: str) -> str | None:
    match = re.match(r"\s*PRAGMA\s+table_info\s*\(\s*[\"'`]?([A-Za-z0-9_]+)[\"'`]?\s*\)\s*;?\s*$", sql, re.I)
    if not match:
        return None
    table = match.group(1)
    return (
        "SELECT ordinal_position AS cid, column_name AS name, data_type AS type, "
        "CASE WHEN is_nullable = 'NO' THEN 1 ELSE 0 END AS notnull, "
        "column_default AS dflt_value, 0 AS pk "
        "FROM information_schema.columns "
        f"WHERE table_schema = current_schema() AND table_name = '{table}' "
        "ORDER BY ordinal_position"
    )


def prepare(sql: str, params=()) -> str | None:
    """Return the Postgres statement, or None for a SQLite-only no-op PRAGMA."""
    stripped = sql.strip()
    if re.match(r"PRAGMA\b", stripped, re.I):
        select = _pragma_to_select(stripped)
        if select:
            return select
        return None  # journal_mode, busy_timeout, foreign_keys...: nothing to do
    if re.match(r"BEGIN\s+IMMEDIATE\b", stripped, re.I):
        return None  # the driver already opened a transaction
    out = _translate_insert_modifiers(sql)
    out = _translate_ddl(out)
    out = _translate_functions(out)
    out = _translate_placeholders(out)
    if params:
        # pg8000 formats with ``%``, so literal LIKE wildcards must be doubled.
        out = out.replace("%", "%%").replace("%%s", "%s")
    return out


# ---------------------------------------------------------------------------
# Postgres connection wrapper
# ---------------------------------------------------------------------------

class PgRow:
    """A row readable as ``row[0]`` and ``row["column"]``, like sqlite3.Row."""

    __slots__ = ("_values", "_index")

    def __init__(self, values, columns):
        self._values = tuple(values)
        self._index = {name: i for i, name in enumerate(columns)}

    def __getitem__(self, key):
        if isinstance(key, str):
            return self._values[self._index[key]]
        return self._values[key]

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)

    def keys(self):
        return list(self._index)

    def __eq__(self, other):
        return tuple(self) == tuple(other)

    def __repr__(self):
        return repr(dict(zip(self._index, self._values)))


class _EmptyCursor:
    description = None
    rowcount = 0

    def fetchone(self):
        return None

    def fetchall(self):
        return []

    def __iter__(self):
        return iter(())


class _Cursor:
    def __init__(self, cursor):
        self._cursor = cursor
        columns = [d[0] for d in cursor.description] if cursor.description else []
        self._columns = columns

    def _wrap(self, row):
        return None if row is None else PgRow(row, self._columns)

    def fetchone(self):
        return self._wrap(self._cursor.fetchone())

    def fetchall(self):
        return [self._wrap(row) for row in self._cursor.fetchall()]

    def __iter__(self):
        for row in self._cursor:
            yield self._wrap(row)

    @property
    def rowcount(self):
        return self._cursor.rowcount

    @property
    def description(self):
        return self._cursor.description


class PgConnection:
    def __init__(self, raw, url: str = ""):
        self._raw = raw
        self._url = url

    def _normalize(self, params):
        # Flags are stored as INTEGER columns, so a Python bool must arrive as 1/0.
        return tuple(int(p) if isinstance(p, bool) else p for p in params)

    def _run(self, statement, params):
        cursor = self._raw.cursor()
        # pg8000 branches on len(args), so an empty tuple is required, not None.
        cursor.execute(statement, self._normalize(params) if params else ())
        return _Cursor(cursor)

    def execute(self, sql: str, params=()):
        statement = prepare(sql, params)
        if statement is None:
            return _Cursor(_EmptyCursor())
        try:
            return self._run(statement, params)
        except Exception as exc:  # noqa: BLE001 - retried once on a dead socket
            if not _is_connection_error(exc) or not self._url:
                raise
            # A pooled connection may have been closed by the server while it
            # sat idle. Discard it and retry once on a fresh connection.
            _discard(self._raw)
            try:
                self._raw.close()
            except Exception:  # noqa: BLE001 - already dead
                pass
            self._raw = _open_pg(self._url)
            _cache()[self._url] = self._raw
            return self._run(statement, params)

    def executemany(self, sql: str, rows):
        statement = prepare(sql, rows[0] if rows else ())
        cursor = self._raw.cursor()
        cursor.executemany(statement, [self._normalize(r) for r in rows])
        return _Cursor(cursor)

    def executescript(self, script: str) -> None:
        for statement in _split_statements(script):
            if prepare(statement) is None:
                continue
            # Each DDL statement gets a savepoint: a concurrent cold start may
            # create the same table first, and one failure must not poison the
            # rest of the transaction.
            cursor = self._raw.cursor()
            cursor.execute("SAVEPOINT ddl")
            try:
                cursor.execute(prepare(statement))
            except Exception as exc:  # noqa: BLE001 - re-raised unless benign
                cursor.execute("ROLLBACK TO SAVEPOINT ddl")
                message = str(exc).lower()
                # A concurrent cold start may win the CREATE race: Postgres then
                # says "already exists" or reports a duplicate pg_type key.
                benign = "already exists" in message or (
                    "duplicate key" in message and statement.lstrip().upper().startswith("CREATE")
                )
                if not benign:
                    raise
            else:
                cursor.execute("RELEASE SAVEPOINT ddl")

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        _discard(self._raw)
        try:
            self._raw.close()
        except Exception:  # noqa: BLE001 - already closed is fine
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            self.rollback()
        else:
            self.commit()
        return False


def _cache() -> dict:
    cache = getattr(_STATE, "connections", None)
    if cache is None:
        cache = _STATE.connections = {}
    return cache


def _connect_postgres(url: str) -> PgConnection:
    cache = _cache()
    raw = cache.get(url)
    if raw is not None and getattr(raw, "closed", False) is False:
        return PgConnection(raw, url)
    raw = _open_pg(url)
    cache[url] = raw
    return PgConnection(raw, url)


def _is_connection_error(exc: Exception) -> bool:
    if isinstance(exc, OSError):
        return True
    try:
        from pg8000.exceptions import InterfaceError  # noqa: PLC0415 - optional dependency
    except ImportError:  # pragma: no cover - depends on install
        return False
    return isinstance(exc, InterfaceError)


def _discard(raw) -> None:
    cache = _cache()
    for key, value in list(cache.items()):
        if value is raw:
            cache.pop(key, None)


def _ssl_context(sslmode: str):
    """Follow libpq semantics: encrypt unless disabled; verify only on request."""
    mode = (sslmode or "prefer").lower()
    if mode == "disable":
        return None
    context = ssl.create_default_context()
    if mode in ("verify-ca", "verify-full"):
        context.check_hostname = mode == "verify-full"
        context.verify_mode = ssl.CERT_REQUIRED
    else:
        # allow / prefer / require: encrypted, certificate not verified, exactly
        # like libpq's "require". Use sslmode=verify-full to verify.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _open_pg(url: str):
    """Open a pg8000 DB-API connection from a Postgres URL."""
    try:
        import pg8000.dbapi  # noqa: PLC0415 - optional dependency
    except ImportError as exc:  # pragma: no cover - depends on install
        raise RuntimeError(
            "Postgres storage is configured but the pg8000 driver is missing. "
            "Install it with: pip install pg8000"
        ) from exc

    parsed = urlparse(url)
    query = parse_qs(parsed.query or "")
    database = (parsed.path or "/postgres").lstrip("/") or "postgres"
    sslmode = (query.get("sslmode") or ["prefer"])[0]
    return pg8000.dbapi.connect(
        user=unquote(parsed.username or "postgres"),
        password=unquote(parsed.password or ""),
        host=parsed.hostname or "localhost",
        port=parsed.port or 5432,
        database=database,
        ssl_context=_ssl_context(sslmode),
        timeout=15,
    )
