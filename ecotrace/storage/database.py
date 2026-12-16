"""Unified database abstraction, connection pooling, and ordered migrations (SQLite & PostgreSQL)."""

from __future__ import annotations

import hashlib
import os
import queue
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from ecotrace.exceptions import StorageError
from ecotrace.utils.sanitization import sanitize_error_message


def _translate_placeholders(sql: str, dialect: str) -> str:
    """Convert `?` parameter markers to `%s` for PostgreSQL outside quoted literals."""
    if dialect != "postgres" or "?" not in sql:
        return sql
    out: List[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("''")
                i += 2
                continue
            in_single = not in_single
            out.append(ch)
        elif ch == "?" and not in_single:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def normalize_postgres_dsn(dsn: str) -> str:
    """Normalize PostgreSQL URI DSNs by percent-encoding literal `@` in userinfo.

    Python's ``urllib.parse.urlsplit`` splits URI authority at the last ``@``,
    whereas libpq (used by psycopg) splits at the first ``@``. A literal ``@``
    in a URI password causes libpq to treat ``@host`` as an abstract Unix socket
    on Linux. Key=value libpq DSNs and already percent-encoded URIs are returned
    unchanged.
    """
    cleaned = dsn.strip()
    if not cleaned:
        return cleaned

    lowered = cleaned.lower()
    if not (lowered.startswith("postgresql://") or lowered.startswith("postgres://")):
        return cleaned

    scheme_end = cleaned.find("://") + 3
    scheme_prefix = cleaned[:scheme_end]
    rest = cleaned[scheme_end:]

    split_idx = len(rest)
    for delim in ("/", "?", "#"):
        idx = rest.find(delim)
        if idx != -1 and idx < split_idx:
            split_idx = idx

    authority = rest[:split_idx]
    suffix = rest[split_idx:]

    if "@" not in authority:
        return cleaned

    userinfo, hostport = authority.rsplit("@", 1)
    if "@" not in userinfo:
        return cleaned

    # Encode only literal '@' in userinfo so existing %XX escapes are never double-encoded.
    normalized_userinfo = userinfo.replace("@", "%40")
    return f"{scheme_prefix}{normalized_userinfo}@{hostport}{suffix}"


_PG_DEFAULT_STATEMENT_TIMEOUT_MS = 15_000


def _configure_pg_session_timeout(conn: Any, timeout_ms: int) -> None:
    """Apply a bounded session-level statement_timeout on newly opened PostgreSQL connections."""
    safe_ms = max(100, min(300_000, int(timeout_ms)))
    cur = None
    try:
        cur = conn.cursor()
        cur.execute(f"SET statement_timeout = {safe_ms}")
        commit_fn = getattr(conn, "commit", None)
        if callable(commit_fn):
            commit_fn()
    except Exception:
        rollback_fn = getattr(conn, "rollback", None)
        if callable(rollback_fn):
            try:
                rollback_fn()
            except Exception:
                pass
    finally:
        if cur is not None:
            close_fn = getattr(cur, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass


def _default_pg_connect(
    dsn: str, *, statement_timeout_ms: Optional[int] = _PG_DEFAULT_STATEMENT_TIMEOUT_MS
) -> Any:
    normalized_dsn = normalize_postgres_dsn(dsn)
    for mod_name in ("psycopg", "psycopg2"):
        try:
            mod = __import__(mod_name)
            try:
                conn = mod.connect(
                    normalized_dsn,
                    connect_timeout=10,
                    keepalives=1,
                    keepalives_idle=30,
                    keepalives_interval=10,
                    keepalives_count=3,
                )
            except TypeError:
                try:
                    conn = mod.connect(normalized_dsn, connect_timeout=10)
                except TypeError:
                    conn = mod.connect(normalized_dsn)
            if statement_timeout_ms is not None and statement_timeout_ms > 0:
                _configure_pg_session_timeout(conn, statement_timeout_ms)
            return conn
        except ImportError:
            continue
    raise StorageError(
        "PostgreSQL backend requires 'psycopg' or 'psycopg2' installed."
    )


_NON_TRANSIENT_SQL_MARKERS = (
    "integrity",
    "unique",
    "constraint",
    "syntax",
    "permission",
    "deadlock",
    "canceled",
    "statement timeout",
    "no such",
    "does not exist",
)

_TRANSIENT_PG_CONN_MARKERS = (
    "connection is closed",
    "connection closed",
    "connection has been closed",
    "ssl connection has been closed",
    "server closed the connection",
    "terminating connection",
    "broken pipe",
    "eof detected",
    "ssl syscall error",
    "reset by peer",
    "not connected",
    "bad connection",
    "connection timed out",
    "consumed",
)

_MUTATING_SQL_RE = re.compile(
    r"\b(insert|update|delete|merge|create|alter|drop|truncate|grant|revoke|call|do|nextval|setval|pg_advisory_|for\s+update|for\s+share)\b",
    re.IGNORECASE,
)


def _is_transient_pg_error(exc: BaseException) -> bool:
    """Return True strictly for transient connection/socket drops, never SQL/integrity errors."""
    msg = str(exc).lower()
    if any(tok in msg for tok in _NON_TRANSIENT_SQL_MARKERS):
        return False
    if isinstance(exc, (OSError, ConnectionError, BrokenPipeError, TimeoutError)):
        return True
    name = type(exc).__name__.lower()
    if any(tok in msg for tok in _TRANSIENT_PG_CONN_MARKERS):
        return True
    return "operationalerror" in name or "interfaceerror" in name


def _is_safe_readonly_sql(sql: str) -> bool:
    """Return True strictly for pure read-only SELECT/WITH statements safe to retry once."""
    stripped = re.sub(r"^(?:\s*--[^\n]*\n|\s*/\*.*?\*/\s*)*", "", sql, flags=re.DOTALL).strip()
    upper = stripped.upper()
    if not (upper.startswith("SELECT") or upper.startswith("WITH")):
        return False
    return _MUTATING_SQL_RE.search(stripped) is None


class _DictRowWrapper(dict):
    """Row mapping supporting both dict key lookup (`row['col']`) and index lookup (`row[0]`)."""

    def __init__(self, columns: Sequence[str], values: Sequence[Any]) -> None:
        super().__init__(zip(columns, values))
        self._values = tuple(values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def _wrap_row(cursor: Any, row: Any) -> Any:
    if row is None:
        return None
    if isinstance(row, sqlite3.Row):
        return row
    if isinstance(row, dict):
        return row
    desc = getattr(cursor, "description", None)
    if desc:
        cols = [col[0] for col in desc]
        return _DictRowWrapper(cols, row)
    return row


class DatabaseAdapter:
    """Thread-safe SQLite/PostgreSQL database adapter with pooling and ordered migrations."""

    def __init__(
        self,
        *,
        backend: str = "sqlite",
        db_path: str = "ecotrace.db",
        dsn: Optional[str] = None,
        connect_fn: Optional[Callable[[str], Any]] = None,
        pool_size: int = 5,
        max_overflow: int = 10,
        pool_timeout: float = 10.0,
        pool_pre_ping_interval: float = 5.0,
        pool_max_age_seconds: float = 1800.0,
        statement_timeout_ms: Optional[int] = _PG_DEFAULT_STATEMENT_TIMEOUT_MS,
        run_migrations: bool = True,
    ) -> None:
        self.dialect = backend.strip().lower()
        if self.dialect not in ("sqlite", "postgres"):
            raise StorageError(f"Unsupported database backend: {backend!r}")

        self._db_path = db_path
        self._dsn = normalize_postgres_dsn(dsn) if (self.dialect == "postgres" and dsn) else dsn
        self._statement_timeout_ms: Optional[int] = (
            max(100, min(300_000, int(statement_timeout_ms)))
            if (statement_timeout_ms is not None and int(statement_timeout_ms) > 0)
            else None
        )
        self._connect_fn = connect_fn or (
            lambda d: _default_pg_connect(d, statement_timeout_ms=self._statement_timeout_ms)
        )
        if isinstance(pool_size, bool) or not isinstance(pool_size, int) or pool_size <= 0:
            raise StorageError("pool_size must be a positive integer")
        if (
            isinstance(max_overflow, bool)
            or not isinstance(max_overflow, int)
            or max_overflow < 0
        ):
            raise StorageError("max_overflow must be a non-negative integer")
        self._pool_size = pool_size
        self._max_overflow = max_overflow
        self._pool_timeout = max(0.1, float(pool_timeout))
        self._pool_pre_ping_interval = max(0.0, float(pool_pre_ping_interval))
        self._pool_max_age_seconds = max(1.0, float(pool_max_age_seconds))
        self._lock = threading.RLock()
        self._closed = False
        self._sqlite_conn: Optional[sqlite3.Connection] = None
        self._pg_pool: Optional[queue.LifoQueue[Tuple[Any, float, float]]] = None
        self._pg_semaphore: Optional[threading.BoundedSemaphore] = None

        if self.dialect == "sqlite":
            try:
                if db_path != ":memory:" and not db_path.startswith("file:"):
                    parent = os.path.dirname(os.path.abspath(db_path))
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                conn = sqlite3.connect(db_path, check_same_thread=False)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA foreign_keys=ON;")
                self._sqlite_conn = conn
            except sqlite3.Error as exc:
                raise StorageError(
                    f"Failed to initialize SQLite database: {sanitize_error_message(exc)}"
                ) from exc
        else:
            if not self._dsn:
                raise StorageError("PostgreSQL DSN is required when backend='postgres'")
            self._pg_pool = queue.LifoQueue(maxsize=self._pool_size)
            self._pg_semaphore = threading.BoundedSemaphore(self._pool_size + self._max_overflow)
            try:
                # Warm at least one connection immediately to fail fast on bad DSN
                now_m = time.monotonic()
                conn = self._connect_fn(self._dsn)
                self._pg_pool.put((conn, now_m, now_m))
            except Exception as exc:
                raise StorageError(
                    f"Failed to connect to PostgreSQL: {sanitize_error_message(exc)}"
                ) from exc

        if run_migrations:
            try:
                self.run_migrations()
            except BaseException:
                try:
                    self.close()
                except Exception:
                    pass
                raise

    @staticmethod
    def _close_quietly(conn: Any) -> None:
        try:
            conn.close()
        except Exception:
            pass

    @staticmethod
    def _close_cursor_quietly(cur: Any) -> None:
        if cur is not None:
            close_fn = getattr(cur, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass

    def _ping_pg_conn(self, conn: Any) -> bool:
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()
            rollback_fn = getattr(conn, "rollback", None)
            if callable(rollback_fn):
                rollback_fn()
            else:
                conn.commit()
            return True
        except Exception:
            return False
        finally:
            self._close_cursor_quietly(cur)

    @staticmethod
    def _pg_conn_unusable(conn: Any) -> bool:
        if getattr(conn, "closed", False) or getattr(conn, "broken", False):
            return True
        info = getattr(conn, "info", None)
        tx_status = getattr(info, "transaction_status", None) if info is not None else None
        # psycopg TransactionStatus: 0=IDLE, 1=ACTIVE, 2=INTRANS, 3=INERROR, 4=UNKNOWN
        if tx_status is not None and int(tx_status) in (1, 2, 3, 4):
            return True
        return False

    @contextmanager
    def connection(self, *, _force_ping: bool = False) -> Iterator[Any]:
        """Acquire a connection inside a transaction; commits on exit, rolls back on error."""
        if self._closed:
            raise StorageError("DatabaseAdapter is closed")

        if self.dialect == "sqlite":
            with self._lock:
                assert self._sqlite_conn is not None
                try:
                    yield self._sqlite_conn
                    self._sqlite_conn.commit()
                except BaseException:
                    try:
                        self._sqlite_conn.rollback()
                    except Exception:
                        pass
                    raise
        else:
            assert self._pg_pool is not None
            assert self._pg_semaphore is not None
            assert self._dsn is not None
            if not self._pg_semaphore.acquire(timeout=self._pool_timeout):
                raise StorageError("PostgreSQL connection pool exhausted")

            conn = None
            created_at = time.monotonic()
            try:
                while True:
                    try:
                        cand, cand_created, cand_last_used = self._pg_pool.get_nowait()
                    except queue.Empty:
                        created_at = time.monotonic()
                        conn = self._connect_fn(self._dsn)
                        break

                    now_m = time.monotonic()
                    if (
                        self._pg_conn_unusable(cand)
                        or (now_m - cand_created) > self._pool_max_age_seconds
                    ):
                        self._close_quietly(cand)
                        continue

                    if (
                        _force_ping
                        or (
                            self._pool_pre_ping_interval > 0
                            and (now_m - cand_last_used) >= self._pool_pre_ping_interval
                        )
                    ) and not self._ping_pg_conn(cand):
                        self._close_quietly(cand)
                        continue

                    conn = cand
                    created_at = cand_created
                    break
            except BaseException:
                self._pg_semaphore.release()
                raise

            healthy = False
            try:
                yield conn
                conn.commit()
                healthy = True
            except BaseException:
                rollback_fn = getattr(conn, "rollback", None)
                if callable(rollback_fn):
                    try:
                        rollback_fn()
                    except Exception:
                        pass
                raise
            finally:
                try:
                    if (
                        healthy
                        and not self._closed
                        and not self._pg_conn_unusable(conn)
                    ):
                        try:
                            self._pg_pool.put_nowait((conn, created_at, time.monotonic()))
                        except queue.Full:
                            self._close_quietly(conn)
                    else:
                        self._close_quietly(conn)
                finally:
                    self._pg_semaphore.release()

    @contextmanager
    def transaction(
        self, *, statement_timeout_ms: Optional[int] = None
    ) -> Iterator[Any]:
        """Acquire a pre-verified connection for an atomic multi-statement transaction."""
        with self.connection(_force_ping=(self.dialect == "postgres")) as conn:
            eff_timeout = (
                statement_timeout_ms
                if statement_timeout_ms is not None
                else self._statement_timeout_ms
            )
            if self.dialect == "postgres" and eff_timeout is not None and eff_timeout > 0:
                self.set_pg_statement_timeout(conn, eff_timeout)
            yield conn

    def execute(
        self, sql: str, params: Sequence[Any] = (), *, conn: Any = None
    ) -> int:
        translated = _translate_placeholders(sql, self.dialect)
        if conn is not None:
            cur = None
            try:
                cur = conn.cursor()
                cur.execute(translated, tuple(params))
                rc = getattr(cur, "rowcount", 0)
                return max(0, int(rc)) if rc is not None else 0
            finally:
                self._close_cursor_quietly(cur)
        with self.connection() as c:
            cur = None
            try:
                cur = c.cursor()
                cur.execute(translated, tuple(params))
                rc = getattr(cur, "rowcount", 0)
                return max(0, int(rc)) if rc is not None else 0
            finally:
                self._close_cursor_quietly(cur)

    def fetchone(
        self, sql: str, params: Sequence[Any] = (), *, conn: Any = None
    ) -> Any:
        translated = _translate_placeholders(sql, self.dialect)
        if conn is not None:
            cur = None
            try:
                cur = conn.cursor()
                cur.execute(translated, tuple(params))
                row = cur.fetchone()
                return _wrap_row(cur, row)
            finally:
                self._close_cursor_quietly(cur)
        can_retry = self.dialect == "postgres" and _is_safe_readonly_sql(sql)
        attempts = 2 if can_retry else 1
        for attempt in range(attempts):
            try:
                with self.connection(_force_ping=(attempt > 0)) as c:
                    cur = None
                    try:
                        cur = c.cursor()
                        cur.execute(translated, tuple(params))
                        row = cur.fetchone()
                        return _wrap_row(cur, row)
                    finally:
                        self._close_cursor_quietly(cur)
            except Exception as exc:
                if can_retry and attempt == 0 and _is_transient_pg_error(exc):
                    continue
                raise

    def fetchall(
        self, sql: str, params: Sequence[Any] = (), *, conn: Any = None
    ) -> List[Any]:
        translated = _translate_placeholders(sql, self.dialect)
        if conn is not None:
            cur = None
            try:
                cur = conn.cursor()
                cur.execute(translated, tuple(params))
                rows = cur.fetchall()
                return [_wrap_row(cur, r) for r in rows]
            finally:
                self._close_cursor_quietly(cur)
        can_retry = self.dialect == "postgres" and _is_safe_readonly_sql(sql)
        attempts = 2 if can_retry else 1
        for attempt in range(attempts):
            try:
                with self.connection(_force_ping=(attempt > 0)) as c:
                    cur = None
                    try:
                        cur = c.cursor()
                        cur.execute(translated, tuple(params))
                        rows = cur.fetchall()
                        return [_wrap_row(cur, r) for r in rows]
                    finally:
                        self._close_cursor_quietly(cur)
            except Exception as exc:
                if can_retry and attempt == 0 and _is_transient_pg_error(exc):
                    continue
                raise

    def ping(self) -> bool:
        try:
            row = self.fetchone("SELECT 1 AS ok")
            return row is not None and int(row[0]) == 1
        except Exception:
            return False

    def _column_exists(self, conn: Any, table: str, column: str) -> bool:
        cur = None
        try:
            cur = conn.cursor()
            if self.dialect == "sqlite":
                rows = cur.execute(f"PRAGMA table_info({table})").fetchall()
                return any(r[1] == column for r in rows)
            cur.execute(
                _translate_placeholders(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?",
                    self.dialect,
                ),
                (table, column),
            )
            return cur.fetchone() is not None
        finally:
            self._close_cursor_quietly(cur)

    def _preflight_validate_existing_users_table(self, conn: Any) -> None:
        """Fail fast before Migration 100 if an unrelated/incompatible `users` table already exists."""
        required_cols = ("user_id", "org_id", "email", "name", "role", "created_at")
        cur = conn.cursor()

        if self.dialect == "sqlite":
            row = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                ("users",),
            ).fetchone()
            if row is None:
                return
            pragma_rows = cur.execute("PRAGMA table_info(users)").fetchall()
            cols_info = {
                str(r[1]): (str(r[2] or "").upper(), int(r[5] or 0))
                for r in pragma_rows
            }
            issues: List[str] = []
            missing = [c for c in required_cols if c not in cols_info]
            if missing:
                issues.append(f"missing required columns: {', '.join(missing)}")
            pk_cols = [
                col_name
                for col_name, (_ctype, pk_ord) in sorted(
                    cols_info.items(), key=lambda kv: kv[1][1]
                )
                if pk_ord > 0
            ]
            if pk_cols != ["user_id"]:
                issues.append(f"primary key is {pk_cols or ['<none>']}, expected ['user_id']")
            for key_col in ("user_id", "org_id"):
                if key_col in cols_info:
                    ctype = cols_info[key_col][0]
                    if ctype and any(bad in ctype for bad in ("UUID", "INT", "BOOL", "DATE", "TIME")):
                        issues.append(f"column '{key_col}' has incompatible type {ctype!r}")
            if issues:
                raise StorageError(
                    "Migration 100 aborted: incompatible pre-existing 'users' table detected "
                    f"({'; '.join(issues)}). ADOMO Cloud expects users(user_id TEXT PRIMARY KEY, "
                    "org_id TEXT NOT NULL, email TEXT NOT NULL, name TEXT, role TEXT, created_at TEXT). "
                    "Use an isolated clean database or schema rather than modifying existing tables."
                )
            return

        # PostgreSQL path (with savepoint-guarded fallback ONLY for SQLite-backed DBAPI test doubles)
        pg_double_fallback = False
        exists = False
        try:
            cur.execute("SAVEPOINT sp_preflight_users_exists")
            cur.execute(
                _translate_placeholders(
                    "SELECT 1 FROM information_schema.tables "
                    "WHERE table_schema = current_schema() AND table_name = ?",
                    self.dialect,
                ),
                ("users",),
            )
            exists = cur.fetchone() is not None
            cur.execute("RELEASE SAVEPOINT sp_preflight_users_exists")
        except Exception as exc:
            try:
                cur.execute("ROLLBACK TO SAVEPOINT sp_preflight_users_exists")
            except Exception:
                pass
            msg = str(exc).lower()
            if "no such table" in msg or "no such function" in msg:
                pg_double_fallback = True
            else:
                raise

        if pg_double_fallback:
            cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'"
            )
            row = cur.fetchone()
            if row is None:
                return
            cur.execute("PRAGMA table_info(users)")
            pragma_rows = cur.fetchall()
            cols_info = {
                str(r[1]): (str(r[2] or "").upper(), int(r[5] or 0))
                for r in pragma_rows
            }
            issues = []
            missing = [c for c in required_cols if c not in cols_info]
            if missing:
                issues.append(f"missing required columns: {', '.join(missing)}")
            pk_cols = [
                col_name
                for col_name, (_ctype, pk_ord) in sorted(
                    cols_info.items(), key=lambda kv: kv[1][1]
                )
                if pk_ord > 0
            ]
            if pk_cols != ["user_id"]:
                issues.append(f"primary key is {pk_cols or ['<none>']}, expected ['user_id']")
            if issues:
                raise StorageError(
                    "Migration 100 aborted: incompatible pre-existing 'users' table detected "
                    f"({'; '.join(issues)}). Use an isolated clean database or schema rather than modifying existing tables."
                )
            return

        if not exists:
            return

        issues = []
        missing = [c for c in required_cols if not self._column_exists(conn, "users", c)]
        if missing:
            issues.append(f"missing required columns: {', '.join(missing)}")

        for key_col in ("user_id", "org_id"):
            if key_col not in missing:
                try:
                    cur.execute("SAVEPOINT sp_preflight_users_type")
                    cur.execute(
                        _translate_placeholders(
                            "SELECT data_type FROM information_schema.columns "
                            "WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?",
                            self.dialect,
                        ),
                        ("users", key_col),
                    )
                    t_row = cur.fetchone()
                    cur.execute("RELEASE SAVEPOINT sp_preflight_users_type")
                    if t_row is not None and t_row[0] is not None:
                        dtype = str(t_row[0]).lower()
                        if dtype not in ("text", "character varying"):
                            issues.append(f"column '{key_col}' has incompatible type {dtype!r}")
                except Exception:
                    try:
                        cur.execute("ROLLBACK TO SAVEPOINT sp_preflight_users_type")
                    except Exception:
                        pass

        try:
            cur.execute("SAVEPOINT sp_preflight_users_pk")
            cur.execute(
                """
                SELECT a.attname
                FROM pg_index i
                JOIN pg_class c ON c.oid = i.indrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                WHERE n.nspname = current_schema()
                  AND c.relname = 'users'
                  AND i.indisprimary
                ORDER BY array_position(i.indkey, a.attnum)
                """
            )
            pk_cols = [str(r[0]) for r in cur.fetchall()]
            cur.execute("RELEASE SAVEPOINT sp_preflight_users_pk")
            if pk_cols != ["user_id"]:
                issues.append(f"primary key is {pk_cols or ['<none>']}, expected ['user_id']")
        except Exception:
            try:
                cur.execute("ROLLBACK TO SAVEPOINT sp_preflight_users_pk")
            except Exception:
                pass

        if issues:
            raise StorageError(
                "Migration 100 aborted: incompatible pre-existing 'users' table detected "
                f"({'; '.join(issues)}). ADOMO Cloud expects users(user_id TEXT PRIMARY KEY, "
                "org_id TEXT NOT NULL, email TEXT NOT NULL, name TEXT, role TEXT, created_at TEXT). "
                "Use an isolated clean database or schema rather than modifying existing tables."
            )

    def _safe_add_column(self, conn: Any, table: str, column: str, col_def: str) -> None:
        if not self._column_exists(conn, table, column):
            cur = conn.cursor()
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def};")

    @staticmethod
    def advisory_lock_key(namespace: str, identifier: str) -> int:
        """Compute a deterministic signed 64-bit integer key for PostgreSQL advisory locks."""
        digest = hashlib.sha256(f"{namespace}:{identifier}".encode("utf-8")).digest()
        return int.from_bytes(digest[:8], "big", signed=True)

    def try_acquire_pg_xact_lock(self, conn: Any, lock_key: int) -> bool:
        """Non-blocking transaction-scoped PostgreSQL advisory lock (`pg_try_advisory_xact_lock`)."""
        if self.dialect != "postgres":
            return True
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SAVEPOINT sp_try_xact_lock")
            cur.execute(
                _translate_placeholders("SELECT pg_try_advisory_xact_lock(?)", self.dialect),
                (int(lock_key),),
            )
            row = cur.fetchone()
            cur.execute("RELEASE SAVEPOINT sp_try_xact_lock")
            return bool(row[0]) if row is not None else False
        except Exception as exc:
            if cur is not None:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_try_xact_lock")
                except Exception:
                    pass
            if "no such function" in str(exc).lower():
                return True
            raise
        finally:
            self._close_cursor_quietly(cur)

    def acquire_pg_xact_lock(self, conn: Any, lock_key: int) -> None:
        """Acquire a transaction-scoped PostgreSQL advisory lock on `conn`.

        Automatically released by PostgreSQL on COMMIT or ROLLBACK. Falls back
        cleanly only when running against SQLite-backed DBAPI test doubles that
        lack `pg_advisory_xact_lock`.
        """
        if self.dialect != "postgres":
            return
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SAVEPOINT sp_xact_lock")
            cur.execute(
                _translate_placeholders("SELECT pg_advisory_xact_lock(?)", self.dialect),
                (int(lock_key),),
            )
            cur.execute("RELEASE SAVEPOINT sp_xact_lock")
        except Exception as exc:
            if cur is not None:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_xact_lock")
                except Exception:
                    pass
            if "no such function" in str(exc).lower():
                return
            raise
        finally:
            self._close_cursor_quietly(cur)

    def set_pg_statement_timeout(self, conn: Any, timeout_ms: int) -> None:
        """Apply a bounded transaction-local statement_timeout on PostgreSQL safely."""
        if self.dialect != "postgres" or timeout_ms <= 0:
            return
        safe_ms = max(100, min(300_000, int(timeout_ms)))
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SAVEPOINT sp_pg_stmt_timeout")
            cur.execute(f"SET LOCAL statement_timeout = {safe_ms}")
            cur.execute("RELEASE SAVEPOINT sp_pg_stmt_timeout")
        except Exception as exc:
            if cur is not None:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_pg_stmt_timeout")
                except Exception:
                    pass
            msg = str(exc).lower()
            if "syntax error" not in msg and "set" not in msg:
                raise
        finally:
            self._close_cursor_quietly(cur)

    def run_migrations(self) -> None:
        """Apply ordered, idempotent SaaS & observability migrations for SQLite and PostgreSQL."""
        now_iso = datetime.now(timezone.utc).isoformat()
        with self.connection() as conn:
            if self.dialect == "postgres":
                # Allow DDL and advisory lock wait up to 120s during startup migrations
                self.set_pg_statement_timeout(conn, 120_000)
            self.acquire_pg_xact_lock(conn, 84291042)
            cur = conn.cursor()
            applied: set[int] = set()
            has_migrations_table = False
            try:
                cur.execute("SAVEPOINT sp_read_schema_migrations")
                cur.execute("SELECT version FROM schema_migrations")
                applied = {int(r[0]) for r in cur.fetchall()}
                has_migrations_table = True
                cur.execute("RELEASE SAVEPOINT sp_read_schema_migrations")
            except Exception as exc:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_read_schema_migrations")
                except Exception:
                    pass
                msg = str(exc).lower()
                if "no such table" not in msg and "does not exist" not in msg:
                    raise

            # Pre-flight validation before creating schema_migrations or executing any Migration 100 DDL
            if 100 not in applied:
                self._preflight_validate_existing_users_table(conn)

            if not has_migrations_table:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version    INTEGER PRIMARY KEY,
                        name       TEXT NOT NULL,
                        applied_at TEXT NOT NULL
                    );
                    """
                )
                cur.execute("SELECT version FROM schema_migrations")
                applied = {int(r[0]) for r in cur.fetchall()}

            # Migration 100: Multi-tenant Organizations, Users, Projects, API Keys, Audit Logs
            if 100 not in applied:
                for stmt in _PLATFORM_MIGRATION_STMTS:
                    cur.execute(_translate_placeholders(stmt, self.dialect))

                # Upgrade pre-existing projects / api_keys tables if created by legacy PlatformStore
                self._safe_add_column(conn, "projects", "tenant_id", "TEXT DEFAULT 'org_default'")
                self._safe_add_column(conn, "projects", "environment", "TEXT DEFAULT 'production'")
                self._safe_add_column(conn, "api_keys", "tenant_id", "TEXT DEFAULT 'org_default'")
                self._safe_add_column(conn, "api_keys", "expires_at", "TEXT")
                self._safe_add_column(conn, "api_keys", "rotated_from_key_id", "TEXT")
                self._safe_add_column(conn, "api_keys", "revoked_at", "TEXT")

                # Ensure default organization exists for legacy project rows
                cur.execute(
                    _translate_placeholders(
                        """
                        INSERT INTO organizations (org_id, name, slug, created_at, metadata)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT (org_id) DO NOTHING
                        """,
                        self.dialect,
                    ),
                    ("org_default", "Default Organization", "default", now_iso, "{}"),
                )
                cur.execute(
                    _translate_placeholders(
                        "UPDATE projects SET tenant_id = 'org_default' WHERE tenant_id IS NULL OR tenant_id = ''",
                        self.dialect,
                    )
                )
                cur.execute(
                    _translate_placeholders(
                        "UPDATE api_keys SET tenant_id = 'org_default' WHERE tenant_id IS NULL OR tenant_id = ''",
                        self.dialect,
                    )
                )
                for idx_stmt in _PLATFORM_INDEX_STMTS:
                    cur.execute(idx_stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (100, "multitenant_orgs_users_keys_audit", now_iso),
                )

            # Migration 101: Unified Events, Detections, Optimization Records
            if 101 not in applied:
                stmts = (
                    _UNIFIED_EVENTS_PG_STMTS
                    if self.dialect == "postgres"
                    else _UNIFIED_EVENTS_SQLITE_STMTS
                )
                for stmt in stmts:
                    cur.execute(stmt)
                for idx_stmt in _UNIFIED_INDEX_STMTS:
                    cur.execute(idx_stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (101, "unified_events_detections_optimizations", now_iso),
                )

            # Migration 102: Usage Ledger & SDK Event Counters
            if 102 not in applied:
                for stmt in _USAGE_LEDGER_STMTS:
                    cur.execute(stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (102, "usage_ledger_tables", now_iso),
                )

            # Migration 103: Project Quotas & Shared Rate-Limit Buckets
            if 103 not in applied:
                self._safe_add_column(conn, "projects", "max_logical_requests", "INTEGER")
                self._safe_add_column(conn, "projects", "max_reported_tokens", "INTEGER")
                for stmt in _QUOTA_AND_RATE_LIMIT_STMTS:
                    cur.execute(stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (103, "quotas_and_shared_rate_limit_buckets", now_iso),
                )

            # Migration 104: Analytics & Usage Query Indexes
            if 104 not in applied:
                for idx_stmt in _ANALYTICS_INDEX_STMTS:
                    cur.execute(idx_stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (104, "analytics_and_usage_indexes", now_iso),
                )

            # Migration 105: Server-side Dashboard Sessions (HttpOnly + CSRF)
            if 105 not in applied:
                for stmt in _DASHBOARD_SESSION_STMTS:
                    cur.execute(stmt)
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (105, "dashboard_sessions", now_iso),
                )

            # Migration 106: Indexed system_prompt_hash on unified_events
            if 106 not in applied:
                self._safe_add_column(conn, "unified_events", "system_prompt_hash", "TEXT")
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_proj_syshash ON unified_events(tenant_id, project_id, system_prompt_hash);"
                )
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (106, "indexed_system_prompt_hash", now_iso),
                )

            # Migration 107: Composite latency analytics indexes on unified_events
            if 107 not in applied:
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_proj_latency ON unified_events(tenant_id, project_id, latency_ms);"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_latency ON unified_events(tenant_id, latency_ms);"
                )
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (107, "analytics_latency_composite_indexes", now_iso),
                )

            # Migration 108: Customer Authentication, Organization Memberships & User Sessions
            if 108 not in applied:
                self._safe_add_column(conn, "users", "password_hash", "TEXT")
                self._safe_add_column(conn, "users", "is_active", "INTEGER NOT NULL DEFAULT 1")
                self._safe_add_column(conn, "users", "email_verified", "INTEGER NOT NULL DEFAULT 0")
                self._safe_add_column(conn, "users", "last_login_at", "TEXT")
                self._safe_add_column(conn, "users", "updated_at", "TEXT")
                self._safe_add_column(conn, "users", "onboarding_step", "TEXT NOT NULL DEFAULT 'welcome'")
                self._safe_add_column(conn, "users", "onboarding_completed", "INTEGER NOT NULL DEFAULT 0")
                for stmt in _CUSTOMER_AUTH_STMTS:
                    cur.execute(stmt)
                cur.execute(
                    """
                    INSERT INTO organization_memberships (membership_id, organization_id, user_id, role, created_at)
                    SELECT 'mem_' || user_id, org_id, user_id, role, created_at
                    FROM users
                    WHERE EXISTS (SELECT 1 FROM organizations o WHERE o.org_id = users.org_id)
                    ON CONFLICT (organization_id, user_id) DO NOTHING
                    """
                )
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (108, "customer_auth_memberships_and_user_sessions", now_iso),
                )

            # Migration 109: Self-Service Project Language, Timestamps & Tenant Slug Uniqueness
            if 109 not in applied:
                self._safe_add_column(conn, "projects", "language", "TEXT NOT NULL DEFAULT 'python'")
                self._safe_add_column(conn, "projects", "updated_at", "TEXT")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner_id);")
                cur.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_projects_tenant_slug "
                    "ON projects(tenant_id, slug) WHERE slug != '';"
                )
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (109, "org_and_project_self_service_fields", now_iso),
                )

            # Migration 110: Real SDK Connection Verification & Connection State
            if 110 not in applied:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS project_sdk_verifications (
                        verification_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
                        project_id TEXT NOT NULL UNIQUE REFERENCES projects(project_id) ON DELETE CASCADE,
                        key_id TEXT,
                        sdk_name TEXT NOT NULL DEFAULT 'ecotrace-python',
                        sdk_version TEXT NOT NULL DEFAULT '',
                        environment TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL DEFAULT 'sdk_verify',
                        status TEXT NOT NULL DEFAULT 'connected',
                        verified_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        last_error TEXT NOT NULL DEFAULT '',
                        metadata_json TEXT NOT NULL DEFAULT '{}'
                    );
                """)
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_sdk_verif_tenant "
                    "ON project_sdk_verifications(tenant_id);"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_sdk_verif_project "
                    "ON project_sdk_verifications(project_id);"
                )
                cur.execute(
                    _translate_placeholders(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT (version) DO NOTHING",
                        self.dialect,
                    ),
                    (110, "real_sdk_connection_verification", now_iso),
                )

    def get_applied_versions(self) -> List[int]:
        rows = self.fetchall("SELECT version FROM schema_migrations ORDER BY version ASC")
        return [int(r[0]) for r in rows]

    def close(self) -> None:
        self._closed = True
        with self._lock:
            if self._sqlite_conn is not None:
                try:
                    self._sqlite_conn.close()
                except Exception:
                    pass
                self._sqlite_conn = None
            if self._pg_pool is not None:
                while True:
                    try:
                        entry = self._pg_pool.get_nowait()
                        conn = entry[0] if isinstance(entry, tuple) else entry
                        self._close_quietly(conn)
                    except queue.Empty:
                        break


_PLATFORM_MIGRATION_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS organizations (
        org_id     TEXT PRIMARY KEY,
        name       TEXT NOT NULL,
        slug       TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        metadata   TEXT DEFAULT '{}'
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        user_id    TEXT PRIMARY KEY,
        org_id     TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
        email      TEXT NOT NULL UNIQUE,
        name       TEXT NOT NULL DEFAULT '',
        role       TEXT NOT NULL DEFAULT 'member',
        created_at TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS projects (
        project_id              TEXT PRIMARY KEY,
        tenant_id               TEXT NOT NULL DEFAULT 'org_default',
        name                    TEXT NOT NULL,
        slug                    TEXT NOT NULL,
        owner_id                TEXT,
        environment             TEXT NOT NULL DEFAULT 'production',
        retention_days          INTEGER,
        capture_content_allowed INTEGER NOT NULL DEFAULT 0,
        created_at              TEXT NOT NULL,
        metadata                TEXT DEFAULT '{}'
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS api_keys (
        key_id              TEXT PRIMARY KEY,
        tenant_id           TEXT NOT NULL DEFAULT 'org_default',
        project_id          TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
        name                TEXT NOT NULL,
        key_prefix          TEXT NOT NULL,
        key_hash            TEXT NOT NULL UNIQUE,
        scopes              TEXT NOT NULL,
        revoked             INTEGER NOT NULL DEFAULT 0,
        expires_at          TEXT,
        rotated_from_key_id TEXT,
        revoked_at          TEXT,
        created_at          TEXT NOT NULL,
        last_used_at        TEXT
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        audit_id      TEXT PRIMARY KEY,
        tenant_id     TEXT NOT NULL,
        project_id    TEXT,
        actor_key_id  TEXT,
        action        TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id   TEXT,
        request_id    TEXT,
        details_json  TEXT NOT NULL DEFAULT '{}',
        created_at    TEXT NOT NULL
    );
    """,
]

_PLATFORM_INDEX_STMTS: List[str] = [
    "CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id);",
    "CREATE INDEX IF NOT EXISTS idx_projects_tenant ON projects(tenant_id);",
    "CREATE INDEX IF NOT EXISTS idx_api_keys_project ON api_keys(project_id);",
    "CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);",
    "CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);",
    "CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_logs(tenant_id, created_at DESC);",
]

_UNIFIED_EVENTS_SQLITE_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS unified_events (
        id                     TEXT PRIMARY KEY,
        event_id               TEXT NOT NULL,
        schema_version         TEXT NOT NULL DEFAULT '1.0',
        tenant_id              TEXT NOT NULL,
        project_id             TEXT NOT NULL,
        trace_id               TEXT,
        request_id             TEXT,
        provider               TEXT NOT NULL,
        model                  TEXT NOT NULL,
        integration_source     TEXT NOT NULL DEFAULT 'sdk',
        timestamp              TEXT NOT NULL,
        endpoint               TEXT,
        http_method            TEXT,
        request_status         TEXT NOT NULL DEFAULT 'success',
        latency_ms             REAL,
        input_tokens           INTEGER,
        output_tokens          INTEGER,
        total_tokens           INTEGER,
        input_cost             REAL,
        output_cost            REAL,
        total_cost             REAL,
        currency               TEXT NOT NULL DEFAULT 'USD',
        prompt_hash            TEXT,
        normalized_prompt_hash TEXT,
        prompt_metadata_json   TEXT NOT NULL DEFAULT '{}',
        response_status        INTEGER,
        error_type             TEXT,
        finish_reason          TEXT,
        environment            TEXT,
        tags_json              TEXT NOT NULL DEFAULT '[]',
        metadata_json          TEXT NOT NULL DEFAULT '{}',
        content_captured       INTEGER NOT NULL DEFAULT 0,
        prompt_json            TEXT,
        response_text          TEXT,
        created_at             TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS detections (
        detection_id           TEXT PRIMARY KEY,
        tenant_id              TEXT NOT NULL,
        project_id             TEXT NOT NULL,
        detection_type         TEXT NOT NULL,
        fingerprint_hash       TEXT NOT NULL,
        severity               TEXT NOT NULL DEFAULT 'low',
        title                  TEXT NOT NULL,
        description            TEXT NOT NULL,
        occurrence_count       INTEGER NOT NULL DEFAULT 1,
        repeated_tokens        INTEGER,
        estimated_cost_impact  REAL,
        similarity_score       REAL,
        affected_event_ids_json TEXT NOT NULL DEFAULT '[]',
        evidence_json          TEXT NOT NULL DEFAULT '{}',
        status                 TEXT NOT NULL DEFAULT 'open',
        created_at             TEXT NOT NULL,
        updated_at             TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, detection_type, fingerprint_hash)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS optimization_records (
        optimization_id     TEXT PRIMARY KEY,
        tenant_id           TEXT NOT NULL,
        project_id          TEXT NOT NULL,
        title               TEXT NOT NULL,
        category            TEXT NOT NULL,
        baseline_start      TEXT,
        baseline_end        TEXT,
        optimized_start     TEXT,
        optimized_end       TEXT,
        baseline_requests   INTEGER NOT NULL DEFAULT 0,
        optimized_requests  INTEGER NOT NULL DEFAULT 0,
        tokens_saved        INTEGER,
        cost_saved_usd      REAL,
        latency_delta_ms    REAL,
        verified            INTEGER NOT NULL DEFAULT 0,
        status              TEXT NOT NULL DEFAULT 'proposed',
        notes               TEXT,
        created_at          TEXT NOT NULL
    );
    """,
]

_UNIFIED_EVENTS_PG_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS unified_events (
        id                     TEXT PRIMARY KEY,
        event_id               TEXT NOT NULL,
        schema_version         TEXT NOT NULL DEFAULT '1.0',
        tenant_id              TEXT NOT NULL,
        project_id             TEXT NOT NULL,
        trace_id               TEXT,
        request_id             TEXT,
        provider               TEXT NOT NULL,
        model                  TEXT NOT NULL,
        integration_source     TEXT NOT NULL DEFAULT 'sdk',
        timestamp              TEXT NOT NULL,
        endpoint               TEXT,
        http_method            TEXT,
        request_status         TEXT NOT NULL DEFAULT 'success',
        latency_ms             DOUBLE PRECISION,
        input_tokens           INTEGER,
        output_tokens          INTEGER,
        total_tokens           INTEGER,
        input_cost             DOUBLE PRECISION,
        output_cost            DOUBLE PRECISION,
        total_cost             DOUBLE PRECISION,
        currency               TEXT NOT NULL DEFAULT 'USD',
        prompt_hash            TEXT,
        normalized_prompt_hash TEXT,
        prompt_metadata_json   TEXT NOT NULL DEFAULT '{}',
        response_status        INTEGER,
        error_type             TEXT,
        finish_reason          TEXT,
        environment            TEXT,
        tags_json              TEXT NOT NULL DEFAULT '[]',
        metadata_json          TEXT NOT NULL DEFAULT '{}',
        content_captured       INTEGER NOT NULL DEFAULT 0,
        prompt_json            TEXT,
        response_text          TEXT,
        created_at             TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS detections (
        detection_id           TEXT PRIMARY KEY,
        tenant_id              TEXT NOT NULL,
        project_id             TEXT NOT NULL,
        detection_type         TEXT NOT NULL,
        fingerprint_hash       TEXT NOT NULL,
        severity               TEXT NOT NULL DEFAULT 'low',
        title                  TEXT NOT NULL,
        description            TEXT NOT NULL,
        occurrence_count       INTEGER NOT NULL DEFAULT 1,
        repeated_tokens        INTEGER,
        estimated_cost_impact  DOUBLE PRECISION,
        similarity_score       DOUBLE PRECISION,
        affected_event_ids_json TEXT NOT NULL DEFAULT '[]',
        evidence_json          TEXT NOT NULL DEFAULT '{}',
        status                 TEXT NOT NULL DEFAULT 'open',
        created_at             TEXT NOT NULL,
        updated_at             TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, detection_type, fingerprint_hash)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS optimization_records (
        optimization_id     TEXT PRIMARY KEY,
        tenant_id           TEXT NOT NULL,
        project_id          TEXT NOT NULL,
        title               TEXT NOT NULL,
        category            TEXT NOT NULL,
        baseline_start      TEXT,
        baseline_end        TEXT,
        optimized_start     TEXT,
        optimized_end       TEXT,
        baseline_requests   INTEGER NOT NULL DEFAULT 0,
        optimized_requests  INTEGER NOT NULL DEFAULT 0,
        tokens_saved        INTEGER,
        cost_saved_usd      DOUBLE PRECISION,
        latency_delta_ms    DOUBLE PRECISION,
        verified            INTEGER NOT NULL DEFAULT 0,
        status              TEXT NOT NULL DEFAULT 'proposed',
        notes               TEXT,
        created_at          TEXT NOT NULL
    );
    """,
]

_UNIFIED_INDEX_STMTS: List[str] = [
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_proj_ts ON unified_events(tenant_id, project_id, timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_event ON unified_events(tenant_id, event_id);",
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_norm_hash ON unified_events(tenant_id, project_id, normalized_prompt_hash);",
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_prov_model ON unified_events(tenant_id, provider, model);",
    "CREATE INDEX IF NOT EXISTS idx_ue_trace ON unified_events(tenant_id, trace_id);",
    "CREATE INDEX IF NOT EXISTS idx_det_tenant_proj ON detections(tenant_id, project_id, detection_type);",
    "CREATE INDEX IF NOT EXISTS idx_opt_tenant_proj ON optimization_records(tenant_id, project_id);",
]

_USAGE_LEDGER_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS usage_ledger (
        entry_id                 TEXT PRIMARY KEY,
        project_id               TEXT NOT NULL,
        trace_id                 TEXT NOT NULL,
        recorded_at              TEXT NOT NULL,
        trace_started_at         TEXT NOT NULL,
        logical_requests         INTEGER NOT NULL DEFAULT 1,
        provider_attempts        INTEGER NOT NULL DEFAULT 0,
        retry_attempts           INTEGER NOT NULL DEFAULT 0,
        fallback_attempts        INTEGER NOT NULL DEFAULT 0,
        reported_input_tokens    INTEGER,
        reported_output_tokens   INTEGER,
        reported_total_tokens    INTEGER,
        usage_available          INTEGER NOT NULL DEFAULT 0,
        status                   TEXT NOT NULL,
        metadata                 TEXT DEFAULT '{}',
        UNIQUE(project_id, trace_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS sdk_event_counters (
        project_id  TEXT PRIMARY KEY,
        event_count INTEGER NOT NULL DEFAULT 0,
        updated_at  TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_usage_ledger_proj_time ON usage_ledger(project_id, trace_started_at);",
]

_QUOTA_AND_RATE_LIMIT_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS rate_limit_buckets (
        bucket_key    TEXT NOT NULL,
        window_start  INTEGER NOT NULL,
        request_count INTEGER NOT NULL DEFAULT 0,
        updated_at    TEXT NOT NULL,
        PRIMARY KEY (bucket_key, window_start)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_rl_buckets_updated ON rate_limit_buckets(updated_at);",
]

_ANALYTICS_INDEX_STMTS: List[str] = [
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_ts ON unified_events(tenant_id, timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_ue_tenant_proj_model_ts ON unified_events(tenant_id, project_id, provider, model, timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_usage_ledger_proj_status_time ON usage_ledger(project_id, status, trace_started_at);",
]

_DASHBOARD_SESSION_STMTS: List[str] = [
    """
    CREATE TABLE IF NOT EXISTS dashboard_sessions (
        session_id         TEXT PRIMARY KEY,
        session_token_hash TEXT NOT NULL UNIQUE,
        key_id             TEXT NOT NULL REFERENCES api_keys(key_id) ON DELETE CASCADE,
        tenant_id          TEXT NOT NULL,
        project_id         TEXT NOT NULL,
        csrf_token         TEXT NOT NULL,
        created_at         TEXT NOT NULL,
        expires_at         TEXT NOT NULL,
        revoked            INTEGER NOT NULL DEFAULT 0
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_dash_sessions_hash ON dashboard_sessions(session_token_hash);",
    "CREATE INDEX IF NOT EXISTS idx_dash_sessions_key ON dashboard_sessions(key_id);",
    "CREATE INDEX IF NOT EXISTS idx_dash_sessions_expires ON dashboard_sessions(expires_at);",
]

_CUSTOMER_AUTH_STMTS: List[str] = [
    "CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);",
    """
    CREATE TABLE IF NOT EXISTS organization_memberships (
        membership_id   TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
        user_id         TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        role            TEXT NOT NULL DEFAULT 'member',
        created_at      TEXT NOT NULL,
        UNIQUE (organization_id, user_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_org_memberships_org ON organization_memberships(organization_id);",
    "CREATE INDEX IF NOT EXISTS idx_org_memberships_user ON organization_memberships(user_id);",
    """
    CREATE TABLE IF NOT EXISTS user_sessions (
        session_id         TEXT PRIMARY KEY,
        session_token_hash TEXT NOT NULL UNIQUE,
        user_id            TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        active_org_id      TEXT NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
        active_project_id  TEXT REFERENCES projects(project_id) ON DELETE SET NULL,
        csrf_token         TEXT NOT NULL,
        created_at         TEXT NOT NULL,
        expires_at         TEXT NOT NULL,
        last_seen_at       TEXT,
        revoked            INTEGER NOT NULL DEFAULT 0
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_user_sessions_hash ON user_sessions(session_token_hash);",
    "CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);",
    "CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at);",
]
