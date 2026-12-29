"""SQLite DatabaseManager with WAL mode, single-writer lock, backup, and crash recovery."""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.core.errors import MigrationIntegrityError


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DatabaseManager:
    """Coordinates SQLite connections, WAL mode, write locking, and integrity."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).resolve() if str(db_path) != ":memory:" else Path(":memory:")
        self._write_lock = threading.RLock()

    @property
    def write_lock(self) -> threading.RLock:
        return self._write_lock

    def connect(self) -> sqlite3.Connection:
        """Open a SQLite connection configured with required connection PRAGMAs."""
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    def initialize(self, *, run_migrations: bool = True) -> dict[str, Any]:
        """Enable WAL mode, apply versioned migrations, and recover orphaned active runs."""
        with self._write_lock:
            conn = self.connect()
            try:
                if str(self.db_path) != ":memory:":
                    row = conn.execute("PRAGMA journal_mode = WAL;").fetchone()
                    mode = str(row[0]).lower() if row else ""
                    if mode != "wal":
                        raise MigrationIntegrityError(
                            f"Failed to enable SQLite WAL journal mode; got {mode!r}."
                        )
            finally:
                conn.close()

            applied: list[int] = []
            if run_migrations:
                from backend.infrastructure.migrations import MigrationRunner

                applied = MigrationRunner(self).run()

            recovered = self.recover_orphaned_runs()
            return {"applied_migrations": applied, "recovered": recovered}

    @contextmanager
    def read_connection(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def write_transaction(self) -> Iterator[sqlite3.Connection]:
        """Acquire single-writer lock and execute an explicit IMMEDIATE transaction with bounded retries."""
        with self._write_lock:
            conn = self.connect()
            try:
                self._begin_with_retry(conn)
                yield conn
                conn.execute("COMMIT;")
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def _begin_with_retry(self, conn: sqlite3.Connection, max_attempts: int = 5) -> None:
        delay = 0.02
        for attempt in range(max_attempts):
            try:
                conn.execute("BEGIN IMMEDIATE;")
                return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < max_attempts - 1:
                    time.sleep(delay)
                    delay = min(delay * 2.0, 0.2)
                    continue
                raise

    def execute_write(self, sql: str, params: tuple[Any, ...] | dict[str, Any] = ()) -> int:
        with self.write_transaction() as conn:
            cur = conn.execute(sql, params)
            return cur.rowcount

    def fetch_one(self, sql: str, params: tuple[Any, ...] | dict[str, Any] = ()) -> sqlite3.Row | None:
        with self.read_connection() as conn:
            return conn.execute(sql, params).fetchone()

    def fetch_all(self, sql: str, params: tuple[Any, ...] | dict[str, Any] = ()) -> list[sqlite3.Row]:
        with self.read_connection() as conn:
            return conn.execute(sql, params).fetchall()

    def checkpoint(self) -> tuple[int, int, int]:
        """Run PRAGMA wal_checkpoint(TRUNCATE) cleanly under the writer lock."""
        with self._write_lock:
            conn = self.connect()
            try:
                row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                if row is None:
                    return (0, 0, 0)
                return (int(row[0]), int(row[1]), int(row[2]))
            finally:
                conn.close()

    def backup_to(self, dest_path: Path | str) -> Path:
        """Create a consistent backup including active WAL state via sqlite3.Connection.backup()."""
        target = Path(dest_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._write_lock:
            src_conn = self.connect()
            dest_conn = sqlite3.connect(str(target))
            try:
                src_conn.backup(dest_conn)
                dest_conn.commit()
            finally:
                dest_conn.close()
                src_conn.close()
        return target

    def verify_integrity(self) -> dict[str, Any]:
        """Run foreign_key_check and integrity_check."""
        with self.read_connection() as conn:
            fk_violations = [dict(row) for row in conn.execute("PRAGMA foreign_key_check;").fetchall()]
            integrity_rows = [row[0] for row in conn.execute("PRAGMA integrity_check;").fetchall()]
        ok = (len(fk_violations) == 0) and (integrity_rows == ["ok"])
        return {
            "ok": ok,
            "foreign_key_violations": fk_violations,
            "integrity_check": integrity_rows,
        }

    def recover_orphaned_runs(self) -> dict[str, int]:
        """Mark orphaned running/cancelling runs and tasks from a prior crashed session as failed."""
        now = utc_now_iso()
        recovered = {"acquisition_runs": 0, "analysis_runs": 0, "background_tasks": 0}

        with self.write_transaction() as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }

            if "acquisition_runs" in tables:
                cur = conn.execute(
                    """
                    UPDATE acquisition_runs
                    SET status = 'failed',
                        finished_at = COALESCE(finished_at, ?),
                        error_code = 'interrupted_by_restart',
                        error_message = COALESCE(error_message, 'Interrupted by application restart')
                    WHERE status IN ('running', 'queued')
                    """,
                    (now,),
                )
                recovered["acquisition_runs"] = cur.rowcount

            if "analysis_runs" in tables:
                cur = conn.execute(
                    """
                    UPDATE analysis_runs
                    SET status = 'failed',
                        finished_at = COALESCE(finished_at, ?),
                        error_message = COALESCE(error_message, 'interrupted_by_restart: Interrupted by application restart')
                    WHERE status IN ('running', 'queued')
                    """,
                    (now,),
                )
                recovered["analysis_runs"] = cur.rowcount

            if "background_tasks" in tables:
                cur = conn.execute(
                    """
                    UPDATE background_tasks
                    SET status = 'failed',
                        finished_at = COALESCE(finished_at, ?),
                        error_code = 'interrupted_by_restart',
                        error_message = COALESCE(error_message, 'Interrupted by application restart')
                    WHERE status IN ('running', 'cancelling', 'queued')
                    """,
                    (now,),
                )
                recovered["background_tasks"] = cur.rowcount

        return recovered
