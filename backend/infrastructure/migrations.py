"""Versioned SQLite migration runner with checksum verification and lock coordination."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from backend.core.errors import MigrationIntegrityError
from backend.infrastructure.db import DatabaseManager, utc_now_iso

_DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"


def _normalized_sha256(path: Path) -> str:
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _split_sql_statements(sql_text: str) -> list[str]:
    """Split a SQL script into individual statements using sqlite3.complete_statement."""
    statements: list[str] = []
    buffer: list[str] = []
    for line in sql_text.splitlines(keepends=True):
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith("--")):
            continue
        buffer.append(line)
        candidate = "".join(buffer)
        if sqlite3.complete_statement(candidate):
            cleaned = candidate.strip()
            if cleaned:
                statements.append(cleaned)
            buffer.clear()
    remainder = "".join(buffer).strip()
    if remainder:
        statements.append(remainder)
    return statements


class MigrationRunner:
    """Applies and validates versioned schema migrations."""

    def __init__(self, db: DatabaseManager, migrations_dir: Path | None = None) -> None:
        self.db = db
        self.migrations_dir = migrations_dir or _DEFAULT_MIGRATIONS_DIR

    @contextmanager
    def _process_lock(self) -> Iterator[None]:
        if str(self.db.db_path) == ":memory:":
            yield
            return

        lock_path = self.db.db_path.with_suffix(self.db.db_path.suffix + ".migrate.lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + 15.0
        fd: int | None = None
        while True:
            try:
                fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
                os.write(fd, str(os.getpid()).encode("ascii"))
                break
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise MigrationIntegrityError(
                        f"Timed out waiting for migration lock: {lock_path}"
                    )
                time.sleep(0.05)
        try:
            yield
        finally:
            if fd is not None:
                os.close(fd)
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass

    def _discover_migrations(self) -> list[tuple[int, str, Path, str]]:
        m1_path = self.migrations_dir / "001_v1_0_initial.sql"
        m2_path = self.migrations_dir / "002_v1_1_additions.py"
        if not m1_path.is_file() or not m2_path.is_file():
            raise MigrationIntegrityError(
                f"Required migration files missing in {self.migrations_dir}"
            )
        return [
            (1, "1.0__initial_schema", m1_path, _normalized_sha256(m1_path)),
            (
                2,
                "1.1__artifact_source_maps_endpoint_middleware_fts",
                m2_path,
                _normalized_sha256(m2_path),
            ),
        ]

    def run(self) -> list[int]:
        """Verify checksums of applied migrations and apply any pending migrations."""
        migrations = self._discover_migrations()
        applied_now: list[int] = []

        with self.db.write_lock, self._process_lock():
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version     INTEGER PRIMARY KEY,
                        name        TEXT NOT NULL,
                        applied_at  TEXT NOT NULL,
                        checksum    TEXT NOT NULL
                    )
                    """
                )

            existing_rows = self.db.fetch_all(
                "SELECT version, name, checksum FROM schema_migrations ORDER BY version"
            )
            existing_by_version = {int(row["version"]): dict(row) for row in existing_rows}
            shipped_versions = {m[0] for m in migrations}

            for ver, row in existing_by_version.items():
                if ver not in shipped_versions:
                    raise MigrationIntegrityError(
                        f"Database has unknown applied migration version {ver} ({row['name']})."
                    )

            for version, name, path, checksum in migrations:
                if version in existing_by_version:
                    stored_checksum = existing_by_version[version]["checksum"]
                    if stored_checksum != checksum:
                        raise MigrationIntegrityError(
                            f"Checksum mismatch for migration {version} ({name}): "
                            f"expected {checksum}, found {stored_checksum}."
                        )
                    continue

                with self.db.write_transaction() as conn:
                    if path.suffix == ".sql":
                        sql_text = path.read_text(encoding="utf-8")
                        for stmt in _split_sql_statements(sql_text):
                            conn.execute(stmt)
                    elif path.suffix == ".py":
                        spec = importlib.util.spec_from_file_location(
                            f"phoenix_migration_{version}", path
                        )
                        if spec is None or spec.loader is None:
                            raise MigrationIntegrityError(
                                f"Unable to load Python migration module: {path}"
                            )
                        module = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(module)
                        module.apply(conn)
                    else:
                        raise MigrationIntegrityError(f"Unsupported migration file type: {path}")

                    conn.execute(
                        """
                        INSERT INTO schema_migrations (version, name, applied_at, checksum)
                        VALUES (?, ?, ?, ?)
                        """,
                        (version, name, utc_now_iso(), checksum),
                    )

                    fk_errors = conn.execute("PRAGMA foreign_key_check;").fetchall()
                    if fk_errors:
                        raise MigrationIntegrityError(
                            f"Foreign key validation failed after migration {version}: {len(fk_errors)} violations."
                        )

                applied_now.append(version)

        return applied_now
