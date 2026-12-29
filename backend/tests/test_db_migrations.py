"""Tests for SQLite migrations, PRAGMAs, WAL/backup, crash recovery, and FTS5."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import uuid
from pathlib import Path

import pytest

from backend.core.errors import MigrationIntegrityError, ValidationError
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService, sanitize_fts_query
from backend.infrastructure.migrations import MigrationRunner, _split_sql_statements
from backend.infrastructure.storage import StorageManager
from backend.tests.conftest import create_project_and_version

_MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"


def test_fresh_migrations_create_all_tables_and_pragmas(
    db_manager: DatabaseManager,
) -> None:
    expected_tables = {
        "schema_migrations",
        "projects",
        "project_versions",
        "acquisition_runs",
        "acquisition_scopes",
        "acquisition_events",
        "artifacts",
        "source_files",
        "artifact_relationships",
        "pages",
        "page_assets",
        "frontend_routes",
        "observed_requests",
        "api_endpoints",
        "endpoint_observations",
        "endpoint_parameters",
        "code_symbols",
        "symbol_parameters",
        "symbol_relationships",
        "middleware",
        "dependencies",
        "dependency_advisories",
        "analysis_runs",
        "findings",
        "evidence",
        "finding_evidence",
        "audit_notes",
        "agent_access_profiles",
        "project_settings",
        "exclusion_rules",
        "background_tasks",
        "endpoint_middleware",
        "search_index_fts",
    }
    rows = db_manager.fetch_all("SELECT name FROM sqlite_master WHERE type='table'")
    actual_tables = {row["name"] for row in rows}
    assert expected_tables.issubset(actual_tables)

    migrations = db_manager.fetch_all("SELECT version, name FROM schema_migrations ORDER BY version")
    assert [int(r["version"]) for r in migrations] == [1, 2]

    with db_manager.read_connection() as conn:
        assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert conn.execute("PRAGMA busy_timeout;").fetchone()[0] == 5000
        assert conn.execute("PRAGMA synchronous;").fetchone()[0] == 1  # NORMAL == 1
        assert conn.execute("PRAGMA journal_mode;").fetchone()[0].lower() == "wal"

    integrity = db_manager.verify_integrity()
    assert integrity["ok"] is True


def test_v1_0_to_v1_1_upgrade_preserves_data_and_handles_existing_column(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "upgrade.db"
    db = DatabaseManager(db_path)

    m1_path = _MIGRATIONS_DIR / "001_v1_0_initial.sql"
    m1_text = m1_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    m1_checksum = hashlib.sha256(m1_text.encode("utf-8")).hexdigest()

    with db.write_transaction() as conn:
        for stmt in _split_sql_statements(m1_text):
            conn.execute(stmt)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at, checksum) VALUES (1, '1.0__initial_schema', ?, ?)",
            (utc_now_iso(), m1_checksum),
        )
        # Seed v1.0 project, version, and artifact
        now = utc_now_iso()
        conn.execute(
            "INSERT INTO projects (id, name, origin_type, storage_path, status, created_at, updated_at) VALUES ('p1', 'Legacy', 'git', ?, 'active', ?, ?)",
            (str(tmp_path / "p1"), now, now),
        )
        conn.execute(
            "INSERT INTO project_versions (id, project_id, version_number, origin_type, completeness_status, created_at) VALUES ('v1', 'p1', 1, 'git', 'complete', ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO artifacts (id, project_id, project_version_id, artifact_type, provenance_type, relative_path, created_at) VALUES ('a1', 'p1', 'v1', 'javascript', 'imported', 'source/app.min.js', ?)",
            (now,),
        )
        # Pre-add one v1.1 column to test PRAGMA table_info introspection
        conn.execute("ALTER TABLE artifacts ADD COLUMN deobfuscated_relative_path TEXT NULL")

    result = db.initialize(run_migrations=True)
    assert result["applied_migrations"] == [2]

    artifact_cols = {row[1] for row in db.fetch_all("PRAGMA table_info(artifacts)")}
    assert {"deobfuscated_relative_path", "source_map_url", "source_map_exposed"}.issubset(
        artifact_cols
    )

    preserved = db.fetch_one("SELECT relative_path, source_map_exposed FROM artifacts WHERE id='a1'")
    assert preserved is not None
    assert preserved["relative_path"] == "source/app.min.js"
    assert preserved["source_map_exposed"] == 0


def test_migration_checksum_mismatch_and_incompatible_column_raise(
    tmp_path: Path,
) -> None:
    db = DatabaseManager(tmp_path / "bad_checksum.db")
    db.initialize()
    db.execute_write("UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 1")

    with pytest.raises(MigrationIntegrityError, match="Checksum mismatch"):
        MigrationRunner(db).run()

    # Incompatible column type test
    db2 = DatabaseManager(tmp_path / "bad_col.db")
    m1_path = _MIGRATIONS_DIR / "001_v1_0_initial.sql"
    m1_text = m1_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    m1_checksum = hashlib.sha256(m1_text.encode("utf-8")).hexdigest()
    with db2.write_transaction() as conn:
        for stmt in _split_sql_statements(m1_text):
            conn.execute(stmt)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at, checksum) VALUES (1, '1.0__initial_schema', ?, ?)",
            (utc_now_iso(), m1_checksum),
        )
        conn.execute("ALTER TABLE artifacts ADD COLUMN source_map_exposed TEXT NULL")

    with pytest.raises(MigrationIntegrityError, match="incompatible type"):
        MigrationRunner(db2).run()


def test_foreign_keys_source_map_status_and_endpoint_middleware_constraints(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        db_manager.execute_write(
            """
            INSERT INTO project_versions (id, project_id, version_number, origin_type, completeness_status, created_at)
            VALUES ('v-orphan', 'nonexistent', 1, 'zip', 'complete', ?)
            """,
            (utc_now_iso(),),
        )

    project_id, version_id = create_project_and_version(db_manager, storage_manager)
    now = utc_now_iso()

    # Legacy source_map_status ('available') must be rejected
    with pytest.raises(sqlite3.IntegrityError):
        db_manager.execute_write(
            """
            INSERT INTO artifacts (id, project_id, project_version_id, artifact_type, provenance_type, source_map_status, created_at)
            VALUES ('art-bad', ?, ?, 'javascript', 'downloaded', 'available', ?)
            """,
            (project_id, version_id, now),
        )

    # Valid source_map_exposed=1 + blocked_by_scope succeeds
    db_manager.execute_write(
        """
        INSERT INTO artifacts (id, project_id, project_version_id, artifact_type, provenance_type, relative_path, source_map_exposed, source_map_status, created_at)
        VALUES ('art-ok', ?, ?, 'javascript', 'downloaded', 'source/assets/scripts/vendor.min.js', 1, 'blocked_by_scope', ?)
        """,
        (project_id, version_id, now),
    )

    # endpoint_middleware constraints: order >= 0, unique(endpoint_id, execution_order), confidence 0..1
    db_manager.execute_write(
        """
        INSERT INTO api_endpoints (
            id, project_version_id, http_method, path_pattern, discovery_source,
            endpoint_kind, auth_indicator, authorization_indicator, resolution_status,
            first_seen_at, last_seen_at
        ) VALUES ('ep1', ?, 'GET', '/api/admin/users', 'source_parse', 'api', 'present', 'present', 'resolved', ?, ?)
        """,
        (version_id, now, now),
    )
    db_manager.execute_write(
        """
        INSERT INTO middleware (id, project_version_id, name, middleware_type, evidence_type)
        VALUES ('mw0', ?, 'requireAuth', 'authentication', 'parsed'),
               ('mw1', ?, 'requireAdmin', 'authorization', 'parsed')
        """,
        (version_id, version_id),
    )
    db_manager.execute_write(
        """
        INSERT INTO endpoint_middleware (id, endpoint_id, middleware_id, execution_order, evidence_type, confidence)
        VALUES ('em0', 'ep1', 'mw0', 0, 'parsed', 0.95)
        """
    )

    with pytest.raises(sqlite3.IntegrityError):
        db_manager.execute_write(
            "INSERT INTO endpoint_middleware (id, endpoint_id, middleware_id, execution_order, evidence_type, confidence) VALUES ('em-neg', 'ep1', 'mw1', -1, 'parsed', 0.9)"
        )
    with pytest.raises(sqlite3.IntegrityError):
        db_manager.execute_write(
            "INSERT INTO endpoint_middleware (id, endpoint_id, middleware_id, execution_order, evidence_type, confidence) VALUES ('em-dup', 'ep1', 'mw1', 0, 'parsed', 0.9)"
        )
    with pytest.raises(sqlite3.IntegrityError):
        db_manager.execute_write(
            "INSERT INTO endpoint_middleware (id, endpoint_id, middleware_id, execution_order, evidence_type, confidence) VALUES ('em-conf', 'ep1', 'mw1', 1, 'parsed', 1.5)"
        )


def test_wal_backup_checkpoint_and_crash_recovery(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    tmp_path: Path,
) -> None:
    project_id, version_id = create_project_and_version(db_manager, storage_manager, name="WAL Proj")
    now = utc_now_iso()

    with db_manager.write_transaction() as conn:
        conn.execute(
            """
            INSERT INTO acquisition_runs (id, project_id, project_version_id, mode, status, started_at)
            VALUES ('acq-run', ?, ?, 'live_web', 'running', ?),
                   ('acq-done', ?, ?, 'live_web', 'completed', ?)
            """,
            (project_id, version_id, now, project_id, version_id, now),
        )
        conn.execute(
            """
            INSERT INTO analysis_runs (id, project_id, project_version_id, analysis_type, status, started_at)
            VALUES ('ana-run', ?, ?, 'full', 'running', ?)
            """,
            (project_id, version_id, now),
        )
        conn.execute(
            """
            INSERT INTO background_tasks (id, project_id, project_version_id, task_type, status, progress_percent, created_at)
            VALUES ('task-cancel', ?, ?, 'live_capture', 'cancelling', 50, ?)
            """,
            (project_id, version_id, now),
        )

    backup_path = tmp_path / "backups" / "phoenix-backup.db"
    db_manager.backup_to(backup_path)
    db_manager.checkpoint()

    backup_db = DatabaseManager(backup_path)
    backup_row = backup_db.fetch_one("SELECT name FROM projects WHERE id = ?", (project_id,))
    assert backup_row is not None
    assert backup_row["name"] == "WAL Proj"

    recovered = db_manager.recover_orphaned_runs()
    assert recovered == {"acquisition_runs": 1, "analysis_runs": 1, "background_tasks": 1}

    acq_row = db_manager.fetch_one("SELECT status, error_code FROM acquisition_runs WHERE id='acq-run'")
    assert acq_row["status"] == "failed"
    assert acq_row["error_code"] == "interrupted_by_restart"

    acq_done = db_manager.fetch_one("SELECT status FROM acquisition_runs WHERE id='acq-done'")
    assert acq_done["status"] == "completed"

    task_row = db_manager.fetch_one("SELECT status, error_code FROM background_tasks WHERE id='task-cancel'")
    assert task_row["status"] == "failed"
    assert task_row["error_code"] == "interrupted_by_restart"


def test_concurrent_readers_and_writers(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    project_id, version_id = create_project_and_version(db_manager, storage_manager)
    errors: list[Exception] = []

    def writer(worker_idx: int) -> None:
        try:
            for i in range(15):
                art_id = str(uuid.uuid4())
                db_manager.execute_write(
                    """
                    INSERT INTO artifacts (
                        id, project_id, project_version_id, artifact_type, provenance_type,
                        relative_path, created_at
                    ) VALUES (?, ?, ?, 'source_file', 'imported', ?, ?)
                    """,
                    (art_id, project_id, version_id, f"source/w{worker_idx}_{i}.py", utc_now_iso()),
                )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    def reader() -> None:
        try:
            for _ in range(30):
                db_manager.fetch_all(
                    "SELECT id FROM artifacts WHERE project_version_id = ?",
                    (version_id,),
                )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [
        threading.Thread(target=writer, args=(0,)),
        threading.Thread(target=writer, args=(1,)),
        threading.Thread(target=reader),
        threading.Thread(target=reader),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    count_row = db_manager.fetch_one(
        "SELECT COUNT(*) AS c FROM artifacts WHERE project_version_id = ?",
        (version_id,),
    )
    assert count_row["c"] == 30
    assert db_manager.verify_integrity()["ok"] is True


def test_fts5_version_isolation_redaction_and_query_sanitization(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    p1, v1 = create_project_and_version(db_manager, storage_manager, name="Proj A")
    p2, v2 = create_project_and_version(db_manager, storage_manager, name="Proj B")
    now = utc_now_iso()

    with db_manager.write_transaction() as conn:
        conn.execute(
            """
            INSERT INTO artifacts (id, project_id, project_version_id, artifact_type, provenance_type, relative_path, created_at)
            VALUES ('a-v1', ?, ?, 'javascript', 'downloaded', 'source/assets/scripts/admin.js', ?),
                   ('a-v2', ?, ?, 'javascript', 'downloaded', 'source/assets/scripts/secret.js', ?)
            """,
            (p1, v1, now, p2, v2, now),
        )
        fts_service.upsert_entry(
            conn,
            project_version_id=v1,
            entity_type="artifact",
            entity_id="a-v1",
            path_or_route="source/assets/scripts/admin.js",
            symbol_or_title="adminDashboard",
            excerpt="Authorization: Bearer SUPER_SECRET_TOKEN_XYZ fetch('/api/admin/users')",
        )
        fts_service.upsert_entry(
            conn,
            project_version_id=v2,
            entity_type="artifact",
            entity_id="a-v2",
            path_or_route="source/assets/scripts/secret.js",
            symbol_or_title="adminDashboard",
            excerpt="const otherProjectMarker = true;",
        )

    hits_v1 = fts_service.search(v1, "adminDashboard")
    assert len(hits_v1) == 1
    assert hits_v1[0].entity_id == "a-v1"
    assert "SUPER_SECRET_TOKEN_XYZ" not in hits_v1[0].excerpt
    assert "[REDACTED]" in hits_v1[0].excerpt

    # Malformed FTS5 syntax must be safely sanitized without raising OperationalError
    sanitized = sanitize_fts_query('adminDashboard AND OR NOT NEAR * ^ (foo:bar) "unclosed')
    assert sanitized != ""
    safe_hits = fts_service.search(v1, 'adminDashboard "unclosed OR *')
    assert isinstance(safe_hits, list)

    with pytest.raises(ValidationError):
        fts_service.search(v1, "admin", limit=500)

    # Rebuild from canonical tables works cleanly
    rebuilt_count = fts_service.rebuild_version_fts(v1)
    assert rebuilt_count >= 1
    assert len(fts_service.search(v1, "admin.js")) == 1
    assert fts_service.search(v1, "otherProjectMarker") == []
