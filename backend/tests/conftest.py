"""Shared pytest fixtures for Phoenix Recon M0 and downstream tests."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from backend.core.config import Settings
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager


@pytest.fixture()
def tmp_data_dir(tmp_path: Path) -> Path:
    data_dir = tmp_path / "PhoenixReconData"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


@pytest.fixture()
def test_settings(tmp_data_dir: Path) -> Settings:
    return Settings(
        data_dir=tmp_data_dir,
        db_path=tmp_data_dir / "phoenix-recon.db",
        api_host="127.0.0.1",
        api_port=0,
        log_level="INFO",
        mcp_enabled=False,
        capture_engine="http",
        online_advisories=False,
        testing=True,
    )


@pytest.fixture()
def db_manager(test_settings: Settings) -> DatabaseManager:
    db = DatabaseManager(test_settings.db_path)
    db.initialize()
    return db


@pytest.fixture()
def storage_manager(test_settings: Settings) -> StorageManager:
    storage = StorageManager(test_settings.data_dir)
    storage.ensure_base_layout()
    return storage


@pytest.fixture()
def fts_service(db_manager: DatabaseManager) -> FTSIndexService:
    return FTSIndexService(db_manager)


def create_project_and_version(
    db: DatabaseManager,
    storage: StorageManager,
    *,
    name: str = "Test Project",
    origin_type: str = "live_web",
    version_number: int = 1,
) -> tuple[str, str]:
    """Helper to insert a valid project and project_version with managed directories."""
    project_id = str(uuid.uuid4())
    version_id = str(uuid.uuid4())
    now = utc_now_iso()
    project_root = storage.create_project_layout(project_id, {"id": project_id, "name": name})
    storage.create_version_layout(project_id, version_id)

    with db.write_transaction() as conn:
        conn.execute(
            """
            INSERT INTO projects (
                id, name, origin_type, storage_path, default_version_id,
                status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?)
            """,
            (project_id, name, origin_type, str(project_root), version_id, now, now),
        )
        conn.execute(
            """
            INSERT INTO project_versions (
                id, project_id, version_number, origin_type, completeness_status, created_at
            ) VALUES (?, ?, ?, ?, 'complete', ?)
            """,
            (version_id, project_id, version_number, origin_type, now),
        )
    return project_id, version_id
