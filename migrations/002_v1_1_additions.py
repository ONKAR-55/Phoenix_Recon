"""Migration 002: Schema v1.1 additions (source-map/deobfuscation cols, endpoint_middleware, FTS5)."""

from __future__ import annotations

import sqlite3

from backend.core.errors import MigrationIntegrityError

MIGRATION_VERSION = 2
MIGRATION_NAME = "1.1__artifact_source_maps_endpoint_middleware_fts"

_EXPECTED_ARTIFACT_COLUMNS: list[tuple[str, str, str]] = [
    ("deobfuscated_relative_path", "TEXT NULL", "TEXT"),
    ("source_map_url", "TEXT NULL", "TEXT"),
    (
        "source_map_exposed",
        "INTEGER NOT NULL DEFAULT 0 CHECK (source_map_exposed IN (0, 1))",
        "INTEGER",
    ),
]


def apply(conn: sqlite3.Connection) -> None:
    """Apply v1.1 schema additions idempotently with column introspection."""
    rows = conn.execute("PRAGMA table_info(artifacts)").fetchall()
    existing_cols = {
        row[1]: {"type": (row[2] or "").upper(), "notnull": row[3], "dflt": row[4]}
        for row in rows
    }

    for col_name, col_def, expected_type in _EXPECTED_ARTIFACT_COLUMNS:
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE artifacts ADD COLUMN {col_name} {col_def}")
        else:
            col_meta = existing_cols[col_name]
            if expected_type not in col_meta["type"]:
                raise MigrationIntegrityError(
                    f"Existing column artifacts.{col_name} has incompatible type {col_meta['type']!r}, expected {expected_type!r}."
                )
            if col_name == "source_map_exposed" and col_meta["notnull"] != 1:
                raise MigrationIntegrityError(
                    "Existing column artifacts.source_map_exposed must be NOT NULL."
                )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS endpoint_middleware (
            id              TEXT PRIMARY KEY,
            endpoint_id     TEXT NOT NULL
                            REFERENCES api_endpoints(id) ON DELETE CASCADE,
            middleware_id   TEXT NOT NULL
                            REFERENCES middleware(id) ON DELETE CASCADE,
            execution_order INTEGER NOT NULL CHECK (execution_order >= 0),
            evidence_type   TEXT NOT NULL
                            CHECK (evidence_type IN ('parsed', 'observed', 'inferred', 'manual')),
            confidence      REAL NULL
                            CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
            UNIQUE (endpoint_id, execution_order)
        )
        """
    )

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_endpoint_middleware_endpoint
            ON endpoint_middleware (endpoint_id, execution_order)
        """
    )

    conn.execute(
        """
        CREATE VIRTUAL TABLE IF NOT EXISTS search_index_fts USING fts5(
            project_version_id UNINDEXED,
            entity_type UNINDEXED,
            entity_id UNINDEXED,
            path_or_route,
            symbol_or_title,
            excerpt,
            tokenize = 'unicode61'
        )
        """
    )
