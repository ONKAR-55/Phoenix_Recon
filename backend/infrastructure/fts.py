"""Application-managed FTS5 synchronization and project-version-isolated search."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from backend.core.errors import ValidationError
from backend.core.security import redact_secrets, resolve_safe_path
from backend.domain.models import SearchHitDTO
from backend.infrastructure.db import DatabaseManager

MAX_EXCERPT_CHARS = 500
MAX_SEARCH_LIMIT = 200
_SAFE_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]+")
_FTS_RESERVED_UPPER = frozenset({"AND", "OR", "NOT", "NEAR"})


def sanitize_fts_query(raw_query: str) -> str:
    """Convert raw user search text into a safe, injection-proof FTS5 query string."""
    if not isinstance(raw_query, str):
        return ""
    tokens = _SAFE_TOKEN_RE.findall(raw_query.strip())
    safe_terms: list[str] = []
    for token in tokens:
        cleaned = token.strip(".:/-")
        if not cleaned:
            continue
        if cleaned.upper() in _FTS_RESERVED_UPPER and len(tokens) > 1:
            # Quote reserved FTS operators so they are matched as literals, never operators.
            safe_terms.append(f'"{cleaned}"')
        else:
            escaped = cleaned.replace('"', '""')
            safe_terms.append(f'"{escaped}"')
    return " ".join(safe_terms)


def _sanitize_text(value: str | None, max_len: int = MAX_EXCERPT_CHARS) -> str:
    if not value:
        return ""
    redacted = str(redact_secrets(value))
    if len(redacted) > max_len:
        return redacted[:max_len]
    return redacted


class FTSIndexService:
    """Manages transactional FTS5 writes, full version rebuilds, and isolated search queries."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def upsert_entry(
        self,
        conn: sqlite3.Connection,
        *,
        project_version_id: str,
        entity_type: str,
        entity_id: str,
        path_or_route: str,
        symbol_or_title: str,
        excerpt: str = "",
    ) -> None:
        """Delete any existing FTS row for (version, entity_type, entity_id) and insert redacted entry."""
        conn.execute(
            """
            DELETE FROM search_index_fts
            WHERE project_version_id = ?
              AND entity_type = ?
              AND entity_id = ?
            """,
            (project_version_id, entity_type, entity_id),
        )
        conn.execute(
            """
            INSERT INTO search_index_fts (
                project_version_id,
                entity_type,
                entity_id,
                path_or_route,
                symbol_or_title,
                excerpt
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                project_version_id,
                entity_type,
                entity_id,
                _sanitize_text(path_or_route, 400),
                _sanitize_text(symbol_or_title, 300),
                _sanitize_text(excerpt, MAX_EXCERPT_CHARS),
            ),
        )

    def delete_entry(
        self,
        conn: sqlite3.Connection,
        *,
        project_version_id: str,
        entity_type: str,
        entity_id: str,
    ) -> None:
        conn.execute(
            """
            DELETE FROM search_index_fts
            WHERE project_version_id = ?
              AND entity_type = ?
              AND entity_id = ?
            """,
            (project_version_id, entity_type, entity_id),
        )

    def delete_version_entries(self, conn: sqlite3.Connection, *, project_version_id: str) -> None:
        conn.execute(
            "DELETE FROM search_index_fts WHERE project_version_id = ?",
            (project_version_id,),
        )

    def rebuild_version_fts(self, version_id: str, *, version_storage_root: Path | None = None) -> int:
        """Drop and rebuild FTS5 entries for a version from canonical tables without modifying files."""
        count = 0
        with self.db.write_transaction() as conn:
            self.delete_version_entries(conn, project_version_id=version_id)

            artifacts = conn.execute(
                """
                SELECT id, relative_path, artifact_type, original_url
                FROM artifacts
                WHERE project_version_id = ?
                  AND is_sensitive = 0
                  AND is_excluded_from_analysis = 0
                  AND artifact_type != 'response_body'
                """,
                (version_id,),
            ).fetchall()

            for art in artifacts:
                rel_path = art["relative_path"] or art["original_url"] or ""
                excerpt = ""
                if version_storage_root is not None and art["relative_path"]:
                    try:
                        candidate = resolve_safe_path(version_storage_root, art["relative_path"])
                        if candidate.is_file() and art["artifact_type"] in {
                            "source_file",
                            "html",
                            "javascript",
                            "stylesheet",
                            "manifest",
                        }:
                            raw_text = candidate.read_text(encoding="utf-8", errors="replace")[:2000]
                            excerpt = _sanitize_text(raw_text, MAX_EXCERPT_CHARS)
                    except Exception:
                        excerpt = ""
                self.upsert_entry(
                    conn,
                    project_version_id=version_id,
                    entity_type="artifact",
                    entity_id=art["id"],
                    path_or_route=rel_path,
                    symbol_or_title=Path(rel_path).name if rel_path else art["id"],
                    excerpt=excerpt,
                )
                count += 1

            symbols = conn.execute(
                """
                SELECT cs.id, cs.name, cs.qualified_name, cs.signature, a.relative_path
                FROM code_symbols cs
                JOIN source_files sf ON sf.id = cs.source_file_id
                JOIN artifacts a ON a.id = sf.artifact_id
                WHERE a.project_version_id = ?
                  AND a.is_sensitive = 0
                  AND a.is_excluded_from_analysis = 0
                """,
                (version_id,),
            ).fetchall()
            for sym in symbols:
                self.upsert_entry(
                    conn,
                    project_version_id=version_id,
                    entity_type="symbol",
                    entity_id=sym["id"],
                    path_or_route=sym["relative_path"] or "",
                    symbol_or_title=sym["qualified_name"] or sym["name"],
                    excerpt=sym["signature"] or "",
                )
                count += 1

            routes = conn.execute(
                """
                SELECT id, route_pattern, route_type, discovery_method
                FROM frontend_routes
                WHERE project_version_id = ?
                """,
                (version_id,),
            ).fetchall()
            for rt in routes:
                self.upsert_entry(
                    conn,
                    project_version_id=version_id,
                    entity_type="frontend_route",
                    entity_id=rt["id"],
                    path_or_route=rt["route_pattern"],
                    symbol_or_title=f"{rt['route_type']} route",
                    excerpt=rt["discovery_method"],
                )
                count += 1

            endpoints = conn.execute(
                """
                SELECT id, http_method, path_pattern, discovery_source, endpoint_kind
                FROM api_endpoints
                WHERE project_version_id = ?
                """,
                (version_id,),
            ).fetchall()
            for ep in endpoints:
                self.upsert_entry(
                    conn,
                    project_version_id=version_id,
                    entity_type="api_endpoint",
                    entity_id=ep["id"],
                    path_or_route=ep["path_pattern"],
                    symbol_or_title=f"{ep['http_method']} {ep['path_pattern']}",
                    excerpt=f"{ep['endpoint_kind']} ({ep['discovery_source']})",
                )
                count += 1

            findings = conn.execute(
                """
                SELECT id, title, category, severity, description
                FROM findings
                WHERE project_version_id = ?
                """,
                (version_id,),
            ).fetchall()
            for fnd in findings:
                self.upsert_entry(
                    conn,
                    project_version_id=version_id,
                    entity_type="finding",
                    entity_id=fnd["id"],
                    path_or_route=fnd["category"],
                    symbol_or_title=fnd["title"],
                    excerpt=fnd["description"] or "",
                )
                count += 1

        return count

    def search(
        self,
        project_version_id: str,
        query: str,
        *,
        limit: int = 50,
    ) -> list[SearchHitDTO]:
        """Search FTS5 strictly scoped to `project_version_id` with bounded limit."""
        if not project_version_id or not project_version_id.strip():
            raise ValidationError("project_version_id is required for FTS search.")
        if limit < 1 or limit > MAX_SEARCH_LIMIT:
            raise ValidationError(f"limit must be between 1 and {MAX_SEARCH_LIMIT}.")

        safe_query = sanitize_fts_query(query)
        if not safe_query:
            return []

        rows = self.db.fetch_all(
            """
            SELECT entity_type, entity_id, path_or_route, symbol_or_title, excerpt
            FROM search_index_fts
            WHERE search_index_fts MATCH ?
              AND project_version_id = ?
            ORDER BY rank
            LIMIT ?
            """,
            (safe_query, project_version_id, limit),
        )
        return [
            SearchHitDTO(
                entity_type=row["entity_type"],
                entity_id=row["entity_id"],
                path_or_route=row["path_or_route"],
                symbol_or_title=row["symbol_or_title"],
                excerpt=row["excerpt"],
            )
            for row in rows
        ]
