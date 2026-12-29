"""Project, immutable version, code-editor tree, artifact reading, and search services."""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from backend.core.errors import ConflictError, NotFoundError, PathSecurityError, ValidationError
from backend.core.security import redact_secrets, resolve_safe_path
from backend.domain.enums import CompletenessStatus, OriginType, ProjectStatus
from backend.domain.models import Artifact, Project, ProjectVersion, SearchHitDTO, TreeNodeDTO
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager

if TYPE_CHECKING:
    from backend.application.tasks import TaskManager

_VALID_ORIGIN_TYPES = frozenset(item.value for item in OriginType)
_VALID_COMPLETENESS = frozenset(item.value for item in CompletenessStatus)

_EXT_TO_LANGUAGE = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".py": "python",
    ".php": "php",
    ".java": "java",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "css",
    ".json": "json",
    ".map": "json",
    ".md": "markdown",
    ".xml": "xml",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".sql": "sql",
}


def _row_to_project(row: Any) -> Project:
    return Project(
        id=row["id"],
        name=row["name"],
        description=row["description"],
        origin_type=row["origin_type"],
        primary_target=row["primary_target"],
        storage_path=row["storage_path"],
        default_branch=row["default_branch"],
        default_version_id=row["default_version_id"],
        status=row["status"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        deleted_at=row["deleted_at"],
    )


def _row_to_version(row: Any) -> ProjectVersion:
    return ProjectVersion(
        id=row["id"],
        project_id=row["project_id"],
        version_number=int(row["version_number"]),
        label=row["label"],
        origin_type=row["origin_type"],
        source_revision=row["source_revision"],
        manifest_path=row["manifest_path"],
        content_fingerprint=row["content_fingerprint"],
        completeness_status=row["completeness_status"],
        created_at=row["created_at"],
        created_by_run_id=row["created_by_run_id"],
    )


def _row_to_artifact(row: Any) -> Artifact:
    return Artifact(
        id=row["id"],
        project_id=row["project_id"],
        project_version_id=row["project_version_id"],
        acquisition_run_id=row["acquisition_run_id"],
        artifact_type=row["artifact_type"],
        provenance_type=row["provenance_type"],
        relative_path=row["relative_path"],
        deobfuscated_relative_path=row["deobfuscated_relative_path"],
        original_url=row["original_url"],
        original_path=row["original_path"],
        mime_type=row["mime_type"],
        size_bytes=row["size_bytes"],
        sha256=row["sha256"],
        encoding=row["encoding"],
        http_status=row["http_status"],
        source_map_url=row["source_map_url"],
        source_map_exposed=int(row["source_map_exposed"] or 0),
        source_map_status=row["source_map_status"],
        is_sensitive=int(row["is_sensitive"] or 0),
        is_excluded_from_analysis=int(row["is_excluded_from_analysis"] or 0),
        created_at=row["created_at"],
    )


def _infer_language(rel_path: str) -> str | None:
    suffix = Path(rel_path).suffix.lower()
    return _EXT_TO_LANGUAGE.get(suffix)


class ProjectService:
    """Manages projects, immutable project versions, code trees, and safe artifact access."""

    def __init__(
        self,
        db: DatabaseManager,
        storage: StorageManager,
        fts: FTSIndexService | None = None,
    ) -> None:
        self.db = db
        self.storage = storage
        self.fts = fts or FTSIndexService(db)

    def create_project(
        self,
        *,
        name: str,
        origin_type: str,
        description: str | None = None,
        primary_target: str | None = None,
        default_branch: str | None = None,
    ) -> Project:
        cleaned_name = (name or "").strip()
        if not cleaned_name:
            raise ValidationError("Project name must not be empty.")
        if origin_type not in _VALID_ORIGIN_TYPES:
            raise ValidationError(
                f"Invalid origin_type {origin_type!r}.",
                details={"allowed": sorted(_VALID_ORIGIN_TYPES)},
            )

        project_id = str(uuid.uuid4())
        now = utc_now_iso()
        project_meta = {
            "id": project_id,
            "name": cleaned_name,
            "description": description,
            "origin_type": origin_type,
            "primary_target": primary_target,
            "default_branch": default_branch,
            "created_at": now,
        }
        project_root = self.storage.create_project_layout(project_id, metadata=project_meta)
        profile_id = str(uuid.uuid4())

        try:
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO projects (
                        id, name, description, origin_type, primary_target,
                        storage_path, default_branch, default_version_id,
                        status, created_at, updated_at, deleted_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, NULL)
                    """,
                    (
                        project_id,
                        cleaned_name,
                        description,
                        origin_type,
                        primary_target,
                        str(project_root),
                        default_branch,
                        ProjectStatus.ACTIVE.value,
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO agent_access_profiles (
                        id, project_id, name, enabled, access_mode,
                        allowed_tools_json, created_at, updated_at
                    ) VALUES (?, ?, ?, 0, 'read_only', NULL, ?, ?)
                    """,
                    (profile_id, project_id, "default-readonly", now, now),
                )
        except Exception:
            self.storage.delete_project_storage(project_id)
            raise

        return self.get_project_summary(project_id)

    def list_projects(self, *, include_deleted: bool = False) -> list[Project]:
        if include_deleted:
            rows = self.db.fetch_all(
                "SELECT * FROM projects ORDER BY created_at DESC"
            )
        else:
            rows = self.db.fetch_all(
                """
                SELECT * FROM projects
                WHERE deleted_at IS NULL AND status != ?
                ORDER BY created_at DESC
                """,
                (ProjectStatus.DELETING.value,),
            )
        return [_row_to_project(row) for row in rows]

    def get_project_summary(self, project_id: str) -> Project:
        row = self.db.fetch_one(
            "SELECT * FROM projects WHERE id = ? AND deleted_at IS NULL",
            (project_id,),
        )
        if row is None:
            raise NotFoundError(f"Project {project_id!r} was not found.")
        return _row_to_project(row)

    def get_project(self, project_id: str) -> tuple[Project, list[ProjectVersion]]:
        project = self.get_project_summary(project_id)
        rows = self.db.fetch_all(
            """
            SELECT * FROM project_versions
            WHERE project_id = ?
            ORDER BY version_number DESC
            """,
            (project_id,),
        )
        return project, [_row_to_version(row) for row in rows]

    def delete_project(
        self,
        project_id: str,
        *,
        task_manager: "TaskManager | None" = None,
    ) -> None:
        project = self.get_project_summary(project_id)
        now = utc_now_iso()

        with self.db.write_transaction() as conn:
            conn.execute(
                "UPDATE projects SET status = ?, updated_at = ? WHERE id = ?",
                (ProjectStatus.DELETING.value, now, project_id),
            )

        if task_manager is not None:
            task_manager.cancel_project_tasks(project_id, wait_seconds=5.0)

        self.storage.delete_project_storage(project_id, storage_path=project.storage_path)

        with self.db.write_transaction() as conn:
            version_rows = conn.execute(
                "SELECT id FROM project_versions WHERE project_id = ?",
                (project_id,),
            ).fetchall()
            for vrow in version_rows:
                self.fts.delete_version_entries(conn, project_version_id=vrow["id"])
            conn.execute(
                """
                DELETE FROM endpoint_observations
                WHERE endpoint_id IN (
                    SELECT id FROM api_endpoints
                    WHERE project_version_id IN (
                        SELECT id FROM project_versions WHERE project_id = ?
                    )
                )
                """,
                (project_id,),
            )
            conn.execute(
                """
                DELETE FROM finding_evidence
                WHERE finding_id IN (
                    SELECT id FROM findings WHERE project_id = ?
                )
                """,
                (project_id,),
            )
            conn.execute(
                """
                DELETE FROM audit_notes
                WHERE finding_id IN (
                    SELECT id FROM findings WHERE project_id = ?
                )
                """,
                (project_id,),
            )
            conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))

    def create_version(
        self,
        project_id: str,
        origin_type: str,
        *,
        label: str | None = None,
        source_revision: str | None = None,
        completeness_status: str = CompletenessStatus.UNKNOWN.value,
        created_by_run_id: str | None = None,
        set_as_default: bool = True,
    ) -> ProjectVersion:
        if origin_type not in _VALID_ORIGIN_TYPES:
            raise ValidationError(f"Invalid origin_type {origin_type!r}.")
        if completeness_status not in _VALID_COMPLETENESS:
            raise ValidationError(f"Invalid completeness_status {completeness_status!r}.")

        version_id = str(uuid.uuid4())
        now = utc_now_iso()

        with self.db.write_transaction() as conn:
            proj_row = conn.execute(
                "SELECT id, status, deleted_at FROM projects WHERE id = ?",
                (project_id,),
            ).fetchone()
            if proj_row is None or proj_row["deleted_at"] is not None:
                raise NotFoundError(f"Project {project_id!r} was not found.")
            if proj_row["status"] == ProjectStatus.DELETING.value:
                raise ConflictError(f"Project {project_id!r} is currently being deleted.")

            max_row = conn.execute(
                "SELECT COALESCE(MAX(version_number), 0) AS max_ver FROM project_versions WHERE project_id = ?",
                (project_id,),
            ).fetchone()
            next_num = int(max_row["max_ver"]) + 1

            self.storage.create_version_layout(project_id, version_id)
            try:
                conn.execute(
                    """
                    INSERT INTO project_versions (
                        id, project_id, version_number, label, origin_type,
                        source_revision, manifest_path, content_fingerprint,
                        completeness_status, created_at, created_by_run_id
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)
                    """,
                    (
                        version_id,
                        project_id,
                        next_num,
                        label,
                        origin_type,
                        source_revision,
                        completeness_status,
                        now,
                        created_by_run_id,
                    ),
                )
                if set_as_default:
                    conn.execute(
                        "UPDATE projects SET default_version_id = ?, updated_at = ? WHERE id = ?",
                        (version_id, now, project_id),
                    )
            except Exception:
                self.storage.delete_version_storage(project_id, version_id)
                raise

        return self.get_version(project_id, version_id)

    def get_version(self, project_id: str, version_id: str) -> ProjectVersion:
        row = self.db.fetch_one(
            """
            SELECT pv.*
            FROM project_versions pv
            JOIN projects p ON p.id = pv.project_id
            WHERE pv.id = ? AND pv.project_id = ? AND p.deleted_at IS NULL
            """,
            (version_id, project_id),
        )
        if row is None:
            raise NotFoundError(
                f"Version {version_id!r} for project {project_id!r} was not found."
            )
        return _row_to_version(row)

    def get_project_tree(self, project_id: str, version_id: str) -> list[TreeNodeDTO]:
        self.get_version(project_id, version_id)
        version_root = self.storage.get_version_root(project_id, version_id)
        source_root = resolve_safe_path(version_root, "source")

        rows = self.db.fetch_all(
            """
            SELECT a.*, sf.language AS sf_language
            FROM artifacts a
            LEFT JOIN source_files sf ON sf.artifact_id = a.id
            WHERE a.project_id = ?
              AND a.project_version_id = ?
              AND a.relative_path IS NOT NULL
              AND a.relative_path LIKE 'source/%'
            ORDER BY a.relative_path ASC
            """,
            (project_id, version_id),
        )
        artifacts_by_rel: dict[str, tuple[Artifact, str | None]] = {}
        for row in rows:
            art = _row_to_artifact(row)
            if art.relative_path:
                norm_rel = art.relative_path.replace("\\", "/")
                artifacts_by_rel[norm_rel] = (art, row["sf_language"])

        # Collect paths from both artifacts table and actual source/ files on disk.
        all_source_files: set[str] = set(artifacts_by_rel.keys())
        if source_root.is_dir():
            for root_str, dirnames, filenames in os.walk(source_root, followlinks=False):
                current = Path(root_str)
                safe_dirs: list[str] = []
                for dname in dirnames:
                    cand = current / dname
                    if not cand.is_symlink():
                        safe_dirs.append(dname)
                dirnames[:] = safe_dirs
                for fname in filenames:
                    cand = current / fname
                    if cand.is_symlink():
                        continue
                    rel_to_version = "source/" + cand.relative_to(source_root).as_posix()
                    all_source_files.add(rel_to_version)

        root_children: dict[str, TreeNodeDTO] = {}
        dir_nodes: dict[str, TreeNodeDTO] = {}

        for full_rel_path in sorted(all_source_files):
            inner_rel = full_rel_path[len("source/") :] if full_rel_path.startswith("source/") else full_rel_path
            parts = [p for p in inner_rel.split("/") if p]
            if not parts:
                continue

            accumulated: list[str] = ["source"]
            for idx, part in enumerate(parts):
                accumulated.append(part)
                node_path = "/".join(accumulated)
                is_file = idx == len(parts) - 1

                if not is_file:
                    if node_path not in dir_nodes:
                        dir_node = TreeNodeDTO(
                            name=part,
                            path=node_path,
                            node_type="directory",
                            children=[],
                        )
                        dir_nodes[node_path] = dir_node
                        if idx == 0:
                            root_children[part] = dir_node
                        else:
                            parent_dir_path = "/".join(accumulated[:-1])
                            dir_nodes[parent_dir_path].children.append(dir_node)
                else:
                    art_entry = artifacts_by_rel.get(full_rel_path)
                    if art_entry is not None:
                        art, sf_lang = art_entry
                        lang = sf_lang or _infer_language(full_rel_path)
                        file_node = TreeNodeDTO(
                            name=part,
                            path=full_rel_path,
                            node_type="file",
                            artifact_id=art.id,
                            artifact_type=art.artifact_type,
                            provenance_type=art.provenance_type,
                            language=lang,
                            has_beautified=bool(art.deobfuscated_relative_path),
                            deobfuscated_relative_path=art.deobfuscated_relative_path,
                            source_map_exposed=bool(art.source_map_exposed),
                            source_map_status=art.source_map_status,
                            children=[],
                        )
                    else:
                        file_node = TreeNodeDTO(
                            name=part,
                            path=full_rel_path,
                            node_type="file",
                            language=_infer_language(full_rel_path),
                            children=[],
                        )
                    if len(accumulated) == 2:
                        root_children[part] = file_node
                    else:
                        parent_dir_path = "/".join(accumulated[:-1])
                        dir_nodes[parent_dir_path].children.append(file_node)

        def _sort_tree(nodes: list[TreeNodeDTO]) -> list[TreeNodeDTO]:
            nodes.sort(key=lambda n: (0 if n.node_type == "directory" else 1, n.name.lower()))
            for n in nodes:
                if n.children:
                    _sort_tree(n.children)
            return nodes

        return _sort_tree(list(root_children.values()))

    def get_artifact_by_path(
        self,
        project_id: str,
        version_id: str,
        relative_path: str,
    ) -> Artifact:
        self.get_version(project_id, version_id)
        # Enforce path confinement first so any traversal/escape raises PathSecurityError.
        self.storage.resolve_version_path(project_id, version_id, relative_path)
        norm_rel = relative_path.strip().replace("\\", "/")

        row = self.db.fetch_one(
            """
            SELECT * FROM artifacts
            WHERE project_id = ? AND project_version_id = ? AND relative_path = ?
            """,
            (project_id, version_id, norm_rel),
        )
        if row is None and not norm_rel.startswith(("source/", "derived/", "captures/")):
            alt_rel = f"source/{norm_rel}"
            self.storage.resolve_version_path(project_id, version_id, alt_rel)
            row = self.db.fetch_one(
                """
                SELECT * FROM artifacts
                WHERE project_id = ? AND project_version_id = ? AND relative_path = ?
                """,
                (project_id, version_id, alt_rel),
            )
        if row is None:
            raise NotFoundError(
                f"Artifact {relative_path!r} was not found in version {version_id!r}."
            )
        return _row_to_artifact(row)

    def read_artifact(
        self,
        project_id: str,
        version_id: str,
        relative_path: str,
        *,
        view: str = "original",
        start_line: int = 1,
        end_line: int = 500,
    ) -> dict[str, Any]:
        if view not in {"original", "beautified"}:
            raise ValidationError("view must be 'original' or 'beautified'.")
        if start_line < 1:
            raise ValidationError("start_line must be >= 1.")
        if end_line < start_line:
            raise ValidationError("end_line must be >= start_line.")

        artifact = self.get_artifact_by_path(project_id, version_id, relative_path)

        is_beautified = False
        target_rel = artifact.relative_path
        if view == "beautified" and artifact.deobfuscated_relative_path:
            beautified_path = self.storage.resolve_version_path(
                project_id, version_id, artifact.deobfuscated_relative_path
            )
            if beautified_path.is_file():
                target_rel = artifact.deobfuscated_relative_path
                is_beautified = True

        if not target_rel:
            raise NotFoundError("Artifact has no readable file path.")

        resolved_file = self.storage.resolve_version_path(project_id, version_id, target_rel)
        if not resolved_file.is_file():
            raise NotFoundError(f"Artifact file {target_rel!r} does not exist on disk.")

        raw_bytes = resolved_file.read_bytes()
        if b"\x00" in raw_bytes[:4096]:
            raise ValidationError(
                f"Artifact {target_rel!r} appears to be a binary file and cannot be read as text."
            )

        text = raw_bytes.decode("utf-8", errors="replace")
        if artifact.is_sensitive or artifact.artifact_type == "response_body":
            text = str(redact_secrets(text))

        lines = text.splitlines()
        total_lines = len(lines)
        sliced = lines[start_line - 1 : end_line]
        truncated = end_line < total_lines

        return {
            "artifact": artifact.to_dict(),
            "content": "\n".join(sliced),
            "is_beautified": is_beautified,
            "total_lines": total_lines,
            "truncated": truncated,
        }

    def search_version(
        self,
        project_id: str,
        version_id: str,
        query: str,
        *,
        limit: int = 50,
    ) -> list[SearchHitDTO]:
        self.get_version(project_id, version_id)
        return self.fts.search(version_id, query, limit=limit)
