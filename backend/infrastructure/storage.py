"""Managed project/version storage layout and symlink-safe confined deletion."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

from backend.core.errors import PathSecurityError
from backend.core.security import redact_secrets, resolve_safe_path, sanitize_filename_segment


class StorageManager:
    """Manages PhoenixReconData directories strictly confined under `data_dir`."""

    def __init__(self, data_dir: Path | str) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.projects_dir = (self.data_dir / "projects").resolve()
        self.cache_dir = (self.data_dir / "cache").resolve()
        self.logs_dir = (self.data_dir / "logs").resolve()

    def ensure_base_layout(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.projects_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def get_project_root(self, project_id: str) -> Path:
        safe_id = sanitize_filename_segment(project_id)
        if safe_id != project_id:
            raise PathSecurityError(f"Unsafe project_id for storage path: {project_id!r}")
        return resolve_safe_path(self.projects_dir, safe_id)

    def create_project_layout(
        self,
        project_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> Path:
        self.ensure_base_layout()
        project_root = self.get_project_root(project_id)
        project_root.mkdir(parents=True, exist_ok=True)
        (project_root / "versions").mkdir(exist_ok=True)
        (project_root / "cache").mkdir(exist_ok=True)
        (project_root / "logs").mkdir(exist_ok=True)
        if metadata is not None:
            meta_file = resolve_safe_path(project_root, "project.json")
            meta_file.write_text(
                json.dumps(redact_secrets(metadata), indent=2, sort_keys=True),
                encoding="utf-8",
            )
        return project_root

    def get_version_root(self, project_id: str, version_id: str) -> Path:
        project_root = self.get_project_root(project_id)
        safe_vid = sanitize_filename_segment(version_id)
        if safe_vid != version_id:
            raise PathSecurityError(f"Unsafe version_id for storage path: {version_id!r}")
        return resolve_safe_path(project_root, f"versions/{safe_vid}")

    def create_version_layout(self, project_id: str, version_id: str) -> dict[str, Path]:
        version_root = self.get_version_root(project_id, version_id)
        dirs = {
            "root": version_root,
            "source": version_root / "source",
            "captures": version_root / "captures",
            "derived": version_root / "derived",
            "deobfuscated": version_root / "derived" / "deobfuscated",
            "parsed": version_root / "derived" / "parsed",
            "indexes": version_root / "derived" / "indexes",
            "reports": version_root / "derived" / "reports",
        }
        for path in dirs.values():
            path.mkdir(parents=True, exist_ok=True)
        return dirs

    def resolve_version_path(self, project_id: str, version_id: str, relative_path: str) -> Path:
        """Resolve a path strictly inside a project version's directory."""
        version_root = self.get_version_root(project_id, version_id)
        return resolve_safe_path(version_root, relative_path)

    def _safe_rmtree(self, target: Path, *, expected_parent: Path) -> None:
        parent_resolved = expected_parent.resolve()
        if not os.path.lexists(target):
            return
        if target.is_symlink():
            raise PathSecurityError(f"Refusing to delete symlinked storage root: {target}")
        resolved = target.resolve()
        if resolved == parent_resolved:
            raise PathSecurityError("Refusing to delete managed parent directory.")
        try:
            rel = resolved.relative_to(parent_resolved)
        except ValueError as exc:
            raise PathSecurityError(
                f"Deletion target escapes managed directory: {target}"
            ) from exc
        if len(rel.parts) != 1:
            raise PathSecurityError(
                f"Deletion target must be a direct child of {parent_resolved}: {target}"
            )

        # Ensure no nested symlink points outside resolved root before removing.
        for root_str, dirnames, filenames in os.walk(resolved, followlinks=False):
            current = Path(root_str)
            for name in [*dirnames, *filenames]:
                entry = current / name
                if entry.is_symlink():
                    # Unlink symlinks directly instead of recursing into external targets.
                    entry.unlink()
                    if name in dirnames:
                        dirnames.remove(name)

        shutil.rmtree(resolved)

    def delete_project_storage(self, project_id: str, storage_path: str | None = None) -> None:
        expected = self.get_project_root(project_id)
        if storage_path is not None:
            candidate = Path(storage_path)
            if candidate.is_symlink():
                raise PathSecurityError("Project storage_path is a symlink.")
            if candidate.resolve() != expected:
                raise PathSecurityError(
                    f"Project storage_path {storage_path!r} does not match confined project path {expected}."
                )
        self._safe_rmtree(expected, expected_parent=self.projects_dir)

    def delete_version_storage(self, project_id: str, version_id: str) -> None:
        project_root = self.get_project_root(project_id)
        versions_dir = resolve_safe_path(project_root, "versions")
        version_root = self.get_version_root(project_id, version_id)
        self._safe_rmtree(version_root, expected_parent=versions_dir)
