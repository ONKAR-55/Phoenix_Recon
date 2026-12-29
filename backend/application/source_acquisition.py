"""Mode 1 Source-Code Acquisition Service (Git, ZIP, Local Directory)."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import shutil
import stat
import tempfile
import uuid
import zipfile
from pathlib import Path
from typing import Any

from backend.application.projects import ProjectService
from backend.application.tasks import CancellationToken, TaskCancelledError, TaskContext, TaskManager
from backend.core.errors import ExternalToolError, PathSecurityError, ValidationError
from backend.core.security import redact_secrets, resolve_safe_path
from backend.domain.enums import (
    ArtifactType,
    CompletenessStatus,
    OriginType,
    ProvenanceType,
    RunStatus,
)
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService, MAX_EXCERPT_CHARS
from backend.infrastructure.storage import StorageManager
from backend.infrastructure.subprocess_manager import SubprocessManager

ZIP_CHUNK_SIZE = 64 * 1024  # 64 KB
ZIP_MAX_ENTRY_BYTES = 50 * 1024 * 1024  # 50 MB
ZIP_MAX_TOTAL_BYTES = 500 * 1024 * 1024  # 500 MB
ZIP_MAX_FILES = 20_000
ZIP_RATIO_THRESHOLD = 100.0
ZIP_RATIO_MIN_DECOMPRESSED = 1 * 1024 * 1024  # 1 MB

_MODE1_MODES = frozenset(
    {
        OriginType.GIT.value,
        OriginType.ZIP.value,
        OriginType.LOCAL_DIRECTORY.value,
    }
)

_MANIFEST_FILENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "requirements.txt",
        "pyproject.toml",
        "pipfile",
        "pipfile.lock",
        "pom.xml",
        "build.gradle",
        "composer.json",
        "composer.lock",
    }
)

_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp"})
_FONT_EXTS = frozenset({".woff", ".woff2", ".ttf", ".otf", ".eot"})
_HTML_EXTS = frozenset({".html", ".htm", ".xhtml"})
_STYLE_EXTS = frozenset({".css", ".scss", ".sass", ".less"})
_JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".jsx"})
_TEXT_INDEXABLE_TYPES = frozenset(
    {
        ArtifactType.SOURCE_FILE.value,
        ArtifactType.HTML.value,
        ArtifactType.JAVASCRIPT.value,
        ArtifactType.STYLESHEET.value,
        ArtifactType.MANIFEST.value,
    }
)


def _classify_imported_artifact(rel_path: str) -> tuple[str, str | None]:
    p = Path(rel_path)
    name_lower = p.name.lower()
    ext = p.suffix.lower()
    mime, _ = mimetypes.guess_type(p.name)

    if name_lower in _MANIFEST_FILENAMES:
        return ArtifactType.MANIFEST.value, mime or "application/json"
    if ext in _HTML_EXTS:
        return ArtifactType.HTML.value, mime or "text/html"
    if ext in _STYLE_EXTS:
        return ArtifactType.STYLESHEET.value, mime or "text/css"
    if ext in _JS_EXTS:
        return ArtifactType.JAVASCRIPT.value, mime or "application/javascript"
    if ext in _IMAGE_EXTS:
        return ArtifactType.IMAGE.value, mime or "application/octet-stream"
    if ext in _FONT_EXTS:
        return ArtifactType.FONT.value, mime or "application/octet-stream"
    if ext in {".pdf", ".doc", ".docx"}:
        return ArtifactType.DOCUMENT.value, mime or "application/octet-stream"
    return ArtifactType.SOURCE_FILE.value, mime or "text/plain"


def _sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def _is_within(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


class SourceAcquisitionService:
    """Acquires source code from Git, ZIP archives, or local directories into immutable versions."""

    def __init__(
        self,
        db: DatabaseManager,
        storage: StorageManager,
        *,
        project_service: ProjectService | None = None,
        fts: FTSIndexService | None = None,
        subprocess_manager: SubprocessManager | None = None,
    ) -> None:
        self.db = db
        self.storage = storage
        self.fts = fts or FTSIndexService(db)
        self.projects = project_service or ProjectService(db, storage, fts=self.fts)
        self.subprocess = subprocess_manager or SubprocessManager()

    def _log_event(
        self,
        run_id: str,
        event_type: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        safe_msg = str(redact_secrets(message))
        safe_details = (
            json.dumps(redact_secrets(details), default=str) if details is not None else None
        )
        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO acquisition_events (
                    id, acquisition_run_id, event_type, message, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), run_id, event_type, safe_msg, safe_details, utc_now_iso()),
            )

    def _sanitize_options(self, options: dict[str, Any] | None) -> dict[str, Any]:
        if not options:
            return {}
        return dict(redact_secrets(options))

    def start_source_acquisition(
        self,
        project_id: str,
        task_manager: TaskManager,
        *,
        mode: str,
        source_ref: str,
        label: str | None = None,
        options: dict[str, Any] | None = None,
    ) -> dict[str, str]:
        """Validate inputs, pre-register run & version, and enqueue background acquisition task."""
        self._validate_request(mode=mode, source_ref=source_ref)
        self.projects.get_project_summary(project_id)

        run_id = str(uuid.uuid4())
        version = self.projects.create_version(
            project_id,
            mode,
            label=label,
            completeness_status=CompletenessStatus.UNKNOWN.value,
            created_by_run_id=None,
            set_as_default=True,
        )
        safe_config = json.dumps(self._sanitize_options(options), default=str)
        safe_ref = str(redact_secrets(source_ref.strip()))

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO acquisition_runs (
                    id, project_id, project_version_id, mode, status,
                    source_reference, configuration_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    project_id,
                    version.id,
                    mode,
                    RunStatus.QUEUED.value,
                    safe_ref,
                    safe_config,
                ),
            )
            conn.execute(
                "UPDATE project_versions SET created_by_run_id = ? WHERE id = ?",
                (run_id, version.id),
            )

        task = task_manager.submit_task(
            "source_acquisition",
            lambda ctx: self.acquire_source(
                project_id,
                mode=mode,
                source_ref=source_ref,
                label=label,
                options=options,
                token=ctx.token,
                task_ctx=ctx,
                run_id=run_id,
                version_id=version.id,
            ),
            project_id=project_id,
            project_version_id=version.id,
            message=f"Queued {mode} acquisition",
        )
        return {
            "task_id": task.id,
            "acquisition_run_id": run_id,
            "project_version_id": version.id,
        }

    def _validate_request(self, *, mode: str, source_ref: str) -> None:
        if mode not in _MODE1_MODES:
            raise ValidationError(
                f"Unsupported source acquisition mode {mode!r}.",
                details={"allowed": sorted(_MODE1_MODES)},
            )
        if not isinstance(source_ref, str) or not source_ref.strip() or "\x00" in source_ref:
            raise ValidationError("source_ref must be a non-empty valid path or repository URL.")

    def acquire_source(
        self,
        project_id: str,
        *,
        mode: str,
        source_ref: str,
        label: str | None = None,
        options: dict[str, Any] | None = None,
        token: CancellationToken | None = None,
        task_ctx: TaskContext | None = None,
        run_id: str | None = None,
        version_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute Mode 1 source acquisition synchronously (staging -> validation -> hashing -> commit)."""
        self._validate_request(mode=mode, source_ref=source_ref)
        self.projects.get_project_summary(project_id)
        opts = dict(options or {})

        started_at = utc_now_iso()
        if version_id is None:
            version = self.projects.create_version(
                project_id,
                mode,
                label=label,
                completeness_status=CompletenessStatus.UNKNOWN.value,
                set_as_default=True,
            )
            version_id = version.id
        else:
            self.projects.get_version(project_id, version_id)

        safe_ref = str(redact_secrets(source_ref.strip()))
        if run_id is None:
            run_id = str(uuid.uuid4())
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO acquisition_runs (
                        id, project_id, project_version_id, mode, status,
                        started_at, source_reference, configuration_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        project_id,
                        version_id,
                        mode,
                        RunStatus.RUNNING.value,
                        started_at,
                        safe_ref,
                        json.dumps(self._sanitize_options(opts), default=str),
                    ),
                )
                conn.execute(
                    "UPDATE project_versions SET created_by_run_id = ? WHERE id = ?",
                    (run_id, version_id),
                )
        else:
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE acquisition_runs
                    SET status = ?, started_at = ?
                    WHERE id = ?
                    """,
                    (RunStatus.RUNNING.value, started_at, run_id),
                )

        self._log_event(run_id, "acquisition_started", f"Started {mode} acquisition from {safe_ref}")
        if task_ctx:
            task_ctx.update_progress(10, f"Staging {mode} source")

        version_root = self.storage.get_version_root(project_id, version_id)
        source_dest = resolve_safe_path(version_root, "source")
        captures_dir = resolve_safe_path(version_root, "captures")

        staging_obj = tempfile.TemporaryDirectory(prefix="phx_stage_")
        staging_root = Path(staging_obj.name).resolve()
        source_revision: str | None = None
        branch_name: str | None = None
        skipped_symlinks: list[str] = []

        try:
            if token:
                token.raise_if_cancelled()

            if mode == OriginType.GIT.value:
                source_revision, branch_name = self._stage_git(
                    source_ref=source_ref.strip(),
                    staging_root=staging_root,
                    options=opts,
                    run_id=run_id,
                    token=token,
                )
            elif mode == OriginType.ZIP.value:
                self._stage_zip(
                    zip_path=Path(source_ref.strip()),
                    staging_root=staging_root,
                    token=token,
                )
            elif mode == OriginType.LOCAL_DIRECTORY.value:
                skipped_symlinks = self._stage_local_directory(
                    src_dir=Path(source_ref.strip()),
                    staging_root=staging_root,
                    run_id=run_id,
                    token=token,
                )

            if token:
                token.raise_if_cancelled()

            if task_ctx:
                task_ctx.update_progress(60, "Hashing and committing immutable version")

            # Commit staged files into versions/<vid>/source/
            staged_files: list[Path] = []
            for root_str, dirnames, filenames in os.walk(staging_root, followlinks=False):
                kept_dirs: list[str] = []
                for d in sorted(dirnames):
                    if d == ".git":
                        continue
                    cand_dir = Path(root_str) / d
                    if cand_dir.is_symlink():
                        rel_dir = cand_dir.relative_to(staging_root).as_posix()
                        skipped_symlinks.append(rel_dir)
                        self._log_event(
                            run_id,
                            "symlink_skipped",
                            f"Skipped staged directory symlink: {rel_dir}",
                            {"relative_path": rel_dir},
                        )
                        continue
                    kept_dirs.append(d)
                dirnames[:] = kept_dirs
                for fname in sorted(filenames):
                    staged_files.append(Path(root_str) / fname)

            artifact_records: list[dict[str, Any]] = []
            fingerprint_hasher = hashlib.sha256()

            for staged_file in staged_files:
                if token:
                    token.raise_if_cancelled()
                rel_posix = staged_file.relative_to(staging_root).as_posix()
                if staged_file.is_symlink():
                    skipped_symlinks.append(rel_posix)
                    self._log_event(
                        run_id,
                        "symlink_skipped",
                        f"Skipped staged symlink: {rel_posix}",
                        {"relative_path": rel_posix},
                    )
                    continue
                dest_rel = f"source/{rel_posix}"
                dest_path = resolve_safe_path(version_root, dest_rel)
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(staged_file, dest_path)

                sha256_hex, size_bytes = _sha256_file(dest_path)
                artifact_type, mime_type = _classify_imported_artifact(rel_posix)
                fingerprint_hasher.update(f"{dest_rel}:{sha256_hex}\n".encode("utf-8"))

                excerpt = ""
                if artifact_type in _TEXT_INDEXABLE_TYPES:
                    try:
                        raw = dest_path.read_bytes()
                        if b"\x00" not in raw[:2048]:
                            decoded = raw[:4000].decode("utf-8", errors="replace")
                            excerpt = str(redact_secrets(decoded))[:MAX_EXCERPT_CHARS]
                    except OSError:
                        excerpt = ""

                artifact_records.append(
                    {
                        "id": str(uuid.uuid4()),
                        "relative_path": dest_rel,
                        "original_path": rel_posix,
                        "artifact_type": artifact_type,
                        "mime_type": mime_type,
                        "size_bytes": size_bytes,
                        "sha256": sha256_hex,
                        "excerpt": excerpt,
                    }
                )

            content_fingerprint = fingerprint_hasher.hexdigest()
            manifest_rel = "captures/acquisition-manifest.json"
            manifest_path = resolve_safe_path(version_root, manifest_rel)
            manifest_data = {
                "project_id": project_id,
                "project_version_id": version_id,
                "acquisition_run_id": run_id,
                "mode": mode,
                "provenance_type": ProvenanceType.IMPORTED.value,
                "provenance_notice": (
                    "Imported supplied source material (Mode 1). "
                    "Completeness reflects the provided repository/archive/directory."
                ),
                "source_reference": safe_ref,
                "source_revision": source_revision,
                "branch": branch_name,
                "content_fingerprint": content_fingerprint,
                "file_count": len(artifact_records),
                "skipped_symlinks": skipped_symlinks,
                "created_at": utc_now_iso(),
            }
            manifest_path.write_text(
                json.dumps(redact_secrets(manifest_data), indent=2, sort_keys=True),
                encoding="utf-8",
            )

            if task_ctx:
                task_ctx.update_progress(85, "Registering artifacts and FTS index")

            now = utc_now_iso()
            with self.db.write_transaction() as conn:
                for rec in artifact_records:
                    conn.execute(
                        """
                        INSERT INTO artifacts (
                            id, project_id, project_version_id, acquisition_run_id,
                            artifact_type, provenance_type, relative_path,
                            original_path, mime_type, size_bytes, sha256,
                            source_map_exposed, is_sensitive, is_excluded_from_analysis, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?)
                        """,
                        (
                            rec["id"],
                            project_id,
                            version_id,
                            run_id,
                            rec["artifact_type"],
                            ProvenanceType.IMPORTED.value,
                            rec["relative_path"],
                            rec["original_path"],
                            rec["mime_type"],
                            rec["size_bytes"],
                            rec["sha256"],
                            now,
                        ),
                    )
                    self.fts.upsert_entry(
                        conn,
                        project_version_id=version_id,
                        entity_type="artifact",
                        entity_id=rec["id"],
                        path_or_route=rec["relative_path"],
                        symbol_or_title=Path(rec["relative_path"]).name,
                        excerpt=rec["excerpt"],
                    )

                summary_json = json.dumps(
                    {
                        "file_count": len(artifact_records),
                        "skipped_symlinks_count": len(skipped_symlinks),
                        "source_revision": source_revision,
                        "branch": branch_name,
                        "content_fingerprint": content_fingerprint,
                        "provenance_type": ProvenanceType.IMPORTED.value,
                    }
                )
                conn.execute(
                    """
                    UPDATE project_versions
                    SET source_revision = ?,
                        manifest_path = ?,
                        content_fingerprint = ?,
                        completeness_status = ?
                    WHERE id = ?
                    """,
                    (
                        source_revision,
                        manifest_rel,
                        content_fingerprint,
                        CompletenessStatus.COMPLETE.value,
                        version_id,
                    ),
                )
                if branch_name:
                    conn.execute(
                        """
                        UPDATE projects
                        SET default_branch = COALESCE(default_branch, ?),
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (branch_name, now, project_id),
                    )
                conn.execute(
                    """
                    UPDATE acquisition_runs
                    SET status = ?, finished_at = ?, summary_json = ?
                    WHERE id = ?
                    """,
                    (RunStatus.COMPLETED.value, now, summary_json, run_id),
                )

            self._log_event(
                run_id,
                "acquisition_completed",
                f"Imported {len(artifact_records)} artifacts into version {version_id}",
                {"file_count": len(artifact_records), "source_revision": source_revision},
            )
            if task_ctx:
                task_ctx.update_progress(100, "Source acquisition completed")

            return {
                "status": "completed",
                "project_id": project_id,
                "project_version_id": version_id,
                "acquisition_run_id": run_id,
                "file_count": len(artifact_records),
                "source_revision": source_revision,
                "branch": branch_name,
                "content_fingerprint": content_fingerprint,
                "skipped_symlinks": skipped_symlinks,
            }

        except TaskCancelledError as exc:
            self._mark_run_failed(
                run_id=run_id,
                version_id=version_id,
                run_status=RunStatus.CANCELLED.value,
                completeness_status=CompletenessStatus.FAILED.value,
                error_code="task_cancelled",
                error_message=exc.message,
            )
            self._clean_partial_source(source_dest)
            raise
        except Exception as exc:
            err_code = getattr(exc, "code", type(exc).__name__)
            err_msg = str(redact_secrets(str(exc)))
            self._mark_run_failed(
                run_id=run_id,
                version_id=version_id,
                run_status=RunStatus.FAILED.value,
                completeness_status=CompletenessStatus.FAILED.value,
                error_code=str(err_code),
                error_message=err_msg,
            )
            self._clean_partial_source(source_dest)
            self._log_event(run_id, "acquisition_failed", f"Acquisition failed: {err_msg}")
            raise
        finally:
            staging_obj.cleanup()

    def _clean_partial_source(self, source_dest: Path) -> None:
        if source_dest.is_dir():
            for child in list(source_dest.iterdir()):
                try:
                    if child.is_symlink() or child.is_file():
                        child.unlink(missing_ok=True)
                    elif child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                except OSError:
                    pass

    def _mark_run_failed(
        self,
        *,
        run_id: str,
        version_id: str,
        run_status: str,
        completeness_status: str,
        error_code: str,
        error_message: str,
    ) -> None:
        now = utc_now_iso()
        safe_msg = str(redact_secrets(error_message))
        with self.db.write_transaction() as conn:
            conn.execute(
                """
                UPDATE acquisition_runs
                SET status = ?, finished_at = ?, error_code = ?, error_message = ?
                WHERE id = ?
                """,
                (run_status, now, error_code, safe_msg, run_id),
            )
            conn.execute(
                "UPDATE project_versions SET completeness_status = ? WHERE id = ?",
                (completeness_status, version_id),
            )

    def _stage_git(
        self,
        *,
        source_ref: str,
        staging_root: Path,
        options: dict[str, Any],
        run_id: str,
        token: CancellationToken | None,
    ) -> tuple[str | None, str | None]:
        if source_ref.startswith("-"):
            raise ValidationError("Git repository reference must not start with '-'.")

        clone_args = ["clone", "-c", "core.symlinks=false"]
        branch = options.get("branch")
        if branch:
            branch_str = str(branch).strip()
            if branch_str.startswith("-") or "\x00" in branch_str:
                raise ValidationError("Invalid git branch option.")
            clone_args.extend(["--branch", branch_str])

        depth = options.get("depth")
        if depth is not None:
            depth_int = int(depth)
            if depth_int < 1:
                raise ValidationError("git depth must be >= 1.")
            clone_args.extend(["--depth", str(depth_int)])

        clone_submodules = bool(options.get("clone_submodules", False))
        fetch_lfs = bool(options.get("fetch_lfs", False))
        if clone_submodules:
            clone_args.append("--recurse-submodules")

        timeout_seconds = float(options.get("timeout_seconds", 120.0))
        username = options.get("username")
        cred_token = options.get("token")

        repo_dir = staging_root / "repo"
        clone_args.extend(["--", source_ref, str(repo_dir)])

        res = self.subprocess.run_git_with_credentials(
            clone_args,
            timeout_seconds=timeout_seconds,
            username=str(username) if username else None,
            token=str(cred_token) if cred_token else None,
        )
        if res.returncode != 0:
            raise ExternalToolError(
                f"Git clone failed: {res.stderr.strip() or res.stdout.strip()}",
                details={"returncode": res.returncode},
            )

        if token:
            token.raise_if_cancelled()

        if fetch_lfs:
            lfs_res = self.subprocess.run_git_with_credentials(
                ["lfs", "pull"],
                cwd=repo_dir,
                timeout_seconds=timeout_seconds,
                username=str(username) if username else None,
                token=str(cred_token) if cred_token else None,
            )
            if lfs_res.returncode != 0:
                self._log_event(
                    run_id,
                    "git_lfs_warning",
                    f"git lfs pull failed: {lfs_res.stderr.strip()}",
                )
                raise ExternalToolError(
                    f"Git LFS fetch failed: {lfs_res.stderr.strip()}",
                    details={"returncode": lfs_res.returncode},
                )

        rev_res = self.subprocess.run("git", ["rev-parse", "HEAD"], cwd=repo_dir, timeout_seconds=30.0)
        commit_sha = rev_res.stdout.strip() if rev_res.returncode == 0 else None

        br_res = self.subprocess.run(
            "git", ["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_dir, timeout_seconds=30.0
        )
        branch_out = br_res.stdout.strip() if br_res.returncode == 0 else None

        # Move contents of repo_dir up to staging_root (excluding .git) so relative paths match repo root.
        for item in list(repo_dir.iterdir()):
            if item.name == ".git":
                continue
            target = staging_root / item.name
            shutil.move(str(item), str(target))
        shutil.rmtree(repo_dir, ignore_errors=True)

        return commit_sha, branch_out

    def _stage_zip(
        self,
        *,
        zip_path: Path,
        staging_root: Path,
        token: CancellationToken | None,
    ) -> None:
        if not zip_path.is_file():
            raise ValidationError(f"ZIP archive does not exist: {zip_path}")
        if not zipfile.is_zipfile(zip_path):
            raise ValidationError(f"File is not a valid ZIP archive: {zip_path}")

        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            file_entries = [info for info in infos if not info.is_dir()]
            if len(file_entries) > ZIP_MAX_FILES:
                raise ValidationError(
                    f"ZIP archive exceeds maximum file count ({len(file_entries)} > {ZIP_MAX_FILES}).",
                    code="zip_file_count_exceeded",
                )

            # Pre-scan all entries for traversal, special file modes, and declared bomb sizes.
            for info in infos:
                raw_name = info.filename
                check_name = raw_name.rstrip("/") if info.is_dir() else raw_name
                if check_name:
                    resolve_safe_path(staging_root, check_name)

                unix_mode = (info.external_attr >> 16) & 0xFFFF
                if unix_mode:
                    if stat.S_ISLNK(unix_mode):
                        raise PathSecurityError(
                            f"ZIP archive contains disallowed symlink entry: {raw_name!r}"
                        )
                    if (
                        stat.S_ISFIFO(unix_mode)
                        or stat.S_ISCHR(unix_mode)
                        or stat.S_ISBLK(unix_mode)
                        or stat.S_ISSOCK(unix_mode)
                    ):
                        raise PathSecurityError(
                            f"ZIP archive contains disallowed special file mode: {raw_name!r}"
                        )
                    fmt = stat.S_IFMT(unix_mode)
                    if not info.is_dir() and fmt != 0 and not stat.S_ISREG(unix_mode):
                        raise PathSecurityError(
                            f"ZIP archive contains non-regular file mode for {raw_name!r}"
                        )

                if not info.is_dir() and info.file_size > ZIP_MAX_ENTRY_BYTES:
                    raise ValidationError(
                        f"ZIP entry {raw_name!r} exceeds per-entry limit of {ZIP_MAX_ENTRY_BYTES} bytes.",
                        code="zip_bomb_entry_limit",
                    )

            total_decompressed = 0
            for info in infos:
                if token:
                    token.raise_if_cancelled()
                if info.is_dir():
                    clean_dir = info.filename.rstrip("/")
                    if clean_dir:
                        dir_path = resolve_safe_path(staging_root, clean_dir)
                        dir_path.mkdir(parents=True, exist_ok=True)
                    continue

                dest_path = resolve_safe_path(staging_root, info.filename)
                dest_path.parent.mkdir(parents=True, exist_ok=True)

                entry_bytes = 0
                comp_size = max(1, int(info.compress_size))
                with zf.open(info, "r") as src_stream, dest_path.open("wb") as dst_stream:
                    while True:
                        if token:
                            token.raise_if_cancelled()
                        chunk = src_stream.read(ZIP_CHUNK_SIZE)
                        if not chunk:
                            break
                        entry_bytes += len(chunk)
                        total_decompressed += len(chunk)

                        if entry_bytes > ZIP_MAX_ENTRY_BYTES:
                            raise ValidationError(
                                f"ZIP entry {info.filename!r} exceeded {ZIP_MAX_ENTRY_BYTES} bytes during decompression.",
                                code="zip_bomb_entry_limit",
                            )
                        if total_decompressed > ZIP_MAX_TOTAL_BYTES:
                            raise ValidationError(
                                f"ZIP archive exceeded total decompressed limit of {ZIP_MAX_TOTAL_BYTES} bytes.",
                                code="zip_bomb_total_limit",
                            )
                        if (
                            entry_bytes >= ZIP_RATIO_MIN_DECOMPRESSED
                            and (entry_bytes / comp_size) > ZIP_RATIO_THRESHOLD
                        ):
                            raise ValidationError(
                                f"ZIP entry {info.filename!r} exceeded compression ratio threshold ({ZIP_RATIO_THRESHOLD}x).",
                                code="zip_bomb_ratio_exceeded",
                            )
                        dst_stream.write(chunk)

    def _stage_local_directory(
        self,
        *,
        src_dir: Path,
        staging_root: Path,
        run_id: str,
        token: CancellationToken | None,
    ) -> list[str]:
        if not src_dir.is_dir():
            raise ValidationError(f"Local source directory does not exist: {src_dir}")

        src_resolved = src_dir.resolve()
        skipped_symlinks: list[str] = []

        for root_str, dirnames, filenames in os.walk(src_resolved, followlinks=False):
            if token:
                token.raise_if_cancelled()
            current = Path(root_str)

            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname == ".git":
                    continue
                cand = current / dname
                if cand.is_symlink():
                    rel = cand.relative_to(src_resolved).as_posix()
                    try:
                        target = cand.resolve()
                        within = _is_within(target, src_resolved)
                    except OSError:
                        within = False
                    if not within:
                        skipped_symlinks.append(rel)
                        self._log_event(
                            run_id,
                            "symlink_skipped",
                            f"Skipped escaping directory symlink: {rel}",
                            {"relative_path": rel},
                        )
                    else:
                        skipped_symlinks.append(rel)
                        self._log_event(
                            run_id,
                            "symlink_skipped",
                            f"Skipped directory symlink to avoid traversal loop: {rel}",
                            {"relative_path": rel},
                        )
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if token:
                    token.raise_if_cancelled()
                cand = current / fname
                rel = cand.relative_to(src_resolved).as_posix()
                if cand.is_symlink():
                    try:
                        target = cand.resolve()
                        within = _is_within(target, src_resolved)
                    except OSError:
                        within = False
                    if not within:
                        skipped_symlinks.append(rel)
                        self._log_event(
                            run_id,
                            "symlink_skipped",
                            f"Skipped escaping file symlink: {rel}",
                            {"relative_path": rel},
                        )
                        continue
                    if not target.is_file():
                        continue
                    src_file = target
                else:
                    src_file = cand

                dest_path = resolve_safe_path(staging_root, rel)
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dest_path)

        return skipped_symlinks
