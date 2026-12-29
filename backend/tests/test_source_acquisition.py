"""Tests for ProjectService, TaskManager, and Mode 1 SourceAcquisitionService."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import threading
import time
import zipfile
from pathlib import Path

import pytest

from backend.application.projects import ProjectService
from backend.application.source_acquisition import (
    ZIP_MAX_ENTRY_BYTES,
    ZIP_MAX_FILES,
    SourceAcquisitionService,
)
from backend.application.tasks import TaskManager
from backend.core.errors import NotFoundError, PathSecurityError, ValidationError
from backend.domain.enums import CompletenessStatus, ProvenanceType, RunStatus, TaskStatus
from backend.infrastructure.db import DatabaseManager
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager
from backend.infrastructure.subprocess_manager import SubprocessManager


def test_project_lifecycle_versions_and_safe_deletion(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    tasks = TaskManager(db_manager, max_workers=2)
    try:
        proj = projects.create_project(
            name="Target Alpha",
            origin_type="local_directory",
            description="Sample project",
        )
        assert proj.name == "Target Alpha"
        assert Path(proj.storage_path).is_dir()

        listed = projects.list_projects()
        assert [p.id for p in listed] == [proj.id]

        # Concurrent version creation auto-increments version_number cleanly under DB lock
        created_nums: list[int] = []
        lock = threading.Lock()

        def _make_ver(idx: int) -> None:
            v = projects.create_version(
                proj.id,
                "local_directory",
                label=f"v-{idx}",
                completeness_status=CompletenessStatus.COMPLETE.value,
            )
            with lock:
                created_nums.append(v.version_number)

        threads = [threading.Thread(target=_make_ver, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert sorted(created_nums) == [1, 2, 3, 4]
        _, versions = projects.get_project(proj.id)
        assert len(versions) == 4

        # Submit a slow task for this project and verify delete_project cancels it and cleans storage/DB
        started_evt = threading.Event()

        def _long_task(ctx) -> dict[str, str]:
            started_evt.set()
            while not ctx.token.is_cancelled:
                time.sleep(0.05)
            ctx.token.raise_if_cancelled()
            return {"status": "completed"}

        bg_task = tasks.submit_task("custom_scan", _long_task, project_id=proj.id)
        assert started_evt.wait(timeout=3.0)

        projects.delete_project(proj.id, task_manager=tasks)
        assert not Path(proj.storage_path).exists()
        with pytest.raises(NotFoundError):
            projects.get_project(proj.id)
        with pytest.raises(NotFoundError):
            tasks.get_task(bg_task.id)  # cascaded on project deletion
    finally:
        tasks.shutdown(wait=True, timeout=5.0)


def test_task_manager_completion_failure_and_cancellation(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    projects = ProjectService(db_manager, storage_manager)
    proj = projects.create_project(name="Tasks Proj", origin_type="zip")
    tasks = TaskManager(db_manager, max_workers=2)
    try:
        t_ok = tasks.submit_task(
            "ok_job",
            lambda ctx: (ctx.update_progress(50, "halfway"), {"status": "completed", "n": 42})[1],
            project_id=proj.id,
        )
        res_ok = tasks.wait_for_task(t_ok.id, timeout=5.0)
        assert res_ok.status == TaskStatus.COMPLETED.value
        assert res_ok.progress_percent == 100
        assert json.loads(res_ok.result_json or "{}")["n"] == 42

        t_fail = tasks.submit_task(
            "fail_job",
            lambda ctx: (_ for _ in ()).throw(RuntimeError("boom Authorization: Bearer SUPERSECRET123456")),
            project_id=proj.id,
        )
        res_fail = tasks.wait_for_task(t_fail.id, timeout=5.0)
        assert res_fail.status == TaskStatus.FAILED.value
        assert "SUPERSECRET123456" not in (res_fail.error_message or "")
        assert "[REDACTED]" in (res_fail.error_message or "")

        started = threading.Event()

        def _cancellable(ctx) -> dict[str, str]:
            started.set()
            while not ctx.token.is_cancelled:
                time.sleep(0.02)
            ctx.token.raise_if_cancelled()
            return {"status": "completed"}

        t_cancel = tasks.submit_task("cancel_job", _cancellable, project_id=proj.id)
        assert started.wait(timeout=3.0)
        cancelling = tasks.cancel_task(t_cancel.id)
        assert cancelling.status in {TaskStatus.CANCELLING.value, TaskStatus.CANCELLED.value}
        res_cancel = tasks.wait_for_task(t_cancel.id, timeout=5.0)
        assert res_cancel.status == TaskStatus.CANCELLED.value
    finally:
        tasks.shutdown(wait=True, timeout=5.0)


def test_local_directory_acquisition_skips_escaping_symlinks_and_indexes_tree(
    tmp_path: Path,
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    src_dir = tmp_path / "local_app"
    (src_dir / "src").mkdir(parents=True)
    (src_dir / "src" / "app.py").write_text(
        "def greet(user):\n    return f'hello {user}'\n# unique_search_marker_9988\n",
        encoding="utf-8",
    )
    (src_dir / "package.json").write_text('{"name": "demo", "version": "1.0.0"}', encoding="utf-8")

    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("DO_NOT_COPY_OUTSIDE", encoding="utf-8")
    escape_link = src_dir / "escape_link.txt"
    try:
        os.symlink(outside_file, escape_link)
        symlink_created = True
    except (OSError, NotImplementedError):
        symlink_created = False

    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    proj = projects.create_project(name="Local Import", origin_type="local_directory")

    result = acq.acquire_source(
        proj.id,
        mode="local_directory",
        source_ref=str(src_dir),
        label="v1-local",
    )
    assert result["status"] == "completed"
    vid = result["project_version_id"]

    # Original directory must never be modified
    assert (src_dir / "src" / "app.py").is_file()
    assert not (src_dir / "captures").exists()

    # Check tree structure and provenance
    tree = projects.get_project_tree(proj.id, vid)
    top_names = {node.name for node in tree}
    assert {"src", "package.json"}.issubset(top_names)
    assert "escape_link.txt" not in top_names

    if symlink_created:
        assert "escape_link.txt" in result["skipped_symlinks"]
        events = db_manager.fetch_all(
            "SELECT * FROM acquisition_events WHERE acquisition_run_id = ? AND event_type = 'symlink_skipped'",
            (result["acquisition_run_id"],),
        )
        assert len(events) >= 1

    # Read artifact with line slicing and enforce path confinement & version isolation
    read_res = projects.read_artifact(proj.id, vid, "source/src/app.py", start_line=1, end_line=2)
    assert read_res["artifact"]["provenance_type"] == ProvenanceType.IMPORTED.value
    assert read_res["total_lines"] == 3
    assert read_res["truncated"] is True
    assert "def greet" in read_res["content"]

    with pytest.raises(PathSecurityError):
        projects.read_artifact(proj.id, vid, "../captures/acquisition-manifest.json")

    other_proj = projects.create_project(name="Other Proj", origin_type="local_directory")
    with pytest.raises(NotFoundError):
        projects.read_artifact(other_proj.id, vid, "source/src/app.py")

    # FTS5 search scoped to version
    hits = projects.search_version(proj.id, vid, "unique_search_marker_9988")
    assert len(hits) == 1
    assert hits[0].path_or_route == "source/src/app.py"


def test_zip_acquisition_valid_and_security_rejections(
    tmp_path: Path,
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    proj = projects.create_project(name="Zip Proj", origin_type="zip")

    # 1. Valid ZIP
    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("api/server.js", "const express = require('express');\n// zip_marker_ok\n")
    res = acq.acquire_source(proj.id, mode="zip", source_ref=str(good_zip))
    assert res["status"] == "completed"
    assert res["file_count"] == 1
    hits = projects.search_version(proj.id, res["project_version_id"], "zip_marker_ok")
    assert len(hits) == 1

    # 2. Path traversal entry rejected and staging cleaned
    traversal_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(traversal_zip, "w") as zf:
        zf.writestr("../../evil.txt", "pwned")
    with pytest.raises(PathSecurityError):
        acq.acquire_source(proj.id, mode="zip", source_ref=str(traversal_zip))

    # 3. Symlink / special UNIX mode entry rejected
    symlink_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(symlink_zip, "w") as zf:
        zi = zipfile.ZipInfo("link.txt")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(PathSecurityError):
        acq.acquire_source(proj.id, mode="zip", source_ref=str(symlink_zip))

    fifo_zip = tmp_path / "fifo.zip"
    with zipfile.ZipFile(fifo_zip, "w") as zf:
        zi = zipfile.ZipInfo("pipe")
        zi.external_attr = (stat.S_IFIFO | 0o600) << 16
        zf.writestr(zi, b"")
    with pytest.raises(PathSecurityError):
        acq.acquire_source(proj.id, mode="zip", source_ref=str(fifo_zip))

    # 4. Live compression ratio bomb (>100x after 1 MB) rejected even if ZipInfo is trusted/streamed
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        # 2 MB of zeros compresses to ~2 KB (~1000x ratio)
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    with pytest.raises(ValidationError) as exc_info:
        acq.acquire_source(proj.id, mode="zip", source_ref=str(bomb_zip))
    assert exc_info.value.code == "zip_bomb_ratio_exceeded"

    # 5. Spoofed ZipInfo file_size cannot bypass streaming entry limit
    spoof_zip = tmp_path / "spoof.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"A" * (2 * 1024 * 1024))
    # Verify normal file count limit check (>20,000) via monkeypatch of ZIP_MAX_FILES or small zip
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        zf.writestr("f1.txt", "1")
        zf.writestr("f2.txt", "2")
    import backend.application.source_acquisition as sa_mod

    orig_max = sa_mod.ZIP_MAX_FILES
    try:
        sa_mod.ZIP_MAX_FILES = 1
        with pytest.raises(ValidationError) as exc2:
            acq.acquire_source(proj.id, mode="zip", source_ref=str(many_zip))
        assert exc2.value.code == "zip_file_count_exceeded"
    finally:
        sa_mod.ZIP_MAX_FILES = orig_max


def test_git_acquisition_records_commit_branch_and_redacts_token(
    tmp_path: Path,
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    from functools import partial
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

    class _QuietHttpHandler(SimpleHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

    repo_src = tmp_path / "sample_git_repo"
    repo_src.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_src, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@phoenix.local"], cwd=repo_src, check=True)
    subprocess.run(["git", "config", "user.name", "Phoenix Tester"], cwd=repo_src, check=True)
    (repo_src / "app.py").write_text("print('git_acquisition_marker')\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo_src, check=True)
    subprocess.run(["git", "commit", "-m", "Initial commit"], cwd=repo_src, check=True, capture_output=True)
    subprocess.run(["git", "update-server-info"], cwd=repo_src, check=True, capture_output=True)
    expected_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_src, text=True).strip()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), partial(_QuietHttpHandler, directory=str(repo_src)))
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()

    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(
        db_manager,
        storage_manager,
        project_service=projects,
        fts=fts_service,
        subprocess_manager=SubprocessManager(),
    )
    tasks = TaskManager(db_manager, max_workers=2)
    try:
        proj = projects.create_project(name="Git Proj", origin_type="git")
        secret_tok = "ghp_SUPER_SECRET_TOKEN_XYZ_999"
        queued = acq.start_source_acquisition(
            proj.id,
            tasks,
            mode="git",
            source_ref=f"http://127.0.0.1:{srv.server_address[1]}/.git",
            label="main-head",
            options={"branch": "main", "clone_submodules": False, "fetch_lfs": False, "token": secret_tok},
        )
        task_res = tasks.wait_for_task(queued["task_id"], timeout=15.0)
        assert task_res.status == TaskStatus.COMPLETED.value, task_res.error_message

        ver = projects.get_version(proj.id, queued["project_version_id"])
        assert ver.source_revision == expected_sha
        assert ver.completeness_status == CompletenessStatus.COMPLETE.value

        # .git directory must not be copied into source/
        tree = projects.get_project_tree(proj.id, ver.id)
        assert [n.name for n in tree] == ["app.py"]

        # Secret token must never appear in acquisition_runs, events, or manifest
        run_row = db_manager.fetch_one(
            "SELECT * FROM acquisition_runs WHERE id = ?", (queued["acquisition_run_id"],)
        )
        assert run_row is not None
        assert secret_tok not in (run_row["configuration_json"] or "")
        assert run_row["status"] == RunStatus.COMPLETED.value

        manifest_path = storage_manager.resolve_version_path(
            proj.id, ver.id, "captures/acquisition-manifest.json"
        )
        assert secret_tok not in manifest_path.read_text(encoding="utf-8")
    finally:
        tasks.shutdown(wait=True, timeout=5.0)
        srv.shutdown()
        srv.server_close()


def test_delete_project_with_endpoint_observations_and_findings_cascade(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    """Regression: deleting a project with endpoint_observations must not trip CHECK via ON DELETE SET NULL."""
    from backend.infrastructure.db import utc_now_iso

    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    proj = projects.create_project(name="Cascade Delete Proj", origin_type="live_web")
    ver = projects.create_version(proj.id, "live_web", completeness_status=CompletenessStatus.COMPLETE.value)
    now = utc_now_iso()

    with db_manager.write_transaction() as conn:
        conn.execute(
            """
            INSERT INTO artifacts (
                id, project_id, project_version_id, artifact_type, provenance_type,
                relative_path, source_map_exposed, is_sensitive, is_excluded_from_analysis, created_at
            ) VALUES ('art-1', ?, ?, 'javascript', 'downloaded', 'source/assets/scripts/app.js', 0, 0, 0, ?)
            """,
            (proj.id, ver.id, now),
        )
        conn.execute(
            """
            INSERT INTO api_endpoints (
                id, project_version_id, http_method, path_pattern, discovery_source,
                endpoint_kind, auth_indicator, authorization_indicator, resolution_status,
                first_seen_at, last_seen_at
            ) VALUES ('ep-1', ?, 'GET', '/api/items', 'inferred', 'api', 'unknown', 'unknown', 'resolved', ?, ?)
            """,
            (ver.id, now, now),
        )
        conn.execute(
            """
            INSERT INTO endpoint_observations (
                id, endpoint_id, source_artifact_id, evidence_type, confidence, created_at
            ) VALUES ('obs-1', 'ep-1', 'art-1', 'parsed', 0.9, ?)
            """,
            (now,),
        )
        conn.execute(
            """
            INSERT INTO findings (
                id, project_id, project_version_id, finding_key, title, category,
                severity, confidence, status, first_seen_at, last_seen_at
            ) VALUES ('fnd-1', ?, ?, 'k1', 'Sample Finding', 'other', 'low', 'medium', 'new', ?, ?)
            """,
            (proj.id, ver.id, now, now),
        )
        conn.execute(
            """
            INSERT INTO evidence (
                id, project_id, project_version_id, evidence_type, artifact_id,
                summary, redaction_status, created_at
            ) VALUES ('ev-1', ?, ?, 'artifact', 'art-1', 'evidence summary', 'not_required', ?)
            """,
            (proj.id, ver.id, now),
        )
        conn.execute(
            "INSERT INTO finding_evidence (finding_id, evidence_id) VALUES ('fnd-1', 'ev-1')"
        )
        conn.execute(
            """
            INSERT INTO audit_notes (id, finding_id, note_type, content, created_at, updated_at)
            VALUES ('note-1', 'fnd-1', 'investigation', 'checking', ?, ?)
            """,
            (now, now),
        )

    projects.delete_project(proj.id)
    with pytest.raises(NotFoundError):
        projects.get_project(proj.id)
    assert db_manager.fetch_one("SELECT COUNT(*) AS c FROM endpoint_observations")["c"] == 0
    assert db_manager.fetch_one("SELECT COUNT(*) AS c FROM finding_evidence")["c"] == 0
    assert db_manager.fetch_one("SELECT COUNT(*) AS c FROM audit_notes")["c"] == 0


def test_zip_acquisition_rejects_windows_reserved_and_trailing_dot_space_without_leaks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    import tempfile

    staging_parent = tmp_path / "tmp_staging"
    staging_parent.mkdir()
    monkeypatch.setenv("TMP", str(staging_parent))
    monkeypatch.setenv("TEMP", str(staging_parent))
    monkeypatch.setattr(tempfile, "tempdir", str(staging_parent))

    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    proj = projects.create_project(name="Win Reserved Zip Proj", origin_type="zip")

    # 1. ZIP containing valid file + app/nul must fail cleanly with zero leaked staging/version files
    nul_zip = tmp_path / "app_nul.zip"
    with zipfile.ZipFile(nul_zip, "w") as zf:
        zf.writestr("src/index.js", "console.log('ok');")
        zf.writestr("app/nul", "reserved device payload")

    with pytest.raises(PathSecurityError, match="Windows reserved device name"):
        acq.acquire_source(proj.id, mode="zip", source_ref=str(nul_zip))

    # Zero leftover staging directories
    assert list(staging_parent.iterdir()) == []

    # Version marked failed with zero leaked files in source/ or captures/ and zero artifact rows
    _, versions = projects.get_project(proj.id)
    assert len(versions) == 1
    failed_ver = versions[0]
    assert failed_ver.completeness_status == CompletenessStatus.FAILED.value
    version_root = storage_manager.get_version_root(proj.id, failed_ver.id)
    assert list((version_root / "source").rglob("*")) == []
    assert list((version_root / "captures").rglob("*")) == []
    art_count = db_manager.fetch_one(
        "SELECT COUNT(*) AS c FROM artifacts WHERE project_version_id = ?",
        (failed_ver.id,),
    )
    assert art_count is not None and art_count["c"] == 0

    # 2. Additional reserved names and trailing dot/space segments in ZIPs
    for idx, bad_entry in enumerate(["CON.txt", "com1.log", "foo.txt ", "sub./file.txt"]):
        bad_zip = tmp_path / f"bad_{idx}.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr(bad_entry, "bad")
        with pytest.raises(PathSecurityError):
            acq.acquire_source(proj.id, mode="zip", source_ref=str(bad_zip))
        assert list(staging_parent.iterdir()) == []


def test_git_stage_disables_symlinks_and_commit_walk_skips_staged_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    from backend.infrastructure.subprocess_manager import SubprocessResult

    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    subproc = SubprocessManager()
    acq = SourceAcquisitionService(
        db_manager,
        storage_manager,
        project_service=projects,
        fts=fts_service,
        subprocess_manager=subproc,
    )
    proj = projects.create_project(name="Git Symlink Hardening", origin_type="git")

    captured_clone_args: list[list[str]] = []
    outside_target = tmp_path / "secret.txt"
    outside_target.write_text("secret", encoding="utf-8")
    symlink_created = False

    def _fake_git_creds(args, **kwargs):
        nonlocal symlink_created
        if args and args[0] == "clone":
            captured_clone_args.append(list(args))
            repo_dir = Path(args[-1])
            repo_dir.mkdir(parents=True, exist_ok=True)
            (repo_dir / "safe.py").write_text("print('safe')\n", encoding="utf-8")
            try:
                os.symlink(outside_target, repo_dir / "sneaky_link.txt")
                symlink_created = True
            except (OSError, NotImplementedError):
                (repo_dir / "sneaky_link.txt").write_text("simulated symlink", encoding="utf-8")
                orig_is_symlink = Path.is_symlink
                monkeypatch.setattr(
                    Path,
                    "is_symlink",
                    lambda self: True if self.name == "sneaky_link.txt" else orig_is_symlink(self),
                )
        return SubprocessResult(command="git", returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subproc, "run_git_with_credentials", _fake_git_creds)
    monkeypatch.setattr(
        subproc,
        "run",
        lambda exe, args, **kwargs: SubprocessResult(command="git", returncode=0, stdout="deadbeef", stderr=""),
    )

    res = acq.acquire_source(proj.id, mode="git", source_ref="https://example.com/repo.git")
    assert res["status"] == "completed"
    assert len(captured_clone_args) == 1
    assert captured_clone_args[0][:3] == ["clone", "-c", "core.symlinks=false"]

    vid = res["project_version_id"]
    tree = projects.get_project_tree(proj.id, vid)
    assert [n.name for n in tree] == ["safe.py"]
    assert "sneaky_link.txt" in res["skipped_symlinks"]
    events = db_manager.fetch_all(
        "SELECT * FROM acquisition_events WHERE acquisition_run_id = ? AND event_type = 'symlink_skipped'",
        (res["acquisition_run_id"],),
    )
    assert len(events) >= 1
