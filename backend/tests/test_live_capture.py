"""Tests for ScopePolicyGate, JsBeautifier, and Mode 2 LiveCaptureService reconstruction."""

from __future__ import annotations

import hashlib
import json
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
from urllib.parse import urlsplit

import pytest

from backend.application.live_capture import (
    JsBeautifier,
    LiveCaptureService,
    ScopePolicyGate,
    normalize_url_to_source_path,
)
from backend.application.projects import ProjectService
from backend.application.tasks import TaskManager
from backend.core.errors import ScopeViolationError, ValidationError
from backend.domain.enums import (
    ArtifactRelationshipType,
    CompletenessStatus,
    ProvenanceType,
    RunStatus,
    SourceMapStatus,
    TaskStatus,
)
from backend.domain.models import ScopeConfigDTO
from backend.infrastructure.db import DatabaseManager
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager
from backend.tests.fixtures.test_target_app import ControlledTargetServer


def _make_scope(
    root_url: str,
    allowed_hosts: list[str],
    *,
    authorization_confirmed: bool = True,
    include_subdomains: bool = False,
    follow_redirects: bool = True,
    allowed_path_patterns: list[str] | None = None,
    excluded_path_patterns: list[str] | None = None,
    max_depth: int = 3,
    max_pages: int = 20,
    max_requests: int = 100,
    max_duration_seconds: int = 30,
) -> ScopeConfigDTO:
    return ScopeConfigDTO(
        root_url=root_url,
        allowed_hosts=allowed_hosts,
        allowed_path_patterns=allowed_path_patterns if allowed_path_patterns is not None else ["/*"],
        excluded_path_patterns=excluded_path_patterns or [],
        max_depth=max_depth,
        max_pages=max_pages,
        max_requests=max_requests,
        max_duration_seconds=max_duration_seconds,
        max_response_bytes=5 * 1024 * 1024,
        request_rate_per_second=50.0,
        include_subdomains=include_subdomains,
        follow_redirects=follow_redirects,
        authorization_confirmed=authorization_confirmed,
        authorization_note="Authorized local test run",
    )


def test_scope_policy_gate_hosts_subdomains_paths_and_ssrf_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    scope = _make_scope(
        "https://example.com/",
        ["example.com"],
        include_subdomains=True,
        allowed_path_patterns=["/*"],
        excluded_path_patterns=["/logout", "/internal/*"],
    )
    gate = ScopePolicyGate(scope, allow_local_targets=False)

    # Disallowed schemes & credentials
    assert not gate.check_url("javascript:alert(1)", resolve_dns=False).allowed
    assert not gate.check_url("ftp://example.com/file", resolve_dns=False).allowed
    assert not gate.check_url("https://user:pass@example.com/", resolve_dns=False).allowed

    # Exact host & subdomain boundary (never naive suffix match)
    assert gate.check_url("https://example.com/app", resolve_dns=False).allowed
    assert gate.check_url("https://api.example.com/v1", resolve_dns=False).allowed
    assert not gate.check_url("https://badexample.com/", resolve_dns=False).allowed

    # Deny-wins path patterns
    assert not gate.check_url("https://example.com/logout", resolve_dns=False).allowed
    assert not gate.check_url("https://example.com/internal/metrics", resolve_dns=False).allowed

    # DNS / SSRF IP blocking when allow_local_targets=False
    for blocked_ip in (
        "169.254.169.254",
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.5",
        "172.16.0.10",
        "192.168.1.25",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, type=0, _ip=blocked_ip: [
                (socket.AF_INET6 if ":" in _ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (_ip, 443))
            ],
        )
        decision = gate.check_url("https://example.com/test", resolve_dns=True)
        assert not decision.allowed, f"Expected {blocked_ip} to be blocked"

    # Public IP allowed
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    assert gate.check_url("https://example.com/test", resolve_dns=True).allowed

    # allow_local_targets=True allows loopback ONLY for explicitly listed allowed_hosts, NEVER 169.254.0.0/16
    local_scope = _make_scope("http://127.0.0.1:8080/", ["127.0.0.1"], include_subdomains=True)
    local_gate = ScopePolicyGate(local_scope, allow_local_targets=True)
    assert local_gate.check_url("http://127.0.0.1:8080/home", resolve_dns=True).allowed

    meta_scope = _make_scope("http://169.254.169.254/latest/meta-data/", ["169.254.169.254"])
    meta_gate = ScopePolicyGate(meta_scope, allow_local_targets=True)
    meta_decision = meta_gate.check_url("http://169.254.169.254/latest/meta-data/", resolve_dns=True)
    assert not meta_decision.allowed
    assert "ssrf_blocked_ip" in meta_decision.reason


def test_pre_capture_validation_rejects_invalid_url_or_missing_authorization(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    projects = ProjectService(db_manager, storage_manager)
    live = LiveCaptureService(db_manager, storage_manager, project_service=projects)
    proj = projects.create_project(name="Invalid Live", origin_type="live_web")

    # Missing authorization_confirmed
    with pytest.raises(ValidationError):
        live.capture_live(
            proj.id,
            scope=_make_scope("http://127.0.0.1:8000/", ["127.0.0.1"], authorization_confirmed=False),
            allow_local_targets=True,
            engine="http",
        )

    # Invalid URLs must raise ValidationError before creating corrupted versions
    for bad_url in ("not-a-url", "javascript:alert(1)", "ftp://example.com/a"):
        with pytest.raises(ValidationError):
            live.capture_live(
                proj.id,
                scope=_make_scope(bad_url, ["example.com"]),
                engine="http",
            )

    # Local target blocked when allow_local_targets=False
    with pytest.raises(ScopeViolationError):
        live.capture_live(
            proj.id,
            scope=_make_scope("http://127.0.0.1:8000/", ["127.0.0.1"]),
            allow_local_targets=False,
            engine="http",
        )

    _, versions = projects.get_project(proj.id)
    assert len(versions) == 0


def test_js_beautifier_and_url_to_path_normalization() -> None:
    minified = 'function f(a){const r=/a\\/b/g;for(let i=0;i<2;i++){console.log("hi;there",r);}return a;}'
    beautified = JsBeautifier.beautify_js(minified)
    assert "\n" in beautified
    assert "for (let i = 0; i < 2; i++)" in beautified or "for(" in beautified.replace(" ", "")
    assert "/a\\/b/g" in beautified
    assert '"hi;there"' in beautified

    css_min = "body{color:#fff;margin:0;}.a{padding:4px;}"
    css_pretty = JsBeautifier.beautify_css(css_min)
    assert "body {\n" in css_pretty
    assert "  color: #fff;\n" in css_pretty

    assert normalize_url_to_source_path("http://127.0.0.1/", is_page=True) == "source/pages/index.html"
    assert normalize_url_to_source_path("http://127.0.0.1/about", is_page=True) == "source/pages/about/index.html"
    assert normalize_url_to_source_path("http://127.0.0.1/about/team", is_page=True) == "source/pages/about/team/index.html"
    q_page = normalize_url_to_source_path("http://127.0.0.1/products?cat=1", is_page=True)
    assert q_page.startswith("source/pages/products__q_") and q_page.endswith("/index.html")
    win_reserved = normalize_url_to_source_path("http://127.0.0.1/CON/NUL", is_page=True)
    assert "/_CON/_NUL/index.html" in win_reserved


def test_extensionless_asset_collision_and_fts_redaction_before_truncation(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    used: set[str] = set()
    p1 = normalize_url_to_source_path(
        "http://127.0.0.1/assets/bundle",
        is_page=False,
        asset_role="script",
        used_paths=used,
    )
    p2 = normalize_url_to_source_path(
        "http://127.0.0.1/assets/bundle/chunk.js",
        is_page=False,
        asset_role="script",
        used_paths=used,
    )
    assert p1 == "source/assets/scripts/assets/bundle.js"
    assert p2 == "source/assets/scripts/assets/bundle/chunk.js"

    # Even if two explicit .js URLs collide as file vs directory, paths disambiguate cleanly
    p3 = normalize_url_to_source_path(
        "http://127.0.0.1/assets/foo.js",
        is_page=False,
        asset_role="script",
        used_paths=used,
    )
    p4 = normalize_url_to_source_path(
        "http://127.0.0.1/assets/foo.js/chunk.js",
        is_page=False,
        asset_role="script",
        used_paths=used,
    )
    assert p3 != p4
    assert "__dir" in p4

    # Verify redact_secrets runs BEFORE 500-char FTS truncation
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    proj = projects.create_project(name="FTS Redact", origin_type="live_web")
    ver = projects.create_version(proj.id, "live_web")
    from backend.application.live_capture import _CaptureSessionState

    state = _CaptureSessionState(
        db=db_manager,
        storage=storage_manager,
        fts=fts_service,
        project_id=proj.id,
        version_id=ver.id,
        run_id="run-dummy",
        scope=_make_scope("http://127.0.0.1/", ["127.0.0.1"]),
        gate=ScopePolicyGate(_make_scope("http://127.0.0.1/", ["127.0.0.1"]), allow_local_targets=True),
        capture_bodies=False,
        token=None,
        task_ctx=None,
    )
    # Create a run row so FK on artifacts.acquisition_run_id is satisfied
    from backend.infrastructure.db import utc_now_iso

    with db_manager.write_transaction() as conn:
        conn.execute(
            """
            INSERT INTO acquisition_runs (id, project_id, project_version_id, mode, status, started_at)
            VALUES ('run-dummy', ?, ?, 'live_web', 'running', ?)
            """,
            (proj.id, ver.id, utc_now_iso()),
        )

    payload = ("A" * 460) + "Authorization: Bearer TOP_SECRET_BOUNDARY_TOKEN_999\n"
    state.save_source_artifact(
        relative_path="source/assets/scripts/boundary.js",
        content=payload.encode("utf-8"),
        artifact_type="javascript",
        provenance_type="downloaded",
        index_in_fts=True,
    )
    fts_row = db_manager.fetch_one(
        "SELECT excerpt FROM search_index_fts WHERE project_version_id = ?", (ver.id,)
    )
    assert fts_row is not None
    assert "TOP_SECRET" not in fts_row["excerpt"]
    assert "[REDACTED]" in fts_row["excerpt"]


def test_http_reconstruction_full_target_hierarchy_source_maps_beautifier_and_redaction(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    live = LiveCaptureService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    proj = projects.create_project(name="Controlled Target HTTP", origin_type="live_web")

    with ControlledTargetServer() as server:
        scope = _make_scope(
            f"{server.base_url}/",
            ["127.0.0.1"],
            follow_redirects=True,
            max_depth=2,
            max_pages=20,
            max_requests=100,
        )
        res = live.capture_live(
            proj.id,
            scope=scope,
            allow_local_targets=True,
            capture_bodies=False,
            engine="http",
            label="http-v1",
        )

        assert res["status"] in {"completed", "partial"}
        vid = res["project_version_id"]
        run_id = res["acquisition_run_id"]

        # Verify allow_local_targets persisted in acquisition_runs.configuration_json
        run_row = db_manager.fetch_one("SELECT * FROM acquisition_runs WHERE id = ?", (run_id,))
        assert run_row is not None
        assert json.loads(run_row["configuration_json"])["allow_local_targets"] is True

        scope_row = db_manager.fetch_one(
            "SELECT * FROM acquisition_scopes WHERE acquisition_run_id = ?", (run_id,)
        )
        assert scope_row is not None and scope_row["authorization_confirmed_at"]

        # Verify code-editor hierarchy folders and files exist
        vroot = storage_manager.get_version_root(proj.id, vid)
        assert (vroot / "source" / "pages" / "index.html").is_file()
        assert (vroot / "source" / "pages" / "login" / "index.html").is_file()
        assert (vroot / "source" / "pages" / "dashboard" / "index.html").is_file()
        assert (vroot / "source" / "pages" / "products" / "index.html").is_file()
        assert (vroot / "source" / "pages" / "admin" / "index.html").is_file()
        assert any((vroot / "source" / "pages").glob("products__q_*/index.html"))
        assert (vroot / "source" / "assets" / "scripts" / "static" / "js" / "app.min.js").is_file()
        assert (vroot / "source" / "assets" / "styles" / "static" / "css" / "app.css").is_file()
        assert (vroot / "source" / "assets" / "images" / "static" / "img" / "logo.png").is_file()
        assert (vroot / "source" / "assets" / "fonts" / "static" / "fonts" / "mono.woff2").is_file()
        assert (vroot / "source" / "routes" / "frontend-routes.json").is_file()
        assert (vroot / "source" / "api-endpoints" / "observed-apis.json").is_file()
        assert (vroot / "source" / "reconstruction-manifest.json").is_file()

        # Verify all 4 source-map scenarios on `/` scripts
        art_rows = db_manager.fetch_all(
            "SELECT * FROM artifacts WHERE project_version_id = ?", (vid,)
        )
        by_path = {r["relative_path"]: r for r in art_rows if r["relative_path"]}

        app_js = by_path["source/assets/scripts/static/js/app.min.js"]
        assert app_js["source_map_exposed"] == 1
        assert app_js["source_map_status"] == SourceMapStatus.RETRIEVED_VALID.value
        assert app_js["deobfuscated_relative_path"] is not None

        vendor_js = by_path["source/assets/scripts/static/js/vendor.min.js"]
        assert vendor_js["source_map_exposed"] == 1
        assert vendor_js["source_map_status"] == SourceMapStatus.BLOCKED_BY_SCOPE.value

        missing_js = by_path["source/assets/scripts/static/js/missing.min.js"]
        assert missing_js["source_map_exposed"] == 1
        assert missing_js["source_map_status"] == SourceMapStatus.REFERENCED_UNAVAILABLE.value

        clean_js = by_path["source/assets/scripts/static/js/clean.js"]
        assert clean_js["source_map_exposed"] == 0
        assert clean_js["source_map_status"] == SourceMapStatus.NOT_REFERENCED.value

        # Verify extracted source map files (provenance_type='generated') + relationships + FTS5
        extracted_app = by_path["source/source-maps/extracted/app.min.js/src/app.js"]
        assert extracted_app["provenance_type"] == ProvenanceType.GENERATED.value
        rels = db_manager.fetch_all(
            "SELECT * FROM artifact_relationships WHERE from_artifact_id = ?",
            (extracted_app["id"],),
        )
        assert any(r["relationship_type"] == ArtifactRelationshipType.GENERATED_FROM.value for r in rels)

        hits = projects.search_version(proj.id, vid, "INTERNAL_DEBUG_KEY")
        assert len(hits) >= 1
        assert any(h.path_or_route == "source/source-maps/extracted/app.min.js/src/app.js" for h in hits)
        assert all("phx_test_debug_key_9911" not in h.excerpt for h in hits)

        # Verify original JS bytes unchanged while beautified copy exists
        orig_sha = hashlib.sha256(
            (vroot / "source" / "assets" / "scripts" / "static" / "js" / "app.min.js").read_bytes()
        ).hexdigest()
        assert orig_sha == app_js["sha256"]

        orig_read = projects.read_artifact(
            proj.id, vid, "source/assets/scripts/static/js/app.min.js", view="original"
        )
        pretty_read = projects.read_artifact(
            proj.id, vid, "source/assets/scripts/static/js/app.min.js", view="beautified"
        )
        assert orig_read["is_beautified"] is False
        assert pretty_read["is_beautified"] is True
        assert pretty_read["total_lines"] > orig_read["total_lines"]

        # Verify external redirect and out-of-scope links were blocked
        blocked_reqs = db_manager.fetch_all(
            """
            SELECT * FROM observed_requests
            WHERE project_version_id = ? AND was_blocked_by_scope = 1
            """,
            (vid,),
        )
        blocked_urls = [r["url"] for r in blocked_reqs]
        assert any("external-blocked.example" in u for u in blocked_urls)
        assert any("external-cdn.example" in u for u in blocked_urls)

        # Verify metadata-only default: no response bodies stored when capture_bodies=False
        body_reqs = db_manager.fetch_all(
            """
            SELECT * FROM observed_requests
            WHERE project_version_id = ? AND response_body_artifact_id IS NOT NULL
            """,
            (vid,),
        )
        assert len(body_reqs) == 0

        # Verify follow_redirects=False aborts internal 302 redirect too
        no_redir_res = live.capture_live(
            proj.id,
            scope=_make_scope(
                f"{server.base_url}/redirect-internal",
                ["127.0.0.1"],
                follow_redirects=False,
            ),
            allow_local_targets=True,
            engine="http",
        )
        assert no_redir_res["status"] == "failed"
        abort_events = db_manager.fetch_all(
            "SELECT * FROM acquisition_events WHERE acquisition_run_id = ? AND event_type = 'redirect_aborted'",
            (no_redir_res["acquisition_run_id"],),
        )
        assert len(abort_events) == 1


def test_source_map_invalid_json_and_traversal_sanitization(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    projects = ProjectService(db_manager, storage_manager)
    live = LiveCaptureService(db_manager, storage_manager, project_service=projects)
    proj = projects.create_project(name="Invalid Map Proj", origin_type="live_web")

    with ControlledTargetServer() as server:
        res = live.capture_live(
            proj.id,
            scope=_make_scope(f"{server.base_url}/invalid-map-page", ["127.0.0.1"]),
            allow_local_targets=True,
            engine="http",
        )
        vid = res["project_version_id"]
        art = db_manager.fetch_one(
            """
            SELECT * FROM artifacts
            WHERE project_version_id = ?
              AND relative_path = 'source/assets/scripts/static/js/invalid.min.js'
            """,
            (vid,),
        )
        assert art is not None
        assert art["source_map_exposed"] == 1
        assert art["source_map_status"] == SourceMapStatus.RETRIEVED_INVALID.value

    # Direct unit test of _sanitize_source_map_entry_path rejecting traversal
    from backend.application.live_capture import _sanitize_source_map_entry_path

    assert _sanitize_source_map_entry_path("webpack:///src/app.js") == "src/app.js"
    assert _sanitize_source_map_entry_path("file:///C:/Users/dev/index.ts") == "Users/dev/index.ts"
    assert _sanitize_source_map_entry_path("webpack:///../../etc/passwd") is None
    assert _sanitize_source_map_entry_path("src/\x00bad.js") is None


def test_playwright_capture_observes_runtime_api_calls_and_redacts_secrets(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    live = LiveCaptureService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    proj = projects.create_project(name="Controlled Target Playwright", origin_type="live_web")

    with ControlledTargetServer() as server:
        res = live.capture_live(
            proj.id,
            scope=_make_scope(
                f"{server.base_url}/",
                ["127.0.0.1"],
                max_depth=1,
                max_pages=10,
                max_requests=80,
            ),
            allow_local_targets=True,
            capture_bodies=True,
            engine="auto",
        )
        vid = res["project_version_id"]
        assert res["pages_visited"] >= 1

        if res["engine"] == "playwright":
            # Playwright executes app.min.js which passively fetches /api/products & /api/users/42/profile
            obs_rows = db_manager.fetch_all(
                "SELECT * FROM observed_requests WHERE project_version_id = ?", (vid,)
            )
            obs_urls = [r["url"] for r in obs_rows]
            assert any("/api/products" in u for u in obs_urls)
            assert any("/api/users/42/profile" in u for u in obs_urls)

            # Secret cookie/header must NEVER appear unredacted in DB or disk
            for row in obs_rows:
                assert "SUPER_SECRET_COOKIE_VALUE_123" not in (row["request_headers_redacted_json"] or "")
                assert "debug_secret_token_xyz" not in (row["request_headers_redacted_json"] or "")

            vroot = storage_manager.get_version_root(proj.id, vid)
            apis_json = (vroot / "source" / "api-endpoints" / "observed-apis.json").read_text(encoding="utf-8")
            assert "/api/products" in apis_json
            assert "SUPER_SECRET_COOKIE_VALUE_123" not in apis_json


def test_live_capture_graceful_error_handling_unreachable_500_and_cancellation(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    projects = ProjectService(db_manager, storage_manager)
    live = LiveCaptureService(db_manager, storage_manager, project_service=projects)
    tasks = TaskManager(db_manager, max_workers=2)
    try:
        proj = projects.create_project(name="Error Handling Proj", origin_type="live_web")

        # 1. Unreachable local port fails gracefully without crashing
        unreachable = live.capture_live(
            proj.id,
            scope=_make_scope("http://127.0.0.1:1/", ["127.0.0.1"], max_pages=2, max_requests=5),
            allow_local_targets=True,
            engine="http",
        )
        assert unreachable["status"] == "failed"
        assert unreachable["completeness_status"] == CompletenessStatus.FAILED.value
        assert len(unreachable["errors"]) >= 1

        # 2. HTTP 500 target completes gracefully with failed page status
        with ControlledTargetServer() as server:
            err500 = live.capture_live(
                proj.id,
                scope=_make_scope(f"{server.base_url}/error-500", ["127.0.0.1"]),
                allow_local_targets=True,
                engine="http",
            )
            assert err500["status"] == "failed"

            # 3. Mid-capture task cancellation
            queued = live.start_live_capture(
                proj.id,
                tasks,
                scope=_make_scope(
                    f"{server.base_url}/slow",
                    ["127.0.0.1"],
                    max_duration_seconds=15,
                ),
                allow_local_targets=True,
                engine="http",
            )
            time.sleep(0.2)
            tasks.cancel_task(queued["task_id"])
            final_task = tasks.wait_for_task(queued["task_id"], timeout=10.0)
            assert final_task.status in {TaskStatus.CANCELLED.value, TaskStatus.COMPLETED.value}
            run_row = db_manager.fetch_one(
                "SELECT status FROM acquisition_runs WHERE id = ?", (queued["acquisition_run_id"],)
            )
            assert run_row is not None
            assert run_row["status"] in {
                RunStatus.CANCELLED.value,
                RunStatus.PARTIAL.value,
                RunStatus.COMPLETED.value,
            }
    finally:
        tasks.shutdown(wait=True, timeout=5.0)


def test_reserve_unique_relative_path_handles_all_collision_classes(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    from backend.application.live_capture import _CaptureSessionState
    from backend.infrastructure.db import utc_now_iso

    projects = ProjectService(db_manager, storage_manager)
    proj = projects.create_project(name="Reserve Path Unit", origin_type="live_web")
    ver = projects.create_version(proj.id, "live_web")
    with db_manager.write_transaction() as conn:
        conn.execute(
            """
            INSERT INTO acquisition_runs (id, project_id, project_version_id, mode, status, started_at)
            VALUES ('run-reserve', ?, ?, 'live_web', 'running', ?)
            """,
            (proj.id, ver.id, utc_now_iso()),
        )

    state = _CaptureSessionState(
        db=db_manager,
        storage=storage_manager,
        fts=FTSIndexService(db_manager),
        project_id=proj.id,
        version_id=ver.id,
        run_id="run-reserve",
        scope=_make_scope("http://127.0.0.1/", ["127.0.0.1"]),
        gate=ScopePolicyGate(_make_scope("http://127.0.0.1/", ["127.0.0.1"]), allow_local_targets=True),
        capture_bodies=False,
        token=None,
        task_ctx=None,
    )

    # 1. Case collisions (including identical content fallback counter)
    c1 = state.reserve_unique_relative_path("source/source-maps/extracted/m/src/CaseTest.js", b"content-a")
    c2 = state.reserve_unique_relative_path("source/source-maps/extracted/m/src/casetest.js", b"content-b")
    c3 = state.reserve_unique_relative_path("source/source-maps/extracted/m/src/CASETEST.JS", b"content-b")
    assert c1 == "source/source-maps/extracted/m/src/CaseTest.js"
    sha_b = hashlib.sha256(b"content-b").hexdigest()[:8]
    assert c2 == f"source/source-maps/extracted/m/src/casetest_{sha_b}.js"
    assert c3 == f"source/source-maps/extracted/m/src/CASETEST_{sha_b}_1.JS"
    assert len({c1.lower(), c2.lower(), c3.lower()}) == 3

    # 2. File-then-directory collision (including nested colliding __dir)
    f1 = state.reserve_unique_relative_path("source/source-maps/extracted/m/src/overlap", b"file-1")
    f2 = state.reserve_unique_relative_path("source/source-maps/extracted/m/src/overlap/child.js", b"child-1")
    assert f1 == "source/source-maps/extracted/m/src/overlap"
    assert f2 == "source/source-maps/extracted/m/src/overlap__dir/child.js"

    # 3. Directory-then-file collision
    d1 = state.reserve_unique_relative_path("source/source-maps/extracted/m/src/overlap2/child.js", b"child-2")
    d2 = state.reserve_unique_relative_path("source/source-maps/extracted/m/src/overlap2", b"file-2")
    sha_f2 = hashlib.sha256(b"file-2").hexdigest()[:8]
    assert d1 == "source/source-maps/extracted/m/src/overlap2/child.js"
    assert d2 == f"source/source-maps/extracted/m/src/overlap2__file_{sha_f2}"


def test_source_map_and_asset_path_collisions_complete_cleanly_with_matching_disk_hashes(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    overlap_file_body = "// file named overlap without extension\nexport const overlap = 1;\n"
    overlap_child_body = "// child inside overlap dir\nexport const child1 = 2;\n"
    overlap2_child_body = "// child inside overlap2 dir\nexport const child2 = 3;\n"
    overlap2_file_body = "// file named overlap2 after overlap2 dir\nexport const overlap2 = 4;\n"
    case_upper_body = "// CaseTest.js content\nexport const caseUpper = 'UPPER';\n"
    case_lower_body = "// casetest.js content\nexport const caseLower = 'lower';\n"

    asset_upper_body = "window.__CASE_ASSET__ = 'UPPER';\n"
    asset_lower_body = "window.__case_asset__ = 'lower';\n"

    collision_map_json = json.dumps(
        {
            "version": 3,
            "file": "bundle.js",
            "sources": [
                "webpack:///src/overlap",
                "webpack:///src/overlap/child.js",
                "webpack:///src/overlap2/child.js",
                "webpack:///src/overlap2",
                "webpack:///src/CaseTest.js",
                "webpack:///src/casetest.js",
            ],
            "sourcesContent": [
                overlap_file_body,
                overlap_child_body,
                overlap2_child_body,
                overlap2_file_body,
                case_upper_body,
                case_lower_body,
            ],
            "names": [],
            "mappings": "AAAA",
        }
    )
    bundle_js = (
        "console.log('bundle');\n"
        "//# sourceMappingURL=/static/js/bundle.js.map\n"
    )
    index_html = """<!doctype html>
<html>
<head><title>Collision Test</title></head>
<body>
  <script src="/static/js/bundle.js"></script>
  <script src="/static/js/CaseAsset.js"></script>
  <script src="/static/js/caseasset.js"></script>
</body>
</html>"""

    class _CollisionHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, body: bytes, content_type: str) -> None:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urlsplit(self.path).path or "/"
            if path == "/":
                self._send(index_html.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/static/js/bundle.js":
                self._send(bundle_js.encode("utf-8"), "application/javascript; charset=utf-8")
            elif path == "/static/js/bundle.js.map":
                self._send(collision_map_json.encode("utf-8"), "application/json; charset=utf-8")
            elif path == "/static/js/CaseAsset.js":
                self._send(asset_upper_body.encode("utf-8"), "application/javascript; charset=utf-8")
            elif path == "/static/js/caseasset.js":
                self._send(asset_lower_body.encode("utf-8"), "application/javascript; charset=utf-8")
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CollisionHandler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        projects = ProjectService(db_manager, storage_manager, fts=fts_service)
        live = LiveCaptureService(db_manager, storage_manager, project_service=projects, fts=fts_service)
        proj = projects.create_project(name="Collision Regression", origin_type="live_web")

        res = live.capture_live(
            proj.id,
            scope=_make_scope(f"{base_url}/", ["127.0.0.1"], max_depth=1, max_pages=5, max_requests=25),
            allow_local_targets=True,
            engine="http",
        )

        # Must complete cleanly without partial abort or errors
        assert res["status"] == "completed"
        assert res["completeness_status"] == CompletenessStatus.COMPLETE.value
        assert res["errors"] == []

        vid = res["project_version_id"]
        vroot = storage_manager.get_version_root(proj.id, vid)
        art_rows = db_manager.fetch_all(
            "SELECT * FROM artifacts WHERE project_version_id = ?",
            (vid,),
        )
        assert len(art_rows) > 0

        # Every artifact row's file must exist on disk and match its DB sha256 exactly
        for row in art_rows:
            rel = row["relative_path"]
            assert rel
            disk_path = vroot / rel
            assert disk_path.is_file(), f"Missing artifact file on disk: {rel}"
            actual_sha = hashlib.sha256(disk_path.read_bytes()).hexdigest()
            assert actual_sha == row["sha256"], f"SHA mismatch for {rel}"
            if row["deobfuscated_relative_path"]:
                assert (vroot / row["deobfuscated_relative_path"]).is_file()

        # Verify all 6 extracted source-map files exist with distinct paths and exact contents
        extracted_rows = [
            r for r in art_rows
            if r["provenance_type"] == ProvenanceType.GENERATED.value
            and str(r["relative_path"]).startswith("source/source-maps/extracted/")
        ]
        assert len(extracted_rows) == 6
        extracted_contents = {
            (vroot / r["relative_path"]).read_text(encoding="utf-8")
            for r in extracted_rows
        }
        assert extracted_contents == {
            overlap_file_body,
            overlap_child_body,
            overlap2_child_body,
            overlap2_file_body,
            case_upper_body,
            case_lower_body,
        }

        extracted_paths = {r["relative_path"] for r in extracted_rows}
        assert any(p.endswith("/src/overlap") for p in extracted_paths)
        assert any(p.endswith("/src/overlap__dir/child.js") for p in extracted_paths)
        assert any(p.endswith("/src/overlap2/child.js") for p in extracted_paths)
        assert any("/src/overlap2__file_" in p for p in extracted_paths)
        assert any(p.endswith("/src/CaseTest.js") for p in extracted_paths)
        assert any("/src/casetest_" in p and p.endswith(".js") for p in extracted_paths)

        # Verify both case-colliding JS asset URLs were stored separately without overwriting
        js_rows = [
            r for r in art_rows
            if r["artifact_type"] == "javascript"
        ]
        js_contents = {(vroot / r["relative_path"]).read_text(encoding="utf-8") for r in js_rows}
        assert asset_upper_body in js_contents
        assert asset_lower_body in js_contents
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3.0)


def test_browser_generated_script_classification_and_separation(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    from backend.application.live_capture import (
        classify_script_origin,
        strip_browser_injected_html_scripts,
    )

    # Pure unit checks
    assert classify_script_origin("http://127.0.0.1:8080/static/app.js", "fetch('/api/orders');").category == "app_code"
    assert not classify_script_origin("http://127.0.0.1:8080/static/app.js", "function submitOrder(){}").is_browser_generated

    ext_cls = classify_script_origin("chrome-extension://abcdef/inject.js", "console.log('ext')")
    assert ext_cls.is_browser_generated and ext_cls.category == "extension_injected"

    hmr_cls = classify_script_origin("http://127.0.0.1:5173/@vite/client", "createHotContext('/src/main.ts');")
    assert hmr_cls.is_browser_generated and hmr_cls.category == "bundler_runtime"

    pw_cls = classify_script_origin("http://127.0.0.1:8080/helper.js", "window.__playwright__binding__ = () => {};")
    assert pw_cls.is_browser_generated and pw_cls.category == "automation_injected"

    html = (
        "<html><head>"
        "<script src='/static/app.js'></script>"
        "<script src='chrome-extension://xyz/content.js'></script>"
        "<script id='__playwright_init'>window.__pwInitScripts = true;</script>"
        "</head><body>ok</body></html>"
    )
    cleaned, stripped = strip_browser_injected_html_scripts(html, page_url="http://127.0.0.1:8080/")
    assert "/static/app.js" in cleaned
    assert "chrome-extension://" not in cleaned
    assert "__pwInitScripts" not in cleaned
    assert len(stripped) == 2

    # End-to-end live HTTP capture separation check
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/":
                body = (
                    b"<!doctype html><html><head><title>App</title>"
                    b"<script src='/static/app.js'></script>"
                    b"<script src='/@vite/client'></script>"
                    b"<script src='/pw-helper.js'></script>"
                    b"</head><body>hello</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/static/app.js":
                body = b"export function getOrders() { return fetch('/api/orders'); }"
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/@vite/client":
                body = b"export function createHotContext(path) { console.log('vite-hmr', path); }"
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/pw-helper.js":
                body = b"window.__playwright__binding__ = function() {};"
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        projects = ProjectService(db_manager, storage_manager)
        live = LiveCaptureService(db_manager, storage_manager, project_service=projects)
        proj = projects.create_project(name="BrowserGen Filter Lab", origin_type="live_web")
        result = live.capture_live(
            proj.id,
            scope=_make_scope(f"http://127.0.0.1:{port}/", ["127.0.0.1"]),
            allow_local_targets=True,
            engine="http",
        )
        ver_id = result["project_version_id"]
        art_rows = db_manager.fetch_all(
            "SELECT relative_path, is_excluded_from_analysis FROM artifacts WHERE project_version_id = ?",
            (ver_id,),
        )
        by_path = {r["relative_path"]: int(r["is_excluded_from_analysis"]) for r in art_rows}
        assert by_path["source/assets/scripts/static/app.js"] == 0
        assert any(p.startswith("source/browser-generated/bundler-runtime/") and excl == 1 for p, excl in by_path.items())
        assert any(p.startswith("source/browser-generated/automation/") and excl == 1 for p, excl in by_path.items())
        assert "source/browser-generated/classification-manifest.json" in by_path

        vroot = storage_manager.get_version_root(proj.id, ver_id)
        manifest = json.loads((vroot / "source/browser-generated/classification-manifest.json").read_text(encoding="utf-8"))
        assert manifest["summary"]["app_scripts_count"] == 1
        assert manifest["summary"]["browser_generated_scripts_count"] == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3.0)


def test_passive_endpoint_extraction_http_metadata_and_cdx_parser(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
) -> None:
    from backend.application.live_capture import (
        HistoricalUrlDiscovery,
        PassiveEndpointExtractor,
        build_http_metadata_record,
    )

    # Katana-style JS extraction
    js = (
        "fetch('/api/v1/users'); "
        "axios.post('/api/v1/orders', data); "
        "xhr.open('DELETE', '/api/v1/session'); "
        "new WebSocket('wss://app.example.com/ws/events'); "
        "const p = '/graphql/query';"
    )
    extracted = PassiveEndpointExtractor.extract_from_js(js, "https://app.example.com/app.js")
    targets = {(e["http_method"], e["target"]) for e in extracted}
    assert ("GET", "/api/v1/users") in targets
    assert ("POST", "/api/v1/orders") in targets
    assert ("DELETE", "/api/v1/session") in targets
    assert ("WS", "wss://app.example.com/ws/events") in targets
    assert ("UNKNOWN", "/graphql/query") in targets

    # robots.txt & sitemap.xml parsing
    pages, sitemaps = PassiveEndpointExtractor.parse_robots_txt(
        "User-agent: *\nDisallow: /admin\nSitemap: /custom-sitemap.xml\n",
        "http://127.0.0.1:8080",
    )
    assert "http://127.0.0.1:8080/admin" in pages
    assert "http://127.0.0.1:8080/custom-sitemap.xml" in sitemaps
    assert PassiveEndpointExtractor.parse_sitemap_xml(
        "<urlset><url><loc>http://127.0.0.1:8080/docs</loc></url></urlset>"
    ) == ["http://127.0.0.1:8080/docs"]

    # httpx-style HTTP metadata record
    meta = build_http_metadata_record(
        url="http://127.0.0.1:8080/?token=secret123",
        status_code=200,
        headers={"Content-Type": "text/html; charset=utf-8", "Server": "nginx/1.25", "X-Frame-Options": "DENY"},
        body_bytes=b"<html><div id='__next_data__'></div></html>",
        duration_ms=42,
        title="Home",
    )
    assert "secret123" not in meta["url"]
    assert "content-security-policy" in meta["missing_security_headers"]
    assert "x-frame-options" not in meta["missing_security_headers"]
    assert "Nginx" in meta["tech_hints"]
    assert "Next.js" in meta["tech_hints"]

    # gau-style offline CDX parser (scope-filtered + redacted)
    gate = ScopePolicyGate(_make_scope("https://example.com/", ["example.com"]), allow_local_targets=False)
    cdx = json.dumps([
        ["original"],
        ["https://example.com/old-api?api_key=leak999"],
        ["https://evil.example.org/out-of-scope"],
        ["https://example.com/old-api?api_key=leak999"],
    ])
    hist = HistoricalUrlDiscovery.parse_cdx_urls(cdx, gate)
    assert len(hist) == 1
    assert "leak999" not in hist[0]["url"]

    # Integration: verify HttpReconstructionEngine emits discovered-endpoints.json & http-metadata.json
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/robots.txt":
                body = b"User-agent: *\nAllow: /about\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/sitemap.xml":
                body = b"<urlset><url><loc>http://127.0.0.1:" + str(self.server.server_address[1]).encode() + b"/pricing</loc></url></urlset>"
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path in {"/", "/about", "/pricing"}:
                body = (
                    b"<!doctype html><html><head><title>Portal</title>"
                    b"<script src='/static/client.js'></script>"
                    b"</head><body><form action='/submit-feedback'></form></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "Express")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/static/client.js":
                body = b"export async function load() { return fetch('/api/v2/profile'); }"
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        projects = ProjectService(db_manager, storage_manager)
        live = LiveCaptureService(db_manager, storage_manager, project_service=projects)
        proj = projects.create_project(name="Passive Recon Lab", origin_type="live_web")
        result = live.capture_live(
            proj.id,
            scope=_make_scope(f"http://127.0.0.1:{port}/", ["127.0.0.1"]),
            allow_local_targets=True,
            engine="http",
        )
        vroot = storage_manager.get_version_root(proj.id, result["project_version_id"])
        disc = json.loads((vroot / "source/api-endpoints/discovered-endpoints.json").read_text(encoding="utf-8"))
        disc_targets = {e["target"] for e in disc["discovered_endpoints"]}
        assert "/api/v2/profile" in disc_targets
        assert f"http://127.0.0.1:{port}/submit-feedback" in disc_targets
        assert f"http://127.0.0.1:{port}/about" in disc_targets
        assert f"http://127.0.0.1:{port}/pricing" in disc_targets

        http_meta = json.loads((vroot / "source/http-metadata.json").read_text(encoding="utf-8"))
        assert http_meta["records_count"] >= 1
        root_rec = next(r for r in http_meta["records"] if r["url"] == f"http://127.0.0.1:{port}/")
        assert root_rec["title"] == "Portal"
        assert "Express" in root_rec["tech_hints"]
        assert "content-security-policy" in root_rec["missing_security_headers"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3.0)
