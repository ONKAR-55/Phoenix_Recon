"""Tests for Milestone M3: AgentToolRegistry, AgentSecurityInspector, MCP Server, and FastAPI Loopback API."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.application.agent_inspector import (
    READ_ONLY_TOOL_NAMES,
    AgentSecurityInspector,
    AgentToolRegistry,
)
from backend.core.config import Settings
from backend.core.security import REDACTED
from backend.domain.enums import (
    AuditNoteType,
    FindingCategory,
    FindingConfidence,
    FindingSeverity,
    FindingStatus,
    OriginType,
)
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager
from backend.tests.fixtures.test_target_app import ControlledTargetServer
from mcp.server import (
    JSONRPC_FORBIDDEN,
    JSONRPC_METHOD_NOT_FOUND,
    McpServer,
)

_SAMPLE_APPS_DIR = Path(__file__).resolve().parent / "fixtures" / "sample_apps"


def _poll_task(
    client: TestClient,
    headers: dict[str, str],
    task_id: str,
    timeout: float = 20.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"/api/tasks/{task_id}", headers=headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] in {"completed", "partial", "failed", "cancelled"}:
            return data
        time.sleep(0.05)
    raise AssertionError(f"Task {task_id} did not finish within {timeout}s")


def test_fastapi_security_boundary_auth_host_origin_and_errors(
    tmp_data_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PHOENIX_TESTING", raising=False)
    settings = Settings(
        data_dir=tmp_data_dir,
        db_path=tmp_data_dir / "phoenix-recon.db",
        testing=False,
    )
    token = "test-session-token-1234567890"
    app = create_app(settings=settings, session_token=token)

    with TestClient(app, base_url="http://127.0.0.1:8123") as client:
        # 1. GET /api/health succeeds without token
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "version": "1.0.0"}

        # 2. Missing or invalid X-Phoenix-Token -> 401 with standard error envelope
        no_tok = client.get("/api/projects")
        assert no_tok.status_code == 401
        assert no_tok.json()["error"]["code"] == "unauthorized"
        assert no_tok.json()["error"]["message"] == "Missing or invalid X-Phoenix-Token header."

        bad_tok = client.get("/api/projects", headers={"X-Phoenix-Token": "wrong-token"})
        assert bad_tok.status_code == 401
        assert bad_tok.json()["error"]["code"] == "unauthorized"
        assert bad_tok.json()["error"]["message"] == "Missing or invalid X-Phoenix-Token header."

        # 3. Host header validation: untrusted Host rejected (and testserver rejected when PHOENIX_TESTING != 1)
        bad_host = client.get(
            "/api/projects",
            headers={"Host": "evil.example", "X-Phoenix-Token": token},
        )
        assert bad_host.status_code == 403
        assert bad_host.json()["error"]["code"] == "invalid_host"

        ts_host = client.get(
            "/api/projects",
            headers={"Host": "testserver", "X-Phoenix-Token": token},
        )
        assert ts_host.status_code == 403
        assert ts_host.json()["error"]["code"] == "invalid_host"

        # Enable PHOENIX_TESTING=1 -> testserver allowed
        monkeypatch.setenv("PHOENIX_TESTING", "1")
        ts_allowed = client.get(
            "/api/projects",
            headers={"Host": "testserver", "X-Phoenix-Token": token},
        )
        assert ts_allowed.status_code == 200
        monkeypatch.delenv("PHOENIX_TESTING", raising=False)

        # 4. Origin header validation (including rejecting Origin: null)
        for bad_origin in ("null", "https://evil.example", "file://", "http://127.0.0.1.evil.com:5173"):
            r_bad_orig = client.get(
                "/api/projects",
                headers={"Origin": bad_origin, "X-Phoenix-Token": token},
            )
            assert r_bad_orig.status_code == 403, f"Expected 403 for Origin={bad_origin!r}"
            assert r_bad_orig.json()["error"]["code"] == "invalid_origin"

        # Allowed explicit loopback & Electron app origins
        for ok_origin in (
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "app://phoenix-recon",
        ):
            r_ok_orig = client.get(
                "/api/projects",
                headers={"Origin": ok_origin, "X-Phoenix-Token": token},
            )
            assert r_ok_orig.status_code == 200, f"Expected 200 for Origin={ok_origin!r}"
            assert r_ok_orig.headers.get("access-control-allow-origin") == ok_origin

        # 5. Missing project returns 404 error envelope
        r_404 = client.get("/api/projects/does-not-exist", headers={"X-Phoenix-Token": token})
        assert r_404.status_code == 404
        assert r_404.json()["error"]["code"] == "not_found"

    # Lifespan shutdown closes logging handlers cleanly
    import logging
    assert logging.getLogger("phoenix_recon").handlers == []


def test_fastapi_startup_crash_recovery(tmp_data_dir: Path) -> None:
    db_path = tmp_data_dir / "phoenix-recon.db"
    db = DatabaseManager(db_path)
    db.initialize(run_migrations=True)
    storage = StorageManager(tmp_data_dir)
    storage.ensure_base_layout()

    now = utc_now_iso()
    with db.write_transaction() as conn:
        conn.execute(
            """
            INSERT INTO background_tasks (id, task_type, status, progress_percent, created_at)
            VALUES ('orphan-task-1', 'analysis', 'running', 40, ?)
            """,
            (now,),
        )
        conn.execute(
            """
            INSERT INTO background_tasks (id, task_type, status, progress_percent, created_at)
            VALUES ('orphan-task-2', 'live_capture', 'cancelling', 50, ?)
            """,
            (now,),
        )

    settings = Settings(data_dir=tmp_data_dir, db_path=db_path, testing=True)
    token = "recovery-token-123456"
    app = create_app(settings=settings, db=db, storage=storage, session_token=token)
    with TestClient(app, base_url="http://127.0.0.1:8124") as client:
        r1 = client.get("/api/tasks/orphan-task-1", headers={"X-Phoenix-Token": token})
        r2 = client.get("/api/tasks/orphan-task-2", headers={"X-Phoenix-Token": token})
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r1.json()["status"] == "failed"
        assert r1.json()["error_code"] == "interrupted_by_restart"
        assert r2.json()["status"] == "failed"
        assert r2.json()["error_code"] == "interrupted_by_restart"


def test_fastapi_full_source_workflow_isolation_and_agent_inspect(
    tmp_data_dir: Path,
) -> None:
    settings = Settings(
        data_dir=tmp_data_dir,
        db_path=tmp_data_dir / "phoenix-recon.db",
        testing=True,
    )
    token = "full-flow-token-abcdef"
    headers = {"X-Phoenix-Token": token}
    app = create_app(settings=settings, session_token=token)

    with TestClient(app, base_url="http://127.0.0.1:8125") as client:
        # Create two projects to verify strict cross-project isolation
        p1 = client.post(
            "/api/projects",
            headers=headers,
            json={
                "name": "Express API Audit",
                "description": "Mode 1 express fixture",
                "origin_type": OriginType.LOCAL_DIRECTORY.value,
            },
        )
        assert p1.status_code == 201
        p1_id = p1.json()["id"]

        p2 = client.post(
            "/api/projects",
            headers=headers,
            json={"name": "Other Project", "origin_type": OriginType.LOCAL_DIRECTORY.value},
        )
        assert p2.status_code == 201
        p2_id = p2.json()["id"]

        # Acquire source for p1
        acq_resp = client.post(
            f"/api/projects/{p1_id}/acquire/source",
            headers=headers,
            json={
                "mode": "local_directory",
                "source_ref": str(_SAMPLE_APPS_DIR / "express_app"),
                "label": "v1-express",
            },
        )
        assert acq_resp.status_code == 202
        acq_data = acq_resp.json()
        v1_id = acq_data["project_version_id"]
        task_res = _poll_task(client, headers, acq_data["task_id"])
        assert task_res["status"] == "completed"

        # Project details & list
        assert len(client.get("/api/projects", headers=headers).json()["projects"]) == 2
        proj_detail = client.get(f"/api/projects/{p1_id}", headers=headers)
        assert proj_detail.status_code == 200
        assert len(proj_detail.json()["versions"]) == 1

        # Cross-project version mismatch -> 404
        for bad_url in (
            f"/api/projects/{p2_id}/versions/{v1_id}/tree",
            f"/api/projects/{p2_id}/versions/{v1_id}/artifact?path=source/app.js",
            f"/api/projects/{p2_id}/versions/{v1_id}/search?q=express",
            f"/api/projects/{p2_id}/versions/{v1_id}/symbols",
            f"/api/projects/{p2_id}/versions/{v1_id}/endpoints",
            f"/api/projects/{p2_id}/versions/{v1_id}/auth-diff",
            f"/api/projects/{p2_id}/versions/{v1_id}/findings",
            f"/api/projects/{p2_id}/versions/{v1_id}/dependencies",
        ):
            r_mismatch = client.get(bad_url, headers=headers)
            assert r_mismatch.status_code == 404, f"Expected 404 for {bad_url}"

        # Run full analysis pipeline
        ana_resp = client.post(
            f"/api/projects/{p1_id}/versions/{v1_id}/analyze",
            headers=headers,
            json={"stages": ["code", "endpoints", "security", "dependencies"]},
        )
        assert ana_resp.status_code == 202
        ana_task = _poll_task(client, headers, ana_resp.json()["task_id"])
        assert ana_task["status"] == "completed"

        # Tree + artifact read + path traversal rejection + search
        tree_resp = client.get(f"/api/projects/{p1_id}/versions/{v1_id}/tree", headers=headers)
        assert tree_resp.status_code == 200
        assert len(tree_resp.json()["tree"]) >= 1

        art_resp = client.get(
            f"/api/projects/{p1_id}/versions/{v1_id}/artifact",
            headers=headers,
            params={"path": "source/app.js", "view": "original", "start_line": 1, "end_line": 100},
        )
        assert art_resp.status_code == 200
        assert "express" in art_resp.json()["content"].lower()

        trav_resp = client.get(
            f"/api/projects/{p1_id}/versions/{v1_id}/artifact",
            headers=headers,
            params={"path": "../../etc/passwd"},
        )
        assert trav_resp.status_code == 400
        assert trav_resp.json()["error"]["code"] == "path_security_error"

        search_resp = client.get(
            f"/api/projects/{p1_id}/versions/{v1_id}/search",
            headers=headers,
            params={"q": "checkout", "limit": 20},
        )
        assert search_resp.status_code == 200
        assert len(search_resp.json()["results"]) >= 1

        # Symbols, call graph, endpoints, auth-diff, dependencies
        sym_resp = client.get(f"/api/projects/{p1_id}/versions/{v1_id}/symbols", headers=headers)
        assert sym_resp.status_code == 200
        assert len(sym_resp.json()["symbols"]) >= 1

        cg_resp = client.get(f"/api/projects/{p1_id}/versions/{v1_id}/call-graph", headers=headers)
        assert cg_resp.status_code == 200
        assert "relationships" in cg_resp.json()

        ep_resp = client.get(f"/api/projects/{p1_id}/versions/{v1_id}/endpoints", headers=headers)
        assert ep_resp.status_code == 200
        assert len(ep_resp.json()["api_endpoints"]) >= 3

        ad_resp = client.get(f"/api/projects/{p1_id}/versions/{v1_id}/auth-diff", headers=headers)
        assert ad_resp.status_code == 200
        assert any(
            g["review_status"] == "potential_inconsistency"
            for g in ad_resp.json()["groups"]
        )

        dep_resp = client.get(f"/api/projects/{p1_id}/versions/{v1_id}/dependencies", headers=headers)
        assert dep_resp.status_code == 200
        assert len(dep_resp.json()["dependencies"]) >= 1

        # Findings, manual finding, status update, audit notes
        fnd_resp = client.get(f"/api/projects/{p1_id}/versions/{v1_id}/findings", headers=headers)
        assert fnd_resp.status_code == 200
        findings = fnd_resp.json()["findings"]
        assert len(findings) >= 8

        manual_resp = client.post(
            f"/api/projects/{p1_id}/versions/{v1_id}/findings",
            headers=headers,
            json={
                "title": "Manual Business Logic Check",
                "category": FindingCategory.OTHER.value,
                "severity": FindingSeverity.HIGH.value,
                "confidence": FindingConfidence.HIGH.value,
                "description": "Reviewed checkout logic.",
            },
        )
        assert manual_resp.status_code == 201
        manual_id = manual_resp.json()["id"]

        patch_resp = client.patch(
            f"/api/findings/{manual_id}",
            headers=headers,
            json={
                "status": FindingStatus.CONFIRMED.value,
                "verification_notes": "Confirmed in routes/orders.js",
            },
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["status"] == "confirmed"

        note_resp = client.post(
            f"/api/findings/{manual_id}/notes",
            headers=headers,
            json={
                "note_type": AuditNoteType.VERIFICATION.value,
                "content": "Validated via API test.",
            },
        )
        assert note_resp.status_code == 201
        assert note_resp.json()["content"] == "Validated via API test."

        # Reports
        rep_md = client.post(
            f"/api/projects/{p1_id}/versions/{v1_id}/reports",
            headers=headers,
            json={"format": "markdown"},
        )
        assert rep_md.status_code == 200
        assert "## Manually Confirmed Findings" in rep_md.json()["content"]

        # AI Agent Inspector
        inspect_resp = client.post(
            f"/api/projects/{p1_id}/versions/{v1_id}/agent/inspect",
            headers=headers,
        )
        assert inspect_resp.status_code == 200
        report = inspect_resp.json()
        assert report["project_id"] == p1_id
        assert report["project_version_id"] == v1_id
        assert report["tool_calls_count"] >= 5
        assert len(report["discovered_issues"]) >= 8
        for issue in report["discovered_issues"]:
            assert issue["relative_path"]
            assert issue["line_start"] >= 1
            assert issue["line_end"] >= issue["line_start"]
            assert issue["category"]
            assert issue["severity"]
            assert issue["evidence_summary"]
            assert issue["recommendation"]
            assert "hardcoded_express_jwt_secret_123" not in issue["evidence_summary"]

        # MCP profiles GET/PUT
        prof_get = client.get(f"/api/projects/{p1_id}/mcp-profiles", headers=headers)
        assert prof_get.status_code == 200
        assert prof_get.json()["profiles"][0]["enabled"] == 0

        bad_mode = client.put(
            f"/api/projects/{p1_id}/mcp-profiles",
            headers=headers,
            json={"enabled": True, "access_mode": "read_write"},
        )
        assert bad_mode.status_code == 400

        bad_tool = client.put(
            f"/api/projects/{p1_id}/mcp-profiles",
            headers=headers,
            json={"enabled": True, "access_mode": "read_only", "allowed_tools": ["delete_project"]},
        )
        assert bad_tool.status_code == 400

        prof_put = client.put(
            f"/api/projects/{p1_id}/mcp-profiles",
            headers=headers,
            json={
                "enabled": True,
                "access_mode": "read_only",
                "allowed_tools": ["list_tree", "read_artifact"],
            },
        )
        assert prof_put.status_code == 200
        assert prof_put.json()["enabled"] == 1

        # Tasks list & Project delete
        tasks_list = client.get("/api/tasks", headers=headers, params={"project_id": p1_id})
        assert tasks_list.status_code == 200
        assert len(tasks_list.json()["tasks"]) >= 2

        del_resp = client.delete(f"/api/projects/{p1_id}", headers=headers)
        assert del_resp.status_code == 200
        assert del_resp.json() == {"status": "deleted"}
        assert client.get(f"/api/projects/{p1_id}", headers=headers).status_code == 404


def test_fastapi_live_capture_and_agent_inspector_ground_truth(
    tmp_data_dir: Path,
) -> None:
    settings = Settings(
        data_dir=tmp_data_dir,
        db_path=tmp_data_dir / "phoenix-recon.db",
        testing=True,
    )
    token = "live-gt-token-12345"
    headers = {"X-Phoenix-Token": token}
    app = create_app(settings=settings, session_token=token)

    with TestClient(app, base_url="http://127.0.0.1:8126") as client:
        p = client.post(
            "/api/projects",
            headers=headers,
            json={"name": "Live Target Inspect", "origin_type": "live_web"},
        )
        assert p.status_code == 201
        pid = p.json()["id"]

        # Missing authorization_confirmed -> 400 synchronously
        bad_live = client.post(
            f"/api/projects/{pid}/acquire/live",
            headers=headers,
            json={
                "scope": {
                    "root_url": "http://127.0.0.1:9999/",
                    "allowed_hosts": ["127.0.0.1"],
                    "authorization_confirmed": False,
                },
                "allow_local_targets": True,
                "engine": "http",
            },
        )
        assert bad_live.status_code == 400

        with ControlledTargetServer() as server:
            live_resp = client.post(
                f"/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": f"{server.base_url}/",
                        "allowed_hosts": ["127.0.0.1"],
                        "authorization_confirmed": True,
                        "max_depth": 2,
                        "max_pages": 20,
                        "max_requests": 100,
                        "request_rate_per_second": 50.0,
                    },
                    "allow_local_targets": True,
                    "capture_bodies": False,
                    "engine": "http",
                },
            )
            assert live_resp.status_code == 202
            vid = live_resp.json()["project_version_id"]
            t_res = _poll_task(client, headers, live_resp.json()["task_id"])
            assert t_res["status"] in {"completed", "partial"}

        ana_resp = client.post(
            f"/api/projects/{pid}/versions/{vid}/analyze",
            headers=headers,
            json={"stages": ["code", "endpoints", "security"]},
        )
        assert ana_resp.status_code == 202
        assert _poll_task(client, headers, ana_resp.json()["task_id"])["status"] == "completed"

        # Verify beautified artifact view via API
        beautified = client.get(
            f"/api/projects/{pid}/versions/{vid}/artifact",
            headers=headers,
            params={"path": "source/assets/scripts/static/js/app.min.js", "view": "beautified"},
        )
        assert beautified.status_code == 200
        assert beautified.json()["is_beautified"] is True

        # Run AgentSecurityInspector via API
        inspect_resp = client.post(
            f"/api/projects/{pid}/versions/{vid}/agent/inspect",
            headers=headers,
        )
        assert inspect_resp.status_code == 200
        report = inspect_resp.json()
        assert "does NOT recover private server-side source code" in report["limitations_notice"]

        issues = report["discovered_issues"]
        categories = {i["category"] for i in issues}
        titles_joined = " | ".join(i["title"] for i in issues)
        # GT-01..GT-05 + source map
        assert FindingCategory.INFORMATION_EXPOSURE.value in categories  # GT-01 + source map
        assert FindingCategory.ACCESS_CONTROL.value in categories  # GT-02
        assert FindingCategory.XSS.value in categories  # GT-03
        assert FindingCategory.OTHER.value in categories  # GT-04 checkout price/discount
        assert FindingCategory.IDOR_BOLA.value in categories  # GT-05
        assert "Source Map" in titles_joined

        # Verify every issue has exact relative_path, line numbers, evidence, recommendation, and no secret leakage
        for issue in issues:
            assert issue["relative_path"]
            assert issue["line_start"] >= 1
            assert issue["line_end"] >= issue["line_start"]
            assert "phx_test_debug_key_9911" not in issue["evidence_summary"]
            assert "SUPER_SECRET_COOKIE_VALUE_123" not in issue["evidence_summary"]


def test_optional_external_llm_adapter_disabled_by_default_and_redacted_when_consented(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    received_bodies: list[dict[str, Any]] = []

    class _MockLlmHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            received_bodies.append(json.loads(raw))
            resp = json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "content": "Prioritize SQLi and missing auth middleware on admin endpoints."
                            }
                        }
                    ]
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    registry = AgentToolRegistry(db_manager, storage_manager, fts=fts_service)
    proj = registry.projects.create_project(name="LLM Test", origin_type="local_directory")
    from backend.application.source_acquisition import SourceAcquisitionService

    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=registry.projects, fts=fts_service)
    res = acq.acquire_source(
        proj.id,
        mode="local_directory",
        source_ref=str(_SAMPLE_APPS_DIR / "express_app"),
    )
    vid = res["project_version_id"]
    inspector = AgentSecurityInspector(registry)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockLlmHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        port = srv.server_address[1]
        # Without consent_confirmed=True, LLM must NOT be called
        rep_no_consent = inspector.inspect_version(
            proj.id,
            vid,
            llm_config={
                "enabled": True,
                "consent_confirmed": False,
                "endpoint_url": f"http://127.0.0.1:{port}/v1/chat/completions",
            },
        )
        assert len(received_bodies) == 0
        assert "External LLM review" not in rep_no_consent.summary

        # With explicit enabled=True and consent_confirmed=True, LLM receives redacted payload
        rep_ok = inspector.inspect_version(
            proj.id,
            vid,
            llm_config={
                "enabled": True,
                "consent_confirmed": True,
                "endpoint_url": f"http://127.0.0.1:{port}/v1/chat/completions",
                "model": "local-test-model",
            },
        )
        assert len(received_bodies) == 1
        sent_text = json.dumps(received_bodies[0])
        assert "hardcoded_express_jwt_secret_123" not in sent_text
        assert "External LLM review:" in rep_ok.summary
    finally:
        srv.shutdown()
        srv.server_close()


def test_mcp_server_jsonrpc_profiles_project_isolation_and_read_only_enforcement(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    from backend.application.code_intel import CodeIntelligenceService
    from backend.application.source_acquisition import SourceAcquisitionService

    registry = AgentToolRegistry(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=registry.projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=registry.projects, fts=fts_service)

    p1 = registry.projects.create_project(name="MCP Scoped", origin_type="local_directory")
    p2 = registry.projects.create_project(name="MCP Other", origin_type="local_directory")
    r1 = acq.acquire_source(p1.id, mode="local_directory", source_ref=str(_SAMPLE_APPS_DIR / "express_app"))
    v1 = r1["project_version_id"]
    code.analyze_version(p1.id, v1)

    mcp = McpServer(db_manager, storage_manager, project_id=p1.id, registry=registry, environ={})

    # 1. Protocol basics: initialize, notifications/initialized, ping, unknown method
    init_resp = mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None and init_resp["result"]["serverInfo"]["name"] == "phoenix-recon-mcp"
    assert mcp.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert mcp.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"] == {}
    unk_resp = mcp.handle_message({"jsonrpc": "2.0", "id": 3, "method": "unknown/method"})
    assert unk_resp["error"]["code"] == JSONRPC_METHOD_NOT_FOUND

    # 2. Disabled by default -> tools/list and tools/call rejected (-32003 Forbidden)
    dis_list = mcp.handle_message({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
    assert dis_list["error"]["code"] == JSONRPC_FORBIDDEN
    dis_call = mcp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "list_projects", "arguments": {}},
        }
    )
    assert dis_call["error"]["code"] == JSONRPC_FORBIDDEN

    # 3. Enable read_only profile for p1
    with db_manager.write_transaction() as conn:
        conn.execute(
            "UPDATE agent_access_profiles SET enabled = 1 WHERE project_id = ?",
            (p1.id,),
        )

    # Env kill-switch PHOENIX_MCP_ENABLED=0 still blocks
    mcp_env_off = McpServer(
        db_manager,
        storage_manager,
        project_id=p1.id,
        registry=registry,
        environ={"PHOENIX_MCP_ENABLED": "0"},
    )
    assert mcp_env_off.handle_message({"jsonrpc": "2.0", "id": 6, "method": "tools/list"})["error"]["code"] == JSONRPC_FORBIDDEN

    # 4. Enabled read_only profile lists exact 11 read-only tools
    ok_list = mcp.handle_message({"jsonrpc": "2.0", "id": 7, "method": "tools/list"})
    listed_names = [t["name"] for t in ok_list["result"]["tools"]]
    assert tuple(listed_names) == READ_ONLY_TOOL_NAMES

    # 5. Scoped list_projects returns ONLY p1 (never p2)
    lp = mcp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "list_projects", "arguments": {}},
        }
    )
    sc_projects = lp["result"]["structuredContent"]["projects"]
    assert [pr["id"] for pr in sc_projects] == [p1.id]

    # 6. Read artifact & search_code succeed on p1/v1 and redact secrets
    ra = mcp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "read_artifact",
                "arguments": {
                    "project_id": p1.id,
                    "version_id": v1,
                    "relative_path": "source/app.js",
                    "view": "original",
                    "start_line": 1,
                    "end_line": 100,
                },
            },
        }
    )
    assert ra["result"]["isError"] is False
    content = ra["result"]["structuredContent"]["content"]
    assert "express" in content.lower()
    assert "hardcoded_express_jwt_secret_123" not in content
    assert REDACTED in content

    sc = mcp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "search_code",
                "arguments": {"project_id": p1.id, "version_id": v1, "query": "checkout", "limit": 10},
            },
        }
    )
    assert len(sc["result"]["structuredContent"]["results"]) >= 1

    # 7. Cross-project access to p2 rejected with -32003 Forbidden
    cross = mcp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "get_project_overview",
                "arguments": {"project_id": p2.id},
            },
        }
    )
    assert cross["error"]["code"] == JSONRPC_FORBIDDEN

    # 8. Write / exec / non-allowlisted tools rejected with -32003 Forbidden
    for forbidden_tool in ("delete_project", "exec_shell", "write_file", "run_command"):
        w_resp = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": forbidden_tool, "arguments": {"project_id": p1.id}},
            }
        )
        assert w_resp["error"]["code"] == JSONRPC_FORBIDDEN


def test_real_server_subprocess_handshake_and_clean_shutdown(tmp_data_dir: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PHOENIX_DATA_DIR"] = str(tmp_data_dir)
    env["PHOENIX_DB_PATH"] = str(tmp_data_dir / "phoenix-recon.db")
    env["PHOENIX_API_HOST"] = "127.0.0.1"
    env["PHOENIX_API_PORT"] = "0"
    env["PYTHONUNBUFFERED"] = "1"

    proc = subprocess.Popen(
        [sys.executable, "-m", "backend.api.server"],
        cwd=str(repo_root),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        handshake_line = ""
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if line.startswith("PHOENIX_HANDSHAKE:"):
                handshake_line = line.strip()
                break
            if proc.poll() is not None:
                err_out = proc.stderr.read() if proc.stderr else ""
                raise AssertionError(f"Server exited early ({proc.returncode}): {err_out}")

        assert handshake_line.startswith("PHOENIX_HANDSHAKE:")
        info = json.loads(handshake_line[len("PHOENIX_HANDSHAKE:") :])
        api_url = info["api_url"]
        token = info["token"]
        assert api_url.startswith("http://127.0.0.1:")
        assert len(token) >= 20

        with httpx.Client(timeout=5.0) as client:
            h = client.get(f"{api_url}/api/health")
            assert h.status_code == 200
            assert h.json()["status"] == "ok"

            unauth = client.get(f"{api_url}/api/projects")
            assert unauth.status_code == 401

            auth_ok = client.get(
                f"{api_url}/api/projects",
                headers={"X-Phoenix-Token": token},
            )
            assert auth_ok.status_code == 200

            sd = client.post(
                f"{api_url}/api/shutdown",
                headers={"X-Phoenix-Token": token},
            )
            assert sd.status_code == 200
            assert sd.json() == {"status": "shutting_down"}

        rc = proc.wait(timeout=10.0)
        assert rc == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)


def test_mcp_server_stdio_subprocess(tmp_data_dir: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    db_path = tmp_data_dir / "phoenix-recon.db"
    db = DatabaseManager(db_path)
    db.initialize(run_migrations=True)
    storage = StorageManager(tmp_data_dir)
    storage.ensure_base_layout()

    from backend.application.projects import ProjectService

    projects = ProjectService(db, storage)
    proj = projects.create_project(name="Subprocess MCP", origin_type="local_directory")
    with db.write_transaction() as conn:
        conn.execute(
            "UPDATE agent_access_profiles SET enabled = 1 WHERE project_id = ?",
            (proj.id,),
        )
    db.checkpoint()

    env = dict(os.environ)
    env["PHOENIX_DATA_DIR"] = str(tmp_data_dir)
    env["PHOENIX_DB_PATH"] = str(db_path)
    env.pop("PHOENIX_MCP_ENABLED", None)

    requests = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "list_projects", "arguments": {}},
                }
            ),
        ]
    ) + "\n"

    proc = subprocess.run(
        [sys.executable, "-m", "mcp.server", "--project-id", proj.id, "--data-dir", str(tmp_data_dir), "--db-path", str(db_path)],
        cwd=str(repo_root),
        env=env,
        input=requests,
        capture_output=True,
        text=True,
        timeout=15.0,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip()]
    assert len(lines) == 3
    assert lines[0]["result"]["serverInfo"]["name"] == "phoenix-recon-mcp"
    assert len(lines[1]["result"]["tools"]) == len(READ_ONLY_TOOL_NAMES)
    assert lines[2]["result"]["structuredContent"]["projects"][0]["id"] == proj.id


def test_agent_inspector_precision_multiline_comments_and_bracket_sinks(
    tmp_path: Path,
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    from backend.application.source_acquisition import SourceAcquisitionService

    sample_dir = tmp_path / "precision_sample"
    sample_dir.mkdir(parents=True, exist_ok=True)
    # Safe parameterized SQL + comments should NOT trigger false positives
    (sample_dir / "safe_comments.js").write_text(
        "\n".join(
            [
                "// box.innerHTML = userInput;",
                "# os.system(userInput)",
                "/* db.query(\"SELECT * FROM users WHERE id = \" + req.query.id); */",
                "/*",
                " * window[\"eval\"](untrusted);",
                " */",
                'const safeSql = db.query("SELECT a + b FROM orders WHERE total = $1 + $2", [a, b]);',
            ]
        ),
        encoding="utf-8",
    )
    # Multi-line SQLi, multi-line fetch IDOR/checkout, and bracket/indirect sinks MUST trigger
    (sample_dir / "sinks.js").write_text(
        "\n".join(
            [
                "db.query(",
                '  "SELECT * FROM users WHERE id = \'" + req.query.id + "\'"',
                ");",
                "fetch(",
                "  `/api/users/${userId}/profile`",
                ");",
                'fetch("/api/orders/checkout", {',
                '  method: "POST",',
                "  body: JSON.stringify({ unitPrice: 100 })",
                "});",
                'box["innerHTML"] = payload;',
                'window["eval"](code);',
                "(0, eval)(code2);",
            ]
        ),
        encoding="utf-8",
    )

    registry = AgentToolRegistry(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(
        db_manager, storage_manager, project_service=registry.projects, fts=fts_service
    )
    proj = registry.projects.create_project(name="Precision Inspect", origin_type="local_directory")
    res = acq.acquire_source(proj.id, mode="local_directory", source_ref=str(sample_dir))
    vid = res["project_version_id"]

    inspector = AgentSecurityInspector(registry)
    report = inspector.inspect_version(proj.id, vid)

    safe_issues = [
        i for i in report.discovered_issues if i.relative_path == "source/safe_comments.js"
    ]
    assert safe_issues == [], f"Unexpected findings in safe/commented file: {safe_issues}"

    sink_issues = [
        i for i in report.discovered_issues if i.relative_path == "source/sinks.js"
    ]
    sink_titles = {i.title for i in sink_issues}
    assert "Potential SQL Injection via Dynamic Query Construction" in sink_titles
    assert "IDOR / BOLA Direct Object Reference Pattern" in sink_titles
    assert "Business-Logic Weak Point: Client-Supplied Price / Discount / Total" in sink_titles
    assert "DOM Cross-Site Scripting (XSS) Sink" in sink_titles
    assert "Dynamic Code Evaluation Sink (eval / Function)" in sink_titles

    # Verify line spans for multi-line SQLi and multi-line checkout
    sqli = next(i for i in sink_issues if "SQL Injection" in i.title)
    assert sqli.line_start == 1
    assert sqli.line_end == 2

    eval_issues = [i for i in sink_issues if "Dynamic Code Evaluation" in i.title]
    assert {i.line_start for i in eval_issues} == {12, 13}

