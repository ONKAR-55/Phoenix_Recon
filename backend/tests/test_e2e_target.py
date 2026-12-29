"""Independent black-box E2E acceptance test suite for Phoenix Recon (SPEC.md §8.1 & §8.2)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest

from backend.tests.fixtures.test_target_app import ControlledTargetServer

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SAMPLE_EXPRESS_DIR = _REPO_ROOT / "backend" / "tests" / "fixtures" / "sample_apps" / "express_app"
_REFERENCE_DOCS = (
    "Phoenix_Recon_PRD_v1.0.md",
    "Phoenix_Recon_ARCHITECTURE_v1.0.md",
    "phoenix_recon_database_schema_v1.0.md",
    "Phoenix_Recon_Phase-Wise_Development_Plan_(PWD).md",
)
_READ_ONLY_MCP_TOOLS = (
    "list_projects",
    "get_project_overview",
    "list_tree",
    "read_artifact",
    "search_code",
    "list_symbols",
    "get_call_graph",
    "list_endpoints",
    "get_auth_diff",
    "list_findings",
    "get_finding_detail",
)


@contextmanager
def _running_loopback_server(data_dir: Path) -> Iterator[tuple[str, str, subprocess.Popen[str], Path]]:
    """Spawn the real backend.api.server process against an isolated PHOENIX_DATA_DIR."""
    db_path = data_dir / "phoenix-recon.db"
    env = dict(os.environ)
    env["PHOENIX_DATA_DIR"] = str(data_dir)
    env["PHOENIX_DB_PATH"] = str(db_path)
    env["PHOENIX_API_HOST"] = "127.0.0.1"
    env["PHOENIX_API_PORT"] = "0"
    env["PHOENIX_ONLINE_ADVISORIES"] = "0"
    env["PYTHONUNBUFFERED"] = "1"
    env.pop("PHOENIX_MCP_ENABLED", None)

    proc = subprocess.Popen(
        [sys.executable, "-m", "backend.api.server"],
        cwd=str(_REPO_ROOT),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    api_url = ""
    token = ""
    try:
        assert proc.stdout is not None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if line.startswith("PHOENIX_HANDSHAKE:"):
                payload = json.loads(line.strip()[len("PHOENIX_HANDSHAKE:") :])
                api_url = str(payload["api_url"])
                token = str(payload["token"])
                break
            if proc.poll() is not None:
                stderr_out = proc.stderr.read() if proc.stderr else ""
                raise AssertionError(f"backend.api.server exited prematurely ({proc.returncode}): {stderr_out}")
        assert api_url.startswith("http://127.0.0.1:"), f"Unexpected api_url: {api_url!r}"
        assert len(token) >= 20
        yield api_url, token, proc, db_path
    finally:
        if proc.poll() is None and api_url and token:
            try:
                with httpx.Client(timeout=5.0) as client:
                    client.post(f"{api_url}/api/shutdown", headers={"X-Phoenix-Token": token})
                proc.wait(timeout=10.0)
            except Exception:
                pass
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)


def _poll_task(
    client: httpx.Client,
    api_url: str,
    headers: dict[str, str],
    task_id: str,
    timeout: float = 30.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"{api_url}/api/tasks/{task_id}", headers=headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] in {"completed", "partial", "failed", "cancelled"}:
            return data
        time.sleep(0.08)
    raise AssertionError(f"Task {task_id} did not reach terminal status within {timeout}s")


def _run_mcp_stdio(
    *,
    project_id: str,
    data_dir: Path,
    db_path: Path,
    messages: list[dict[str, Any]],
    extra_env: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    env = dict(os.environ)
    env["PHOENIX_DATA_DIR"] = str(data_dir)
    env["PHOENIX_DB_PATH"] = str(db_path)
    env.pop("PHOENIX_MCP_ENABLED", None)
    if extra_env:
        env.update(extra_env)

    stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp.server",
            "--project-id",
            project_id,
            "--data-dir",
            str(data_dir),
            "--db-path",
            str(db_path),
        ],
        cwd=str(_REPO_ROOT),
        env=env,
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=20.0,
    )
    assert proc.returncode == 0, f"mcp.server failed ({proc.returncode}): {proc.stderr}"
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def _dir_snapshot(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            snap[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


def _assert_gt01_to_gt05_and_source_map(issues: list[dict[str, Any]]) -> None:
    """Verify GT-01..GT-05 and exposed source-map informational finding with valid path & lines."""
    assert len(issues) >= 6
    for issue in issues:
        assert issue.get("relative_path"), f"Missing relative_path in issue: {issue}"
        assert int(issue.get("line_start") or 0) >= 1
        assert int(issue.get("line_end") or 0) >= int(issue["line_start"])
        assert "phx_test_debug_key_9911" not in json.dumps(issue)
        assert "SUPER_SECRET_COOKIE_VALUE_123" not in json.dumps(issue)

    categories = {i["category"] for i in issues}
    titles = " | ".join(i["title"] for i in issues)

    # GT-01: Hardcoded secret in extracted source map
    assert any(
        i["category"] == "information_exposure"
        and "source-maps/extracted/" in i["relative_path"]
        and ("secret" in i["title"].lower() or "key" in i["title"].lower())
        for i in issues
    ), f"GT-01 missing from: {issues}"

    # GT-02: Client-side auth/role check trust flaw
    assert "access_control" in categories, f"GT-02 missing from: {titles}"

    # GT-03: DOM XSS sink
    assert "xss" in categories, f"GT-03 missing from: {titles}"

    # GT-04: Client-side price / discount tampering logic flaw
    assert any(
        i["category"] == "other"
        and ("price" in i["title"].lower() or "discount" in i["title"].lower() or "checkout" in i["evidence_summary"].lower())
        for i in issues
    ), f"GT-04 missing from: {issues}"

    # GT-05: IDOR / BOLA direct object ref pattern
    assert "idor_bola" in categories, f"GT-05 missing from: {titles}"

    # Exposed source-map informational finding
    assert any(
        i["category"] == "information_exposure"
        and i["severity"] == "informational"
        and "source map" in i["title"].lower()
        for i in issues
    ), f"Exposed source map finding missing from: {issues}"


# ---------------------------------------------------------------------------
# 1. Real Loopback Server Handshake & Graceful Shutdown E2E
# ---------------------------------------------------------------------------


def test_e2e_loopback_server_handshake_security_and_graceful_shutdown(tmp_path: Path) -> None:
    data_dir = tmp_path / "PhoenixData_Handshake"
    data_dir.mkdir(parents=True, exist_ok=True)

    with _running_loopback_server(data_dir) as (api_url, token, proc, db_path):
        headers = {"X-Phoenix-Token": token}
        with httpx.Client(timeout=10.0) as client:
            # Unauthenticated /api/health works
            health = client.get(f"{api_url}/api/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"

            # Unauthenticated API routes fail with 401 envelope
            unauth = client.get(f"{api_url}/api/projects")
            assert unauth.status_code == 401
            assert unauth.json()["error"]["code"] == "unauthorized"
            assert unauth.json()["error"]["message"] == "Missing or invalid X-Phoenix-Token header."

            # Untrusted Origin: null and untrusted Host are blocked
            bad_origin = client.get(f"{api_url}/api/projects", headers={**headers, "Origin": "null"})
            assert bad_origin.status_code == 403
            assert bad_origin.json()["error"]["code"] == "invalid_origin"

            bad_host = client.get(f"{api_url}/api/projects", headers={**headers, "Host": "evil.example"})
            assert bad_host.status_code == 403
            assert bad_host.json()["error"]["code"] == "invalid_host"

            # Authenticated requests succeed
            created = client.post(
                f"{api_url}/api/projects",
                headers=headers,
                json={"name": "Handshake E2E", "origin_type": "live_web"},
            )
            assert created.status_code == 201
            pid = created.json()["id"]

            listed = client.get(f"{api_url}/api/projects", headers=headers)
            assert listed.status_code == 200
            assert any(p["id"] == pid for p in listed.json()["projects"])

            # Graceful shutdown exits cleanly with code 0
            sd = client.post(f"{api_url}/api/shutdown", headers=headers)
            assert sd.status_code == 200
            assert sd.json() == {"status": "shutting_down"}

        rc = proc.wait(timeout=10.0)
        assert rc == 0

    # Verify SQLite WAL was checkpointed cleanly and project survived restart
    wal_path = Path(f"{db_path}-wal")
    assert not wal_path.exists() or wal_path.stat().st_size == 0

    conn = sqlite3.connect(str(db_path))
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"
        row = conn.execute("SELECT name FROM projects WHERE name = 'Handshake E2E'").fetchone()
        assert row is not None
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 2. Controlled Target Live Collection (HTTP + Playwright) -> R1/R2/R3 + MCP
# ---------------------------------------------------------------------------


def test_e2e_controlled_target_live_capture_hierarchy_manual_agent_and_mcp(tmp_path: Path) -> None:
    data_dir = tmp_path / "PhoenixData_LiveE2E"
    data_dir.mkdir(parents=True, exist_ok=True)

    with ControlledTargetServer() as target, _running_loopback_server(data_dir) as (
        api_url,
        token,
        _proc,
        db_path,
    ):
        headers = {"X-Phoenix-Token": token}
        with httpx.Client(timeout=20.0) as client:
            # Create primary live_web project + a secondary project to verify isolation
            p_resp = client.post(
                f"{api_url}/api/projects",
                headers=headers,
                json={"name": "Controlled Live Target", "origin_type": "live_web"},
            )
            assert p_resp.status_code == 201
            pid = p_resp.json()["id"]

            other_resp = client.post(
                f"{api_url}/api/projects",
                headers=headers,
                json={"name": "Isolated Secondary Project", "origin_type": "local_directory"},
            )
            assert other_resp.status_code == 201
            other_pid = other_resp.json()["id"]

            # 2A. Capture via HTTP engine (metadata-only default capture_bodies=False)
            http_acq = client.post(
                f"{api_url}/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": f"{target.base_url}/",
                        "allowed_hosts": ["127.0.0.1"],
                        "allowed_path_patterns": ["/*"],
                        "excluded_path_patterns": [],
                        "max_depth": 2,
                        "max_pages": 25,
                        "max_requests": 120,
                        "max_duration_seconds": 30,
                        "request_rate_per_second": 50.0,
                        "follow_redirects": True,
                        "authorization_confirmed": True,
                        "authorization_note": "Authorized E2E local test target",
                    },
                    "allow_local_targets": True,
                    "capture_bodies": False,
                    "engine": "http",
                    "label": "live-http",
                },
            )
            assert http_acq.status_code == 202, http_acq.text
            http_meta = http_acq.json()
            http_vid = http_meta["project_version_id"]
            http_run_id = http_meta["acquisition_run_id"]
            http_task = _poll_task(client, api_url, headers, http_meta["task_id"])
            assert http_task["status"] in {"completed", "partial"}

            # 2B. Capture via Playwright Chromium engine (or verify real Chromium launch)
            pw_acq = client.post(
                f"{api_url}/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": f"{target.base_url}/",
                        "allowed_hosts": ["127.0.0.1"],
                        "max_depth": 1,
                        "max_pages": 10,
                        "max_requests": 80,
                        "max_duration_seconds": 30,
                        "request_rate_per_second": 50.0,
                        "follow_redirects": True,
                        "authorization_confirmed": True,
                    },
                    "allow_local_targets": True,
                    "capture_bodies": False,
                    "engine": "playwright",
                    "label": "live-playwright",
                },
            )
            assert pw_acq.status_code == 202, pw_acq.text
            pw_vid = pw_acq.json()["project_version_id"]
            pw_task = _poll_task(client, api_url, headers, pw_acq.json()["task_id"], timeout=45.0)
            assert pw_task["status"] in {"completed", "partial"}

            # Check whether Playwright Chromium launched cleanly on this host
            pw_result = json.loads(pw_task["result_json"]) if pw_task.get("result_json") else {}
            if pw_result.get("engine") == "playwright" and pw_result.get("pages_visited", 0) >= 1:
                pw_ep_check = client.get(
                    f"{api_url}/api/projects/{pid}/versions/{pw_vid}/endpoints",
                    headers=headers,
                )
                assert pw_ep_check.status_code == 200
                pw_obs_urls = [r["url"] for r in pw_ep_check.json()["observed_requests"]]
                assert any("/api/products" in u for u in pw_obs_urls)
                assert any("/api/users/42/profile" in u for u in pw_obs_urls)

            # 2C. Also capture /api/debug/config on a version to test observed debug + auth-diff
            dbg_acq = client.post(
                f"{api_url}/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": f"{target.base_url}/api/debug/config",
                        "allowed_hosts": ["127.0.0.1"],
                        "max_depth": 1,
                        "max_pages": 5,
                        "max_requests": 20,
                        "request_rate_per_second": 50.0,
                        "authorization_confirmed": True,
                    },
                    "allow_local_targets": True,
                    "capture_bodies": False,
                    "engine": "http",
                    "label": "live-debug-probe",
                },
            )
            assert dbg_acq.status_code == 202
            dbg_vid = dbg_acq.json()["project_version_id"]
            assert _poll_task(client, api_url, headers, dbg_acq.json()["task_id"])["status"] in {"completed", "partial"}

            # Trigger full analysis on both HTTP version and debug probe version
            for target_vid in (http_vid, dbg_vid):
                ana = client.post(
                    f"{api_url}/api/projects/{pid}/versions/{target_vid}/analyze",
                    headers=headers,
                    json={"stages": ["code", "endpoints", "security", "dependencies"]},
                )
                assert ana.status_code == 202
                ana_res = _poll_task(client, api_url, headers, ana.json()["task_id"])
                assert ana_res["status"] == "completed"

            # --- R1 & R2 Verification on HTTP capture version ---
            vroot = data_dir / "projects" / pid / "versions" / http_vid
            src = vroot / "source"
            assert (src / "pages" / "index.html").is_file()
            assert (src / "pages" / "login" / "index.html").is_file()
            assert (src / "pages" / "dashboard" / "index.html").is_file()
            assert (src / "pages" / "products" / "index.html").is_file()
            assert (src / "pages" / "admin" / "index.html").is_file()
            assert any((src / "pages").glob("products__q_*/index.html"))
            assert (src / "assets" / "scripts" / "static" / "js" / "app.min.js").is_file()
            assert (src / "assets" / "scripts" / "static" / "js" / "vendor.min.js").is_file()
            assert (src / "assets" / "scripts" / "static" / "js" / "missing.min.js").is_file()
            assert (src / "assets" / "scripts" / "static" / "js" / "clean.js").is_file()
            assert (src / "assets" / "styles" / "static" / "css" / "app.css").is_file()
            assert (src / "assets" / "images" / "static" / "img" / "logo.png").is_file()
            assert (src / "assets" / "fonts" / "static" / "fonts" / "mono.woff2").is_file()
            assert (src / "source-maps" / "raw" / "static" / "js" / "app.min.js.map").is_file()
            assert (src / "source-maps" / "extracted" / "app.min.js" / "src" / "app.js").is_file()
            assert (src / "routes" / "frontend-routes.json").is_file()
            assert (src / "api-endpoints" / "observed-apis.json").is_file()
            assert (src / "reconstruction-manifest.json").is_file()
            assert (vroot / "derived" / "deobfuscated" / "assets" / "scripts" / "static" / "js" / "app.min.js").is_file()

            # Verify original app.min.js SHA-256 unchanged vs artifact metadata
            app_js_rel = "source/assets/scripts/static/js/app.min.js"
            orig_bytes = (src / "assets" / "scripts" / "static" / "js" / "app.min.js").read_bytes()
            orig_sha = hashlib.sha256(orig_bytes).hexdigest()

            art_orig = client.get(
                f"{api_url}/api/projects/{pid}/versions/{http_vid}/artifact",
                headers=headers,
                params={"path": app_js_rel, "view": "original"},
            )
            assert art_orig.status_code == 200
            assert art_orig.json()["artifact"]["sha256"] == orig_sha
            assert art_orig.json()["is_beautified"] is False

            art_pretty = client.get(
                f"{api_url}/api/projects/{pid}/versions/{http_vid}/artifact",
                headers=headers,
                params={"path": app_js_rel, "view": "beautified"},
            )
            assert art_pretty.status_code == 200
            assert art_pretty.json()["is_beautified"] is True
            assert art_pretty.json()["total_lines"] > art_orig.json()["total_lines"]

            # Verify SQLite state: authorization_confirmed_at, source_map_status, blocked redirect, no bodies, no secret leakage
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            try:
                scope_row = conn.execute(
                    "SELECT authorization_confirmed_at FROM acquisition_scopes WHERE acquisition_run_id = ?",
                    (http_run_id,),
                ).fetchone()
                assert scope_row is not None and scope_row["authorization_confirmed_at"]

                sm_rows = conn.execute(
                    "SELECT relative_path, source_map_exposed, source_map_status FROM artifacts WHERE project_version_id = ?",
                    (http_vid,),
                ).fetchall()
                sm_by_path = {r["relative_path"]: r for r in sm_rows if r["relative_path"]}
                assert sm_by_path["source/assets/scripts/static/js/app.min.js"]["source_map_status"] == "retrieved_valid"
                assert sm_by_path["source/assets/scripts/static/js/app.min.js"]["source_map_exposed"] == 1
                assert sm_by_path["source/assets/scripts/static/js/vendor.min.js"]["source_map_status"] == "blocked_by_scope"
                assert sm_by_path["source/assets/scripts/static/js/vendor.min.js"]["source_map_exposed"] == 1
                assert sm_by_path["source/assets/scripts/static/js/missing.min.js"]["source_map_status"] == "referenced_unavailable"
                assert sm_by_path["source/assets/scripts/static/js/missing.min.js"]["source_map_exposed"] == 1
                assert sm_by_path["source/assets/scripts/static/js/clean.js"]["source_map_status"] == "not_referenced"
                assert sm_by_path["source/assets/scripts/static/js/clean.js"]["source_map_exposed"] == 0

                blocked_obs = conn.execute(
                    "SELECT url FROM observed_requests WHERE project_version_id = ? AND was_blocked_by_scope = 1",
                    (http_vid,),
                ).fetchall()
                assert any("external-blocked.example" in r["url"] for r in blocked_obs)

                bodies = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM observed_requests WHERE project_version_id = ? AND response_body_artifact_id IS NOT NULL",
                    (http_vid,),
                ).fetchone()
                assert bodies["cnt"] == 0

                # Secret cookie & hardcoded debug key must never appear unredacted in DB or FTS5
                for tbl in ("observed_requests", "acquisition_events", "findings", "evidence", "search_index_fts"):
                    dump = json.dumps([dict(r) for r in conn.execute(f"SELECT * FROM {tbl}").fetchall()])
                    assert "SUPER_SECRET_COOKIE_VALUE_123" not in dump, f"Unredacted cookie in {tbl}"
                    if tbl == "search_index_fts":
                        assert "phx_test_debug_key_9911" not in dump, "Unredacted INTERNAL_DEBUG_KEY in search_index_fts"
            finally:
                conn.close()

            # Check logs do not contain secret cookie
            for log_file in data_dir.rglob("*.log"):
                assert "SUPER_SECRET_COOKIE_VALUE_123" not in log_file.read_text(encoding="utf-8", errors="replace")

            # --- R3 Manual Inspection APIs ---
            tree_resp = client.get(f"{api_url}/api/projects/{pid}/versions/{http_vid}/tree", headers=headers)
            assert tree_resp.status_code == 200
            top_names = {n["name"] for n in tree_resp.json()["tree"]}
            assert {"pages", "assets", "source-maps", "routes", "api-endpoints", "reconstruction-manifest.json"}.issubset(top_names)

            search_resp = client.get(
                f"{api_url}/api/projects/{pid}/versions/{http_vid}/search",
                headers=headers,
                params={"q": "submitCheckoutOrder"},
            )
            assert search_resp.status_code == 200
            assert len(search_resp.json()["results"]) >= 1

            # Verify secret redaction in FTS5 search: raw secret returns 0 hits, key name returns redacted excerpt
            secret_search = client.get(
                f"{api_url}/api/projects/{pid}/versions/{http_vid}/search",
                headers=headers,
                params={"q": "phx_test_debug_key_9911"},
            )
            assert secret_search.status_code == 200
            assert len(secret_search.json()["results"]) == 0

            key_search = client.get(
                f"{api_url}/api/projects/{pid}/versions/{http_vid}/search",
                headers=headers,
                params={"q": "INTERNAL_DEBUG_KEY"},
            )
            assert key_search.status_code == 200
            key_hits = key_search.json()["results"]
            assert len(key_hits) >= 1
            assert any("[REDACTED]" in h["excerpt"] and "phx_test_debug_key_9911" not in h["excerpt"] for h in key_hits)

            sym_resp = client.get(f"{api_url}/api/projects/{pid}/versions/{http_vid}/symbols", headers=headers)
            assert sym_resp.status_code == 200
            sym_names = {s["name"] for s in sym_resp.json()["symbols"]}
            assert {"renderSearchResults", "loadAdminPanel", "submitCheckoutOrder"}.issubset(sym_names)

            ep_resp = client.get(f"{api_url}/api/projects/{pid}/versions/{http_vid}/endpoints", headers=headers)
            assert ep_resp.status_code == 200
            ep_data = ep_resp.json()
            assert len(ep_data["frontend_routes"]) >= 4
            assert any(e["path_pattern"] == "/api/orders/checkout" and e["discovery_source"] == "inferred" for e in ep_data["api_endpoints"])
            # Static JS fetch("/api/orders/checkout") must NOT fabricate observed_requests
            assert not any("/api/orders/checkout" in r["url"] for r in ep_data["observed_requests"])

            # Auth-diff & /api/debug/config on dbg_vid
            dbg_ep = client.get(f"{api_url}/api/projects/{pid}/versions/{dbg_vid}/endpoints", headers=headers)
            assert dbg_ep.status_code == 200
            assert any(e["path_pattern"] == "/api/debug/config" for e in dbg_ep.json()["api_endpoints"])

            dbg_auth_diff = client.get(f"{api_url}/api/projects/{pid}/versions/{dbg_vid}/auth-diff", headers=headers)
            assert dbg_auth_diff.status_code == 200
            assert any(
                g["resource_prefix"] == "/api/debug" and g["review_status"] == "potential_inconsistency"
                for g in dbg_auth_diff.json()["groups"]
            )

            # Findings lifecycle + audit notes + honest Markdown & JSON report export
            f_resp = client.get(f"{api_url}/api/projects/{pid}/versions/{http_vid}/findings", headers=headers)
            assert f_resp.status_code == 200
            findings = f_resp.json()["findings"]
            assert all(f["status"] == "new" for f in findings)
            target_f = findings[0]

            patch_f = client.patch(
                f"{api_url}/api/findings/{target_f['id']}",
                headers=headers,
                json={"status": "confirmed", "verification_notes": "Confirmed during E2E acceptance test."},
            )
            assert patch_f.status_code == 200
            assert patch_f.json()["status"] == "confirmed"

            note_f = client.post(
                f"{api_url}/api/findings/{target_f['id']}/notes",
                headers=headers,
                json={"note_type": "verification", "content": "Verified line-level evidence."},
            )
            assert note_f.status_code == 201

            rep_md = client.post(
                f"{api_url}/api/projects/{pid}/versions/{http_vid}/reports",
                headers=headers,
                json={"format": "markdown"},
            )
            assert rep_md.status_code == 200
            md_content = rep_md.json()["content"]
            assert "does NOT contain private server-side source code" in md_content
            assert "SUPER_SECRET_COOKIE_VALUE_123" not in md_content
            assert "phx_test_debug_key_9911" not in md_content

            rep_json = client.post(
                f"{api_url}/api/projects/{pid}/versions/{http_vid}/reports",
                headers=headers,
                json={"format": "json"},
            )
            assert rep_json.status_code == 200
            json_report = json.loads(rep_json.json()["content"])
            assert json_report["scope_and_limitations"]["acquisition_mode"] == "live_web"
            assert len(json_report["manually_confirmed_findings"]) == 1

            # --- R3 Built-in AgentSecurityInspector Ground-Truth Rubric ---
            agent_http = client.post(
                f"{api_url}/api/projects/{pid}/versions/{http_vid}/agent/inspect",
                headers=headers,
            )
            assert agent_http.status_code == 200
            agent_report = agent_http.json()
            assert "does NOT recover private server-side source code" in agent_report["limitations_notice"]
            _assert_gt01_to_gt05_and_source_map(agent_report["discovered_issues"])

            agent_dbg = client.post(
                f"{api_url}/api/projects/{pid}/versions/{dbg_vid}/agent/inspect",
                headers=headers,
            )
            assert agent_dbg.status_code == 200
            dbg_issues = agent_dbg.json()["discovered_issues"]
            assert any("/api/debug/config" in (i.get("endpoint") or "") or "/api/debug" in (i.get("endpoint") or "") for i in dbg_issues)

            # --- R3 MCP Server Subprocess Enforcement & Ground-Truth Read-Only Tool Inspection ---
            # 1. Disabled by default -> tools/list and tools/call rejected (-32003)
            prof_default = client.get(f"{api_url}/api/projects/{pid}/mcp-profiles", headers=headers)
            assert prof_default.status_code == 200
            assert prof_default.json()["profiles"][0]["enabled"] == 0

            mcp_disabled = _run_mcp_stdio(
                project_id=pid,
                data_dir=data_dir,
                db_path=db_path,
                messages=[
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_projects", "arguments": {}}},
                ],
            )
            assert mcp_disabled[0]["error"]["code"] == -32003
            assert mcp_disabled[1]["error"]["code"] == -32003

            # 2. Enable read_only profile via REST API
            prof_enable = client.put(
                f"{api_url}/api/projects/{pid}/mcp-profiles",
                headers=headers,
                json={"enabled": True, "access_mode": "read_only", "allowed_tools": list(_READ_ONLY_MCP_TOOLS)},
            )
            assert prof_enable.status_code == 200
            assert prof_enable.json()["enabled"] == 1

            # 3. Call MCP stdio JSON-RPC against downloaded live version + debug probe version + isolation checks
            mcp_out = _run_mcp_stdio(
                project_id=pid,
                data_dir=data_dir,
                db_path=db_path,
                messages=[
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_findings", "arguments": {"project_id": pid, "version_id": http_vid}}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_artifact", "arguments": {"project_id": pid, "version_id": http_vid, "relative_path": "source/source-maps/extracted/app.min.js/src/app.js", "view": "original", "start_line": 1, "end_line": 60}}},
                    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_auth_diff", "arguments": {"project_id": pid, "version_id": dbg_vid}}},
                    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "list_findings", "arguments": {"project_id": pid, "version_id": dbg_vid}}},
                    # Cross-project isolation check
                    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "get_project_overview", "arguments": {"project_id": other_pid}}},
                    # Write / non-allowlisted tool rejection
                    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "delete_project", "arguments": {"project_id": pid}}},
                ],
            )
            assert mcp_out[0]["result"]["serverInfo"]["name"] == "phoenix-recon-mcp"
            assert tuple(t["name"] for t in mcp_out[1]["result"]["tools"]) == _READ_ONLY_MCP_TOOLS

            mcp_findings = mcp_out[2]["result"]["structuredContent"]["findings"]
            mcp_rule_ids = {f["rule_id"] for f in mcp_findings}
            assert {
                "phoenix.info_exposure.hardcoded_secret",
                "phoenix.access_control.client_side_role_check",
                "phoenix.xss.dom_sink",
                "phoenix.logic.client_price_trust",
                "phoenix.idor.client_object_ref_pattern",
                "phoenix.info_exposure.source_map_exposed",
            }.issubset(mcp_rule_ids)
            for mf in mcp_findings:
                assert len(mf["evidence"]) >= 1
                assert mf["evidence"][0]["content_path"]
                assert int(mf["evidence"][0]["line_start"] or 0) >= 1

            # Secret redaction in MCP read_artifact
            mcp_src_text = mcp_out[3]["result"]["structuredContent"]["content"]
            assert "submitCheckoutOrder" in mcp_src_text
            assert "phx_test_debug_key_9911" not in mcp_src_text

            # Debug endpoint & auth-diff surfaced via MCP
            mcp_dbg_auth = mcp_out[4]["result"]["structuredContent"]["groups"]
            assert any(g["resource_prefix"] == "/api/debug" and g["review_status"] == "potential_inconsistency" for g in mcp_dbg_auth)
            mcp_dbg_findings = mcp_out[5]["result"]["structuredContent"]["findings"]
            assert any(f["rule_id"] == "phoenix.live.debug_endpoint_exposed" for f in mcp_dbg_findings)

            # Cross-project & write tool rejections
            assert mcp_out[6]["error"]["code"] == -32003
            assert mcp_out[7]["error"]["code"] == -32003


# ---------------------------------------------------------------------------
# 3. Mode 1 Local-Directory & ZIP Acquisition + Analysis (Without Mutating Fixture)
# ---------------------------------------------------------------------------


def test_e2e_mode1_local_dir_and_zip_express_analysis_preserves_fixture(tmp_path: Path) -> None:
    before_snapshot = _dir_snapshot(_SAMPLE_EXPRESS_DIR)

    # Create a ZIP copy from express_app inside tmp_path
    zip_path = tmp_path / "express_app_bundle.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(_SAMPLE_EXPRESS_DIR.rglob("*")):
            if file_path.is_file():
                zf.write(file_path, arcname=file_path.relative_to(_SAMPLE_EXPRESS_DIR).as_posix())

    data_dir = tmp_path / "PhoenixData_Mode1"
    data_dir.mkdir(parents=True, exist_ok=True)

    with _running_loopback_server(data_dir) as (api_url, token, _proc, _db_path):
        headers = {"X-Phoenix-Token": token}
        with httpx.Client(timeout=20.0) as client:
            for mode, source_ref, label in (
                ("local_directory", str(_SAMPLE_EXPRESS_DIR), "express-dir"),
                ("zip", str(zip_path), "express-zip"),
            ):
                proj = client.post(
                    f"{api_url}/api/projects",
                    headers=headers,
                    json={"name": f"Mode1 {mode}", "origin_type": mode},
                )
                assert proj.status_code == 201
                pid = proj.json()["id"]

                acq = client.post(
                    f"{api_url}/api/projects/{pid}/acquire/source",
                    headers=headers,
                    json={"mode": mode, "source_ref": source_ref, "label": label},
                )
                assert acq.status_code == 202
                vid = acq.json()["project_version_id"]
                assert _poll_task(client, api_url, headers, acq.json()["task_id"])["status"] == "completed"

                ana = client.post(
                    f"{api_url}/api/projects/{pid}/versions/{vid}/analyze",
                    headers=headers,
                    json={"stages": ["code", "endpoints", "security", "dependencies"]},
                )
                assert ana.status_code == 202
                assert _poll_task(client, api_url, headers, ana.json()["task_id"])["status"] == "completed"

                findings = client.get(
                    f"{api_url}/api/projects/{pid}/versions/{vid}/findings",
                    headers=headers,
                ).json()["findings"]
                cats = {f["category"] for f in findings}
                rules = {f["rule_id"] for f in findings}
                assert {
                    "injection",
                    "xss",
                    "idor_bola",
                    "access_control",
                    "ssrf",
                    "path_traversal",
                    "authentication",
                    "session",
                    "cryptography",
                    "other",
                }.issubset(cats)
                assert "phoenix.injection.sqli_concat" in rules
                assert "phoenix.injection.command_exec" in rules
                assert "phoenix.idor.missing_ownership_check" in rules
                assert "phoenix.xss.dom_sink" in rules
                assert "phoenix.logic.client_price_trust" in rules
                assert "phoenix.access_control.missing_auth_middleware" in rules

                auth_diff = client.get(
                    f"{api_url}/api/projects/{pid}/versions/{vid}/auth-diff",
                    headers=headers,
                ).json()["groups"]
                admin_group = next(
                    g for g in auth_diff if g["resource_prefix"] == "/api/admin" and g["review_status"] == "potential_inconsistency"
                )
                mw_names = [
                    mw["middleware_name"]
                    for mw_list in admin_group["middleware_by_endpoint"].values()
                    for mw in mw_list
                ]
                assert "requireAuth" in mw_names and "requireAdmin" in mw_names

                deps = client.get(
                    f"{api_url}/api/projects/{pid}/versions/{vid}/dependencies",
                    headers=headers,
                ).json()
                pkg_names = {d["package_name"] for d in deps["dependencies"]}
                assert {"express", "lodash", "jsonwebtoken", "axios", "minimist"}.issubset(pkg_names)
                assert len(deps["advisories"]) >= 3

    after_snapshot = _dir_snapshot(_SAMPLE_EXPRESS_DIR)
    assert after_snapshot == before_snapshot, "Original express_app fixture directory was modified!"


# ---------------------------------------------------------------------------
# 4. Graceful Error-Handling Verification via Real Loopback API
# ---------------------------------------------------------------------------


def test_e2e_graceful_error_handling_invalid_unreachable_404_500_timeout_and_cancel(tmp_path: Path) -> None:
    data_dir = tmp_path / "PhoenixData_Errors"
    data_dir.mkdir(parents=True, exist_ok=True)

    with ControlledTargetServer() as target, _running_loopback_server(data_dir) as (
        api_url,
        token,
        _proc,
        _db_path,
    ):
        headers = {"X-Phoenix-Token": token}
        with httpx.Client(timeout=20.0) as client:
            proj = client.post(
                f"{api_url}/api/projects",
                headers=headers,
                json={"name": "Error Handling E2E", "origin_type": "live_web"},
            )
            assert proj.status_code == 201
            pid = proj.json()["id"]

            # 1. Invalid URLs -> synchronous 400 validation error envelope
            for bad_url in ("not-a-url", "javascript:alert(1)", "ftp://example.com/resource"):
                r_bad = client.post(
                    f"{api_url}/api/projects/{pid}/acquire/live",
                    headers=headers,
                    json={
                        "scope": {
                            "root_url": bad_url,
                            "allowed_hosts": ["example.com"],
                            "authorization_confirmed": True,
                        },
                        "engine": "http",
                    },
                )
                assert r_bad.status_code == 400, f"Expected 400 for {bad_url!r}, got {r_bad.status_code}"
                assert r_bad.json()["error"]["code"] == "validation_error"

            # 2. Unreachable target -> graceful failed task
            r_unreach = client.post(
                f"{api_url}/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": "http://127.0.0.1:1/",
                        "allowed_hosts": ["127.0.0.1"],
                        "max_pages": 2,
                        "max_requests": 5,
                        "authorization_confirmed": True,
                    },
                    "allow_local_targets": True,
                    "engine": "http",
                },
            )
            assert r_unreach.status_code == 202
            t_unreach = _poll_task(client, api_url, headers, r_unreach.json()["task_id"])
            assert t_unreach["status"] == "failed"

            # 3. HTTP 404 & HTTP 500 -> graceful completion/failure without crash
            r_404 = client.post(
                f"{api_url}/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": f"{target.base_url}/does-not-exist-404",
                        "allowed_hosts": ["127.0.0.1"],
                        "authorization_confirmed": True,
                    },
                    "allow_local_targets": True,
                    "engine": "http",
                },
            )
            assert r_404.status_code == 202
            t_404 = _poll_task(client, api_url, headers, r_404.json()["task_id"])
            assert t_404["status"] in {"failed", "partial", "completed"}
            ep_404 = client.get(
                f"{api_url}/api/projects/{pid}/versions/{r_404.json()['project_version_id']}/endpoints",
                headers=headers,
            ).json()
            assert any(o["response_status"] == 404 for o in ep_404["observed_requests"])

            r_500 = client.post(
                f"{api_url}/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": f"{target.base_url}/error-500",
                        "allowed_hosts": ["127.0.0.1"],
                        "authorization_confirmed": True,
                    },
                    "allow_local_targets": True,
                    "engine": "http",
                },
            )
            assert r_500.status_code == 202
            t_500 = _poll_task(client, api_url, headers, r_500.json()["task_id"])
            assert t_500["status"] == "failed"

            # 4. Request / duration timeout on /slow
            r_timeout = client.post(
                f"{api_url}/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": f"{target.base_url}/slow",
                        "allowed_hosts": ["127.0.0.1"],
                        "max_duration_seconds": 1,
                        "authorization_confirmed": True,
                    },
                    "allow_local_targets": True,
                    "engine": "http",
                },
            )
            assert r_timeout.status_code == 202
            t_timeout = _poll_task(client, api_url, headers, r_timeout.json()["task_id"])
            assert t_timeout["status"] in {"completed", "partial", "failed"}

            # 5. Mid-capture task cancellation on /slow
            r_cancel_acq = client.post(
                f"{api_url}/api/projects/{pid}/acquire/live",
                headers=headers,
                json={
                    "scope": {
                        "root_url": f"{target.base_url}/slow",
                        "allowed_hosts": ["127.0.0.1"],
                        "max_duration_seconds": 15,
                        "authorization_confirmed": True,
                    },
                    "allow_local_targets": True,
                    "engine": "http",
                },
            )
            assert r_cancel_acq.status_code == 202
            cancel_tid = r_cancel_acq.json()["task_id"]
            time.sleep(0.2)
            c_resp = client.post(f"{api_url}/api/tasks/{cancel_tid}/cancel", headers=headers)
            assert c_resp.status_code == 200
            t_cancelled = _poll_task(client, api_url, headers, cancel_tid)
            assert t_cancelled["status"] in {"cancelled", "partial", "completed"}

            # Server remains healthy after all error scenarios
            assert client.get(f"{api_url}/api/health").status_code == 200


# ---------------------------------------------------------------------------
# 5. Repository Hygiene & Isolated Environment Verification
# ---------------------------------------------------------------------------


def test_e2e_repository_hygiene_and_isolated_environment() -> None:
    # Verify running inside project-local .venv
    venv_dir = (_REPO_ROOT / ".venv").resolve()
    assert venv_dir.is_dir()
    assert Path(sys.executable).resolve().is_relative_to(venv_dir)
    assert (_REPO_ROOT / ".env.example").is_file()
    assert (_REPO_ROOT / ".gitignore").is_file()

    if not (_REPO_ROOT / ".git").exists():
        pytest.skip("Repository is not git-initialized.")

    git_exe = shutil.which("git")
    assert git_exe is not None

    targets_to_ignore = [*_REFERENCE_DOCS, ".env"]
    chk = subprocess.run(
        [git_exe, "-C", str(_REPO_ROOT), "check-ignore", "-v", *targets_to_ignore],
        capture_output=True,
        text=True,
        timeout=10.0,
    )
    assert chk.returncode == 0, f"git check-ignore failed: {chk.stderr}"
    for item in targets_to_ignore:
        assert item in chk.stdout, f"{item!r} was not matched by .gitignore"

    st = subprocess.run(
        [git_exe, "-C", str(_REPO_ROOT), "status", "--short"],
        capture_output=True,
        text=True,
        timeout=10.0,
    )
    assert st.returncode == 0
    status_paths = {ln[3:].strip().strip('"') for ln in st.stdout.splitlines() if len(ln) >= 4}
    for item in targets_to_ignore:
        assert item not in status_paths, f"Ignored file {item!r} appeared in git status!"
