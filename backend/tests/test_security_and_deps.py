"""Tests for M2 SecurityAnalysisService, DependencyAnalysisService, ReportingService, and Live Ground-Truth."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from backend.application.code_intel import CodeIntelligenceService
from backend.application.dependency_analysis import DependencyAnalysisService
from backend.application.endpoint_intel import EndpointIntelligenceService
from backend.application.live_capture import LiveCaptureService
from backend.application.projects import ProjectService
from backend.application.reporting import ReportingService
from backend.application.security_analysis import SecurityAnalysisService
from backend.application.source_acquisition import SourceAcquisitionService
from backend.core.security import REDACTED
from backend.domain.enums import (
    AdvisoryFreshness,
    AuditNoteType,
    FindingCategory,
    FindingConfidence,
    FindingSeverity,
    FindingStatus,
    OriginType,
)
from backend.domain.models import ScopeConfigDTO
from backend.infrastructure.db import DatabaseManager
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager
from backend.tests.fixtures.test_target_app import ControlledTargetServer

_SAMPLE_APPS_DIR = Path(__file__).resolve().parent / "fixtures" / "sample_apps"


def test_security_analysis_express_and_flask_categories_dedup_and_lifecycle(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    ep_svc = EndpointIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    sec = SecurityAnalysisService(db_manager, storage_manager, project_service=projects, fts=fts_service)

    # 1. Express sample app
    exp_proj = projects.create_project(name="Express Sec", origin_type=OriginType.LOCAL_DIRECTORY.value)
    exp_acq = acq.acquire_source(
        exp_proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(_SAMPLE_APPS_DIR / "express_app"),
    )
    exp_vid = exp_acq["project_version_id"]
    code.analyze_version(exp_proj.id, exp_vid)
    ep_svc.analyze_endpoints(exp_proj.id, exp_vid)
    sec_res = sec.analyze_security(exp_proj.id, exp_vid, use_semgrep=False)
    assert sec_res["findings_created"] >= 10

    findings = sec.list_findings(exp_proj.id, exp_vid)
    assert all(f.status == FindingStatus.NEW.value for f in findings)
    assert all(f.detector == "phoenix_static" for f in findings)

    categories = {f.category for f in findings}
    expected_cats = {
        FindingCategory.INJECTION.value,
        FindingCategory.XSS.value,
        FindingCategory.ACCESS_CONTROL.value,
        FindingCategory.IDOR_BOLA.value,
        FindingCategory.AUTHENTICATION.value,
        FindingCategory.SESSION.value,
        FindingCategory.CRYPTOGRAPHY.value,
        FindingCategory.SSRF.value,
        FindingCategory.PATH_TRAVERSAL.value,
        FindingCategory.OTHER.value,  # business-logic price/discount trust
    }
    assert expected_cats.issubset(categories)

    # Verify secret redaction in evidence
    all_ev_summaries = " ".join(ev.summary for f in findings for ev in f.evidence)
    assert "hardcoded_express_jwt_secret_123" not in all_ev_summaries

    # Verify missing auth middleware finding for POST /api/admin/delete
    assert any(
        f.rule_id == "phoenix.access_control.missing_auth_middleware"
        and "/api/admin/delete" in f.title
        for f in findings
    )

    # Verify deduplication preserves user status & audit notes across repeat scans
    target_finding = findings[0]
    sec.update_finding_status(
        target_finding.id,
        status=FindingStatus.CONFIRMED.value,
        verification_notes="Confirmed via manual code review.",
    )
    sec.add_audit_note(
        target_finding.id,
        note_type=AuditNoteType.VERIFICATION.value,
        content="Verified exploitable path.",
    )

    sec_res2 = sec.analyze_security(exp_proj.id, exp_vid, use_semgrep=False)
    assert sec_res2["findings_created"] == 0
    assert sec_res2["findings_updated"] >= 10

    reloaded = sec.get_finding_detail(exp_proj.id, exp_vid, target_finding.id)
    assert reloaded.status == FindingStatus.CONFIRMED.value
    assert reloaded.verification_notes == "Confirmed via manual code review."
    assert len(reloaded.notes) == 1
    assert reloaded.notes[0].content == "Verified exploitable path."

    # Verify manual finding creation + lifecycle transitions
    manual = sec.create_manual_finding(
        exp_proj.id,
        exp_vid,
        title="Manual Race Condition in Checkout",
        category=FindingCategory.OTHER.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.HIGH.value,
        description="Parallel requests bypass balance check.",
    )
    assert manual.detector == "manual"
    assert manual.status == FindingStatus.NEW.value
    resolved = sec.update_finding_status(manual.id, status=FindingStatus.RESOLVED.value)
    assert resolved.resolved_at is not None

    # 2. Flask sample app
    fl_proj = projects.create_project(name="Flask Sec", origin_type=OriginType.LOCAL_DIRECTORY.value)
    fl_acq = acq.acquire_source(
        fl_proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(_SAMPLE_APPS_DIR / "flask_app"),
    )
    fl_vid = fl_acq["project_version_id"]
    code.analyze_version(fl_proj.id, fl_vid)
    ep_svc.analyze_endpoints(fl_proj.id, fl_vid)
    sec.analyze_security(fl_proj.id, fl_vid, use_semgrep=False)
    fl_findings = sec.list_findings(fl_proj.id, fl_vid)
    fl_cats = {f.category for f in fl_findings}
    assert {
        FindingCategory.INJECTION.value,
        FindingCategory.SSRF.value,
        FindingCategory.PATH_TRAVERSAL.value,
        FindingCategory.CRYPTOGRAPHY.value,
        FindingCategory.DESERIALIZATION.value,
        FindingCategory.IDOR_BOLA.value,
        FindingCategory.ACCESS_CONTROL.value,
        FindingCategory.INFORMATION_EXPOSURE.value,
        FindingCategory.OTHER.value,
    }.issubset(fl_cats)


def test_m2_pipeline_over_live_captured_target_gt01_to_gt05_and_reporting(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    live = LiveCaptureService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    ep_svc = EndpointIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    sec = SecurityAnalysisService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    deps = DependencyAnalysisService(db_manager, storage_manager, project_service=projects)
    rep = ReportingService(
        db_manager,
        storage_manager,
        project_service=projects,
        endpoint_service=ep_svc,
        security_service=sec,
        dependency_service=deps,
    )

    proj = projects.create_project(name="Live M2 Target", origin_type=OriginType.LIVE_WEB.value)
    with ControlledTargetServer() as server:
        # Visit root and also probe /api/admin/users and /api/debug/config passively via allowed capture
        cap = live.capture_live(
            proj.id,
            scope=ScopeConfigDTO(
                root_url=f"{server.base_url}/",
                allowed_hosts=["127.0.0.1"],
                authorization_confirmed=True,
                max_depth=2,
                max_pages=20,
                max_requests=100,
                request_rate_per_second=50.0,
            ),
            allow_local_targets=True,
            engine="http",
        )
        vid = cap["project_version_id"]

    code.analyze_version(proj.id, vid)
    ep_svc.analyze_endpoints(proj.id, vid)
    sec.analyze_security(proj.id, vid, use_semgrep=False)
    deps.analyze_dependencies(proj.id, vid)

    findings = sec.list_findings(proj.id, vid)
    rule_ids = {f.rule_id for f in findings}

    # Verify GT-01..GT-05 + exposed source map informational finding
    assert "phoenix.info_exposure.hardcoded_secret" in rule_ids  # GT-01
    assert "phoenix.access_control.client_side_role_check" in rule_ids  # GT-02
    assert "phoenix.xss.dom_sink" in rule_ids  # GT-03
    assert "phoenix.logic.client_price_trust" in rule_ids  # GT-04
    assert "phoenix.idor.client_object_ref_pattern" in rule_ids  # GT-05
    assert "phoenix.info_exposure.source_map_exposed" in rule_ids

    sm_findings = [f for f in findings if f.rule_id == "phoenix.info_exposure.source_map_exposed"]
    assert all(f.severity == FindingSeverity.INFORMATIONAL.value for f in sm_findings)

    # GT-01 secret value must be redacted in persisted evidence
    secret_finding = next(f for f in findings if f.rule_id == "phoenix.info_exposure.hardcoded_secret")
    assert len(secret_finding.evidence) >= 1
    assert "phx_test_debug_key_9911" not in secret_finding.evidence[0].summary
    assert REDACTED in secret_finding.evidence[0].summary

    # Confirm one finding manually and ensure reports separate Manually Confirmed vs Automated Candidates
    sec.update_finding_status(
        secret_finding.id,
        status=FindingStatus.CONFIRMED.value,
        verification_notes="Verified exposed INTERNAL_DEBUG_KEY in extracted source map.",
    )

    md_report = rep.generate_report(proj.id, vid, format="markdown")
    json_report = rep.generate_report(proj.id, vid, format="json")

    assert md_report["report_path"].startswith("derived/reports/")
    assert json_report["report_path"].startswith("derived/reports/")

    md_text = md_report["content"]
    assert "## Scope & Reconstruction Limitations" in md_text
    assert "does NOT contain private server-side source code" in md_text
    assert "## Manually Confirmed Findings" in md_text
    assert "## Automated Candidates" in md_text
    assert "phx_test_debug_key_9911" not in md_text

    # Ensure confirmed finding appears in Manually Confirmed section and NOT under Automated Candidates
    confirmed_section, candidates_section = md_text.split("## Automated Candidates", 1)
    assert "Hardcoded API Key, Secret, or Debug Credential" in confirmed_section
    assert "Hardcoded API Key, Secret, or Debug Credential" not in candidates_section

    parsed_json = json.loads(json_report["content"])
    assert parsed_json["scope_and_limitations"]["acquisition_mode"] == "live_web"
    assert parsed_json["advisory_freshness"] == AdvisoryFreshness.OFFLINE.value
    assert len(parsed_json["manually_confirmed_findings"]) == 1
    assert len(parsed_json["automated_candidates"]) >= 5


def test_dependency_analysis_all_ecosystems_and_freshness_states(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    deps = DependencyAnalysisService(db_manager, storage_manager, project_service=projects)

    # Acquire Express + Flask + Polyglot manifests in one combined temp directory?
    # Better: test Express (npm), Flask (pypi), Polyglot (maven + composer)
    exp_proj = projects.create_project(name="Deps Multi", origin_type=OriginType.LOCAL_DIRECTORY.value)
    exp_res = acq.acquire_source(
        exp_proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(_SAMPLE_APPS_DIR / "express_app"),
    )
    exp_vid = exp_res["project_version_id"]

    # Offline mode (default)
    res_off = deps.analyze_dependencies(exp_proj.id, exp_vid, online_advisories=False)
    assert res_off["freshness"] == AdvisoryFreshness.OFFLINE.value
    assert res_off["dependencies_found"] >= 4
    assert res_off["advisories_matched"] >= 3

    listing_off = deps.list_dependencies(exp_proj.id, exp_vid)
    assert listing_off["freshness"] == AdvisoryFreshness.OFFLINE.value
    pkg_names = {d["package_name"] for d in listing_off["dependencies"]}
    assert {"express", "lodash", "jsonwebtoken", "axios", "minimist"}.issubset(pkg_names)
    adv_ids = {a["advisory_id"] for a in listing_off["advisories"]}
    assert "GHSA-35jh-r3h4-6jhm" in adv_ids  # lodash

    # Mock online OSV API -> freshness = 'fresh'
    class _FakeResp:
        status_code = 200

        @staticmethod
        def json() -> dict:
            return {
                "results": [
                    {"vulns": [{"id": "OSV-TEST-LODASH-1", "summary": "Test OSV vuln"}]},
                    {"vulns": []},
                    {"vulns": []},
                    {"vulns": []},
                    {"vulns": []},
                ]
            }

    monkeypatch.setattr(httpx.Client, "post", lambda self, url, json=None: _FakeResp())
    res_on = deps.analyze_dependencies(exp_proj.id, exp_vid, online_advisories=True)
    assert res_on["freshness"] == AdvisoryFreshness.FRESH.value
    listing_on = deps.list_dependencies(exp_proj.id, exp_vid)
    assert listing_on["freshness"] == AdvisoryFreshness.FRESH.value
    assert any(a["advisory_id"] == "OSV-TEST-LODASH-1" for a in listing_on["advisories"])

    # Simulate aged cache (> 24h) -> freshness = 'stale'
    fresh_file = storage_manager.resolve_version_path(
        exp_proj.id, exp_vid, "derived/parsed/dependency_freshness.json"
    )
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh_file.write_text(
        json.dumps({"freshness": "fresh", "last_checked_at": old_ts}),
        encoding="utf-8",
    )
    assert deps.list_dependencies(exp_proj.id, exp_vid)["freshness"] == AdvisoryFreshness.STALE.value

    # Test PyPI (requirements.txt + pyproject.toml)
    fl_proj = projects.create_project(name="Deps PyPI", origin_type=OriginType.LOCAL_DIRECTORY.value)
    fl_res = acq.acquire_source(
        fl_proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(_SAMPLE_APPS_DIR / "flask_app"),
    )
    fl_vid = fl_res["project_version_id"]
    deps.analyze_dependencies(fl_proj.id, fl_vid, online_advisories=False)
    fl_list = deps.list_dependencies(fl_proj.id, fl_vid)
    fl_pkgs = {d["package_name"] for d in fl_list["dependencies"]}
    assert {"flask", "requests", "pyyaml", "django", "urllib3"}.issubset(fl_pkgs)
    assert len(fl_list["advisories"]) >= 4

    # Test Maven (pom.xml) + Composer (composer.json)
    poly_proj = projects.create_project(name="Deps Poly", origin_type=OriginType.LOCAL_DIRECTORY.value)
    poly_res = acq.acquire_source(
        poly_proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(_SAMPLE_APPS_DIR / "polyglot"),
    )
    poly_vid = poly_res["project_version_id"]
    deps.analyze_dependencies(poly_proj.id, poly_vid, online_advisories=False)
    poly_list = deps.list_dependencies(poly_proj.id, poly_vid)
    poly_pkgs = {(d["ecosystem"], d["package_name"]) for d in poly_list["dependencies"]}
    assert ("maven", "org.apache.logging.log4j:log4j-core") in poly_pkgs
    assert ("maven", "com.fasterxml.jackson.core:jackson-databind") in poly_pkgs
    assert ("composer", "guzzlehttp/guzzle") in poly_pkgs
    assert ("composer", "symfony/http-kernel") in poly_pkgs
    assert len(poly_list["advisories"]) >= 4


def test_live_observed_debug_endpoint_and_auth_diff_correlation(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    live = LiveCaptureService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    ep_svc = EndpointIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    sec = SecurityAnalysisService(db_manager, storage_manager, project_service=projects, fts=fts_service)

    proj = projects.create_project(name="Live Debug Auth Diff", origin_type=OriginType.LIVE_WEB.value)
    with ControlledTargetServer() as server:
        # Capture /api/debug/config directly within scope to observe 200 JSON debug endpoint
        cap = live.capture_live(
            proj.id,
            scope=ScopeConfigDTO(
                root_url=f"{server.base_url}/api/debug/config",
                allowed_hosts=["127.0.0.1"],
                authorization_confirmed=True,
                max_depth=1,
                max_pages=5,
                max_requests=20,
                request_rate_per_second=50.0,
            ),
            allow_local_targets=True,
            engine="http",
        )
        vid = cap["project_version_id"]

    code.analyze_version(proj.id, vid)
    ep_svc.analyze_endpoints(proj.id, vid)
    sec.analyze_security(proj.id, vid, use_semgrep=False)

    listing = ep_svc.list_endpoints(proj.id, vid)
    assert any(e["path_pattern"] == "/api/debug/config" for e in listing["api_endpoints"])
    assert any(c["observed_request_id"] is not None for c in listing["correlations"])

    diff = ep_svc.compute_auth_diff(proj.id, vid)
    debug_group = next(g for g in diff["groups"] if g["resource_prefix"] == "/api/debug")
    assert debug_group["review_status"] == "potential_inconsistency"

    findings = sec.list_findings(proj.id, vid)
    assert any(f.rule_id == "phoenix.live.debug_endpoint_exposed" for f in findings)


def test_security_analysis_sqli_precision_multiline_and_indirect_sinks(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
    tmp_path: Path,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    sec = SecurityAnalysisService(db_manager, storage_manager, project_service=projects, fts=fts_service)

    sample_dir = tmp_path / "precision_sample"
    sample_dir.mkdir(parents=True, exist_ok=True)
    (sample_dir / "safe_queries.js").write_text(
        'pool.query("SELECT * FROM orders WHERE total = $1 + $2", [a, b]);\n',
        encoding="utf-8",
    )
    (sample_dir / "safe_queries.py").write_text(
        'cursor.execute("SELECT price + tax FROM items WHERE id = ?", (uid,))\n',
        encoding="utf-8",
    )
    (sample_dir / "multiline_and_indirect.js").write_text(
        """\
function runUnsafeSql(uid) {
  return db.query(
    "SELECT * FROM users " +
    "WHERE id = " + uid
  );
}

function runIndirectSinks(el, payload) {
  el["innerHTML"] = payload;
  window["eval"](payload);
  (0, eval)(payload);
}

function submitMultiLineOrder(id) {
  return fetch("/api/v1/submit", {
    method: "POST",
    body: JSON.stringify({
      id,
      unitPrice: 42
    })
  });
}
""",
        encoding="utf-8",
    )

    proj = projects.create_project(name="Precision Sec", origin_type=OriginType.LOCAL_DIRECTORY.value)
    acq_res = acq.acquire_source(
        proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(sample_dir),
    )
    vid = acq_res["project_version_id"]
    code.analyze_version(proj.id, vid)
    sec.analyze_security(proj.id, vid, use_semgrep=False)

    findings = sec.list_findings(proj.id, vid)
    by_file: dict[str, list[str]] = {}
    for f in findings:
        for ev in f.evidence:
            by_file.setdefault(ev.content_path or "", []).append(f.rule_id or "")

    # Zero false positives on safe parameterized SQL queries
    assert by_file.get("source/safe_queries.js", []) == []
    assert by_file.get("source/safe_queries.py", []) == []

    # Multi-line SQLi, indirect bracket sinks, and multi-line fetch body price trust detected
    ml_rules = set(by_file.get("source/multiline_and_indirect.js", []))
    assert "phoenix.injection.sqli_concat" in ml_rules
    assert "phoenix.xss.dom_sink" in ml_rules
    assert "phoenix.injection.dynamic_eval" in ml_rules
    assert "phoenix.logic.client_price_trust" in ml_rules
