"""Tests for M2 CodeIntelligenceService and EndpointIntelligenceService."""

from __future__ import annotations

import json
from pathlib import Path

from backend.application.code_intel import (
    CodeIntelligenceService,
    _strip_js_comments_and_strings,
    parse_source_content,
)
from backend.application.endpoint_intel import EndpointIntelligenceService
from backend.application.live_capture import LiveCaptureService
from backend.application.projects import ProjectService
from backend.application.source_acquisition import SourceAcquisitionService
from backend.domain.enums import (
    EndpointDiscoverySource,
    ExtractionStatus,
    IndicatorState,
    OriginType,
    ParseStatus,
    ProvenanceType,
    ResolutionStatus,
    SymbolRelationshipType,
    SymbolType,
)
from backend.domain.models import ScopeConfigDTO
from backend.infrastructure.db import DatabaseManager
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager
from backend.tests.fixtures.test_target_app import ControlledTargetServer

_SAMPLE_APPS_DIR = Path(__file__).resolve().parent / "fixtures" / "sample_apps"


def test_code_intel_polyglot_parsing_trap_safety_and_incremental_indexing(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)

    proj = projects.create_project(name="Polyglot Code Intel", origin_type=OriginType.LOCAL_DIRECTORY.value)
    acq_res = acq.acquire_source(
        proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(_SAMPLE_APPS_DIR / "polyglot"),
    )
    vid = acq_res["project_version_id"]

    # First index run: must NOT execute trap.py's RuntimeError
    res1 = code.analyze_version(proj.id, vid)
    assert res1["status"] == "completed"
    assert res1["files_indexed"] >= 4
    assert res1["symbols_extracted"] >= 6

    source_files = code.list_source_files(proj.id, vid)
    by_path = {sf["relative_path"]: sf for sf in source_files}
    assert by_path["source/trap.py"]["language"] == "python"
    assert by_path["source/trap.py"]["parse_status"] == ParseStatus.SUCCESS.value
    assert by_path["source/service.ts"]["language"] == "typescript"
    assert by_path["source/routes.php"]["language"] == "php"
    assert by_path["source/routes.php"]["framework_hint"] == "laravel"
    assert by_path["source/UserController.java"]["language"] == "java"
    assert by_path["source/UserController.java"]["framework_hint"] == "spring_boot"

    # Verify Python symbols, parameters, async flag, inheritance, and unresolved dynamic calls
    py_syms = code.list_symbols(proj.id, vid, file_path="source/trap.py")
    sym_by_name = {s["name"]: s for s in py_syms["symbols"]}

    assert "DataHandler" in sym_by_name
    assert sym_by_name["DataHandler"]["symbol_type"] == SymbolType.CLASS.value
    assert "fetch_data" in sym_by_name
    fetch_sym = sym_by_name["fetch_data"]
    assert fetch_sym["symbol_type"] == SymbolType.METHOD.value
    assert fetch_sym["is_async"] == 1
    assert fetch_sym["extraction_status"] == ExtractionStatus.PARSER_CONFIRMED.value
    assert fetch_sym["start_line"] >= 10
    assert fetch_sym["end_line"] >= fetch_sym["start_line"]
    param_names = [p["name"] for p in fetch_sym["parameters"]]
    assert param_names == ["self", "item_id", "limit"]
    assert fetch_sym["parameters"][2]["default_value"] == "10"

    # Dynamic subscript call in helper_compute must be marked unresolved honestly
    py_rels = py_syms["relationships"]
    assert any(
        r["relationship_type"] == SymbolRelationshipType.EXTENDS.value
        and r["target_name"] == "BaseHandler"
        for r in py_rels
    )
    assert any(
        r["relationship_type"] == SymbolRelationshipType.CALLS.value
        and r["target_name"] == "<dynamic_subscript_call>"
        and r["resolution_status"] == ResolutionStatus.UNRESOLVED.value
        for r in py_rels
    )

    # Verify TypeScript interface + async exported method + dynamic call
    ts_syms = code.list_symbols(proj.id, vid, file_path="source/service.ts")
    ts_by_name = {s["name"]: s for s in ts_syms["symbols"]}
    assert ts_by_name["UserProfile"]["symbol_type"] == SymbolType.INTERFACE.value
    assert ts_by_name["UserProfile"]["is_exported"] == 1
    assert ts_by_name["getProfile"]["is_async"] == 1
    assert any(
        r["relationship_type"] == SymbolRelationshipType.CALLS.value
        and r["target_name"] == "<dynamic_call>"
        and r["resolution_status"] == ResolutionStatus.UNRESOLVED.value
        for r in ts_syms["relationships"]
    )

    # Verify FTS5 symbol search
    hits = projects.search_version(proj.id, vid, "fetch_data")
    assert any(h.entity_type == "symbol" and "fetch_data" in h.symbol_or_title for h in hits)

    # Verify call graph filtered by symbol_id
    cg = code.get_call_graph(proj.id, vid, symbol_id=fetch_sym["id"])
    assert any(s["id"] == fetch_sym["id"] for s in cg["symbols"])
    assert any(r["from_symbol_id"] == fetch_sym["id"] for r in cg["relationships"])

    # Incremental re-indexing skips unchanged artifacts keyed by sha256
    res2 = code.analyze_version(proj.id, vid, rebuild=False)
    assert res2["files_indexed"] == 0
    assert res2["files_skipped_unchanged"] == res1["files_indexed"]

    # Full rebuild re-indexes everything cleanly
    res3 = code.analyze_version(proj.id, vid, rebuild=True)
    assert res3["files_indexed"] == res1["files_indexed"]
    assert res3["files_skipped_unchanged"] == 0


def test_code_intel_indexes_extracted_source_maps_and_beautified_fallback(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    live = LiveCaptureService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)

    proj = projects.create_project(name="Live Code Intel", origin_type=OriginType.LIVE_WEB.value)
    with ControlledTargetServer() as server:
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

    code_res = code.analyze_version(proj.id, vid)
    assert code_res["files_indexed"] >= 5

    sfs = code.list_source_files(proj.id, vid)
    by_rel = {sf["relative_path"]: sf for sf in sfs}

    # Extracted source-map file indexed with is_generated=1 and linked source_map_artifact_id
    extracted_key = "source/source-maps/extracted/app.min.js/src/app.js"
    assert extracted_key in by_rel
    assert by_rel[extracted_key]["provenance_type"] == ProvenanceType.GENERATED.value
    assert by_rel[extracted_key]["is_generated"] == 1
    assert by_rel[extracted_key]["source_map_artifact_id"] is not None

    extracted_syms = code.list_symbols(proj.id, vid, file_path=extracted_key)
    ext_names = {s["name"] for s in extracted_syms["symbols"]}
    assert {"renderSearchResults", "loadAdminPanel", "submitCheckoutOrder"}.issubset(ext_names)

    # Minified JS without valid source map (missing.min.js) parses via beautified copy while anchored to original artifact
    missing_syms = code.list_symbols(
        proj.id, vid, file_path="source/assets/scripts/static/js/missing.min.js"
    )
    missing_names = {s["name"] for s in missing_syms["symbols"]}
    assert "missingMapHelper" in missing_names
    helper = next(s for s in missing_syms["symbols"] if s["name"] == "missingMapHelper")
    assert json.loads(helper["parser_metadata_json"])["parsed_from_beautified"] is True


def test_endpoint_intel_framework_routes_middleware_separation_and_auth_diff_express(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    ep_svc = EndpointIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)

    proj = projects.create_project(name="Express Endpoints", origin_type=OriginType.LOCAL_DIRECTORY.value)
    acq_res = acq.acquire_source(
        proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(_SAMPLE_APPS_DIR / "express_app"),
    )
    vid = acq_res["project_version_id"]

    code.analyze_version(proj.id, vid)
    ep_res = ep_svc.analyze_endpoints(proj.id, vid)
    assert ep_res["api_endpoints_discovered"] >= 5

    listing = ep_svc.list_endpoints(proj.id, vid)
    # Static JS fetch() in public/client.js must NEVER fabricate observed_requests!
    assert len(listing["observed_requests"]) == 0

    eps = {(e["http_method"], e["path_pattern"]): e for e in listing["api_endpoints"]}
    assert ("GET", "/api/admin/users") in eps
    assert ("POST", "/api/admin/delete") in eps
    assert ("GET", "/api/users/{id}/profile") in eps
    assert ("POST", "/api/orders/checkout") in eps

    admin_users = eps[("GET", "/api/admin/users")]
    admin_delete = eps[("POST", "/api/admin/delete")]
    assert admin_users["discovery_source"] == EndpointDiscoverySource.FRAMEWORK_ROUTE.value
    assert admin_users["auth_indicator"] == IndicatorState.PRESENT.value
    assert admin_users["authorization_indicator"] == IndicatorState.PRESENT.value
    assert admin_delete["auth_indicator"] == IndicatorState.ABSENT.value

    # Auth diff must group /api/admin and flag potential_inconsistency (never confirmed vulnerability)
    diff = ep_svc.compute_auth_diff(proj.id, vid)
    admin_group = next(g for g in diff["groups"] if g["resource_prefix"] == "/api/admin")
    assert admin_group["review_status"] == "potential_inconsistency"
    assert "not a confirmed vulnerability" in admin_group["notes"].lower()

    # Check middleware execution_order (0, 1) on GET /api/admin/users
    mw_chain = admin_group["middleware_by_endpoint"][admin_users["id"]]
    assert [m["execution_order"] for m in mw_chain] == [0, 1]
    assert admin_group["middleware_by_endpoint"][admin_delete["id"]] == []


def test_endpoint_intel_flask_and_client_inferred_separation(
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    ep_svc = EndpointIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)

    proj = projects.create_project(name="Flask Endpoints", origin_type=OriginType.LOCAL_DIRECTORY.value)
    acq_res = acq.acquire_source(
        proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(_SAMPLE_APPS_DIR / "flask_app"),
    )
    vid = acq_res["project_version_id"]

    code.analyze_version(proj.id, vid)
    ep_svc.analyze_endpoints(proj.id, vid)
    listing = ep_svc.list_endpoints(proj.id, vid)
    assert len(listing["observed_requests"]) == 0

    eps = {(e["http_method"], e["path_pattern"]): e for e in listing["api_endpoints"]}
    assert ("GET", "/api/admin/users") in eps
    assert ("POST", "/api/admin/delete") in eps
    assert ("GET", "/api/users/{user_id}") in eps
    assert eps[("GET", "/api/admin/users")]["auth_indicator"] == IndicatorState.PRESENT.value
    assert eps[("POST", "/api/admin/delete")]["auth_indicator"] == IndicatorState.ABSENT.value

    diff = ep_svc.compute_auth_diff(proj.id, vid)
    admin_group = next(g for g in diff["groups"] if g["resource_prefix"] == "/api/admin")
    assert admin_group["review_status"] == "potential_inconsistency"


def test_code_and_endpoint_intel_nested_template_literal_lexing(
    tmp_path: Path,
    db_manager: DatabaseManager,
    storage_manager: StorageManager,
    fts_service: FTSIndexService,
) -> None:
    app_dir = tmp_path / "nested_template_js"
    app_dir.mkdir(parents=True, exist_ok=True)
    js_file = app_dir / "app.js"
    js_file.write_text(
        "\n".join(
            [
                'const t2 = `outer ${foo("`")} still outer`;',
                "function afterBacktickInsideExpr() { return t2; }",
                'app.get("/api/after-template-quote-backtick", (req, res) => { res.json({ ok: true }); });',
                "const t3 = `outer ${`inner ${1}`} tail`;",
                "function afterNestedTemplate() { return t3; }",
                'const t4 = `x ${(() => { /* } ` */ return { a: "`", b: `${1}` }; })()} y`;',
                "function afterObjectAndCommentTemplate() { return t4; }",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    projects = ProjectService(db_manager, storage_manager, fts=fts_service)
    acq = SourceAcquisitionService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    code = CodeIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)
    ep_svc = EndpointIntelligenceService(db_manager, storage_manager, project_service=projects, fts=fts_service)

    proj = projects.create_project(name="Template Lexing", origin_type=OriginType.LOCAL_DIRECTORY.value)
    acq_res = acq.acquire_source(
        proj.id,
        mode=OriginType.LOCAL_DIRECTORY.value,
        source_ref=str(app_dir),
    )
    vid = acq_res["project_version_id"]

    code.analyze_version(proj.id, vid)
    syms = code.list_symbols(proj.id, vid, file_path="source/app.js")
    sym_by_name = {s["name"]: s for s in syms["symbols"]}
    assert sym_by_name["afterBacktickInsideExpr"]["symbol_type"] == SymbolType.FUNCTION.value
    assert sym_by_name["afterNestedTemplate"]["symbol_type"] == SymbolType.FUNCTION.value
    assert sym_by_name["afterObjectAndCommentTemplate"]["symbol_type"] == SymbolType.FUNCTION.value

    ep_svc.analyze_endpoints(proj.id, vid)
    listing = ep_svc.list_endpoints(proj.id, vid)
    eps = {(e["http_method"], e["path_pattern"]): e for e in listing["api_endpoints"]}
    assert ("GET", "/api/after-template-quote-backtick") in eps
    assert (
        eps[("GET", "/api/after-template-quote-backtick")]["discovery_source"]
        == EndpointDiscoverySource.FRAMEWORK_ROUTE.value
    )


def test_strip_js_comments_and_strings_deep_nesting_and_coordinates() -> None:
    depth = 5000
    deep_parens = "(" * depth + ")" * depth
    deep_braces = "{" * depth + "}" * depth
    deep_templates = "`" + "${`" * depth + "1" + "`}" * depth + "`"
    src = (
        f"const p = {deep_parens};\n"
        f"function b() {deep_braces}\n"
        f"const t = {deep_templates};\n"
        "function afterDeepNesting() { return 1; }\n"
    )

    masked = _strip_js_comments_and_strings(src)
    assert len(masked) == len(src)
    assert [i for i, c in enumerate(src) if c == "\n"] == [
        i for i, c in enumerate(masked) if c == "\n"
    ]

    parsed = parse_source_content(src, "deep.js")
    names = {s.name for s in parsed.symbols}
    assert "b" in names
    assert "afterDeepNesting" in names
