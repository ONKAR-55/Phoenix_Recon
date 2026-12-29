"""FastAPI REST route handlers matching docs/API_CONTRACT.md v1.0."""

from __future__ import annotations

import json
import uuid
from typing import Any

from fastapi import APIRouter, Body, Query, Request, status

from backend.api.schemas import (
    AgentInspectRequest,
    AnalyzeRequest,
    CreateAuditNoteRequest,
    CreateManualFindingRequest,
    CreateProjectRequest,
    GenerateReportRequest,
    LiveAcquireRequest,
    SourceAcquireRequest,
    UpdateFindingRequest,
    UpdateMcpProfileRequest,
)
from backend.application.agent_inspector import READ_ONLY_TOOL_NAMES
from backend.core.errors import NotFoundError, ValidationError
from backend.domain.models import AgentAccessProfile, ScopeConfigDTO
from backend.infrastructure.db import utc_now_iso

router = APIRouter(prefix="/api")

API_VERSION = "1.0.0"


def _row_to_profile(row: Any) -> dict[str, Any]:
    return AgentAccessProfile(
        id=row["id"],
        project_id=row["project_id"],
        name=row["name"],
        enabled=int(row["enabled"]),
        access_mode=row["access_mode"],
        allowed_tools_json=row["allowed_tools_json"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    ).to_dict()


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": API_VERSION}


@router.post("/shutdown")
def shutdown(request: Request) -> dict[str, str]:
    state = request.app.state
    state.shutdown_requested = True
    shutdown_event = getattr(state, "shutdown_event", None)
    if shutdown_event is not None:
        shutdown_event.set()
    uvicorn_server = getattr(state, "uvicorn_server", None)
    if uvicorn_server is not None:
        uvicorn_server.should_exit = True
    return {"status": "shutting_down"}


@router.get("/projects")
def list_projects(request: Request) -> dict[str, Any]:
    projects = request.app.state.projects.list_projects()
    return {"projects": [p.to_dict() for p in projects]}


@router.post("/projects", status_code=status.HTTP_201_CREATED)
def create_project(request: Request, payload: CreateProjectRequest) -> dict[str, Any]:
    project = request.app.state.projects.create_project(
        name=payload.name,
        description=payload.description,
        origin_type=payload.origin_type,
        primary_target=payload.primary_target,
        default_branch=payload.default_branch,
    )
    return project.to_dict()


@router.get("/projects/{project_id}")
def get_project(request: Request, project_id: str) -> dict[str, Any]:
    project, versions = request.app.state.projects.get_project(project_id)
    return {
        "project": project.to_dict(),
        "versions": [v.to_dict() for v in versions],
    }


@router.delete("/projects/{project_id}")
def delete_project(request: Request, project_id: str) -> dict[str, str]:
    # Verify existence and cancel active tasks before clearing endpoint_observations
    # (prevents SQLite ON DELETE SET NULL cascade order from tripping the CHECK constraint
    # on endpoint_observations when artifacts/observed_requests cascade before api_endpoints).
    request.app.state.projects.get_project_summary(project_id)
    request.app.state.task_manager.cancel_project_tasks(project_id, wait_seconds=5.0)
    with request.app.state.db.write_transaction() as conn:
        conn.execute(
            """
            DELETE FROM endpoint_observations
            WHERE endpoint_id IN (
                SELECT ae.id
                FROM api_endpoints ae
                JOIN project_versions pv ON pv.id = ae.project_version_id
                WHERE pv.project_id = ?
            )
            """,
            (project_id,),
        )
    request.app.state.projects.delete_project(
        project_id,
        task_manager=request.app.state.task_manager,
    )
    return {"status": "deleted"}


@router.post("/projects/{project_id}/acquire/source", status_code=status.HTTP_202_ACCEPTED)
def acquire_source(
    request: Request,
    project_id: str,
    payload: SourceAcquireRequest,
) -> dict[str, str]:
    return request.app.state.source_acq.start_source_acquisition(
        project_id,
        request.app.state.task_manager,
        mode=payload.mode,
        source_ref=payload.source_ref,
        label=payload.label,
        options=payload.options,
    )


@router.post("/projects/{project_id}/acquire/live", status_code=status.HTTP_202_ACCEPTED)
def acquire_live(
    request: Request,
    project_id: str,
    payload: LiveAcquireRequest,
) -> dict[str, str]:
    scope_dto = ScopeConfigDTO(
        root_url=payload.scope.root_url,
        allowed_hosts=list(payload.scope.allowed_hosts),
        allowed_path_patterns=list(payload.scope.allowed_path_patterns),
        excluded_path_patterns=list(payload.scope.excluded_path_patterns),
        max_depth=payload.scope.max_depth,
        max_pages=payload.scope.max_pages,
        max_requests=payload.scope.max_requests,
        max_duration_seconds=payload.scope.max_duration_seconds,
        max_response_bytes=payload.scope.max_response_bytes,
        request_rate_per_second=payload.scope.request_rate_per_second,
        include_subdomains=payload.scope.include_subdomains,
        follow_redirects=payload.scope.follow_redirects,
        authorization_confirmed=payload.scope.authorization_confirmed,
        authorization_note=payload.scope.authorization_note,
    )
    return request.app.state.live_capture.start_live_capture(
        project_id,
        request.app.state.task_manager,
        scope=scope_dto,
        allow_local_targets=payload.allow_local_targets,
        capture_bodies=payload.capture_bodies,
        engine=payload.engine,
        label=payload.label,
    )


@router.get("/projects/{project_id}/versions/{version_id}/tree")
def get_tree(request: Request, project_id: str, version_id: str) -> dict[str, Any]:
    version = request.app.state.projects.get_version(project_id, version_id)
    tree = request.app.state.projects.get_project_tree(project_id, version_id)
    return {
        "version": version.to_dict(),
        "tree": [node.to_dict() for node in tree],
    }


@router.get("/projects/{project_id}/versions/{version_id}/artifact")
def read_artifact(
    request: Request,
    project_id: str,
    version_id: str,
    path: str = Query(..., min_length=1),
    view: str = Query("original"),
    start_line: int = Query(1, ge=1),
    end_line: int = Query(500, ge=1),
) -> dict[str, Any]:
    return request.app.state.projects.read_artifact(
        project_id,
        version_id,
        path,
        view=view,
        start_line=start_line,
        end_line=end_line,
    )


@router.get("/projects/{project_id}/versions/{version_id}/search")
def search_version(
    request: Request,
    project_id: str,
    version_id: str,
    q: str = Query(""),
    limit: int = Query(50, ge=1, le=200),
) -> dict[str, Any]:
    hits = request.app.state.projects.search_version(project_id, version_id, q, limit=limit)
    return {"results": [h.to_dict() for h in hits]}


@router.post(
    "/projects/{project_id}/versions/{version_id}/analyze",
    status_code=status.HTTP_202_ACCEPTED,
)
def analyze_version(
    request: Request,
    project_id: str,
    version_id: str,
    payload: AnalyzeRequest | None = Body(default=None),
) -> dict[str, str]:
    request.app.state.projects.get_version(project_id, version_id)
    req = payload or AnalyzeRequest()
    stages = list(req.stages) if req.stages else ["code", "endpoints", "security", "dependencies"]
    valid_stages = {"code", "endpoints", "security", "dependencies"}
    for stg in stages:
        if stg not in valid_stages:
            raise ValidationError(
                f"Invalid analysis stage {stg!r}.",
                details={"allowed": sorted(valid_stages)},
            )

    state = request.app.state

    def _run_stages(ctx: Any) -> dict[str, Any]:
        results: dict[str, Any] = {}
        total = max(1, len(stages))
        for idx, stg in enumerate(stages):
            ctx.token.raise_if_cancelled()
            base_pct = int(100 * idx / total)
            ctx.update_progress(base_pct, f"Running stage: {stg}")
            if stg == "code":
                results["code"] = state.code_intel.analyze_version(
                    project_id,
                    version_id,
                    rebuild=req.rebuild,
                    token=ctx.token,
                    task_ctx=ctx,
                )
            elif stg == "endpoints":
                results["endpoints"] = state.endpoint_intel.analyze_endpoints(
                    project_id,
                    version_id,
                    token=ctx.token,
                    task_ctx=ctx,
                )
            elif stg == "security":
                results["security"] = state.security.analyze_security(
                    project_id,
                    version_id,
                    token=ctx.token,
                    task_ctx=ctx,
                )
            elif stg == "dependencies":
                results["dependencies"] = state.dependencies.analyze_dependencies(
                    project_id,
                    version_id,
                    token=ctx.token,
                    task_ctx=ctx,
                )
        ctx.update_progress(100, "Analysis completed")
        return {"status": "completed", "stages": results}

    task = state.task_manager.submit_task(
        "analysis",
        _run_stages,
        project_id=project_id,
        project_version_id=version_id,
        message=f"Queued analysis ({', '.join(stages)})",
    )
    return {"task_id": task.id}


@router.get("/projects/{project_id}/versions/{version_id}/symbols")
def list_symbols(
    request: Request,
    project_id: str,
    version_id: str,
    file_path: str | None = Query(default=None),
    query: str | None = Query(default=None),
    symbol_type: str | None = Query(default=None),
) -> dict[str, Any]:
    return request.app.state.code_intel.list_symbols(
        project_id,
        version_id,
        file_path=file_path,
        query=query,
        symbol_type=symbol_type,
    )


@router.get("/projects/{project_id}/versions/{version_id}/call-graph")
def get_call_graph(
    request: Request,
    project_id: str,
    version_id: str,
    symbol_id: str | None = Query(default=None),
) -> dict[str, Any]:
    return request.app.state.code_intel.get_call_graph(
        project_id,
        version_id,
        symbol_id=symbol_id,
    )


@router.get("/projects/{project_id}/versions/{version_id}/endpoints")
def list_endpoints(request: Request, project_id: str, version_id: str) -> dict[str, Any]:
    return request.app.state.endpoint_intel.list_endpoints(project_id, version_id)


@router.get("/projects/{project_id}/versions/{version_id}/auth-diff")
def get_auth_diff(request: Request, project_id: str, version_id: str) -> dict[str, Any]:
    return request.app.state.endpoint_intel.compute_auth_diff(project_id, version_id)


@router.get("/projects/{project_id}/versions/{version_id}/findings")
def list_findings(
    request: Request,
    project_id: str,
    version_id: str,
    finding_status: str | None = Query(default=None, alias="status"),
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
) -> dict[str, Any]:
    findings = request.app.state.security.list_findings(
        project_id,
        version_id,
        status=finding_status,
        category=category,
        severity=severity,
    )
    return {"findings": [f.to_dict() for f in findings]}


@router.post(
    "/projects/{project_id}/versions/{version_id}/findings",
    status_code=status.HTTP_201_CREATED,
)
def create_manual_finding(
    request: Request,
    project_id: str,
    version_id: str,
    payload: CreateManualFindingRequest,
) -> dict[str, Any]:
    finding = request.app.state.security.create_manual_finding(
        project_id,
        version_id,
        title=payload.title,
        category=payload.category,
        severity=payload.severity,
        confidence=payload.confidence,
        description=payload.description,
        impact=payload.impact,
        remediation=payload.remediation,
        artifact_id=payload.artifact_id,
        line_start=payload.line_start,
        line_end=payload.line_end,
    )
    return finding.to_dict()


@router.patch("/findings/{finding_id}")
def update_finding(
    request: Request,
    finding_id: str,
    payload: UpdateFindingRequest,
) -> dict[str, Any]:
    finding = request.app.state.security.update_finding_status(
        finding_id,
        status=payload.status,
        verification_notes=payload.verification_notes,
    )
    return finding.to_dict()


@router.post("/findings/{finding_id}/notes", status_code=status.HTTP_201_CREATED)
def add_audit_note(
    request: Request,
    finding_id: str,
    payload: CreateAuditNoteRequest,
) -> dict[str, Any]:
    note = request.app.state.security.add_audit_note(
        finding_id,
        note_type=payload.note_type,
        content=payload.content,
    )
    return note.to_dict()


@router.get("/projects/{project_id}/versions/{version_id}/dependencies")
def list_dependencies(request: Request, project_id: str, version_id: str) -> dict[str, Any]:
    return request.app.state.dependencies.list_dependencies(project_id, version_id)


@router.post("/projects/{project_id}/versions/{version_id}/reports")
def generate_report(
    request: Request,
    project_id: str,
    version_id: str,
    payload: GenerateReportRequest,
) -> dict[str, str]:
    return request.app.state.reporting.generate_report(
        project_id,
        version_id,
        format=payload.format,
    )


@router.post("/projects/{project_id}/versions/{version_id}/agent/inspect")
def agent_inspect(
    request: Request,
    project_id: str,
    version_id: str,
    payload: AgentInspectRequest | None = Body(default=None),
) -> dict[str, Any]:
    llm_cfg = payload.llm_config if payload is not None else None
    report = request.app.state.agent_inspector.inspect_version(
        project_id,
        version_id,
        llm_config=llm_cfg,
    )
    return report.to_dict()


@router.get("/projects/{project_id}/mcp-profiles")
def get_mcp_profiles(request: Request, project_id: str) -> dict[str, Any]:
    request.app.state.projects.get_project_summary(project_id)
    rows = request.app.state.db.fetch_all(
        """
        SELECT * FROM agent_access_profiles
        WHERE project_id = ?
        ORDER BY created_at ASC
        """,
        (project_id,),
    )
    return {"profiles": [_row_to_profile(r) for r in rows]}


@router.put("/projects/{project_id}/mcp-profiles")
def update_mcp_profile(
    request: Request,
    project_id: str,
    payload: UpdateMcpProfileRequest,
) -> dict[str, Any]:
    request.app.state.projects.get_project_summary(project_id)
    if payload.access_mode != "read_only":
        raise ValidationError(
            "Only 'read_only' access_mode is permitted for MCP agent profiles.",
            details={"allowed": ["read_only"]},
        )

    allowed_tools_json: str | None = None
    if payload.allowed_tools is not None:
        invalid = [t for t in payload.allowed_tools if t not in READ_ONLY_TOOL_NAMES]
        if invalid:
            raise ValidationError(
                f"Invalid or non-read-only tools requested: {invalid}",
                details={"allowed_tools": list(READ_ONLY_TOOL_NAMES)},
            )
        allowed_tools_json = json.dumps(list(dict.fromkeys(payload.allowed_tools)))

    now = utc_now_iso()
    enabled_int = 1 if payload.enabled else 0
    db = request.app.state.db

    with db.write_transaction() as conn:
        existing = conn.execute(
            """
            SELECT id FROM agent_access_profiles
            WHERE project_id = ?
            ORDER BY created_at ASC
            LIMIT 1
            """,
            (project_id,),
        ).fetchone()
        if existing is not None:
            profile_id = existing["id"]
            conn.execute(
                """
                UPDATE agent_access_profiles
                SET enabled = ?, access_mode = 'read_only', allowed_tools_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (enabled_int, allowed_tools_json, now, profile_id),
            )
        else:
            profile_id = str(uuid.uuid4())
            conn.execute(
                """
                INSERT INTO agent_access_profiles (
                    id, project_id, name, enabled, access_mode,
                    allowed_tools_json, created_at, updated_at
                ) VALUES (?, ?, 'default-readonly', ?, 'read_only', ?, ?, ?)
                """,
                (profile_id, project_id, enabled_int, allowed_tools_json, now, now),
            )

    row = db.fetch_one("SELECT * FROM agent_access_profiles WHERE id = ?", (profile_id,))
    if row is None:
        raise NotFoundError("MCP profile could not be loaded after update.")
    return _row_to_profile(row)


@router.get("/tasks")
def list_tasks(
    request: Request,
    project_id: str | None = Query(default=None),
    task_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(100, ge=1, le=500),
) -> dict[str, Any]:
    tasks = request.app.state.task_manager.list_tasks(
        project_id=project_id,
        status=task_status,
        limit=limit,
    )
    return {"tasks": [t.to_dict() for t in tasks]}


@router.get("/tasks/{task_id}")
def get_task(request: Request, task_id: str) -> dict[str, Any]:
    task = request.app.state.task_manager.get_task(task_id)
    return task.to_dict()


@router.post("/tasks/{task_id}/cancel")
def cancel_task(request: Request, task_id: str) -> dict[str, Any]:
    task = request.app.state.task_manager.cancel_task(task_id)
    return task.to_dict()
