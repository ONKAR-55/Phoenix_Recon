# Phoenix Recon — Local REST API & DTO Contract (v1.0)

This contract freezes the local loopback HTTP/JSON API exposed by `backend/api/` and consumed by `desktop/`.

## 1. Transport, Binding & Security Boundary

- **Bind Address:** `127.0.0.1` (default port `0` ephemeral, or configured `PHOENIX_API_PORT`).
- **Session Token Header:** `X-Phoenix-Token: <ephemeral-token>` (validated via `hmac.compare_digest` on every `/api/*` route except `GET /api/health`).
- **Host Header Allowlist:** Only `127.0.0.1[:port]`, `localhost[:port]`, and `testserver` (the latter ONLY when `PHOENIX_TESTING=1`).
- **Origin Header Policy:** When `Origin` is present, allow ONLY explicit local Vite/Electron loopback origins (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `app://phoenix-recon`). Requests with no `Origin` header (e.g. Electron main/preload HTTP client) are authenticated via `X-Phoenix-Token`. Reject untrusted cross-origin headers **including `Origin: null`**.
- **Error Envelope (all 4xx/5xx responses):**
```json
{
  "error": {
    "code": "string",
    "message": "string",
    "details": {}
  }
}
```
- **Ownership Isolation:** All project/version routes verify that `version_id` belongs to `project_id`; mismatches or missing records return `404` (`not_found`).

## 2. Endpoints

### System & Lifecycle
- `GET /api/health` (unauthenticated) -> `200 OK`
  ```json
  { "status": "ok", "version": "1.0.0" }
  ```
- `POST /api/shutdown` (authenticated) -> `200 OK`
  ```json
  { "status": "shutting_down" }
  ```
  Triggers clean FastAPI shutdown and SQLite `PRAGMA wal_checkpoint(TRUNCATE)`.

### Projects & Versions
- `GET /api/projects` -> `200 OK`
  ```json
  { "projects": ["ProjectSummary[]"] }
  ```
- `POST /api/projects`
  - Request: `{ "name": "string", "description": "string|null", "origin_type": "git|zip|local_directory|live_web" }`
  - Response: `201 Created` -> `ProjectSummary`
- `GET /api/projects/{project_id}` -> `200 OK`
  ```json
  { "project": "ProjectSummary", "versions": ["ProjectVersion[]"] }
  ```
- `DELETE /api/projects/{project_id}` -> `200 OK`
  ```json
  { "status": "deleted" }
  ```

### Acquisition (Async Background Tasks)
- `POST /api/projects/{project_id}/acquire/source`
  - Request: `{ "mode": "git|zip|local_directory", "source_ref": "string", "label": "string|null", "options": {} }`
  - Response: `202 Accepted` -> `{ "task_id": "string", "acquisition_run_id": "string", "project_version_id": "string" }`
- `POST /api/projects/{project_id}/acquire/live`
  - Request: `{ "scope": "ScopeConfigDTO", "allow_local_targets": false, "capture_bodies": false, "engine": "auto|playwright|http", "label": "string|null" }`
  - Response: `202 Accepted` -> `{ "task_id": "string", "acquisition_run_id": "string", "project_version_id": "string" }`

### Code Explorer & Search
- `GET /api/projects/{project_id}/versions/{version_id}/tree` -> `200 OK`
  ```json
  { "version": "ProjectVersion", "tree": ["TreeNodeDTO[]"] }
  ```
- `GET /api/projects/{project_id}/versions/{version_id}/artifact?path=...&view=original|beautified&start_line=1&end_line=500` -> `200 OK`
  ```json
  {
    "artifact": "ArtifactDTO",
    "content": "string",
    "is_beautified": false,
    "total_lines": 120,
    "truncated": false
  }
  ```
- `GET /api/projects/{project_id}/versions/{version_id}/search?q=...&limit=50` -> `200 OK`
  ```json
  { "results": ["SearchHitDTO[]"] }
  ```

### Code Intelligence, Endpoints & Auth Diff
- `POST /api/projects/{project_id}/versions/{version_id}/analyze`
  - Request: `{ "stages": ["code", "endpoints", "security", "dependencies"] }`
  - Response: `202 Accepted` -> `{ "task_id": "string" }`
- `GET /api/projects/{project_id}/versions/{version_id}/symbols` -> `200 OK`
  ```json
  { "symbols": ["CodeSymbolDTO[]"], "relationships": ["SymbolRelationshipDTO[]"] }
  ```
- `GET /api/projects/{project_id}/versions/{version_id}/call-graph` -> `200 OK`
  ```json
  { "symbols": ["CodeSymbolDTO[]"], "relationships": ["SymbolRelationshipDTO[]"] }
  ```
- `GET /api/projects/{project_id}/versions/{version_id}/endpoints` -> `200 OK`
  ```json
  {
    "frontend_routes": ["FrontendRouteDTO[]"],
    "api_endpoints": ["ApiEndpointDTO[]"],
    "observed_requests": ["ObservedRequestDTO[]"],
    "correlations": ["EndpointObservationDTO[]"]
  }
  ```
- `GET /api/projects/{project_id}/versions/{version_id}/auth-diff` -> `200 OK`
  ```json
  { "groups": ["AuthDiffGroupDTO[]"] }
  ```

### Findings, Audit Notes & Dependencies
- `GET /api/projects/{project_id}/versions/{version_id}/findings` -> `200 OK`
  ```json
  { "findings": ["FindingDTO[]"] }
  ```
- `POST /api/projects/{project_id}/versions/{version_id}/findings` -> `201 Created` (manual finding)
  - Request: `{ "title": "string", "category": "string", "severity": "string", "confidence": "string", "description": "string|null", "impact": "string|null", "remediation": "string|null", "artifact_id": "string|null", "line_start": "int|null", "line_end": "int|null" }`
  - Response: `FindingDTO`
- `PATCH /api/findings/{finding_id}`
  - Request: `{ "status": "new|under_investigation|confirmed|false_positive|accepted_risk|resolved", "verification_notes": "string|null" }`
  - Response: `200 OK` -> `FindingDTO`
- `POST /api/findings/{finding_id}/notes`
  - Request: `{ "note_type": "investigation|verification|false_positive_reason|risk_acceptance|resolution", "content": "string" }`
  - Response: `201 Created` -> `AuditNoteDTO`
- `GET /api/projects/{project_id}/versions/{version_id}/dependencies` -> `200 OK`
  ```json
  { "dependencies": ["DependencyDTO[]"], "advisories": ["DependencyAdvisoryDTO[]"], "freshness": "fresh|stale|offline" }
  ```

### Reports, AI Agent Inspector & MCP Profiles
- `POST /api/projects/{project_id}/versions/{version_id}/reports`
  - Request: `{ "format": "markdown|json" }`
  - Response: `200 OK` -> `{ "report_path": "string", "content": "string" }`
- `POST /api/projects/{project_id}/versions/{version_id}/agent/inspect` -> `200 OK` -> `AgentAuditReportDTO`
- `GET /api/projects/{project_id}/mcp-profiles` -> `200 OK` -> `{ "profiles": ["AgentAccessProfileDTO[]"] }`
- `PUT /api/projects/{project_id}/mcp-profiles`
  - Request: `{ "enabled": false, "access_mode": "read_only", "allowed_tools": ["string[]|null"] }`
  - Response: `200 OK` -> `AgentAccessProfileDTO`

### Background Tasks
- `GET /api/tasks` -> `200 OK` -> `{ "tasks": ["BackgroundTaskDTO[]"] }`
- `GET /api/tasks/{task_id}` -> `200 OK` -> `BackgroundTaskDTO`
- `POST /api/tasks/{task_id}/cancel` -> `200 OK` -> `BackgroundTaskDTO`

## 3. Core DTO Schemas

- **`ProjectSummary`**: `id`, `name`, `description`, `origin_type`, `primary_target`, `storage_path`, `default_branch`, `default_version_id`, `status`, `created_at`, `updated_at`, `deleted_at`.
- **`ProjectVersion`**: `id`, `project_id`, `version_number`, `label`, `origin_type`, `source_revision`, `manifest_path`, `content_fingerprint`, `completeness_status`, `created_at`, `created_by_run_id`.
- **`ScopeConfigDTO`**: `root_url`, `allowed_hosts` (`string[]`), `allowed_path_patterns` (`string[]`), `excluded_path_patterns` (`string[]`), `max_depth` (`int`), `max_pages` (`int`), `max_requests` (`int`), `max_duration_seconds` (`int`), `max_response_bytes` (`int`), `request_rate_per_second` (`float`), `include_subdomains` (`bool`), `follow_redirects` (`bool`), `authorization_confirmed` (`bool`), `authorization_note` (`string|null`).
- **`TreeNodeDTO`**: `name`, `path`, `node_type` (`directory|file`), `artifact_id`, `artifact_type`, `provenance_type`, `language`, `has_beautified`, `deobfuscated_relative_path`, `source_map_exposed`, `source_map_status`, `children` (`TreeNodeDTO[]`).
- **`ArtifactDTO`**: `id`, `project_id`, `project_version_id`, `artifact_type`, `provenance_type`, `relative_path`, `deobfuscated_relative_path`, `original_url`, `mime_type`, `size_bytes`, `sha256`, `http_status`, `source_map_url`, `source_map_exposed`, `source_map_status`, `created_at`.
- **`SearchHitDTO`**: `entity_type`, `entity_id`, `path_or_route`, `symbol_or_title`, `excerpt`.
- **`AuthDiffGroupDTO`**: `resource_prefix`, `endpoints` (`ApiEndpointDTO[]`), `middleware_by_endpoint` (`Record<string, EndpointMiddlewareDTO[]>`), `review_status` (`consistent|potential_inconsistency`), `notes` (`string`).
- **`FindingDTO`**: `id`, `project_id`, `project_version_id`, `analysis_run_id`, `finding_key`, `title`, `category`, `severity`, `confidence`, `status`, `detector`, `rule_id`, `description`, `impact`, `remediation`, `verification_notes`, `first_seen_at`, `last_seen_at`, `resolved_at`, `evidence` (`EvidenceDTO[]`), `notes` (`AuditNoteDTO[]`).
- **`AgentAuditReportDTO`**: `project_id`, `project_version_id`, `generated_at`, `summary`, `limitations_notice`, `discovered_issues` (`AgentIssueDTO[]`), `tool_calls_count`.
- **`BackgroundTaskDTO`**: `id`, `project_id`, `project_version_id`, `task_type`, `status`, `progress_percent`, `message`, `result_json`, `error_code`, `error_message`, `created_at`, `started_at`, `finished_at`.
