-- Phoenix Recon Schema v1.0 Initial Baseline + Operational Task & Migration Tables

CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  TEXT NOT NULL,
    checksum    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    description         TEXT NULL,
    origin_type         TEXT NOT NULL CHECK (origin_type IN ('git', 'zip', 'local_directory', 'live_web')),
    primary_target      TEXT NULL,
    storage_path        TEXT NOT NULL UNIQUE,
    default_branch      TEXT NULL,
    default_version_id  TEXT NULL,
    status              TEXT NOT NULL CHECK (status IN ('active', 'archived', 'deleting', 'error')),
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    deleted_at          TEXT NULL
);

CREATE TABLE IF NOT EXISTS project_versions (
    id                      TEXT PRIMARY KEY,
    project_id              TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    version_number          INTEGER NOT NULL CHECK (version_number >= 1),
    label                   TEXT NULL,
    origin_type             TEXT NOT NULL CHECK (origin_type IN ('git', 'zip', 'local_directory', 'live_web')),
    source_revision         TEXT NULL,
    manifest_path           TEXT NULL,
    content_fingerprint     TEXT NULL,
    completeness_status     TEXT NOT NULL CHECK (completeness_status IN ('complete', 'partial', 'failed', 'unknown')),
    created_at              TEXT NOT NULL,
    created_by_run_id       TEXT NULL,
    UNIQUE (project_id, version_number)
);

CREATE TABLE IF NOT EXISTS acquisition_runs (
    id                  TEXT PRIMARY KEY,
    project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    project_version_id  TEXT NULL REFERENCES project_versions(id) ON DELETE SET NULL,
    mode                TEXT NOT NULL CHECK (mode IN ('git', 'zip', 'local_directory', 'live_web')),
    status              TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
    started_at          TEXT NULL,
    finished_at         TEXT NULL,
    source_reference    TEXT NULL,
    configuration_json  TEXT NULL,
    summary_json        TEXT NULL,
    error_code          TEXT NULL,
    error_message       TEXT NULL
);

CREATE TABLE IF NOT EXISTS acquisition_scopes (
    id                          TEXT PRIMARY KEY,
    acquisition_run_id          TEXT NOT NULL UNIQUE REFERENCES acquisition_runs(id) ON DELETE CASCADE,
    root_url                    TEXT NOT NULL,
    allowed_hosts_json          TEXT NOT NULL,
    allowed_path_patterns_json  TEXT NULL,
    excluded_path_patterns_json TEXT NULL,
    max_depth                   INTEGER NOT NULL CHECK (max_depth >= 0),
    max_pages                   INTEGER NOT NULL CHECK (max_pages >= 1),
    max_requests                INTEGER NOT NULL CHECK (max_requests >= 1),
    max_duration_seconds        INTEGER NOT NULL CHECK (max_duration_seconds >= 1),
    max_response_bytes          INTEGER NOT NULL CHECK (max_response_bytes >= 1),
    request_rate_per_second     REAL NOT NULL CHECK (request_rate_per_second > 0),
    include_subdomains          INTEGER NOT NULL DEFAULT 0 CHECK (include_subdomains IN (0, 1)),
    follow_redirects            INTEGER NOT NULL DEFAULT 1 CHECK (follow_redirects IN (0, 1)),
    authorization_confirmed_at  TEXT NOT NULL,
    authorization_note          TEXT NULL
);

CREATE TABLE IF NOT EXISTS acquisition_events (
    id                  TEXT PRIMARY KEY,
    acquisition_run_id  TEXT NOT NULL REFERENCES acquisition_runs(id) ON DELETE CASCADE,
    event_type          TEXT NOT NULL,
    message             TEXT NOT NULL,
    details_json        TEXT NULL,
    created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id                          TEXT PRIMARY KEY,
    project_id                  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    project_version_id          TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    acquisition_run_id          TEXT NULL REFERENCES acquisition_runs(id) ON DELETE SET NULL,
    artifact_type               TEXT NOT NULL CHECK (artifact_type IN ('source_file', 'html', 'javascript', 'stylesheet', 'image', 'font', 'document', 'manifest', 'screenshot', 'response_body', 'other')),
    provenance_type             TEXT NOT NULL CHECK (provenance_type IN ('downloaded', 'imported', 'generated', 'observed_metadata', 'inferred')),
    relative_path               TEXT NULL,
    original_url                TEXT NULL,
    original_path               TEXT NULL,
    mime_type                   TEXT NULL,
    size_bytes                  INTEGER NULL CHECK (size_bytes IS NULL OR size_bytes >= 0),
    sha256                      TEXT NULL,
    encoding                    TEXT NULL,
    http_status                 INTEGER NULL,
    source_map_status           TEXT NULL CHECK (source_map_status IS NULL OR source_map_status IN ('not_referenced', 'referenced_unavailable', 'retrieved_valid', 'retrieved_invalid', 'blocked_by_scope')),
    is_sensitive                INTEGER NOT NULL DEFAULT 0 CHECK (is_sensitive IN (0, 1)),
    is_excluded_from_analysis   INTEGER NOT NULL DEFAULT 0 CHECK (is_excluded_from_analysis IN (0, 1)),
    created_at                  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_files (
    id                      TEXT PRIMARY KEY,
    artifact_id             TEXT NOT NULL UNIQUE REFERENCES artifacts(id) ON DELETE CASCADE,
    language                TEXT NULL,
    framework_hint          TEXT NULL,
    parser_name             TEXT NULL,
    parser_version          TEXT NULL,
    parse_status            TEXT NOT NULL CHECK (parse_status IN ('not_started', 'success', 'partial', 'failed', 'unsupported')),
    line_count              INTEGER NULL CHECK (line_count IS NULL OR line_count >= 0),
    is_generated            INTEGER NOT NULL DEFAULT 0 CHECK (is_generated IN (0, 1)),
    is_minified             INTEGER NOT NULL DEFAULT 0 CHECK (is_minified IN (0, 1)),
    source_map_artifact_id  TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    last_indexed_at         TEXT NULL
);

CREATE TABLE IF NOT EXISTS artifact_relationships (
    id                  TEXT PRIMARY KEY,
    from_artifact_id    TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    to_artifact_id      TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    relationship_type   TEXT NOT NULL CHECK (relationship_type IN ('imports', 'references', 'loads', 'source_map_for', 'generated_from', 'duplicate_of')),
    evidence_type       TEXT NOT NULL CHECK (evidence_type IN ('observed', 'parsed', 'inferred')),
    confidence          REAL NULL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
    created_at          TEXT NOT NULL,
    UNIQUE (from_artifact_id, to_artifact_id, relationship_type)
);

CREATE TABLE IF NOT EXISTS pages (
    id                  TEXT PRIMARY KEY,
    project_version_id  TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    acquisition_run_id  TEXT NOT NULL REFERENCES acquisition_runs(id) ON DELETE CASCADE,
    url                 TEXT NOT NULL,
    url_hash            TEXT NOT NULL,
    title               TEXT NULL,
    html_artifact_id    TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    parent_page_id      TEXT NULL REFERENCES pages(id) ON DELETE SET NULL,
    discovery_method    TEXT NOT NULL CHECK (discovery_method IN ('link', 'redirect', 'sitemap', 'browser_navigation', 'manual_seed', 'script_route')),
    http_status         INTEGER NULL,
    depth               INTEGER NULL CHECK (depth IS NULL OR depth >= 0),
    visit_status        TEXT NOT NULL CHECK (visit_status IN ('visited', 'blocked', 'failed', 'out_of_scope', 'skipped')),
    first_seen_at       TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS page_assets (
    id              TEXT PRIMARY KEY,
    page_id         TEXT NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    artifact_id     TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    reference_url   TEXT NOT NULL,
    asset_role      TEXT NOT NULL CHECK (asset_role IN ('script', 'stylesheet', 'image', 'font', 'media', 'document', 'other')),
    load_status     TEXT NULL CHECK (load_status IS NULL OR load_status IN ('loaded', 'failed', 'blocked', 'not_requested', 'unknown')),
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS frontend_routes (
    id                  TEXT PRIMARY KEY,
    project_version_id  TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    route_pattern       TEXT NOT NULL,
    route_type          TEXT NOT NULL CHECK (route_type IN ('static', 'dynamic', 'client_side', 'unknown')),
    discovery_method    TEXT NOT NULL CHECK (discovery_method IN ('link', 'router_config', 'script_analysis', 'browser_navigation', 'inferred')),
    source_artifact_id  TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    source_line_start   INTEGER NULL,
    source_line_end     INTEGER NULL,
    evidence_type       TEXT NOT NULL CHECK (evidence_type IN ('observed', 'parsed', 'inferred')),
    confidence          REAL NULL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
    status              TEXT NOT NULL CHECK (status IN ('confirmed', 'candidate', 'unresolved')),
    UNIQUE (project_version_id, route_pattern, route_type)
);

CREATE TABLE IF NOT EXISTS observed_requests (
    id                              TEXT PRIMARY KEY,
    project_version_id              TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    acquisition_run_id              TEXT NOT NULL REFERENCES acquisition_runs(id) ON DELETE CASCADE,
    page_id                         TEXT NULL REFERENCES pages(id) ON DELETE SET NULL,
    initiator_artifact_id           TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    url                             TEXT NOT NULL,
    url_hash                        TEXT NOT NULL,
    http_method                     TEXT NOT NULL,
    resource_type                   TEXT NULL,
    request_headers_redacted_json   TEXT NULL,
    request_content_type            TEXT NULL,
    request_body_artifact_id        TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    response_status                 INTEGER NULL,
    response_content_type           TEXT NULL,
    response_size_bytes             INTEGER NULL,
    response_body_artifact_id       TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    duration_ms                     INTEGER NULL,
    is_cross_origin                 INTEGER NOT NULL DEFAULT 0 CHECK (is_cross_origin IN (0, 1)),
    was_blocked_by_scope            INTEGER NOT NULL DEFAULT 0 CHECK (was_blocked_by_scope IN (0, 1)),
    sensitive_data_status           TEXT NOT NULL CHECK (sensitive_data_status IN ('not_checked', 'redacted', 'excluded', 'flagged', 'clear')),
    observed_at                     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_endpoints (
    id                      TEXT PRIMARY KEY,
    project_version_id      TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    http_method             TEXT NOT NULL,
    path_pattern            TEXT NOT NULL,
    host_pattern            TEXT NULL,
    discovery_source        TEXT NOT NULL CHECK (discovery_source IN ('source_parse', 'browser_observation', 'framework_route', 'manual', 'inferred')),
    endpoint_kind           TEXT NOT NULL CHECK (endpoint_kind IN ('api', 'graphql', 'websocket', 'rpc', 'unknown')),
    handler_symbol_id       TEXT NULL,
    auth_indicator          TEXT NOT NULL CHECK (auth_indicator IN ('present', 'absent', 'unknown', 'conflicting')),
    authorization_indicator TEXT NOT NULL CHECK (authorization_indicator IN ('present', 'absent', 'unknown', 'conflicting')),
    resolution_status       TEXT NOT NULL CHECK (resolution_status IN ('resolved', 'partially_resolved', 'unresolved')),
    confidence              REAL NULL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
    first_seen_at           TEXT NOT NULL,
    last_seen_at            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_observations (
    id                  TEXT PRIMARY KEY,
    endpoint_id         TEXT NOT NULL REFERENCES api_endpoints(id) ON DELETE CASCADE,
    observed_request_id TEXT NULL REFERENCES observed_requests(id) ON DELETE SET NULL,
    source_artifact_id  TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    source_line_start   INTEGER NULL,
    source_line_end     INTEGER NULL,
    evidence_type       TEXT NOT NULL CHECK (evidence_type IN ('observed', 'parsed', 'inferred', 'manual')),
    confidence          REAL NULL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
    created_at          TEXT NOT NULL,
    CHECK (evidence_type = 'manual' OR observed_request_id IS NOT NULL OR source_artifact_id IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS endpoint_parameters (
    id              TEXT PRIMARY KEY,
    endpoint_id     TEXT NOT NULL REFERENCES api_endpoints(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    location        TEXT NOT NULL CHECK (location IN ('path', 'query', 'header', 'cookie', 'body', 'unknown')),
    data_type       TEXT NULL,
    required_status TEXT NOT NULL CHECK (required_status IN ('required', 'optional', 'unknown')),
    source          TEXT NOT NULL CHECK (source IN ('observed', 'schema', 'source_parse', 'inferred', 'manual')),
    description     TEXT NULL,
    confidence      REAL NULL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0))
);

CREATE TABLE IF NOT EXISTS code_symbols (
    id                      TEXT PRIMARY KEY,
    source_file_id          TEXT NOT NULL REFERENCES source_files(id) ON DELETE CASCADE,
    parent_symbol_id        TEXT NULL REFERENCES code_symbols(id) ON DELETE CASCADE,
    symbol_type             TEXT NOT NULL CHECK (symbol_type IN ('class', 'function', 'method', 'interface', 'route_handler', 'module', 'other')),
    name                    TEXT NOT NULL,
    qualified_name          TEXT NULL,
    start_line              INTEGER NOT NULL CHECK (start_line >= 1),
    start_column            INTEGER NULL,
    end_line                INTEGER NOT NULL CHECK (end_line >= start_line),
    end_column              INTEGER NULL,
    signature               TEXT NULL,
    return_type             TEXT NULL,
    visibility              TEXT NULL CHECK (visibility IS NULL OR visibility IN ('public', 'protected', 'private', 'unknown')),
    is_async                INTEGER NOT NULL DEFAULT 0 CHECK (is_async IN (0, 1)),
    is_exported             INTEGER NOT NULL DEFAULT 0 CHECK (is_exported IN (0, 1)),
    extraction_status       TEXT NOT NULL CHECK (extraction_status IN ('parser_confirmed', 'partial', 'inferred')),
    parser_metadata_json    TEXT NULL
);

CREATE TABLE IF NOT EXISTS symbol_parameters (
    id              TEXT PRIMARY KEY,
    symbol_id       TEXT NOT NULL REFERENCES code_symbols(id) ON DELETE CASCADE,
    position        INTEGER NOT NULL CHECK (position >= 0),
    name            TEXT NOT NULL,
    type_annotation TEXT NULL,
    default_value   TEXT NULL,
    is_optional     INTEGER NOT NULL DEFAULT 0 CHECK (is_optional IN (0, 1)),
    is_rest         INTEGER NOT NULL DEFAULT 0 CHECK (is_rest IN (0, 1)),
    source_status   TEXT NOT NULL CHECK (source_status IN ('explicit', 'inferred', 'unknown')),
    UNIQUE (symbol_id, position)
);

CREATE TABLE IF NOT EXISTS symbol_relationships (
    id                  TEXT PRIMARY KEY,
    from_symbol_id      TEXT NOT NULL REFERENCES code_symbols(id) ON DELETE CASCADE,
    to_symbol_id        TEXT NULL REFERENCES code_symbols(id) ON DELETE SET NULL,
    relationship_type   TEXT NOT NULL CHECK (relationship_type IN ('calls', 'imports', 'extends', 'implements', 'registers_route', 'uses')),
    target_name         TEXT NULL,
    source_file_id      TEXT NOT NULL REFERENCES source_files(id) ON DELETE CASCADE,
    line_number         INTEGER NULL,
    resolution_status   TEXT NOT NULL CHECK (resolution_status IN ('resolved', 'partial', 'unresolved')),
    evidence_type       TEXT NOT NULL CHECK (evidence_type IN ('parsed', 'inferred')),
    confidence          REAL NULL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0))
);

CREATE TABLE IF NOT EXISTS middleware (
    id                  TEXT PRIMARY KEY,
    project_version_id  TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    source_file_id      TEXT NULL REFERENCES source_files(id) ON DELETE SET NULL,
    symbol_id           TEXT NULL REFERENCES code_symbols(id) ON DELETE SET NULL,
    middleware_type     TEXT NOT NULL CHECK (middleware_type IN ('authentication', 'authorization', 'validation', 'logging', 'rate_limit', 'custom', 'unknown')),
    evidence_type       TEXT NOT NULL CHECK (evidence_type IN ('parsed', 'observed', 'inferred', 'manual')),
    confidence          REAL NULL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0))
);

CREATE TABLE IF NOT EXISTS dependencies (
    id                      TEXT PRIMARY KEY,
    project_version_id      TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    ecosystem               TEXT NOT NULL,
    package_name            TEXT NOT NULL,
    version                 TEXT NULL,
    requested_version       TEXT NULL,
    directness              TEXT NOT NULL CHECK (directness IN ('direct', 'transitive', 'unknown')),
    manifest_artifact_id    TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    package_manager         TEXT NULL,
    is_dev_dependency       INTEGER NOT NULL DEFAULT 0 CHECK (is_dev_dependency IN (0, 1)),
    license_expression      TEXT NULL,
    inventory_status        TEXT NOT NULL CHECK (inventory_status IN ('resolved', 'partial', 'unresolved')),
    UNIQUE (project_version_id, ecosystem, package_name, version)
);

CREATE TABLE IF NOT EXISTS dependency_advisories (
    id              TEXT PRIMARY KEY,
    dependency_id   TEXT NOT NULL REFERENCES dependencies(id) ON DELETE CASCADE,
    source          TEXT NOT NULL,
    advisory_id     TEXT NOT NULL,
    summary         TEXT NULL,
    severity        TEXT NULL,
    affected_range  TEXT NULL,
    fixed_version   TEXT NULL,
    published_at    TEXT NULL,
    modified_at     TEXT NULL,
    data_fetched_at TEXT NOT NULL,
    reference_url   TEXT NULL,
    UNIQUE (dependency_id, source, advisory_id)
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    id                  TEXT PRIMARY KEY,
    project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    project_version_id  TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    analysis_type       TEXT NOT NULL CHECK (analysis_type IN ('parse', 'endpoint_discovery', 'static_security', 'dependency', 'full')),
    tool_name           TEXT NULL,
    tool_version        TEXT NULL,
    ruleset_version     TEXT NULL,
    status              TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
    configuration_json  TEXT NULL,
    started_at          TEXT NULL,
    finished_at         TEXT NULL,
    summary_json        TEXT NULL,
    error_message       TEXT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id                  TEXT PRIMARY KEY,
    project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    project_version_id  TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    analysis_run_id     TEXT NULL REFERENCES analysis_runs(id) ON DELETE SET NULL,
    finding_key         TEXT NOT NULL,
    title               TEXT NOT NULL,
    category            TEXT NOT NULL CHECK (category IN ('injection', 'xss', 'access_control', 'idor_bola', 'authentication', 'session', 'cryptography', 'ssrf', 'path_traversal', 'file_upload', 'information_exposure', 'deserialization', 'dependency', 'other')),
    severity            TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational', 'unknown')),
    confidence          TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low', 'unknown')),
    status              TEXT NOT NULL CHECK (status IN ('new', 'under_investigation', 'confirmed', 'false_positive', 'accepted_risk', 'resolved')),
    detector            TEXT NULL,
    rule_id             TEXT NULL,
    description         TEXT NULL,
    impact              TEXT NULL,
    remediation         TEXT NULL,
    verification_notes  TEXT NULL,
    first_seen_at       TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL,
    resolved_at         TEXT NULL,
    UNIQUE (project_version_id, finding_key)
);

CREATE TABLE IF NOT EXISTS evidence (
    id                  TEXT PRIMARY KEY,
    project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    project_version_id  TEXT NOT NULL REFERENCES project_versions(id) ON DELETE CASCADE,
    evidence_type       TEXT NOT NULL CHECK (evidence_type IN ('source_location', 'code_snippet', 'request_metadata', 'response_metadata', 'artifact', 'screenshot', 'tool_output', 'manual_note')),
    artifact_id         TEXT NULL REFERENCES artifacts(id) ON DELETE SET NULL,
    source_file_id      TEXT NULL REFERENCES source_files(id) ON DELETE SET NULL,
    line_start          INTEGER NULL,
    line_end            INTEGER NULL,
    summary             TEXT NOT NULL,
    content_path        TEXT NULL,
    content_hash        TEXT NULL,
    redaction_status    TEXT NOT NULL CHECK (redaction_status IN ('not_required', 'redacted', 'excluded', 'review_required')),
    created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_evidence (
    finding_id          TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_id         TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    relationship_note   TEXT NULL,
    PRIMARY KEY (finding_id, evidence_id)
);

CREATE TABLE IF NOT EXISTS audit_notes (
    id          TEXT PRIMARY KEY,
    finding_id  TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    note_type   TEXT NOT NULL CHECK (note_type IN ('investigation', 'verification', 'false_positive_reason', 'risk_acceptance', 'resolution')),
    content     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_access_profiles (
    id                  TEXT PRIMARY KEY,
    project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    enabled             INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    access_mode         TEXT NOT NULL CHECK (access_mode IN ('read_only')),
    allowed_tools_json  TEXT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_settings (
    project_id      TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    settings_json   TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exclusion_rules (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    pattern     TEXT NOT NULL,
    rule_type   TEXT NOT NULL CHECK (rule_type IN ('path', 'url', 'file_type', 'content_class')),
    reason      TEXT NULL,
    is_enabled  INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS background_tasks (
    id                  TEXT PRIMARY KEY,
    project_id          TEXT NULL REFERENCES projects(id) ON DELETE CASCADE,
    project_version_id  TEXT NULL REFERENCES project_versions(id) ON DELETE SET NULL,
    task_type           TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('queued', 'running', 'cancelling', 'cancelled', 'completed', 'partial', 'failed')),
    progress_percent    INTEGER NOT NULL DEFAULT 0 CHECK (progress_percent >= 0 AND progress_percent <= 100),
    message             TEXT NULL,
    result_json         TEXT NULL,
    error_code          TEXT NULL,
    error_message       TEXT NULL,
    created_at          TEXT NOT NULL,
    started_at          TEXT NULL,
    finished_at         TEXT NULL
);

-- Indexes per Phoenix Recon Database Schema v1.0 §14
CREATE INDEX IF NOT EXISTS idx_acquisition_runs_project_started
    ON acquisition_runs (project_id, started_at);

CREATE INDEX IF NOT EXISTS idx_acquisition_events_run_created
    ON acquisition_events (acquisition_run_id, created_at);

CREATE UNIQUE INDEX IF NOT EXISTS ux_artifacts_version_relpath
    ON artifacts (project_version_id, relative_path)
    WHERE relative_path IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_artifacts_version_type
    ON artifacts (project_version_id, artifact_type);

CREATE INDEX IF NOT EXISTS idx_artifacts_sha256
    ON artifacts (sha256);

CREATE INDEX IF NOT EXISTS idx_source_files_lang_status
    ON source_files (language, parse_status);

CREATE INDEX IF NOT EXISTS idx_code_symbols_file_line
    ON code_symbols (source_file_id, start_line);

CREATE INDEX IF NOT EXISTS idx_code_symbols_name
    ON code_symbols (name);

CREATE INDEX IF NOT EXISTS idx_symbol_relationships_from_type
    ON symbol_relationships (from_symbol_id, relationship_type);

CREATE INDEX IF NOT EXISTS idx_pages_version_urlhash
    ON pages (project_version_id, url_hash);

CREATE INDEX IF NOT EXISTS idx_frontend_routes_version_pattern
    ON frontend_routes (project_version_id, route_pattern);

CREATE INDEX IF NOT EXISTS idx_observed_requests_version_url_method
    ON observed_requests (project_version_id, url_hash, http_method);

CREATE INDEX IF NOT EXISTS idx_api_endpoints_version_method_path
    ON api_endpoints (project_version_id, http_method, path_pattern);

CREATE UNIQUE INDEX IF NOT EXISTS ux_api_endpoints_identity
    ON api_endpoints (project_version_id, http_method, path_pattern, COALESCE(host_pattern, ''));

CREATE INDEX IF NOT EXISTS idx_endpoint_observations_endpoint
    ON endpoint_observations (endpoint_id);

CREATE INDEX IF NOT EXISTS idx_dependencies_version_eco_pkg
    ON dependencies (project_version_id, ecosystem, package_name);

CREATE INDEX IF NOT EXISTS idx_analysis_runs_version_type_started
    ON analysis_runs (project_version_id, analysis_type, started_at);

CREATE INDEX IF NOT EXISTS idx_findings_project_status_severity
    ON findings (project_id, status, severity);

CREATE INDEX IF NOT EXISTS idx_evidence_version_type
    ON evidence (project_version_id, evidence_type);

CREATE INDEX IF NOT EXISTS idx_background_tasks_status_created
    ON background_tasks (status, created_at);
