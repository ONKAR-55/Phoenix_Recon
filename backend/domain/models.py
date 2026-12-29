"""Typed dataclasses for all Phoenix Recon domain entities and REST API DTOs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class Project:
    id: str
    name: str
    origin_type: str
    storage_path: str
    status: str
    created_at: str
    updated_at: str
    description: str | None = None
    primary_target: str | None = None
    default_branch: str | None = None
    default_version_id: str | None = None
    deleted_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ProjectVersion:
    id: str
    project_id: str
    version_number: int
    origin_type: str
    completeness_status: str
    created_at: str
    label: str | None = None
    source_revision: str | None = None
    manifest_path: str | None = None
    content_fingerprint: str | None = None
    created_by_run_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AcquisitionRun:
    id: str
    project_id: str
    mode: str
    status: str
    project_version_id: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    source_reference: str | None = None
    configuration_json: str | None = None
    summary_json: str | None = None
    error_code: str | None = None
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AcquisitionScope:
    id: str
    acquisition_run_id: str
    root_url: str
    allowed_hosts_json: str
    max_depth: int
    max_pages: int
    max_requests: int
    max_duration_seconds: int
    max_response_bytes: int
    request_rate_per_second: float
    include_subdomains: int
    follow_redirects: int
    authorization_confirmed_at: str
    allowed_path_patterns_json: str | None = None
    excluded_path_patterns_json: str | None = None
    authorization_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScopeConfigDTO:
    root_url: str
    allowed_hosts: list[str]
    allowed_path_patterns: list[str] = field(default_factory=lambda: ["/*"])
    excluded_path_patterns: list[str] = field(default_factory=list)
    max_depth: int = 3
    max_pages: int = 50
    max_requests: int = 300
    max_duration_seconds: int = 120
    max_response_bytes: int = 5 * 1024 * 1024
    request_rate_per_second: float = 10.0
    include_subdomains: bool = False
    follow_redirects: bool = True
    authorization_confirmed: bool = False
    authorization_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AcquisitionEvent:
    id: str
    acquisition_run_id: str
    event_type: str
    message: str
    created_at: str
    details_json: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Artifact:
    id: str
    project_id: str
    project_version_id: str
    artifact_type: str
    provenance_type: str
    created_at: str
    acquisition_run_id: str | None = None
    relative_path: str | None = None
    deobfuscated_relative_path: str | None = None
    original_url: str | None = None
    original_path: str | None = None
    mime_type: str | None = None
    size_bytes: int | None = None
    sha256: str | None = None
    encoding: str | None = None
    http_status: int | None = None
    source_map_url: str | None = None
    source_map_exposed: int = 0
    source_map_status: str | None = None
    is_sensitive: int = 0
    is_excluded_from_analysis: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SourceFile:
    id: str
    artifact_id: str
    parse_status: str
    language: str | None = None
    framework_hint: str | None = None
    parser_name: str | None = None
    parser_version: str | None = None
    line_count: int | None = None
    is_generated: int = 0
    is_minified: int = 0
    source_map_artifact_id: str | None = None
    last_indexed_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ArtifactRelationship:
    id: str
    from_artifact_id: str
    to_artifact_id: str
    relationship_type: str
    evidence_type: str
    created_at: str
    confidence: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Page:
    id: str
    project_version_id: str
    acquisition_run_id: str
    url: str
    url_hash: str
    discovery_method: str
    visit_status: str
    first_seen_at: str
    last_seen_at: str
    title: str | None = None
    html_artifact_id: str | None = None
    parent_page_id: str | None = None
    http_status: int | None = None
    depth: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PageAsset:
    id: str
    page_id: str
    artifact_id: str
    reference_url: str
    asset_role: str
    created_at: str
    load_status: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FrontendRoute:
    id: str
    project_version_id: str
    route_pattern: str
    route_type: str
    discovery_method: str
    evidence_type: str
    status: str
    source_artifact_id: str | None = None
    source_line_start: int | None = None
    source_line_end: int | None = None
    confidence: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ObservedRequest:
    id: str
    project_version_id: str
    acquisition_run_id: str
    url: str
    url_hash: str
    http_method: str
    sensitive_data_status: str
    observed_at: str
    page_id: str | None = None
    initiator_artifact_id: str | None = None
    resource_type: str | None = None
    request_headers_redacted_json: str | None = None
    request_content_type: str | None = None
    request_body_artifact_id: str | None = None
    response_status: int | None = None
    response_content_type: str | None = None
    response_size_bytes: int | None = None
    response_body_artifact_id: str | None = None
    duration_ms: int | None = None
    is_cross_origin: int = 0
    was_blocked_by_scope: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ApiEndpoint:
    id: str
    project_version_id: str
    http_method: str
    path_pattern: str
    discovery_source: str
    endpoint_kind: str
    auth_indicator: str
    authorization_indicator: str
    resolution_status: str
    first_seen_at: str
    last_seen_at: str
    host_pattern: str | None = None
    handler_symbol_id: str | None = None
    confidence: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EndpointObservation:
    id: str
    endpoint_id: str
    evidence_type: str
    created_at: str
    observed_request_id: str | None = None
    source_artifact_id: str | None = None
    source_line_start: int | None = None
    source_line_end: int | None = None
    confidence: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EndpointParameter:
    id: str
    endpoint_id: str
    name: str
    location: str
    required_status: str
    source: str
    data_type: str | None = None
    description: str | None = None
    confidence: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CodeSymbol:
    id: str
    source_file_id: str
    symbol_type: str
    name: str
    start_line: int
    end_line: int
    extraction_status: str
    parent_symbol_id: str | None = None
    qualified_name: str | None = None
    start_column: int | None = None
    end_column: int | None = None
    signature: str | None = None
    return_type: str | None = None
    visibility: str | None = None
    is_async: int = 0
    is_exported: int = 0
    parser_metadata_json: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SymbolParameter:
    id: str
    symbol_id: str
    position: int
    name: str
    source_status: str
    type_annotation: str | None = None
    default_value: str | None = None
    is_optional: int = 0
    is_rest: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SymbolRelationship:
    id: str
    from_symbol_id: str
    relationship_type: str
    source_file_id: str
    resolution_status: str
    evidence_type: str
    to_symbol_id: str | None = None
    target_name: str | None = None
    line_number: int | None = None
    confidence: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Middleware:
    id: str
    project_version_id: str
    name: str
    middleware_type: str
    evidence_type: str
    source_file_id: str | None = None
    symbol_id: str | None = None
    confidence: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EndpointMiddleware:
    id: str
    endpoint_id: str
    middleware_id: str
    execution_order: int
    evidence_type: str
    confidence: float | None = None
    middleware_name: str | None = None
    middleware_type: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Dependency:
    id: str
    project_version_id: str
    ecosystem: str
    package_name: str
    directness: str
    inventory_status: str
    version: str | None = None
    requested_version: str | None = None
    manifest_artifact_id: str | None = None
    package_manager: str | None = None
    is_dev_dependency: int = 0
    license_expression: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DependencyAdvisory:
    id: str
    dependency_id: str
    source: str
    advisory_id: str
    data_fetched_at: str
    summary: str | None = None
    severity: str | None = None
    affected_range: str | None = None
    fixed_version: str | None = None
    published_at: str | None = None
    modified_at: str | None = None
    reference_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AnalysisRun:
    id: str
    project_id: str
    project_version_id: str
    analysis_type: str
    status: str
    tool_name: str | None = None
    tool_version: str | None = None
    ruleset_version: str | None = None
    configuration_json: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    summary_json: str | None = None
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Evidence:
    id: str
    project_id: str
    project_version_id: str
    evidence_type: str
    summary: str
    redaction_status: str
    created_at: str
    artifact_id: str | None = None
    source_file_id: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    content_path: str | None = None
    content_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AuditNote:
    id: str
    finding_id: str
    note_type: str
    content: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Finding:
    id: str
    project_id: str
    project_version_id: str
    finding_key: str
    title: str
    category: str
    severity: str
    confidence: str
    status: str
    first_seen_at: str
    last_seen_at: str
    analysis_run_id: str | None = None
    detector: str | None = None
    rule_id: str | None = None
    description: str | None = None
    impact: str | None = None
    remediation: str | None = None
    verification_notes: str | None = None
    resolved_at: str | None = None
    evidence: list[Evidence] = field(default_factory=list)
    notes: list[AuditNote] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AgentAccessProfile:
    id: str
    project_id: str
    name: str
    enabled: int
    access_mode: str
    created_at: str
    updated_at: str
    allowed_tools_json: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ProjectSetting:
    project_id: str
    settings_json: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ExclusionRule:
    id: str
    project_id: str
    pattern: str
    rule_type: str
    is_enabled: int
    created_at: str
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class BackgroundTask:
    id: str
    task_type: str
    status: str
    progress_percent: int
    created_at: str
    project_id: str | None = None
    project_version_id: str | None = None
    message: str | None = None
    result_json: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    started_at: str | None = None
    finished_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class TreeNodeDTO:
    name: str
    path: str
    node_type: str
    artifact_id: str | None = None
    artifact_type: str | None = None
    provenance_type: str | None = None
    language: str | None = None
    has_beautified: bool = False
    deobfuscated_relative_path: str | None = None
    source_map_exposed: bool = False
    source_map_status: str | None = None
    children: list["TreeNodeDTO"] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SearchHitDTO:
    entity_type: str
    entity_id: str
    path_or_route: str
    symbol_or_title: str
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AuthDiffGroupDTO:
    resource_prefix: str
    endpoints: list[ApiEndpoint]
    middleware_by_endpoint: dict[str, list[EndpointMiddleware]]
    review_status: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AgentIssueDTO:
    title: str
    category: str
    severity: str
    confidence: str
    relative_path: str | None
    line_start: int | None
    line_end: int | None
    endpoint: str | None
    evidence_summary: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AgentAuditReportDTO:
    project_id: str
    project_version_id: str
    generated_at: str
    summary: str
    limitations_notice: str
    discovered_issues: list[AgentIssueDTO]
    tool_calls_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
