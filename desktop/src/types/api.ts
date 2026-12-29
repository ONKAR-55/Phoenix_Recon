export type OriginType = 'git' | 'zip' | 'local_directory' | 'live_web';
export type ProjectStatus = 'active' | 'archived' | 'deleting' | 'error';
export type CompletenessStatus = 'complete' | 'partial' | 'failed' | 'unknown';
export type TaskStatus =
  | 'queued'
  | 'running'
  | 'cancelling'
  | 'cancelled'
  | 'completed'
  | 'partial'
  | 'failed';

export type SourceMapStatus =
  | 'not_referenced'
  | 'referenced_unavailable'
  | 'retrieved_valid'
  | 'retrieved_invalid'
  | 'blocked_by_scope';

export type ProvenanceType =
  | 'downloaded'
  | 'imported'
  | 'generated'
  | 'observed_metadata'
  | 'inferred';

export type FindingSeverity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'informational'
  | 'unknown';

export type FindingConfidence = 'high' | 'medium' | 'low' | 'unknown';

export type FindingStatus =
  | 'new'
  | 'under_investigation'
  | 'confirmed'
  | 'false_positive'
  | 'accepted_risk'
  | 'resolved';

export type AuditNoteType =
  | 'investigation'
  | 'verification'
  | 'false_positive_reason'
  | 'risk_acceptance'
  | 'resolution';

export type AdvisoryFreshness = 'fresh' | 'stale' | 'offline';
export type CaptureEngine = 'auto' | 'playwright' | 'http';
export type AnalysisStage = 'code' | 'endpoints' | 'security' | 'dependencies';

export interface ProjectSummary {
  id: string;
  name: string;
  description: string | null;
  origin_type: OriginType;
  primary_target: string | null;
  storage_path: string;
  default_branch: string | null;
  default_version_id: string | null;
  status: ProjectStatus;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

export interface ProjectVersion {
  id: string;
  project_id: string;
  version_number: number;
  label: string | null;
  origin_type: OriginType;
  source_revision: string | null;
  manifest_path: string | null;
  content_fingerprint: string | null;
  completeness_status: CompletenessStatus;
  created_at: string;
  created_by_run_id: string | null;
}

export interface ScopeConfigDTO {
  root_url: string;
  allowed_hosts: string[];
  allowed_path_patterns: string[];
  excluded_path_patterns: string[];
  max_depth: number;
  max_pages: number;
  max_requests: number;
  max_duration_seconds: number;
  max_response_bytes: number;
  request_rate_per_second: number;
  include_subdomains: boolean;
  follow_redirects: boolean;
  authorization_confirmed: boolean;
  authorization_note: string | null;
}

export interface SourceAcquireRequest {
  mode: 'git' | 'zip' | 'local_directory';
  source_ref: string;
  label?: string | null;
  options?: {
    branch?: string;
    clone_submodules?: boolean;
    fetch_lfs?: boolean;
    username?: string;
    token?: string;
  };
}

export interface LiveAcquireRequest {
  scope: ScopeConfigDTO;
  allow_local_targets?: boolean;
  capture_bodies?: boolean;
  engine?: CaptureEngine;
  label?: string | null;
}

export interface AcquireResponse {
  task_id: string;
  acquisition_run_id: string;
  project_version_id: string;
}

export interface TreeNodeDTO {
  name: string;
  path: string;
  node_type: 'directory' | 'file';
  artifact_id: string | null;
  artifact_type: string | null;
  provenance_type: ProvenanceType | null;
  language: string | null;
  has_beautified: boolean;
  deobfuscated_relative_path: string | null;
  source_map_exposed: boolean;
  source_map_status: SourceMapStatus | null;
  children: TreeNodeDTO[];
}

export interface ArtifactDTO {
  id: string;
  project_id: string;
  project_version_id: string;
  artifact_type: string;
  provenance_type: ProvenanceType;
  relative_path: string | null;
  deobfuscated_relative_path: string | null;
  original_url: string | null;
  original_path?: string | null;
  mime_type: string | null;
  size_bytes: number | null;
  sha256: string | null;
  http_status: number | null;
  source_map_url: string | null;
  source_map_exposed: number | boolean;
  source_map_status: SourceMapStatus | null;
  created_at: string;
}

export interface ArtifactViewResponse {
  artifact: ArtifactDTO;
  content: string;
  is_beautified: boolean;
  total_lines: number;
  truncated: boolean;
}

export interface SearchHitDTO {
  entity_type: string;
  entity_id: string;
  path_or_route: string;
  symbol_or_title: string;
  excerpt: string;
}

export interface CodeSymbolDTO {
  id: string;
  source_file_id: string;
  symbol_type: 'class' | 'function' | 'method' | 'interface' | 'route_handler' | 'module' | 'other';
  name: string;
  qualified_name: string | null;
  start_line: number;
  end_line: number;
  start_column: number | null;
  end_column: number | null;
  signature: string | null;
  return_type: string | null;
  visibility: string | null;
  is_async: number;
  is_exported: number;
  extraction_status: 'parser_confirmed' | 'partial' | 'inferred';
  relative_path?: string | null;
  artifact_id?: string | null;
  parameters?: Array<{
    id: string;
    position: number;
    name: string;
    type_annotation: string | null;
    default_value: string | null;
    is_optional: number;
    is_rest: number;
  }>;
}

export interface SymbolRelationshipDTO {
  id: string;
  from_symbol_id: string;
  to_symbol_id: string | null;
  relationship_type: 'calls' | 'imports' | 'extends' | 'implements' | 'registers_route' | 'uses';
  target_name: string | null;
  source_file_id: string;
  line_number: number | null;
  resolution_status: 'resolved' | 'partial' | 'unresolved';
  evidence_type: string;
  confidence: number | null;
}

export interface FrontendRouteDTO {
  id: string;
  project_version_id: string;
  route_pattern: string;
  route_type: string;
  discovery_method: string;
  evidence_type: string;
  status: string;
  source_artifact_id: string | null;
  source_line_start: number | null;
  source_line_end: number | null;
  confidence: number | null;
}

export interface ApiEndpointDTO {
  id: string;
  project_version_id: string;
  http_method: string;
  path_pattern: string;
  host_pattern: string | null;
  discovery_source: string;
  endpoint_kind: string;
  auth_indicator: 'present' | 'absent' | 'unknown' | 'conflicting';
  authorization_indicator: 'present' | 'absent' | 'unknown' | 'conflicting';
  handler_symbol_id: string | null;
  resolution_status: string;
  confidence: number | null;
  first_seen_at: string;
  last_seen_at: string;
}

export interface ObservedRequestDTO {
  id: string;
  project_version_id: string;
  acquisition_run_id: string;
  url: string;
  http_method: string;
  resource_type: string | null;
  response_status: number | null;
  response_content_type: string | null;
  response_size_bytes: number | null;
  sensitive_data_status: string;
  is_cross_origin: number;
  was_blocked_by_scope: number;
  observed_at: string;
}

export interface EndpointObservationDTO {
  id: string;
  endpoint_id: string;
  observed_request_id: string | null;
  source_artifact_id: string | null;
  source_line_start: number | null;
  source_line_end: number | null;
  evidence_type: string;
  confidence: number | null;
  created_at: string;
}

export interface EndpointMiddlewareDTO {
  id: string;
  endpoint_id: string;
  middleware_id: string;
  execution_order: number;
  evidence_type: string;
  confidence: number | null;
  middleware_name?: string;
  middleware_type?: string;
}

export interface AuthDiffGroupDTO {
  resource_prefix: string;
  endpoints: ApiEndpointDTO[];
  middleware_by_endpoint: Record<string, EndpointMiddlewareDTO[]>;
  review_status: 'consistent' | 'potential_inconsistency';
  notes: string;
}

export interface EvidenceDTO {
  id: string;
  project_id: string;
  project_version_id: string;
  evidence_type: string;
  summary: string;
  redaction_status: string;
  created_at: string;
  artifact_id: string | null;
  source_file_id: string | null;
  line_start: number | null;
  line_end: number | null;
  content_path: string | null;
  content_hash: string | null;
}

export interface AuditNoteDTO {
  id: string;
  finding_id: string;
  note_type: AuditNoteType;
  content: string;
  created_at: string;
  updated_at: string;
}

export interface FindingDTO {
  id: string;
  project_id: string;
  project_version_id: string;
  analysis_run_id: string | null;
  finding_key: string;
  title: string;
  category: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  status: FindingStatus;
  detector: string | null;
  rule_id: string | null;
  description: string | null;
  impact: string | null;
  remediation: string | null;
  verification_notes: string | null;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  evidence: EvidenceDTO[];
  notes: AuditNoteDTO[];
}

export interface CreateManualFindingInput {
  title: string;
  category: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  description?: string | null;
  impact?: string | null;
  remediation?: string | null;
  artifact_id?: string | null;
  line_start?: number | null;
  line_end?: number | null;
}

export interface DependencyDTO {
  id: string;
  project_version_id: string;
  ecosystem: string;
  package_name: string;
  version: string | null;
  requested_version: string | null;
  directness: 'direct' | 'transitive' | 'unknown';
  inventory_status: string;
  package_manager: string | null;
  is_dev_dependency: number;
  license_expression: string | null;
}

export interface DependencyAdvisoryDTO {
  id: string;
  dependency_id: string;
  source: string;
  advisory_id: string;
  summary: string | null;
  severity: string | null;
  affected_range: string | null;
  fixed_version: string | null;
  published_at: string | null;
  modified_at: string | null;
  reference_url: string | null;
  data_fetched_at: string;
}

export interface AgentIssueDTO {
  title: string;
  category: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  relative_path: string | null;
  line_start: number | null;
  line_end: number | null;
  endpoint: string | null;
  evidence_summary: string;
  recommendation: string;
}

export interface AgentAuditReportDTO {
  project_id: string;
  project_version_id: string;
  generated_at: string;
  summary: string;
  limitations_notice: string;
  discovered_issues: AgentIssueDTO[];
  tool_calls_count: number;
}

export interface AgentAccessProfileDTO {
  id: string;
  project_id: string;
  name: string;
  enabled: number;
  access_mode: 'read_only';
  allowed_tools_json: string | null;
  created_at: string;
  updated_at: string;
}

export interface BackgroundTaskDTO {
  id: string;
  project_id: string | null;
  project_version_id: string | null;
  task_type: string;
  status: TaskStatus;
  progress_percent: number;
  message: string | null;
  result_json: string | null;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ApiErrorPayload {
  error: {
    code: string;
    message: string;
    details: Record<string, unknown> | null;
  };
}
