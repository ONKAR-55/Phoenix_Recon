"""Domain enumerations aligned with Phoenix Recon Database Schema v1.1."""

from __future__ import annotations

from enum import StrEnum


class OriginType(StrEnum):
    GIT = "git"
    ZIP = "zip"
    LOCAL_DIRECTORY = "local_directory"
    LIVE_WEB = "live_web"


class ProjectStatus(StrEnum):
    ACTIVE = "active"
    ARCHIVED = "archived"
    DELETING = "deleting"
    ERROR = "error"


class CompletenessStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    UNKNOWN = "unknown"


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TaskStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ArtifactType(StrEnum):
    SOURCE_FILE = "source_file"
    HTML = "html"
    JAVASCRIPT = "javascript"
    STYLESHEET = "stylesheet"
    IMAGE = "image"
    FONT = "font"
    DOCUMENT = "document"
    MANIFEST = "manifest"
    SCREENSHOT = "screenshot"
    RESPONSE_BODY = "response_body"
    OTHER = "other"


class ProvenanceType(StrEnum):
    DOWNLOADED = "downloaded"
    IMPORTED = "imported"
    GENERATED = "generated"
    OBSERVED_METADATA = "observed_metadata"
    INFERRED = "inferred"


class SourceMapStatus(StrEnum):
    NOT_REFERENCED = "not_referenced"
    REFERENCED_UNAVAILABLE = "referenced_unavailable"
    RETRIEVED_VALID = "retrieved_valid"
    RETRIEVED_INVALID = "retrieved_invalid"
    BLOCKED_BY_SCOPE = "blocked_by_scope"


class ParseStatus(StrEnum):
    NOT_STARTED = "not_started"
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"


class ArtifactRelationshipType(StrEnum):
    IMPORTS = "imports"
    REFERENCES = "references"
    LOADS = "loads"
    SOURCE_MAP_FOR = "source_map_for"
    GENERATED_FROM = "generated_from"
    DUPLICATE_OF = "duplicate_of"


class EvidenceType(StrEnum):
    OBSERVED = "observed"
    PARSED = "parsed"
    INFERRED = "inferred"
    MANUAL = "manual"


class PageDiscoveryMethod(StrEnum):
    LINK = "link"
    REDIRECT = "redirect"
    SITEMAP = "sitemap"
    BROWSER_NAVIGATION = "browser_navigation"
    MANUAL_SEED = "manual_seed"
    SCRIPT_ROUTE = "script_route"


class PageVisitStatus(StrEnum):
    VISITED = "visited"
    BLOCKED = "blocked"
    FAILED = "failed"
    OUT_OF_SCOPE = "out_of_scope"
    SKIPPED = "skipped"


class AssetRole(StrEnum):
    SCRIPT = "script"
    STYLESHEET = "stylesheet"
    IMAGE = "image"
    FONT = "font"
    MEDIA = "media"
    DOCUMENT = "document"
    OTHER = "other"


class AssetLoadStatus(StrEnum):
    LOADED = "loaded"
    FAILED = "failed"
    BLOCKED = "blocked"
    NOT_REQUESTED = "not_requested"
    UNKNOWN = "unknown"


class RouteType(StrEnum):
    STATIC = "static"
    DYNAMIC = "dynamic"
    CLIENT_SIDE = "client_side"
    UNKNOWN = "unknown"


class RouteDiscoveryMethod(StrEnum):
    LINK = "link"
    ROUTER_CONFIG = "router_config"
    SCRIPT_ANALYSIS = "script_analysis"
    BROWSER_NAVIGATION = "browser_navigation"
    INFERRED = "inferred"


class RouteStatus(StrEnum):
    CONFIRMED = "confirmed"
    CANDIDATE = "candidate"
    UNRESOLVED = "unresolved"


class SensitiveDataStatus(StrEnum):
    NOT_CHECKED = "not_checked"
    REDACTED = "redacted"
    EXCLUDED = "excluded"
    FLAGGED = "flagged"
    CLEAR = "clear"


class EndpointDiscoverySource(StrEnum):
    SOURCE_PARSE = "source_parse"
    BROWSER_OBSERVATION = "browser_observation"
    FRAMEWORK_ROUTE = "framework_route"
    MANUAL = "manual"
    INFERRED = "inferred"


class EndpointKind(StrEnum):
    API = "api"
    GRAPHQL = "graphql"
    WEBSOCKET = "websocket"
    RPC = "rpc"
    UNKNOWN = "unknown"


class IndicatorState(StrEnum):
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"
    CONFLICTING = "conflicting"


class ResolutionStatus(StrEnum):
    RESOLVED = "resolved"
    PARTIALLY_RESOLVED = "partially_resolved"
    UNRESOLVED = "unresolved"


class ParameterLocation(StrEnum):
    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"
    BODY = "body"
    UNKNOWN = "unknown"


class RequiredStatus(StrEnum):
    REQUIRED = "required"
    OPTIONAL = "optional"
    UNKNOWN = "unknown"


class SymbolType(StrEnum):
    CLASS = "class"
    FUNCTION = "function"
    METHOD = "method"
    INTERFACE = "interface"
    ROUTE_HANDLER = "route_handler"
    MODULE = "module"
    OTHER = "other"


class Visibility(StrEnum):
    PUBLIC = "public"
    PROTECTED = "protected"
    PRIVATE = "private"
    UNKNOWN = "unknown"


class ExtractionStatus(StrEnum):
    PARSER_CONFIRMED = "parser_confirmed"
    PARTIAL = "partial"
    INFERRED = "inferred"


class SymbolRelationshipType(StrEnum):
    CALLS = "calls"
    IMPORTS = "imports"
    EXTENDS = "extends"
    IMPLEMENTS = "implements"
    REGISTERS_ROUTE = "registers_route"
    USES = "uses"


class MiddlewareType(StrEnum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    VALIDATION = "validation"
    LOGGING = "logging"
    RATE_LIMIT = "rate_limit"
    CUSTOM = "custom"
    UNKNOWN = "unknown"


class Directness(StrEnum):
    DIRECT = "direct"
    TRANSITIVE = "transitive"
    UNKNOWN = "unknown"


class InventoryStatus(StrEnum):
    RESOLVED = "resolved"
    PARTIAL = "partial"
    UNRESOLVED = "unresolved"


class AnalysisType(StrEnum):
    PARSE = "parse"
    ENDPOINT_DISCOVERY = "endpoint_discovery"
    STATIC_SECURITY = "static_security"
    DEPENDENCY = "dependency"
    FULL = "full"


class FindingCategory(StrEnum):
    INJECTION = "injection"
    XSS = "xss"
    ACCESS_CONTROL = "access_control"
    IDOR_BOLA = "idor_bola"
    AUTHENTICATION = "authentication"
    SESSION = "session"
    CRYPTOGRAPHY = "cryptography"
    SSRF = "ssrf"
    PATH_TRAVERSAL = "path_traversal"
    FILE_UPLOAD = "file_upload"
    INFORMATION_EXPOSURE = "information_exposure"
    DESERIALIZATION = "deserialization"
    DEPENDENCY = "dependency"
    OTHER = "other"


class FindingSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


class FindingConfidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class FindingStatus(StrEnum):
    NEW = "new"
    UNDER_INVESTIGATION = "under_investigation"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    RESOLVED = "resolved"


class EvidenceKind(StrEnum):
    SOURCE_LOCATION = "source_location"
    CODE_SNIPPET = "code_snippet"
    REQUEST_METADATA = "request_metadata"
    RESPONSE_METADATA = "response_metadata"
    ARTIFACT = "artifact"
    SCREENSHOT = "screenshot"
    TOOL_OUTPUT = "tool_output"
    MANUAL_NOTE = "manual_note"


class RedactionStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    REDACTED = "redacted"
    EXCLUDED = "excluded"
    REVIEW_REQUIRED = "review_required"


class AuditNoteType(StrEnum):
    INVESTIGATION = "investigation"
    VERIFICATION = "verification"
    FALSE_POSITIVE_REASON = "false_positive_reason"
    RISK_ACCEPTANCE = "risk_acceptance"
    RESOLUTION = "resolution"


class ExclusionRuleType(StrEnum):
    PATH = "path"
    URL = "url"
    FILE_TYPE = "file_type"
    CONTENT_CLASS = "content_class"


class AdvisoryFreshness(StrEnum):
    FRESH = "fresh"
    STALE = "stale"
    OFFLINE = "offline"
