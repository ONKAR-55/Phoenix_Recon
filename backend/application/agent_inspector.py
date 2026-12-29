"""Shared read-only AI-Agent tool registry and deterministic security inspector."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx

from backend.application.code_intel import CodeIntelligenceService
from backend.application.dependency_analysis import DependencyAnalysisService
from backend.application.endpoint_intel import EndpointIntelligenceService
from backend.application.projects import ProjectService
from backend.application.security_analysis import SecurityAnalysisService
from backend.core.errors import ForbiddenError, NotFoundError, ValidationError
from backend.core.security import REDACTED, redact_secrets
from backend.domain.enums import (
    FindingCategory,
    FindingConfidence,
    FindingSeverity,
    OriginType,
)
from backend.domain.models import AgentAuditReportDTO, AgentIssueDTO, TreeNodeDTO
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager

MAX_ARTIFACT_READ_LINES = 500
MAX_SEARCH_HITS = 200

READ_ONLY_TOOL_NAMES: tuple[str, ...] = (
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

_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"""(\b(?:INTERNAL_DEBUG_KEY|API_KEY|SECRET_KEY|JWT_SECRET|DB_PASSWORD|PRIVATE_KEY|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['"])([^'"]+)(['"])""",
    re.IGNORECASE,
)


def _redact_agent_text(text: str) -> str:
    redacted = str(redact_secrets(text))
    return _SENSITIVE_ASSIGNMENT_RE.sub(rf"\1{REDACTED}\3", redacted)


def _redact_agent_payload(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            out[k] = _redact_agent_payload(v)
        return redact_secrets(out)
    if isinstance(value, list):
        return [_redact_agent_payload(item) for item in value]
    if isinstance(value, str):
        return _redact_agent_text(value)
    return value


def _tree_to_dicts(nodes: list[TreeNodeDTO]) -> list[dict[str, Any]]:
    return [n.to_dict() for n in nodes]


def _filter_tree_by_prefix(nodes: list[TreeNodeDTO], prefix: str) -> list[TreeNodeDTO]:
    norm_prefix = prefix.strip().replace("\\", "/").strip("/")
    if not norm_prefix:
        return nodes

    filtered: list[TreeNodeDTO] = []
    for node in nodes:
        node_path = node.path.strip("/")
        if node_path == norm_prefix or node_path.startswith(norm_prefix + "/"):
            filtered.append(node)
        elif node.node_type == "directory" and norm_prefix.startswith(node_path + "/"):
            child_matches = _filter_tree_by_prefix(node.children, norm_prefix)
            if child_matches:
                filtered.append(
                    TreeNodeDTO(
                        name=node.name,
                        path=node.path,
                        node_type=node.node_type,
                        artifact_id=node.artifact_id,
                        artifact_type=node.artifact_type,
                        provenance_type=node.provenance_type,
                        language=node.language,
                        has_beautified=node.has_beautified,
                        deobfuscated_relative_path=node.deobfuscated_relative_path,
                        source_map_exposed=node.source_map_exposed,
                        source_map_status=node.source_map_status,
                        children=child_matches,
                    )
                )
    return filtered


def _flatten_tree_files(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    for node in nodes:
        if node.get("node_type") == "file":
            files.append(node)
        children = node.get("children") or []
        if children:
            files.extend(_flatten_tree_files(children))
    return files


class AgentToolRegistry:
    """Shared project-scoped, strictly read-only toolset over M1/M2 services."""

    TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
        {
            "name": "list_projects",
            "description": "List active Phoenix Recon projects (scoped to current project when MCP-restricted).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
        {
            "name": "get_project_overview",
            "description": "Get project metadata, version completeness/provenance, and counts of artifacts, symbols, endpoints, findings, and dependencies.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                },
                "required": ["project_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "list_tree",
            "description": "List the organized code-editor folder hierarchy for a project version, optionally filtered by path prefix.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                    "prefix": {"type": "string"},
                },
                "required": ["project_id", "version_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "read_artifact",
            "description": "Read bounded, secret-redacted lines of an artifact ('original' or 'beautified' view).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                    "relative_path": {"type": "string"},
                    "view": {"type": "string", "enum": ["original", "beautified"], "default": "original"},
                    "start_line": {"type": "integer", "minimum": 1, "default": 1},
                    "end_line": {"type": "integer", "minimum": 1, "default": 200},
                },
                "required": ["project_id", "version_id", "relative_path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "search_code",
            "description": "Full-text FTS5 search strictly scoped to a project version.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
                },
                "required": ["project_id", "version_id", "query"],
                "additionalProperties": False,
            },
        },
        {
            "name": "list_symbols",
            "description": "List parsed code symbols (functions, classes, methods, route handlers) for a project version.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                    "file_path": {"type": "string"},
                    "query": {"type": "string"},
                },
                "required": ["project_id", "version_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "get_call_graph",
            "description": "Retrieve symbol call/inheritance/route relationships for a version or specific symbol.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                    "symbol_id": {"type": "string"},
                },
                "required": ["project_id", "version_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "list_endpoints",
            "description": "List separated frontend routes, API endpoints, observed runtime requests, and correlations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                },
                "required": ["project_id", "version_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "get_auth_diff",
            "description": "Compare authentication/authorization indicators and middleware chains across sibling API endpoints.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                },
                "required": ["project_id", "version_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "list_findings",
            "description": "List security findings (automated candidates and manually verified findings) for a project version.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                    "status": {"type": "string"},
                    "category": {"type": "string"},
                },
                "required": ["project_id", "version_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "get_finding_detail",
            "description": "Get full redacted evidence and audit notes for a single finding in a project version.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": {"type": "string"},
                    "version_id": {"type": "string"},
                    "finding_id": {"type": "string"},
                },
                "required": ["project_id", "version_id", "finding_id"],
                "additionalProperties": False,
            },
        },
    )

    def __init__(
        self,
        db: DatabaseManager,
        storage: StorageManager,
        *,
        fts: FTSIndexService | None = None,
        project_service: ProjectService | None = None,
        code_service: CodeIntelligenceService | None = None,
        endpoint_service: EndpointIntelligenceService | None = None,
        security_service: SecurityAnalysisService | None = None,
        dependency_service: DependencyAnalysisService | None = None,
    ) -> None:
        self.db = db
        self.storage = storage
        self.fts = fts or FTSIndexService(db)
        self.projects = project_service or ProjectService(db, storage, fts=self.fts)
        self.code = code_service or CodeIntelligenceService(
            db, storage, project_service=self.projects, fts=self.fts
        )
        self.endpoints = endpoint_service or EndpointIntelligenceService(
            db, storage, project_service=self.projects, fts=self.fts
        )
        self.security = security_service or SecurityAnalysisService(
            db, storage, project_service=self.projects, fts=self.fts
        )
        self.dependencies = dependency_service or DependencyAnalysisService(
            db, storage, project_service=self.projects
        )

    @classmethod
    def get_tool_definitions(
        cls,
        *,
        allowed_tools: list[str] | set[str] | None = None,
    ) -> list[dict[str, Any]]:
        if allowed_tools is None:
            return [dict(defn) for defn in cls.TOOL_DEFINITIONS]
        allowed_set = set(allowed_tools) & set(READ_ONLY_TOOL_NAMES)
        return [dict(defn) for defn in cls.TOOL_DEFINITIONS if defn["name"] in allowed_set]

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        scoped_project_id: str | None = None,
        allowed_tools: list[str] | set[str] | None = None,
    ) -> dict[str, Any]:
        """Dispatch a read-only tool call with strict project-scope enforcement and secret redaction."""
        if tool_name not in READ_ONLY_TOOL_NAMES:
            raise ForbiddenError(
                f"Tool {tool_name!r} is not in the read-only allowlist.",
                code="tool_not_allowed",
            )
        if allowed_tools is not None and tool_name not in set(allowed_tools):
            raise ForbiddenError(
                f"Tool {tool_name!r} is not enabled for this agent profile.",
                code="tool_not_allowed",
            )

        args = dict(arguments or {})
        if scoped_project_id is not None:
            if tool_name == "list_projects":
                proj = self.projects.get_project_summary(scoped_project_id)
                return {"projects": [_redact_agent_payload(proj.to_dict())]}
            requested_pid = args.get("project_id")
            if not requested_pid:
                raise ValidationError("project_id is required.")
            if str(requested_pid) != str(scoped_project_id):
                raise ForbiddenError(
                    f"Cross-project access denied: scoped to {scoped_project_id!r}, got {requested_pid!r}.",
                    code="cross_project_forbidden",
                )

        if tool_name == "list_projects":
            return self.list_projects()
        if tool_name == "get_project_overview":
            return self.get_project_overview(
                project_id=str(args.get("project_id", "")),
                version_id=str(args["version_id"]) if args.get("version_id") else None,
            )
        if tool_name == "list_tree":
            return self.list_tree(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
                prefix=str(args["prefix"]) if args.get("prefix") is not None else None,
            )
        if tool_name == "read_artifact":
            return self.read_artifact(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
                relative_path=str(args.get("relative_path", "")),
                view=str(args.get("view", "original")),
                start_line=int(args.get("start_line", 1)),
                end_line=int(args.get("end_line", 200)),
            )
        if tool_name == "search_code":
            return self.search_code(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
                query=str(args.get("query", "")),
                limit=int(args.get("limit", 25)),
            )
        if tool_name == "list_symbols":
            return self.list_symbols(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
                file_path=str(args["file_path"]) if args.get("file_path") is not None else None,
                query=str(args["query"]) if args.get("query") is not None else None,
            )
        if tool_name == "get_call_graph":
            return self.get_call_graph(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
                symbol_id=str(args["symbol_id"]) if args.get("symbol_id") is not None else None,
            )
        if tool_name == "list_endpoints":
            return self.list_endpoints(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
            )
        if tool_name == "get_auth_diff":
            return self.get_auth_diff(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
            )
        if tool_name == "list_findings":
            return self.list_findings(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
                status=str(args["status"]) if args.get("status") is not None else None,
                category=str(args["category"]) if args.get("category") is not None else None,
            )
        if tool_name == "get_finding_detail":
            return self.get_finding_detail(
                project_id=str(args.get("project_id", "")),
                version_id=str(args.get("version_id", "")),
                finding_id=str(args.get("finding_id", "")),
            )
        raise ForbiddenError(f"Unsupported tool {tool_name!r}.")

    def list_projects(self) -> dict[str, Any]:
        projects = self.projects.list_projects()
        return {"projects": [_redact_agent_payload(p.to_dict()) for p in projects]}

    def get_project_overview(
        self,
        project_id: str,
        version_id: str | None = None,
    ) -> dict[str, Any]:
        project, versions = self.projects.get_project(project_id)
        if version_id:
            version = self.projects.get_version(project_id, version_id)
        elif project.default_version_id:
            version = self.projects.get_version(project_id, project.default_version_id)
        elif versions:
            version = versions[0]
        else:
            raise NotFoundError(f"Project {project_id!r} has no versions.")

        vid = version.id
        art_stats = self.db.fetch_all(
            """
            SELECT artifact_type, COUNT(*) AS cnt
            FROM artifacts
            WHERE project_id = ? AND project_version_id = ?
            GROUP BY artifact_type
            """,
            (project_id, vid),
        )
        lang_stats = self.db.fetch_all(
            """
            SELECT COALESCE(sf.language, 'unknown') AS lang, COUNT(*) AS cnt
            FROM source_files sf
            JOIN artifacts a ON a.id = sf.artifact_id
            WHERE a.project_id = ? AND a.project_version_id = ?
            GROUP BY COALESCE(sf.language, 'unknown')
            """,
            (project_id, vid),
        )
        counts_row = self.db.fetch_one(
            """
            SELECT
                (SELECT COUNT(*) FROM artifacts WHERE project_version_id = ?) AS artifacts_count,
                (SELECT COUNT(*) FROM artifacts WHERE project_version_id = ? AND source_map_exposed = 1) AS source_maps_exposed_count,
                (SELECT COUNT(*) FROM code_symbols cs JOIN source_files sf ON sf.id = cs.source_file_id JOIN artifacts a ON a.id = sf.artifact_id WHERE a.project_version_id = ?) AS symbols_count,
                (SELECT COUNT(*) FROM api_endpoints WHERE project_version_id = ?) AS api_endpoints_count,
                (SELECT COUNT(*) FROM frontend_routes WHERE project_version_id = ?) AS frontend_routes_count,
                (SELECT COUNT(*) FROM observed_requests WHERE project_version_id = ?) AS observed_requests_count,
                (SELECT COUNT(*) FROM findings WHERE project_version_id = ?) AS findings_count,
                (SELECT COUNT(*) FROM dependencies WHERE project_version_id = ?) AS dependencies_count
            """,
            (vid, vid, vid, vid, vid, vid, vid, vid),
        )

        if version.origin_type == OriginType.LIVE_WEB.value:
            limitations_notice = (
                "Live web reconstruction (Mode 2) contains client-visible pages, static assets, "
                "exposed source maps, and redacted request metadata within configured scope. "
                "It does NOT recover private server-side source code."
            )
        else:
            limitations_notice = (
                f"Imported supplied source material (Mode 1: {version.origin_type}). "
                "Analysis is limited to the imported repository, archive, or directory."
            )

        return _redact_agent_payload(
            {
                "project": project.to_dict(),
                "version": version.to_dict(),
                "versions_count": len(versions),
                "artifact_types": {r["artifact_type"]: int(r["cnt"]) for r in art_stats},
                "languages": {r["lang"]: int(r["cnt"]) for r in lang_stats},
                "counts": {k: int(counts_row[k]) for k in counts_row.keys()} if counts_row else {},
                "limitations_notice": limitations_notice,
            }
        )

    def list_tree(
        self,
        project_id: str,
        version_id: str,
        prefix: str | None = None,
    ) -> dict[str, Any]:
        version = self.projects.get_version(project_id, version_id)
        tree = self.projects.get_project_tree(project_id, version_id)
        if prefix:
            tree = _filter_tree_by_prefix(tree, prefix)
        return _redact_agent_payload(
            {
                "project_id": project_id,
                "project_version_id": version.id,
                "tree": _tree_to_dicts(tree),
            }
        )

    def read_artifact(
        self,
        project_id: str,
        version_id: str,
        relative_path: str,
        *,
        view: str = "original",
        start_line: int = 1,
        end_line: int = 200,
    ) -> dict[str, Any]:
        if start_line < 1:
            raise ValidationError("start_line must be >= 1.")
        if end_line < start_line:
            raise ValidationError("end_line must be >= start_line.")

        bounded_end = min(end_line, start_line + MAX_ARTIFACT_READ_LINES - 1)
        data = self.projects.read_artifact(
            project_id,
            version_id,
            relative_path,
            view=view,
            start_line=start_line,
            end_line=bounded_end,
        )
        data["content"] = _redact_agent_text(str(data.get("content", "")))
        data["artifact"] = _redact_agent_payload(data.get("artifact", {}))
        data["start_line"] = start_line
        data["end_line"] = min(bounded_end, int(data.get("total_lines", bounded_end)))
        return data

    def search_code(
        self,
        project_id: str,
        version_id: str,
        query: str,
        *,
        limit: int = 25,
    ) -> dict[str, Any]:
        bounded_limit = max(1, min(MAX_SEARCH_HITS, int(limit)))
        hits = self.projects.search_version(project_id, version_id, query, limit=bounded_limit)
        return {
            "project_id": project_id,
            "project_version_id": version_id,
            "query": query,
            "results": [_redact_agent_payload(h.to_dict()) for h in hits],
        }

    def list_symbols(
        self,
        project_id: str,
        version_id: str,
        *,
        file_path: str | None = None,
        query: str | None = None,
    ) -> dict[str, Any]:
        res = self.code.list_symbols(
            project_id,
            version_id,
            file_path=file_path,
            query=query,
        )
        return _redact_agent_payload(res)

    def get_call_graph(
        self,
        project_id: str,
        version_id: str,
        *,
        symbol_id: str | None = None,
    ) -> dict[str, Any]:
        res = self.code.get_call_graph(project_id, version_id, symbol_id=symbol_id)
        return _redact_agent_payload(res)

    def list_endpoints(
        self,
        project_id: str,
        version_id: str,
    ) -> dict[str, Any]:
        res = self.endpoints.list_endpoints(project_id, version_id)
        return _redact_agent_payload(res)

    def get_auth_diff(
        self,
        project_id: str,
        version_id: str,
    ) -> dict[str, Any]:
        res = self.endpoints.compute_auth_diff(project_id, version_id)
        return _redact_agent_payload(res)

    def list_findings(
        self,
        project_id: str,
        version_id: str,
        *,
        status: str | None = None,
        category: str | None = None,
    ) -> dict[str, Any]:
        findings = self.security.list_findings(
            project_id,
            version_id,
            status=status,
            category=category,
        )
        return {
            "project_id": project_id,
            "project_version_id": version_id,
            "findings": [_redact_agent_payload(f.to_dict()) for f in findings],
        }

    def get_finding_detail(
        self,
        project_id: str,
        version_id: str,
        finding_id: str,
    ) -> dict[str, Any]:
        finding = self.security.get_finding_detail(project_id, version_id, finding_id)
        return {"finding": _redact_agent_payload(finding.to_dict())}


_INSPECTION_PATTERNS: tuple[dict[str, Any], ...] = (
    {
        "title": "Hardcoded Debug Key or Secret Credential",
        "category": FindingCategory.INFORMATION_EXPOSURE.value,
        "severity": FindingSeverity.HIGH.value,
        "confidence": FindingConfidence.HIGH.value,
        "pattern": re.compile(
            r"""\b(?:INTERNAL_DEBUG_KEY|API_KEY|SECRET_KEY|AWS_SECRET_ACCESS_KEY|PRIVATE_KEY|JWT_SECRET|DB_PASSWORD)\s*[:=]\s*['"][^'"]{6,}['"]"""
        ),
        "negative_pattern": None,
        "multiline": False,
        "recommendation": "Remove hardcoded secrets/debug keys from source and client bundles; load via secure server-side configuration.",
    },
    {
        "title": "Client-Side Authorization / Role Check Weak Point",
        "category": FindingCategory.ACCESS_CONTROL.value,
        "severity": FindingSeverity.MEDIUM.value,
        "confidence": FindingConfidence.HIGH.value,
        "pattern": re.compile(
            r"""(?:currentUser|user|session|auth|localStorage\.getItem\(['"]role['"]\))[^;\n]{0,60}\b(?:role|isAdmin|is_admin)\b\s*={2,3}\s*['"](?:admin|superuser|staff)['"]|\.isAdmin\b"""
        ),
        "negative_pattern": None,
        "multiline": False,
        "recommendation": "Enforce authorization strictly on server-side handlers; treat client-side role checks as UI hints only.",
    },
    {
        "title": "DOM Cross-Site Scripting (XSS) Sink",
        "category": FindingCategory.XSS.value,
        "severity": FindingSeverity.HIGH.value,
        "confidence": FindingConfidence.HIGH.value,
        "pattern": re.compile(
            r"""(?:\.(?:innerHTML|outerHTML)\s*=|\[['"](?:innerHTML|outerHTML)['"]\]\s*=|\bdocument\.(?:write|writeln)\s*\(|\bdocument\[['"](?:write|writeln)['"]\]\s*\(|\binsertAdjacentHTML\s*\(|\[['"]insertAdjacentHTML['"]\]\s*\(|\bdangerouslySetInnerHTML\b)"""
        ),
        "negative_pattern": None,
        "multiline": False,
        "recommendation": "Replace unsafe HTML sinks with textContent/innerText or sanitize inputs using a strict HTML sanitizer.",
    },
    {
        "title": "Dynamic Code Evaluation Sink (eval / Function)",
        "category": FindingCategory.INJECTION.value,
        "severity": FindingSeverity.HIGH.value,
        "confidence": FindingConfidence.MEDIUM.value,
        "pattern": re.compile(
            r"""(?:\b(?:eval|exec)\s*\(|new\s+Function\s*\(|(?:window|globalThis|self)\[['"](?:eval|Function)['"]\]\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\()"""
        ),
        "negative_pattern": re.compile(r"""\.exec\s*\(\s*['"/]"""),
        "multiline": False,
        "recommendation": "Eliminate dynamic code evaluation (eval, indirect eval, new Function) and use safe parsers.",
    },
    {
        "title": "Business-Logic Weak Point: Client-Supplied Price / Discount / Total",
        "category": FindingCategory.OTHER.value,
        "severity": FindingSeverity.HIGH.value,
        "confidence": FindingConfidence.MEDIUM.value,
        "pattern": re.compile(
            r"""(?:(?:req\.body|request\.(?:json|form|data)|\$_POST)\b[^\n;]{0,120}\b(?:price|unitPrice|unit_price|discount|discountPercent|discount_percent|total|amount)\b|(?:price|unitPrice|unit_price|discount|discountPercent|discount_percent|total)\s*:\s*[^,\n}]+[\s\S]{0,160}(?:checkout|order|payment)|(?:checkout|order|payment)[\s\S]{0,160}(?:unitPrice|unit_price|discountPercent|discount_percent|price|total)\s*:)""",
            re.IGNORECASE,
        ),
        "negative_pattern": re.compile(
            r"""(?:\$\d+|\?\s*(?:,|\)|$)|\bSELECT\b[\s\S]{0,120}\bWHERE\b|\bINSERT\s+INTO\b|\bUPDATE\b[\s\S]{0,80}\bSET\b)""",
            re.IGNORECASE,
        ),
        "multiline": True,
        "recommendation": "Compute prices, discounts, and totals authoritatively on the server from trusted catalog records.",
    },
    {
        "title": "IDOR / BOLA Direct Object Reference Pattern",
        "category": FindingCategory.IDOR_BOLA.value,
        "severity": FindingSeverity.HIGH.value,
        "confidence": FindingConfidence.MEDIUM.value,
        "pattern": re.compile(
            r"""fetch\s*\(\s*[`'"](?:/api/)?(?:users?|accounts?|orders?|invoices?|records?)/(?:\d+|\$\{[^}]+\})/(?:profile|details|items|download|delete|update)?"""
        ),
        "negative_pattern": None,
        "multiline": True,
        "recommendation": "Enforce server-side object ownership and tenant authorization checks on every object-level endpoint.",
    },
    {
        "title": "Potential SQL Injection via Dynamic Query Construction",
        "category": FindingCategory.INJECTION.value,
        "severity": FindingSeverity.HIGH.value,
        "confidence": FindingConfidence.HIGH.value,
        "pattern": re.compile(
            r"""(?:(?:execute|executeQuery|executeUpdate|query|raw|cursor\.execute|db\.query|pool\.query|mysqli_query)\s*\(\s*(?:f['"][^'"]*\{[^}]+\}|`[^`]*\$\{[^}]+\}|'[^']*'\s*\+\s*[A-Za-z_$(\[]|"[^"]*"\s*\+\s*[A-Za-z_$(\[]|\$sql\b)|(?:f['"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{[^}]+\}|`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}|(?:'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'|"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*")\s*\+\s*[A-Za-z_$(\[]))""",
            re.IGNORECASE,
        ),
        "negative_pattern": None,
        "multiline": True,
        "recommendation": "Use parameterized SQL queries / prepared statements instead of string interpolation or concatenation.",
    },
    {
        "title": "Potential OS Command Injection",
        "category": FindingCategory.INJECTION.value,
        "severity": FindingSeverity.CRITICAL.value,
        "confidence": FindingConfidence.HIGH.value,
        "pattern": re.compile(
            r"""(?:\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True|\bchild_process\.(?:exec|execSync)\s*\()"""
        ),
        "negative_pattern": None,
        "multiline": True,
        "recommendation": "Avoid shell=True / shell command strings; pass explicit argument arrays and validate inputs.",
    },
    {
        "title": "Potential Server-Side Request Forgery (SSRF)",
        "category": FindingCategory.SSRF.value,
        "severity": FindingSeverity.HIGH.value,
        "confidence": FindingConfidence.MEDIUM.value,
        "pattern": re.compile(
            r"""(?:\b(?:requests|httpx)\.(?:get|post|put|request)\s*\(\s*(?:req|request\.|url|target|endpoint)|\burllib\.request\.urlopen\s*\(|\b(?:fetch|axios\.(?:get|post))\s*\(\s*(?:req\.(?:query|body|params)|url\b))"""
        ),
        "negative_pattern": None,
        "multiline": True,
        "recommendation": "Validate outbound URLs against an explicit host allowlist and block loopback, private, and link-local IP ranges.",
    },
    {
        "title": "Potential Path Traversal in File System Access",
        "category": FindingCategory.PATH_TRAVERSAL.value,
        "severity": FindingSeverity.HIGH.value,
        "confidence": FindingConfidence.MEDIUM.value,
        "pattern": re.compile(
            r"""\b(?:fs\.(?:readFile|readFileSync)|res\.sendFile|send_file|open)\s*\([^)]*(?:req\.(?:query|params|body)|request\.(?:args|form|json)|os\.path\.join|path\.join)"""
        ),
        "negative_pattern": re.compile(r"""resolve_safe_path|secure_filename"""),
        "multiline": True,
        "recommendation": "Canonicalize file paths and enforce root confinement before reading or serving files.",
    },
)


def _filter_non_comment_lines(content: str) -> list[tuple[int, str]]:
    """Return (1-based line_number, line_text) skipping comment-only lines and block comments."""
    result: list[tuple[int, str]] = []
    in_block_comment = False
    for idx, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if in_block_comment:
            end_idx = stripped.find("*/")
            if end_idx != -1:
                in_block_comment = False
                remainder = stripped[end_idx + 2 :].strip()
                if remainder and not remainder.startswith(("//", "#", "/*", "*")):
                    result.append((idx, remainder))
            continue

        if not stripped:
            continue
        if stripped.startswith(("//", "#")):
            continue
        if stripped.startswith("/*"):
            end_idx = stripped.find("*/", 2)
            if end_idx == -1:
                in_block_comment = True
            else:
                remainder = stripped[end_idx + 2 :].strip()
                if remainder and not remainder.startswith(("//", "#", "/*", "*")):
                    result.append((idx, remainder))
            continue
        if stripped.startswith("*"):
            continue
        result.append((idx, raw_line))
    return result

_SEVERITY_RANK = {
    FindingSeverity.CRITICAL.value: 0,
    FindingSeverity.HIGH.value: 1,
    FindingSeverity.MEDIUM.value: 2,
    FindingSeverity.LOW.value: 3,
    FindingSeverity.INFORMATIONAL.value: 4,
    FindingSeverity.UNKNOWN.value: 5,
}


class AgentSecurityInspector:
    """Deterministic multi-step read-only AI-agent inspector (with optional external OpenAI-compatible LLM adapter)."""

    def __init__(self, registry: AgentToolRegistry) -> None:
        self.registry = registry

    def inspect_version(
        self,
        project_id: str,
        version_id: str,
        *,
        llm_config: dict[str, Any] | None = None,
    ) -> AgentAuditReportDTO:
        """Run a multi-step read-only audit over AgentToolRegistry and produce AgentAuditReportDTO."""
        tool_calls = 0

        def _call(name: str, args: dict[str, Any]) -> dict[str, Any]:
            nonlocal tool_calls
            tool_calls += 1
            return self.registry.call_tool(name, args, scoped_project_id=project_id)

        # Step 1: Overview & provenance limitations
        overview = _call(
            "get_project_overview",
            {"project_id": project_id, "version_id": version_id},
        )
        limitations_notice = str(overview.get("limitations_notice", ""))

        # Step 2: Code-editor tree & source-map / beautified inspection
        tree_resp = _call(
            "list_tree",
            {"project_id": project_id, "version_id": version_id},
        )
        flat_files = _flatten_tree_files(tree_resp.get("tree", []))

        # Step 3: Endpoints & Auth Diff review
        ep_resp = _call(
            "list_endpoints",
            {"project_id": project_id, "version_id": version_id},
        )
        auth_diff_resp = _call(
            "get_auth_diff",
            {"project_id": project_id, "version_id": version_id},
        )

        # Step 4: Existing security findings & detailed evidence
        findings_resp = _call(
            "list_findings",
            {"project_id": project_id, "version_id": version_id},
        )
        existing_findings = findings_resp.get("findings", [])

        # Step 5: Symbols + FTS search + line-level artifact reads
        _call(
            "list_symbols",
            {"project_id": project_id, "version_id": version_id},
        )
        for keyword in ("innerHTML", "checkout", "admin", "password"):
            _call(
                "search_code",
                {"project_id": project_id, "version_id": version_id, "query": keyword, "limit": 10},
            )

        issues: list[AgentIssueDTO] = []
        seen_keys: set[tuple[str, str, int, str]] = set()

        def _add_issue(issue: AgentIssueDTO) -> None:
            rel = issue.relative_path or "source/reconstruction-manifest.json"
            ln = int(issue.line_start or 1)
            key = (issue.category, rel, ln, issue.title.lower())
            if key in seen_keys:
                return
            seen_keys.add(key)
            issues.append(
                AgentIssueDTO(
                    title=issue.title,
                    category=issue.category,
                    severity=issue.severity,
                    confidence=issue.confidence,
                    relative_path=rel,
                    line_start=ln,
                    line_end=int(issue.line_end or ln),
                    endpoint=issue.endpoint,
                    evidence_summary=_redact_agent_text(issue.evidence_summary),
                    recommendation=issue.recommendation,
                )
            )

        # Map artifact_id -> file node for path resolution
        file_by_art_id = {
            f["artifact_id"]: f for f in flat_files if f.get("artifact_id")
        }

        # Hydrate persisted findings with exact file paths & line numbers
        for fnd in existing_findings:
            detail_wrap = _call(
                "get_finding_detail",
                {
                    "project_id": project_id,
                    "version_id": version_id,
                    "finding_id": fnd["id"],
                },
            )
            detail = detail_wrap.get("finding", fnd)
            ev_list = detail.get("evidence") or []
            rel_path: str | None = None
            line_start: int | None = None
            line_end: int | None = None
            ev_summary = detail.get("description") or detail.get("title", "")
            endpoint_ref: str | None = None

            if ev_list:
                ev0 = ev_list[0]
                rel_path = ev0.get("content_path")
                if not rel_path and ev0.get("artifact_id") in file_by_art_id:
                    rel_path = file_by_art_id[ev0["artifact_id"]].get("path")
                line_start = ev0.get("line_start")
                line_end = ev0.get("line_end") or line_start
                if ev0.get("summary"):
                    ev_summary = str(ev0["summary"])

            if not rel_path:
                # Anchor observed/endpoint-only findings to observed-apis or manifest
                manifest_exists = any(
                    f.get("path") == "source/api-endpoints/observed-apis.json" for f in flat_files
                )
                rel_path = (
                    "source/api-endpoints/observed-apis.json"
                    if manifest_exists
                    else (flat_files[0]["path"] if flat_files else "source/reconstruction-manifest.json")
                )
                line_start = line_start or 1
                line_end = line_end or line_start

            # Extract endpoint if referenced in title
            ep_match = re.search(r"((?:GET|POST|PUT|DELETE|PATCH)\s+/[^\s)]+|/api/[^\s)]+)", detail.get("title", ""))
            if ep_match:
                endpoint_ref = ep_match.group(1)

            _add_issue(
                AgentIssueDTO(
                    title=str(detail.get("title", "Security Finding")),
                    category=str(detail.get("category", FindingCategory.OTHER.value)),
                    severity=str(detail.get("severity", FindingSeverity.MEDIUM.value)),
                    confidence=str(detail.get("confidence", FindingConfidence.MEDIUM.value)),
                    relative_path=rel_path,
                    line_start=int(line_start or 1),
                    line_end=int(line_end or line_start or 1),
                    endpoint=endpoint_ref,
                    evidence_summary=ev_summary,
                    recommendation=str(
                        detail.get("remediation")
                        or "Review the flagged code path and apply appropriate input validation and authorization controls."
                    ),
                )
            )

        # Direct code-artifact inspection over prioritized text files (works even if static analyzer wasn't run)
        inspectable_exts = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".php", ".java", ".html", ".htm"}
        code_files = [
            f
            for f in flat_files
            if Path(f.get("path", "")).suffix.lower() in inspectable_exts
        ]
        # Prioritize extracted source maps, routes, and scripts first
        code_files.sort(
            key=lambda f: (
                0 if "source-maps/extracted/" in f.get("path", "") else 1,
                0 if "routes/" in f.get("path", "") or "assets/scripts/" in f.get("path", "") else 1,
                f.get("path", ""),
            )
        )

        for fnode in code_files[:60]:
            rel_path = str(fnode["path"])
            if fnode.get("source_map_exposed"):
                _add_issue(
                    AgentIssueDTO(
                        title=f"Exposed JavaScript Source Map ({Path(rel_path).name})",
                        category=FindingCategory.INFORMATION_EXPOSURE.value,
                        severity=FindingSeverity.INFORMATIONAL.value,
                        confidence=FindingConfidence.HIGH.value,
                        relative_path=rel_path,
                        line_start=1,
                        line_end=1,
                        endpoint=None,
                        evidence_summary=f"Artifact exposes source map (status={fnode.get('source_map_status')}).",
                        recommendation="Disable public source map references and .map hosting in production builds.",
                    )
                )

            view_mode = (
                "beautified"
                if fnode.get("has_beautified") and "source-maps/extracted/" not in rel_path
                else "original"
            )
            try:
                art_data = _call(
                    "read_artifact",
                    {
                        "project_id": project_id,
                        "version_id": version_id,
                        "relative_path": rel_path,
                        "view": view_mode,
                        "start_line": 1,
                        "end_line": 400,
                    },
                )
            except Exception:
                continue

            content = str(art_data.get("content", ""))
            filtered_lines = _filter_non_comment_lines(content)
            if not filtered_lines:
                continue

            # Build joined non-comment text + line-number offset map for multi-line rules
            joined_parts: list[str] = []
            line_starts: list[int] = []
            line_numbers: list[int] = []
            cursor = 0
            for ln, ltext in filtered_lines:
                line_starts.append(cursor)
                line_numbers.append(ln)
                joined_parts.append(ltext)
                cursor += len(ltext) + 1
            joined_code = "\n".join(joined_parts)

            import bisect

            def _offset_to_line(offset: int) -> int:
                pos = bisect.bisect_right(line_starts, max(0, offset)) - 1
                pos = max(0, min(pos, len(line_numbers) - 1))
                return line_numbers[pos]

            matched_spans: set[tuple[str, int]] = set()

            for idx, line in filtered_lines:
                for rule in _INSPECTION_PATTERNS:
                    if rule["multiline"]:
                        continue
                    if rule["pattern"].search(line):
                        neg = rule.get("negative_pattern")
                        if neg is not None and neg.search(line):
                            continue
                        matched_spans.add((rule["title"], idx))
                        ep_match = re.search(r"""['"`](/api/[^'"`\s]+)['"`]""", line)
                        _add_issue(
                            AgentIssueDTO(
                                title=rule["title"],
                                category=rule["category"],
                                severity=rule["severity"],
                                confidence=rule["confidence"],
                                relative_path=rel_path,
                                line_start=idx,
                                line_end=idx,
                                endpoint=ep_match.group(1) if ep_match else None,
                                evidence_summary=f"{rel_path}:{idx}: {line.strip()[:220]}",
                                recommendation=rule["recommendation"],
                            )
                        )

            for rule in _INSPECTION_PATTERNS:
                if not rule["multiline"]:
                    continue
                for m in rule["pattern"].finditer(joined_code):
                    l_start = _offset_to_line(m.start())
                    l_end = _offset_to_line(max(m.start(), m.end() - 1))
                    if l_end - l_start > 6:
                        continue
                    neg = rule.get("negative_pattern")
                    ctx_slice = joined_code[max(0, m.start() - 40) : min(len(joined_code), m.end() + 40)]
                    if neg is not None and neg.search(ctx_slice):
                        continue
                    if any((rule["title"], ln) in matched_spans for ln in range(l_start, l_end + 1)):
                        continue
                    for ln in range(l_start, l_end + 1):
                        matched_spans.add((rule["title"], ln))
                    matched_text = " ".join(part.strip() for part in m.group(0).splitlines() if part.strip())
                    ep_match = re.search(r"""['"`](/api/[^'"`\s]+)['"`]""", m.group(0))
                    _add_issue(
                        AgentIssueDTO(
                            title=rule["title"],
                            category=rule["category"],
                            severity=rule["severity"],
                            confidence=rule["confidence"],
                            relative_path=rel_path,
                            line_start=l_start,
                            line_end=l_end,
                            endpoint=ep_match.group(1) if ep_match else None,
                            evidence_summary=f"{rel_path}:{l_start}: {matched_text[:220]}",
                            recommendation=rule["recommendation"],
                        )
                    )

        # Auth-diff inconsistency review leads
        for grp in auth_diff_resp.get("groups", []):
            if grp.get("review_status") == "potential_inconsistency":
                eps = grp.get("endpoints") or []
                ep_summary = ", ".join(f"{e.get('http_method')} {e.get('path_pattern')}" for e in eps[:4])
                anchor_path = (
                    "source/api-endpoints/observed-apis.json"
                    if any(f.get("path") == "source/api-endpoints/observed-apis.json" for f in flat_files)
                    else (flat_files[0]["path"] if flat_files else "source/reconstruction-manifest.json")
                )
                _add_issue(
                    AgentIssueDTO(
                        title=f"Potential Authorization/Middleware Inconsistency ({grp.get('resource_prefix')})",
                        category=FindingCategory.ACCESS_CONTROL.value,
                        severity=FindingSeverity.MEDIUM.value,
                        confidence=FindingConfidence.MEDIUM.value,
                        relative_path=anchor_path,
                        line_start=1,
                        line_end=1,
                        endpoint=grp.get("resource_prefix"),
                        evidence_summary=f"{grp.get('notes', '')} Endpoints: {ep_summary}",
                        recommendation="Audit authentication and authorization middleware parity across all sibling endpoints in this group.",
                    )
                )

        # Observed unauthenticated debug endpoints
        for obs in ep_resp.get("observed_requests", []):
            if int(obs.get("was_blocked_by_scope") or 0) == 1:
                continue
            url_str = str(obs.get("url", ""))
            status_code = obs.get("response_status")
            if any(seg in url_str.lower() for seg in ("/debug", "/actuator", "/swagger", "/_profiler")) and status_code == 200:
                anchor_path = (
                    "source/api-endpoints/observed-apis.json"
                    if any(f.get("path") == "source/api-endpoints/observed-apis.json" for f in flat_files)
                    else "source/reconstruction-manifest.json"
                )
                _add_issue(
                    AgentIssueDTO(
                        title=f"Exposed Debug / Diagnostic Endpoint Observed ({obs.get('http_method')} {url_str})",
                        category=FindingCategory.INFORMATION_EXPOSURE.value,
                        severity=FindingSeverity.MEDIUM.value,
                        confidence=FindingConfidence.HIGH.value,
                        relative_path=anchor_path,
                        line_start=1,
                        line_end=1,
                        endpoint=url_str,
                        evidence_summary=f"Observed HTTP {status_code} response for {obs.get('http_method')} {url_str}",
                        recommendation="Disable or restrict diagnostic/debug endpoints behind authentication and internal network controls.",
                    )
                )

        # Optional user-consented external OpenAI-compatible LLM adapter (disabled by default)
        llm_note = ""
        if (
            llm_config
            and bool(llm_config.get("enabled"))
            and bool(llm_config.get("consent_confirmed"))
            and llm_config.get("endpoint_url")
        ):
            llm_summary = self._consult_external_llm(
                llm_config=llm_config,
                overview=overview,
                issues=issues,
            )
            if llm_summary:
                llm_note = f" External LLM review: {llm_summary}"

        issues.sort(key=lambda item: (_SEVERITY_RANK.get(item.severity, 9), item.relative_path or "", item.line_start or 0))

        summary = (
            f"Completed read-only agent security inspection across {len(flat_files)} tree files, "
            f"{len(ep_resp.get('api_endpoints', []))} API endpoints, and "
            f"{len(ep_resp.get('observed_requests', []))} observed requests. "
            f"Identified {len(issues)} prioritized security issues/review leads.{llm_note}"
        )

        return AgentAuditReportDTO(
            project_id=project_id,
            project_version_id=version_id,
            generated_at=utc_now_iso(),
            summary=_redact_agent_text(summary),
            limitations_notice=limitations_notice,
            discovered_issues=issues,
            tool_calls_count=tool_calls,
        )

    def _consult_external_llm(
        self,
        *,
        llm_config: dict[str, Any],
        overview: dict[str, Any],
        issues: list[AgentIssueDTO],
    ) -> str | None:
        """Optional external OpenAI-compatible HTTP LLM adapter (sends redacted summary only)."""
        endpoint_url = str(llm_config["endpoint_url"]).strip()
        if not endpoint_url.startswith(("http://", "https://")):
            return None
        model = str(llm_config.get("model", "gpt-4o-mini"))
        api_key = str(llm_config.get("api_key", "")).strip()
        timeout = float(llm_config.get("timeout_seconds", 15.0))

        safe_payload = _redact_agent_payload(
            {
                "project_overview": overview,
                "candidate_issues": [i.to_dict() for i in issues[:25]],
            }
        )
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        body = {
            "model": model,
            "temperature": 0.1,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a read-only application security reviewer. Summarize the top risks concisely.",
                },
                {
                    "role": "user",
                    "content": json.dumps(safe_payload),
                },
            ],
        }
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(endpoint_url, headers=headers, json=body)
                if resp.status_code >= 400:
                    return None
                data = resp.json()
                choices = data.get("choices") or []
                if choices and isinstance(choices[0], dict):
                    msg = choices[0].get("message", {})
                    content = msg.get("content")
                    if isinstance(content, str) and content.strip():
                        return _redact_agent_text(content.strip()[:500])
        except Exception:
            return None
        return None
