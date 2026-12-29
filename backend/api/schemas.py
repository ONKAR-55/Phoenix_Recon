"""Pydantic schemas for the Phoenix Recon local REST API (API_CONTRACT.md v1.0)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class CreateProjectRequest(BaseModel):
    name: str
    description: str | None = None
    origin_type: Literal["git", "zip", "local_directory", "live_web"]
    primary_target: str | None = None
    default_branch: str | None = None


class SourceAcquireRequest(BaseModel):
    mode: Literal["git", "zip", "local_directory"]
    source_ref: str
    label: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)


class ScopeConfigRequest(BaseModel):
    root_url: str
    allowed_hosts: list[str]
    allowed_path_patterns: list[str] = Field(default_factory=lambda: ["/*"])
    excluded_path_patterns: list[str] = Field(default_factory=list)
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


class LiveAcquireRequest(BaseModel):
    scope: ScopeConfigRequest
    allow_local_targets: bool = False
    capture_bodies: bool = False
    engine: Literal["auto", "playwright", "http"] = "auto"
    label: str | None = None


class AnalyzeRequest(BaseModel):
    stages: list[Literal["code", "endpoints", "security", "dependencies"]] = Field(
        default_factory=lambda: ["code", "endpoints", "security", "dependencies"]
    )
    rebuild: bool = False


class CreateManualFindingRequest(BaseModel):
    title: str
    category: str
    severity: str
    confidence: str
    description: str | None = None
    impact: str | None = None
    remediation: str | None = None
    artifact_id: str | None = None
    line_start: int | None = None
    line_end: int | None = None


class UpdateFindingRequest(BaseModel):
    status: Literal[
        "new",
        "under_investigation",
        "confirmed",
        "false_positive",
        "accepted_risk",
        "resolved",
    ]
    verification_notes: str | None = None


class CreateAuditNoteRequest(BaseModel):
    note_type: Literal[
        "investigation",
        "verification",
        "false_positive_reason",
        "risk_acceptance",
        "resolution",
    ]
    content: str


class GenerateReportRequest(BaseModel):
    format: Literal["markdown", "json"] = "markdown"


class AgentInspectRequest(BaseModel):
    llm_config: dict[str, Any] | None = None


class UpdateMcpProfileRequest(BaseModel):
    enabled: bool = False
    access_mode: str = "read_only"
    allowed_tools: list[str] | None = None
