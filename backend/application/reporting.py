"""Reporting Service: Markdown & JSON security assessment reports under derived/reports/."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.application.dependency_analysis import DependencyAnalysisService
from backend.application.endpoint_intel import EndpointIntelligenceService
from backend.application.projects import ProjectService
from backend.application.security_analysis import (
    SECURITY_RULESET_VERSION,
    SECURITY_TOOL_VERSION,
    SecurityAnalysisService,
)
from backend.core.errors import ValidationError
from backend.core.security import redact_secrets
from backend.domain.enums import FindingStatus, OriginType
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.storage import StorageManager

REPORT_SCHEMA_VERSION = "1.0.0"


class ReportingService:
    """Generates Markdown and JSON reports with scope limitations, redacted evidence, and finding separation."""

    def __init__(
        self,
        db: DatabaseManager,
        storage: StorageManager,
        *,
        project_service: ProjectService | None = None,
        endpoint_service: EndpointIntelligenceService | None = None,
        security_service: SecurityAnalysisService | None = None,
        dependency_service: DependencyAnalysisService | None = None,
    ) -> None:
        self.db = db
        self.storage = storage
        self.projects = project_service or ProjectService(db, storage)
        self.endpoints = endpoint_service or EndpointIntelligenceService(
            db, storage, project_service=self.projects
        )
        self.security = security_service or SecurityAnalysisService(
            db, storage, project_service=self.projects
        )
        self.dependencies = dependency_service or DependencyAnalysisService(
            db, storage, project_service=self.projects
        )

    def generate_report(
        self,
        project_id: str,
        version_id: str,
        *,
        format: str = "markdown",
    ) -> dict[str, str]:
        """Generate a Markdown or JSON report under versions/<vid>/derived/reports/."""
        fmt = (format or "markdown").strip().lower()
        if fmt not in {"markdown", "json"}:
            raise ValidationError(
                f"Unsupported report format {format!r}.",
                details={"allowed": ["markdown", "json"]},
            )

        project = self.projects.get_project_summary(project_id)
        version = self.projects.get_version(project_id, version_id)

        all_findings = self.security.list_findings(project_id, version_id)
        confirmed_findings = [
            f.to_dict() for f in all_findings if f.status == FindingStatus.CONFIRMED.value
        ]
        automated_candidates = [
            f.to_dict() for f in all_findings if f.status != FindingStatus.CONFIRMED.value
        ]

        ep_data = self.endpoints.list_endpoints(project_id, version_id)
        auth_diff = self.endpoints.compute_auth_diff(project_id, version_id)
        dep_data = self.dependencies.list_dependencies(project_id, version_id)

        analysis_runs = self.db.fetch_all(
            """
            SELECT analysis_type, tool_name, tool_version, ruleset_version, status, finished_at
            FROM analysis_runs
            WHERE project_version_id = ?
            ORDER BY started_at ASC
            """,
            (version_id,),
        )
        tool_versions = [
            {
                "analysis_type": r["analysis_type"],
                "tool_name": r["tool_name"],
                "tool_version": r["tool_version"],
                "ruleset_version": r["ruleset_version"],
                "status": r["status"],
                "finished_at": r["finished_at"],
            }
            for r in analysis_runs
        ]
        if not tool_versions:
            tool_versions.append(
                {
                    "analysis_type": "static_security",
                    "tool_name": "phoenix_static",
                    "tool_version": SECURITY_TOOL_VERSION,
                    "ruleset_version": SECURITY_RULESET_VERSION,
                    "status": "not_run",
                    "finished_at": None,
                }
            )

        scope_row = None
        if version.created_by_run_id:
            scope_row = self.db.fetch_one(
                "SELECT * FROM acquisition_scopes WHERE acquisition_run_id = ?",
                (version.created_by_run_id,),
            )

        limitations = self._build_limitations_notice(
            origin_type=version.origin_type,
            completeness_status=version.completeness_status,
            scope_row=scope_row,
        )

        generated_at = utc_now_iso()
        report_payload = redact_secrets(
            {
                "report_schema_version": REPORT_SCHEMA_VERSION,
                "generated_at": generated_at,
                "project": project.to_dict(),
                "version": version.to_dict(),
                "scope_and_limitations": limitations,
                "tool_versions": tool_versions,
                "advisory_freshness": dep_data["freshness"],
                "summary": {
                    "manually_confirmed_count": len(confirmed_findings),
                    "automated_candidates_count": len(automated_candidates),
                    "api_endpoints_count": len(ep_data["api_endpoints"]),
                    "frontend_routes_count": len(ep_data["frontend_routes"]),
                    "observed_requests_count": len(ep_data["observed_requests"]),
                    "auth_diff_inconsistencies_count": sum(
                        1
                        for g in auth_diff["groups"]
                        if g["review_status"] == "potential_inconsistency"
                    ),
                    "dependencies_count": len(dep_data["dependencies"]),
                    "dependency_advisories_count": len(dep_data["advisories"]),
                },
                "manually_confirmed_findings": confirmed_findings,
                "automated_candidates": automated_candidates,
                "auth_diff": auth_diff["groups"],
                "dependencies": dep_data["dependencies"],
                "dependency_advisories": dep_data["advisories"],
            }
        )

        if fmt == "json":
            content = json.dumps(report_payload, indent=2, sort_keys=True)
            ext = "json"
        else:
            content = self._render_markdown(report_payload)
            ext = "md"

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        short_uid = str(uuid.uuid4())[:8]
        rel_report_path = f"derived/reports/phoenix_report_{stamp}_{short_uid}.{ext}"
        dest = self.storage.resolve_version_path(project_id, version_id, rel_report_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

        return {
            "report_path": rel_report_path,
            "content": content,
        }

    def _build_limitations_notice(
        self,
        *,
        origin_type: str,
        completeness_status: str,
        scope_row: Any,
    ) -> dict[str, Any]:
        if origin_type == OriginType.LIVE_WEB.value:
            statement = (
                "Live web reconstruction (Mode 2) captures client-visible HTML pages, static assets, "
                "exposed JavaScript source maps, and passively observed HTTP traffic within configured "
                "scope boundaries. It does NOT contain private server-side source code, internal "
                "server configuration, or unvisited authenticated-only flows."
            )
        else:
            statement = (
                f"Imported supplied source material (Mode 1: {origin_type}). "
                "Completeness reflects only the supplied repository, archive, or directory."
            )

        scope_summary: dict[str, Any] | None = None
        if scope_row is not None:
            scope_summary = {
                "root_url": scope_row["root_url"],
                "allowed_hosts": json.loads(scope_row["allowed_hosts_json"]),
                "max_depth": scope_row["max_depth"],
                "max_pages": scope_row["max_pages"],
                "max_requests": scope_row["max_requests"],
                "include_subdomains": bool(scope_row["include_subdomains"]),
                "follow_redirects": bool(scope_row["follow_redirects"]),
                "authorization_confirmed_at": scope_row["authorization_confirmed_at"],
            }

        return {
            "acquisition_mode": origin_type,
            "completeness_status": completeness_status,
            "reconstruction_statement": statement,
            "evidence_redaction_policy": "All persisted evidence and report excerpts are secret-redacted.",
            "scope": scope_summary,
        }

    def _render_markdown(self, payload: dict[str, Any]) -> str:
        proj = payload["project"]
        ver = payload["version"]
        lim = payload["scope_and_limitations"]
        summary = payload["summary"]

        lines: list[str] = [
            f"# Phoenix Recon Security Assessment Report: {proj['name']}",
            "",
            f"- **Generated At:** `{payload['generated_at']}`",
            f"- **Project ID:** `{proj['id']}`",
            f"- **Version ID:** `{ver['id']}` (v{ver['version_number']}, label: `{ver.get('label') or 'none'}`)",
            f"- **Acquisition Mode:** `{ver['origin_type']}`",
            f"- **Completeness Status:** `{ver['completeness_status']}`",
            f"- **Advisory Freshness:** `{payload['advisory_freshness']}`",
            "",
            "## Scope & Reconstruction Limitations",
            "",
            lim["reconstruction_statement"],
            "",
        ]
        if lim.get("scope"):
            sc = lim["scope"]
            lines.extend(
                [
                    f"- **Root URL:** `{sc['root_url']}`",
                    f"- **Allowed Hosts:** `{', '.join(sc['allowed_hosts'])}`",
                    f"- **Limits:** depth={sc['max_depth']}, pages={sc['max_pages']}, requests={sc['max_requests']}",
                    "",
                ]
            )

        lines.extend(
            [
                "## Tool & Ruleset Versions",
                "",
                "| Analysis Type | Tool | Version | Ruleset | Status |",
                "|---|---|---|---|---|",
            ]
        )
        for tv in payload["tool_versions"]:
            lines.append(
                f"| {tv['analysis_type']} | {tv['tool_name'] or '-'} | {tv['tool_version'] or '-'} | "
                f"{tv['ruleset_version'] or '-'} | {tv['status']} |"
            )

        lines.extend(
            [
                "",
                "## Executive Summary",
                "",
                f"- **Manually Confirmed Findings:** {summary['manually_confirmed_count']}",
                f"- **Automated Candidates:** {summary['automated_candidates_count']}",
                f"- **API Endpoints Discovered:** {summary['api_endpoints_count']}",
                f"- **Frontend Routes Discovered:** {summary['frontend_routes_count']}",
                f"- **Observed Requests:** {summary['observed_requests_count']}",
                f"- **Auth Diff Potential Inconsistencies:** {summary['auth_diff_inconsistencies_count']}",
                f"- **Dependencies / Advisories:** {summary['dependencies_count']} / {summary['dependency_advisories_count']}",
                "",
                "## Manually Confirmed Findings",
                "",
            ]
        )
        confirmed = payload["manually_confirmed_findings"]
        if not confirmed:
            lines.append("_No findings have been manually confirmed yet._")
            lines.append("")
        else:
            for f in confirmed:
                lines.extend(self._format_finding_md(f))

        lines.extend(
            [
                "## Automated Candidates",
                "",
                "_Automated static/metadata findings start with status `new` and require manual verification before confirmation._",
                "",
            ]
        )
        candidates = payload["automated_candidates"]
        if not candidates:
            lines.append("_No automated candidates recorded._")
            lines.append("")
        else:
            for f in candidates:
                lines.extend(self._format_finding_md(f))

        lines.extend(["## Auth Diff Review Leads", ""])
        inconsistent = [
            g for g in payload["auth_diff"] if g["review_status"] == "potential_inconsistency"
        ]
        if not inconsistent:
            lines.append("_No auth-diff inconsistencies flagged._")
            lines.append("")
        else:
            for g in inconsistent:
                lines.append(f"### `{g['resource_prefix']}` (`{g['review_status']}`)")
                lines.append(f"- **Notes:** {g['notes']}")
                for ep in g["endpoints"]:
                    lines.append(
                        f"  - `{ep['http_method']} {ep['path_pattern']}` "
                        f"(source=`{ep['discovery_source']}`, auth=`{ep['auth_indicator']}`, authz=`{ep['authorization_indicator']}`)"
                    )
                lines.append("")

        lines.extend(
            [
                f"## Dependency Advisories (Freshness: `{payload['advisory_freshness']}`)",
                "",
            ]
        )
        advs = payload["dependency_advisories"]
        deps_by_id = {d["id"]: d for d in payload["dependencies"]}
        if not advs:
            lines.append("_No dependency advisories matched._")
            lines.append("")
        else:
            for a in advs:
                dep = deps_by_id.get(a["dependency_id"], {})
                lines.append(
                    f"- **[{a['severity'] or 'unknown'}]** `{dep.get('ecosystem', '?')}:{dep.get('package_name', '?')} "
                    f"{dep.get('version', '?')}` — `{a['advisory_id']}` (fixed: `{a['fixed_version'] or 'unknown'}`): {a['summary'] or ''}"
                )
            lines.append("")

        return "\n".join(lines)

    def _format_finding_md(self, f: dict[str, Any]) -> list[str]:
        out = [
            f"### [{str(f['severity']).upper()}] {f['title']}",
            f"- **ID:** `{f['id']}` | **Category:** `{f['category']}` | **Status:** `{f['status']}` | **Confidence:** `{f['confidence']}`",
            f"- **Detector:** `{f.get('detector') or 'unknown'}` | **Rule:** `{f.get('rule_id') or 'manual'}`",
        ]
        if f.get("description"):
            out.append(f"- **Description:** {f['description']}")
        if f.get("verification_notes"):
            out.append(f"- **Verification Notes:** {f['verification_notes']}")
        for ev in f.get("evidence") or []:
            loc = f"{ev.get('content_path') or 'unknown'}:{ev.get('line_start') or '?'}"
            out.append(
                f"- **Evidence (`{ev['redaction_status']}`):** `{loc}` — `{ev['summary']}`"
            )
        for note in f.get("notes") or []:
            out.append(f"- **Audit Note (`{note['note_type']}`):** {note['content']}")
        out.append("")
        return out
