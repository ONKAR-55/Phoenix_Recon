"""Endpoint Intelligence Service: framework route extraction, evidence separation, middleware chains, and auth diff."""

from __future__ import annotations

import ast
import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from backend.application.code_intel import _find_matching_paren, _strip_js_comments_and_strings, detect_language
from backend.application.projects import ProjectService
from backend.application.tasks import CancellationToken, TaskContext
from backend.core.security import redact_secrets
from backend.domain.enums import (
    EndpointDiscoverySource,
    EndpointKind,
    EvidenceType,
    IndicatorState,
    MiddlewareType,
    ParameterLocation,
    RequiredStatus,
    ResolutionStatus,
    RouteDiscoveryMethod,
    RouteStatus,
    RouteType,
    RunStatus,
    SourceMapStatus,
)
from backend.domain.models import (
    ApiEndpoint,
    AuthDiffGroupDTO,
    EndpointMiddleware,
    EndpointObservation,
    FrontendRoute,
    ObservedRequest,
)
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager

ENDPOINT_ANALYZER_VERSION = "1.0.0"

_AUTHN_KEYWORDS = (
    "auth",
    "authenticate",
    "authenticated",
    "login_required",
    "jwt",
    "token",
    "verifytoken",
    "requireauth",
    "isauthenticated",
    "ensureauth",
    "protect",
    "session",
    "sanctum",
    "passport",
    "bearer",
)
_AUTHZ_KEYWORDS = (
    "admin",
    "role",
    "roles",
    "permission",
    "permissions",
    "authorize",
    "authorization",
    "preauthorize",
    "secured",
    "isadmin",
    "requireadmin",
    "requirerole",
    "rbac",
    "scope",
    "policy",
    "can",
)
_VALIDATION_KEYWORDS = ("validate", "validator", "schema", "zod", "joi", "celebrate", "pydantic", "marshmallow")
_RATELIMIT_KEYWORDS = ("ratelimit", "rate_limit", "throttle", "limiter")
_LOGGING_KEYWORDS = ("log", "logger", "morgan", "audit", "trace")


def _classify_middleware(name: str) -> str:
    low = name.lower().strip()
    if any(k in low for k in _AUTHZ_KEYWORDS):
        return MiddlewareType.AUTHORIZATION.value
    if any(k in low for k in _AUTHN_KEYWORDS):
        return MiddlewareType.AUTHENTICATION.value
    if any(k in low for k in _VALIDATION_KEYWORDS):
        return MiddlewareType.VALIDATION.value
    if any(k in low for k in _RATELIMIT_KEYWORDS):
        return MiddlewareType.RATE_LIMIT.value
    if any(k in low for k in _LOGGING_KEYWORDS):
        return MiddlewareType.LOGGING.value
    return MiddlewareType.CUSTOM.value


def _normalize_path_pattern(raw_path: str) -> tuple[str, list[str]]:
    """Normalize Express (:id), Flask (<int:id>), Laravel/Spring ({id}), template (${id}) to {id}."""
    path = (raw_path or "/").strip()
    if path.startswith(("http://", "https://")):
        path = urlsplit(path).path or "/"
    if "?" in path:
        path = path.split("?", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    params: list[str] = []
    # ${expr}
    def _repl_tpl(m: re.Match[str]) -> str:
        inner = m.group(1).strip().split(".")[-1]
        pname = re.sub(r"[^A-Za-z0-9_]", "", inner) or "param"
        if pname not in params:
            params.append(pname)
        return "{" + pname + "}"

    path = re.sub(r"\$\{([^}]+)\}", _repl_tpl, path)

    # Flask/Django <converter:name> or <name>
    def _repl_angle(m: re.Match[str]) -> str:
        inner = m.group(1).split(":")[-1].strip()
        pname = re.sub(r"[^A-Za-z0-9_]", "", inner) or "param"
        if pname not in params:
            params.append(pname)
        return "{" + pname + "}"

    path = re.sub(r"<([^>]+)>", _repl_angle, path)

    # Express :param
    def _repl_colon(m: re.Match[str]) -> str:
        pname = m.group(1)
        if pname not in params:
            params.append(pname)
        return "/{" + pname + "}"

    path = re.sub(r"/:([A-Za-z_][A-Za-z0-9_]*)", _repl_colon, path)

    # Existing {param}
    for m in re.finditer(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", path):
        if m.group(1) not in params:
            params.append(m.group(1))

    return path, params


def _compile_pattern_regex(path_pattern: str) -> re.Pattern[str]:
    parts = path_pattern.split("/")
    regex_parts: list[str] = []
    for part in parts:
        if part.startswith("{") and part.endswith("}"):
            regex_parts.append(r"[^/]+")
        else:
            regex_parts.append(re.escape(part))
    return re.compile("^" + "/".join(regex_parts) + "$")


def _resource_prefix(path_pattern: str) -> str:
    segs = [s for s in path_pattern.split("/") if s]
    if not segs:
        return "/"
    if segs[0].lower() in {"api", "v1", "v2", "v3", "rest"} and len(segs) >= 2:
        return f"/{segs[0]}/{segs[1]}"
    return f"/{segs[0]}"


@dataclass(slots=True)
class _ExtractedEndpoint:
    http_method: str
    path_pattern: str
    discovery_source: str
    endpoint_kind: str
    auth_indicator: str
    authorization_indicator: str
    resolution_status: str
    confidence: float
    source_artifact_id: str
    source_file_id: str | None
    line_start: int
    line_end: int
    evidence_type: str
    middlewares: list[str] = field(default_factory=list)
    path_params: list[str] = field(default_factory=list)
    query_params: list[str] = field(default_factory=list)
    body_params: list[str] = field(default_factory=list)


@dataclass(slots=True)
class _ExtractedFrontendRoute:
    route_pattern: str
    route_type: str
    discovery_method: str
    source_artifact_id: str
    line_start: int
    line_end: int
    evidence_type: str
    confidence: float
    status: str


class EndpointIntelligenceService:
    """Discovers and correlates frontend routes, source/inferred APIs, observed traffic, and auth diffs."""

    def __init__(
        self,
        db: DatabaseManager,
        storage: StorageManager,
        *,
        project_service: ProjectService | None = None,
        fts: FTSIndexService | None = None,
    ) -> None:
        self.db = db
        self.storage = storage
        self.fts = fts or FTSIndexService(db)
        self.projects = project_service or ProjectService(db, storage, fts=self.fts)

    def analyze_endpoints(
        self,
        project_id: str,
        version_id: str,
        *,
        token: CancellationToken | None = None,
        task_ctx: TaskContext | None = None,
    ) -> dict[str, Any]:
        """Extract framework/client endpoints, correlate observed_requests, and store middleware chains."""
        self.projects.get_version(project_id, version_id)
        run_id = str(uuid.uuid4())
        started_at = utc_now_iso()

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO analysis_runs (
                    id, project_id, project_version_id, analysis_type, tool_name,
                    tool_version, ruleset_version, status, started_at
                ) VALUES (?, ?, ?, 'endpoint_discovery', 'phoenix_endpoint_intel', ?, ?, ?, ?)
                """,
                (
                    run_id,
                    project_id,
                    version_id,
                    ENDPOINT_ANALYZER_VERSION,
                    ENDPOINT_ANALYZER_VERSION,
                    RunStatus.RUNNING.value,
                    started_at,
                ),
            )

        try:
            art_rows = self.db.fetch_all(
                """
                SELECT a.*, sf.id AS sf_id, sf.language AS sf_language
                FROM artifacts a
                LEFT JOIN source_files sf ON sf.artifact_id = a.id
                WHERE a.project_id = ?
                  AND a.project_version_id = ?
                  AND a.is_sensitive = 0
                  AND a.is_excluded_from_analysis = 0
                  AND a.relative_path IS NOT NULL
                  AND a.artifact_type IN ('source_file', 'javascript', 'html')
                ORDER BY a.relative_path ASC
                """,
                (project_id, version_id),
            )

            # First pass: read files and detect Express router mount prefixes across files
            file_contents: list[tuple[Any, str, str]] = []
            mount_prefixes_by_target: dict[str, tuple[str, list[str]]] = {}
            for art in art_rows:
                if token:
                    token.raise_if_cancelled()
                rel_path = art["relative_path"]
                parse_rel = rel_path
                if (
                    art["artifact_type"] == "javascript"
                    and art["deobfuscated_relative_path"]
                    and art["source_map_status"] != SourceMapStatus.RETRIEVED_VALID.value
                ):
                    try:
                        deobf_p = self.storage.resolve_version_path(
                            project_id, version_id, art["deobfuscated_relative_path"]
                        )
                        if deobf_p.is_file():
                            parse_rel = art["deobfuscated_relative_path"]
                    except Exception:
                        pass
                fpath = self.storage.resolve_version_path(project_id, version_id, parse_rel)
                if not fpath.is_file():
                    continue
                raw = fpath.read_bytes()
                if b"\x00" in raw[:2048]:
                    continue
                text = raw.decode("utf-8", errors="replace")
                lang = art["sf_language"] or detect_language(rel_path, text) or ""
                file_contents.append((art, lang, text))
                if lang in {"javascript", "typescript"}:
                    self._collect_js_router_mounts(text, mount_prefixes_by_target)

            extracted_endpoints: list[_ExtractedEndpoint] = []
            extracted_routes: list[_ExtractedFrontendRoute] = []

            for art, lang, text in file_contents:
                if token:
                    token.raise_if_cancelled()
                rel_path = art["relative_path"]
                art_id = art["id"]
                sf_id = art["sf_id"]

                if lang in {"javascript", "typescript"}:
                    eps, rts = self._extract_from_js_ts(
                        text,
                        rel_path=rel_path,
                        artifact_id=art_id,
                        source_file_id=sf_id,
                        mount_prefixes=mount_prefixes_by_target,
                    )
                    extracted_endpoints.extend(eps)
                    extracted_routes.extend(rts)
                elif lang == "python":
                    eps = self._extract_from_python(
                        text, rel_path=rel_path, artifact_id=art_id, source_file_id=sf_id
                    )
                    extracted_endpoints.extend(eps)
                elif lang == "php":
                    eps = self._extract_from_php(
                        text, artifact_id=art_id, source_file_id=sf_id
                    )
                    extracted_endpoints.extend(eps)
                elif lang == "java":
                    eps = self._extract_from_java(
                        text, artifact_id=art_id, source_file_id=sf_id
                    )
                    extracted_endpoints.extend(eps)
                elif lang == "html":
                    rts = self._extract_from_html(text, artifact_id=art_id)
                    extracted_routes.extend(rts)

            # Clear previous derived endpoint records for this version before fresh correlation
            with self.db.write_transaction() as conn:
                conn.execute("DELETE FROM api_endpoints WHERE project_version_id = ?", (version_id,))
                conn.execute("DELETE FROM middleware WHERE project_version_id = ?", (version_id,))
                conn.execute(
                    """
                    DELETE FROM frontend_routes
                    WHERE project_version_id = ? AND evidence_type != 'observed'
                    """,
                    (version_id,),
                )
                conn.execute(
                    """
                    DELETE FROM search_index_fts
                    WHERE project_version_id = ? AND entity_type IN ('api_endpoint', 'frontend_route')
                    """,
                    (version_id,),
                )

            now = utc_now_iso()
            endpoint_id_by_key: dict[tuple[str, str], str] = {}
            middleware_id_by_name: dict[str, str] = {}

            with self.db.write_transaction() as conn:
                # Persist frontend_routes (never mixing into observed_requests)
                for rt in extracted_routes:
                    rt_id = str(uuid.uuid4())
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO frontend_routes (
                            id, project_version_id, route_pattern, route_type,
                            discovery_method, source_artifact_id, source_line_start,
                            source_line_end, evidence_type, confidence, status
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rt_id,
                            version_id,
                            rt.route_pattern,
                            rt.route_type,
                            rt.discovery_method,
                            rt.source_artifact_id,
                            rt.line_start,
                            rt.line_end,
                            rt.evidence_type,
                            rt.confidence,
                            rt.status,
                        ),
                    )
                    row = conn.execute(
                        """
                        SELECT id FROM frontend_routes
                        WHERE project_version_id = ? AND route_pattern = ? AND route_type = ?
                        """,
                        (version_id, rt.route_pattern, rt.route_type),
                    ).fetchone()
                    if row:
                        self.fts.upsert_entry(
                            conn,
                            project_version_id=version_id,
                            entity_type="frontend_route",
                            entity_id=row["id"],
                            path_or_route=rt.route_pattern,
                            symbol_or_title=f"{rt.route_type} route",
                            excerpt=rt.discovery_method,
                        )

                # Persist extracted api_endpoints, observations, parameters, and middleware chains
                for ep in extracted_endpoints:
                    key = (ep.http_method, ep.path_pattern)
                    ep_id = endpoint_id_by_key.get(key)
                    if ep_id is None:
                        ep_id = str(uuid.uuid4())
                        endpoint_id_by_key[key] = ep_id
                        conn.execute(
                            """
                            INSERT INTO api_endpoints (
                                id, project_version_id, http_method, path_pattern, host_pattern,
                                discovery_source, endpoint_kind, handler_symbol_id,
                                auth_indicator, authorization_indicator, resolution_status,
                                confidence, first_seen_at, last_seen_at
                            ) VALUES (?, ?, ?, ?, NULL, ?, ?, NULL, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                ep_id,
                                version_id,
                                ep.http_method,
                                ep.path_pattern,
                                ep.discovery_source,
                                ep.endpoint_kind,
                                ep.auth_indicator,
                                ep.authorization_indicator,
                                ep.resolution_status,
                                ep.confidence,
                                now,
                                now,
                            ),
                        )
                    else:
                        # Upgrade framework_route over inferred if both found
                        if ep.discovery_source == EndpointDiscoverySource.FRAMEWORK_ROUTE.value:
                            conn.execute(
                                """
                                UPDATE api_endpoints
                                SET discovery_source = ?,
                                    auth_indicator = ?,
                                    authorization_indicator = ?,
                                    resolution_status = ?,
                                    confidence = MAX(COALESCE(confidence, 0), ?),
                                    last_seen_at = ?
                                WHERE id = ?
                                """,
                                (
                                    ep.discovery_source,
                                    ep.auth_indicator,
                                    ep.authorization_indicator,
                                    ep.resolution_status,
                                    ep.confidence,
                                    now,
                                    ep_id,
                                ),
                            )

                    conn.execute(
                        """
                        INSERT INTO endpoint_observations (
                            id, endpoint_id, observed_request_id, source_artifact_id,
                            source_line_start, source_line_end, evidence_type, confidence, created_at
                        ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            str(uuid.uuid4()),
                            ep_id,
                            ep.source_artifact_id,
                            ep.line_start,
                            ep.line_end,
                            ep.evidence_type,
                            ep.confidence,
                            now,
                        ),
                    )

                    # Parameters
                    for pname in ep.path_params:
                        self._insert_param_if_absent(
                            conn, ep_id, pname, ParameterLocation.PATH.value, RequiredStatus.REQUIRED.value, "source_parse"
                        )
                    for qname in ep.query_params:
                        self._insert_param_if_absent(
                            conn, ep_id, qname, ParameterLocation.QUERY.value, RequiredStatus.OPTIONAL.value, "source_parse"
                        )
                    for bname in ep.body_params:
                        self._insert_param_if_absent(
                            conn, ep_id, bname, ParameterLocation.BODY.value, RequiredStatus.UNKNOWN.value, "source_parse"
                        )

                    # Middleware chain (zero-based execution_order)
                    if ep.middlewares:
                        existing_mw_count = conn.execute(
                            "SELECT COUNT(*) AS c FROM endpoint_middleware WHERE endpoint_id = ?",
                            (ep_id,),
                        ).fetchone()["c"]
                        if existing_mw_count == 0:
                            for order_idx, mw_name in enumerate(ep.middlewares):
                                mw_id = middleware_id_by_name.get(mw_name)
                                if mw_id is None:
                                    mw_id = str(uuid.uuid4())
                                    middleware_id_by_name[mw_name] = mw_id
                                    conn.execute(
                                        """
                                        INSERT INTO middleware (
                                            id, project_version_id, name, source_file_id, symbol_id,
                                            middleware_type, evidence_type, confidence
                                        ) VALUES (?, ?, ?, ?, NULL, ?, ?, 0.9)
                                        """,
                                        (
                                            mw_id,
                                            version_id,
                                            mw_name,
                                            ep.source_file_id,
                                            _classify_middleware(mw_name),
                                            EvidenceType.PARSED.value,
                                        ),
                                    )
                                conn.execute(
                                    """
                                    INSERT INTO endpoint_middleware (
                                        id, endpoint_id, middleware_id, execution_order,
                                        evidence_type, confidence
                                    ) VALUES (?, ?, ?, ?, ?, 0.9)
                                    """,
                                    (
                                        str(uuid.uuid4()),
                                        ep_id,
                                        mw_id,
                                        order_idx,
                                        EvidenceType.PARSED.value,
                                    ),
                                )

                    self.fts.upsert_entry(
                        conn,
                        project_version_id=version_id,
                        entity_type="api_endpoint",
                        entity_id=ep_id,
                        path_or_route=ep.path_pattern,
                        symbol_or_title=f"{ep.http_method} {ep.path_pattern}",
                        excerpt=f"{ep.endpoint_kind} ({ep.discovery_source})",
                    )

                # Correlate genuinely observed HTTP requests (strictly read-only from observed_requests)
                obs_rows = conn.execute(
                    """
                    SELECT * FROM observed_requests
                    WHERE project_version_id = ? AND was_blocked_by_scope = 0
                    ORDER BY observed_at ASC
                    """,
                    (version_id,),
                ).fetchall()

                compiled_existing: list[tuple[str, str, str, re.Pattern[str]]] = [
                    (eid, m, p, _compile_pattern_regex(p))
                    for (m, p), eid in endpoint_id_by_key.items()
                ]

                correlated_obs_count = 0
                for obs in obs_rows:
                    parsed_u = urlsplit(obs["url"])
                    obs_path = parsed_u.path or "/"
                    if len(obs_path) > 1 and obs_path.endswith("/"):
                        obs_path = obs_path.rstrip("/")
                    obs_method = (obs["http_method"] or "GET").upper()
                    rtype = (obs["resource_type"] or "").lower()
                    resp_ctype = (obs["response_content_type"] or "").lower()
                    resp_status = obs["response_status"]

                    # Check if matches existing known endpoint
                    matched_ep_id: str | None = endpoint_id_by_key.get((obs_method, obs_path))
                    if matched_ep_id is None:
                        for eid, emethod, _epath, rx in compiled_existing:
                            if emethod in {obs_method, "ANY"} and rx.match(obs_path):
                                matched_ep_id = eid
                                break

                    is_api_like = (
                        matched_ep_id is not None
                        or rtype in {"xhr", "fetch", "api"}
                        or obs_path.startswith(("/api/", "/graphql", "/v1/", "/v2/"))
                        or "application/json" in resp_ctype
                    )
                    if not is_api_like:
                        continue

                    if matched_ep_id is None:
                        matched_ep_id = str(uuid.uuid4())
                        endpoint_id_by_key[(obs_method, obs_path)] = matched_ep_id
                        compiled_existing.append(
                            (matched_ep_id, obs_method, obs_path, _compile_pattern_regex(obs_path))
                        )
                        auth_ind = IndicatorState.UNKNOWN.value
                        authz_ind = IndicatorState.UNKNOWN.value
                        if resp_status == 401:
                            auth_ind = IndicatorState.PRESENT.value
                        elif resp_status == 403:
                            auth_ind = IndicatorState.PRESENT.value
                            authz_ind = IndicatorState.PRESENT.value
                        elif resp_status == 200 and ("/debug" in obs_path or "/admin" in obs_path):
                            auth_ind = IndicatorState.ABSENT.value

                        conn.execute(
                            """
                            INSERT INTO api_endpoints (
                                id, project_version_id, http_method, path_pattern, host_pattern,
                                discovery_source, endpoint_kind, handler_symbol_id,
                                auth_indicator, authorization_indicator, resolution_status,
                                confidence, first_seen_at, last_seen_at
                            ) VALUES (?, ?, ?, ?, NULL, ?, ?, NULL, ?, ?, ?, 0.9, ?, ?)
                            """,
                            (
                                matched_ep_id,
                                version_id,
                                obs_method,
                                obs_path,
                                EndpointDiscoverySource.BROWSER_OBSERVATION.value,
                                EndpointKind.GRAPHQL.value if "graphql" in obs_path else EndpointKind.API.value,
                                auth_ind,
                                authz_ind,
                                ResolutionStatus.RESOLVED.value,
                                obs["observed_at"],
                                obs["observed_at"],
                            ),
                        )
                        self.fts.upsert_entry(
                            conn,
                            project_version_id=version_id,
                            entity_type="api_endpoint",
                            entity_id=matched_ep_id,
                            path_or_route=obs_path,
                            symbol_or_title=f"{obs_method} {obs_path}",
                            excerpt="api (browser_observation)",
                        )
                    else:
                        # Update status/auth hints when observed traffic adds runtime evidence
                        if resp_status == 401:
                            conn.execute(
                                """
                                UPDATE api_endpoints
                                SET auth_indicator = CASE WHEN auth_indicator = 'unknown' THEN 'present' ELSE auth_indicator END,
                                    resolution_status = 'resolved',
                                    last_seen_at = ?
                                WHERE id = ?
                                """,
                                (obs["observed_at"], matched_ep_id),
                            )
                        elif resp_status == 403:
                            conn.execute(
                                """
                                UPDATE api_endpoints
                                SET auth_indicator = CASE WHEN auth_indicator = 'unknown' THEN 'present' ELSE auth_indicator END,
                                    authorization_indicator = CASE WHEN authorization_indicator = 'unknown' THEN 'present' ELSE authorization_indicator END,
                                    resolution_status = 'resolved',
                                    last_seen_at = ?
                                WHERE id = ?
                                """,
                                (obs["observed_at"], matched_ep_id),
                            )
                        elif resp_status == 200 and ("/debug" in obs_path or "/admin" in obs_path):
                            conn.execute(
                                """
                                UPDATE api_endpoints
                                SET auth_indicator = CASE WHEN auth_indicator = 'unknown' THEN 'absent' ELSE auth_indicator END,
                                    resolution_status = 'resolved',
                                    last_seen_at = ?
                                WHERE id = ?
                                """,
                                (obs["observed_at"], matched_ep_id),
                            )

                    conn.execute(
                        """
                        INSERT INTO endpoint_observations (
                            id, endpoint_id, observed_request_id, source_artifact_id,
                            source_line_start, source_line_end, evidence_type, confidence, created_at
                        ) VALUES (?, ?, ?, NULL, NULL, NULL, ?, 0.95, ?)
                        """,
                        (
                            str(uuid.uuid4()),
                            matched_ep_id,
                            obs["id"],
                            EvidenceType.OBSERVED.value,
                            now,
                        ),
                    )
                    correlated_obs_count += 1

            summary = {
                "api_endpoints_discovered": len(endpoint_id_by_key),
                "frontend_routes_discovered": len(extracted_routes),
                "observed_requests_correlated": correlated_obs_count,
                "middlewares_registered": len(middleware_id_by_name),
            }
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE analysis_runs
                    SET status = ?, finished_at = ?, summary_json = ?
                    WHERE id = ?
                    """,
                    (RunStatus.COMPLETED.value, utc_now_iso(), json.dumps(summary), run_id),
                )
            return {"status": "completed", "analysis_run_id": run_id, **summary}
        except Exception as exc:
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE analysis_runs
                    SET status = ?, finished_at = ?, error_message = ?
                    WHERE id = ?
                    """,
                    (RunStatus.FAILED.value, utc_now_iso(), str(redact_secrets(str(exc))), run_id),
                )
            raise

    def _insert_param_if_absent(
        self,
        conn: Any,
        endpoint_id: str,
        name: str,
        location: str,
        required_status: str,
        source: str,
    ) -> None:
        exists = conn.execute(
            """
            SELECT 1 FROM endpoint_parameters
            WHERE endpoint_id = ? AND name = ? AND location = ?
            """,
            (endpoint_id, name, location),
        ).fetchone()
        if exists is None:
            conn.execute(
                """
                INSERT INTO endpoint_parameters (
                    id, endpoint_id, name, location, data_type,
                    required_status, source, description, confidence
                ) VALUES (?, ?, ?, ?, NULL, ?, ?, NULL, 0.85)
                """,
                (str(uuid.uuid4()), endpoint_id, name, location, required_status, source),
            )

    def _collect_js_router_mounts(
        self,
        text: str,
        mounts: dict[str, tuple[str, list[str]]],
    ) -> None:
        # Map require('./routes/admin') -> variable name e.g. adminRoutes
        import_vars: dict[str, str] = {}
        for m in re.finditer(
            r"""(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""",
            text,
        ):
            import_vars[m.group(1)] = m.group(2)
        for m in re.finditer(
            r"""import\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+['"]([^'"]+)['"]""",
            text,
        ):
            import_vars[m.group(1)] = m.group(2)

        # app.use('/api/admin', [mw1, mw2,] adminRoutes)
        for m in re.finditer(
            r"""\b(?:app|server|api)\.use\s*\(\s*['"]([^'"]+)['"]\s*,([^)]+)\)""",
            text,
        ):
            prefix = m.group(1).strip()
            args_raw = [a.strip() for a in m.group(2).split(",") if a.strip()]
            if not args_raw:
                continue
            target_var = args_raw[-1]
            mws = [a for a in args_raw[:-1] if re.match(r"^[A-Za-z_$][A-Za-z0-9_$.]*$", a)]
            if target_var in import_vars:
                mod_name = Path(import_vars[target_var]).stem
                mounts[mod_name] = (prefix, mws)
            mounts[target_var] = (prefix, mws)

    def _extract_from_js_ts(
        self,
        text: str,
        *,
        rel_path: str,
        artifact_id: str,
        source_file_id: str | None,
        mount_prefixes: dict[str, tuple[str, list[str]]],
    ) -> tuple[list[_ExtractedEndpoint], list[_ExtractedFrontendRoute]]:
        endpoints: list[_ExtractedEndpoint] = []
        routes: list[_ExtractedFrontendRoute] = []
        masked = _strip_js_comments_and_strings(text)
        file_stem = Path(rel_path).stem
        mount_prefix, mount_mws = mount_prefixes.get(file_stem, ("", []))

        # 1. Server framework routes (Express / Fastify)
        route_re = re.compile(
            r"\b([A-Za-z_$][A-Za-z0-9_$.]*)\.(get|post|put|delete|patch|all)\s*\(",
            re.IGNORECASE,
        )
        for m in route_re.finditer(masked):
            receiver = m.group(1).split(".")[-1].lower()
            method = m.group(2).upper()
            if receiver in {"axios", "http", "https", "request", "$", "api", "client"}:
                continue
            if receiver not in {"app", "router", "fastify", "server", "adminrouter", "userrouter"} and "route" not in receiver:
                continue

            paren_open = m.end() - 1
            paren_close = _find_matching_paren(masked, paren_open)
            if paren_close == -1:
                continue
            raw_call = text[m.start() : paren_close + 1]
            # Extract first string literal argument (route path)
            path_m = re.search(r"""\(\s*['"]([^'"]+)['"]\s*(?:,|\))""", raw_call)
            if not path_m:
                continue
            raw_route = path_m.group(1)
            if receiver == "router" and mount_prefix and not raw_route.startswith(mount_prefix):
                combined = mount_prefix.rstrip("/") + "/" + raw_route.lstrip("/")
                raw_route = combined if combined.startswith("/") else "/" + combined

            norm_path, p_params = _normalize_path_pattern(raw_route)
            s_ln = text[: m.start()].count("\n") + 1
            # Try to include handler block end line
            e_ln = text[: paren_close + 1].count("\n") + 1

            # Extract middleware arguments between path literal and final callback handler
            after_path = raw_call[path_m.end() - 1 :]
            arg_str = after_path.lstrip(", ").rstrip(")")
            middlewares = list(mount_mws)
            for item in arg_str.split(","):
                cand = item.strip()
                if not cand:
                    continue
                if re.match(r"^[A-Za-z_$][A-Za-z0-9_$.]*$", cand):
                    # Last bare identifier could be a handler function unless it looks like middleware
                    if cand == arg_str.split(",")[-1].strip() and not any(
                        k in cand.lower() for k in (*_AUTHN_KEYWORDS, *_AUTHZ_KEYWORDS, *_VALIDATION_KEYWORDS)
                    ):
                        continue
                    middlewares.append(cand)
                elif "=>" in cand or cand.startswith("function") or cand.startswith("async"):
                    break

            has_authn = any(_classify_middleware(mw) in {MiddlewareType.AUTHENTICATION.value, MiddlewareType.AUTHORIZATION.value} for mw in middlewares)
            has_authz = any(_classify_middleware(mw) == MiddlewareType.AUTHORIZATION.value for mw in middlewares)
            # Also check inline auth/role check in handler snippet
            call_lower = raw_call.lower()
            if not has_authn and any(k in call_lower for k in ("req.user", "req.session", "verifytoken", "jwt.verify")):
                has_authn = True
            if not has_authz and any(k in call_lower for k in ("req.user.role", "isadmin", "role ===", "role !==")):
                has_authz = True

            q_params = re.findall(r"req\.query\.([A-Za-z0-9_]+)", raw_call)
            b_params = re.findall(r"req\.body\.([A-Za-z0-9_]+)", raw_call)

            endpoints.append(
                _ExtractedEndpoint(
                    http_method=method,
                    path_pattern=norm_path,
                    discovery_source=EndpointDiscoverySource.FRAMEWORK_ROUTE.value,
                    endpoint_kind=EndpointKind.GRAPHQL.value if "graphql" in norm_path else EndpointKind.API.value,
                    auth_indicator=IndicatorState.PRESENT.value if has_authn else IndicatorState.ABSENT.value,
                    authorization_indicator=IndicatorState.PRESENT.value if has_authz else IndicatorState.ABSENT.value,
                    resolution_status=ResolutionStatus.RESOLVED.value,
                    confidence=0.95,
                    source_artifact_id=artifact_id,
                    source_file_id=source_file_id,
                    line_start=s_ln,
                    line_end=e_ln,
                    evidence_type=EvidenceType.PARSED.value,
                    middlewares=middlewares,
                    path_params=p_params,
                    query_params=list(dict.fromkeys(q_params)),
                    body_params=list(dict.fromkeys(b_params)),
                )
            )

        # 2. Client-side fetch(...) calls -> inferred api_endpoints (NEVER observed_requests!)
        for fm in re.finditer(r"\bfetch\s*\(", masked):
            p_open = fm.end() - 1
            p_close = _find_matching_paren(masked, p_open)
            if p_close == -1:
                continue
            raw_call = text[fm.start() : p_close + 1]
            url_m = re.search(r"""\(\s*(['"`])([^'"`]+)\1""", raw_call)
            if not url_m:
                continue
            raw_url = url_m.group(2).strip()
            if not raw_url or raw_url.startswith(("data:", "blob:")):
                continue
            is_template = url_m.group(1) == "`" and "${" in raw_url
            norm_path, p_params = _normalize_path_pattern(raw_url)
            meth_m = re.search(r"""method\s*:\s*['"]([A-Za-z]+)['"]""", raw_call, re.IGNORECASE)
            http_method = meth_m.group(1).upper() if meth_m else "GET"
            s_ln = text[: fm.start()].count("\n") + 1
            e_ln = text[: p_close + 1].count("\n") + 1
            endpoints.append(
                _ExtractedEndpoint(
                    http_method=http_method,
                    path_pattern=norm_path,
                    discovery_source=EndpointDiscoverySource.INFERRED.value,
                    endpoint_kind=EndpointKind.GRAPHQL.value if "graphql" in norm_path else EndpointKind.API.value,
                    auth_indicator=IndicatorState.UNKNOWN.value,
                    authorization_indicator=IndicatorState.UNKNOWN.value,
                    resolution_status=(
                        ResolutionStatus.PARTIALLY_RESOLVED.value
                        if is_template
                        else ResolutionStatus.RESOLVED.value
                    ),
                    confidence=0.75 if is_template else 0.85,
                    source_artifact_id=artifact_id,
                    source_file_id=source_file_id,
                    line_start=s_ln,
                    line_end=e_ln,
                    evidence_type=EvidenceType.INFERRED.value,
                    path_params=p_params,
                )
            )

        # 3. axios.get/post/... & xhr.open(...) -> inferred api_endpoints
        for am in re.finditer(
            r"""\baxios\.(get|post|put|delete|patch)\s*\(\s*(['"`])([^'"`]+)\2""",
            text,
            re.IGNORECASE,
        ):
            raw_url = am.group(3).strip()
            norm_path, p_params = _normalize_path_pattern(raw_url)
            s_ln = text[: am.start()].count("\n") + 1
            endpoints.append(
                _ExtractedEndpoint(
                    http_method=am.group(1).upper(),
                    path_pattern=norm_path,
                    discovery_source=EndpointDiscoverySource.INFERRED.value,
                    endpoint_kind=EndpointKind.API.value,
                    auth_indicator=IndicatorState.UNKNOWN.value,
                    authorization_indicator=IndicatorState.UNKNOWN.value,
                    resolution_status=ResolutionStatus.RESOLVED.value,
                    confidence=0.85,
                    source_artifact_id=artifact_id,
                    source_file_id=source_file_id,
                    line_start=s_ln,
                    line_end=s_ln,
                    evidence_type=EvidenceType.INFERRED.value,
                    path_params=p_params,
                )
            )

        for xm in re.finditer(
            r"""\.open\s*\(\s*['"]([A-Za-z]+)['"]\s*,\s*(['"`])([^'"`]+)\2""",
            text,
            re.IGNORECASE,
        ):
            norm_path, p_params = _normalize_path_pattern(xm.group(3).strip())
            s_ln = text[: xm.start()].count("\n") + 1
            endpoints.append(
                _ExtractedEndpoint(
                    http_method=xm.group(1).upper(),
                    path_pattern=norm_path,
                    discovery_source=EndpointDiscoverySource.INFERRED.value,
                    endpoint_kind=EndpointKind.API.value,
                    auth_indicator=IndicatorState.UNKNOWN.value,
                    authorization_indicator=IndicatorState.UNKNOWN.value,
                    resolution_status=ResolutionStatus.RESOLVED.value,
                    confidence=0.8,
                    source_artifact_id=artifact_id,
                    source_file_id=source_file_id,
                    line_start=s_ln,
                    line_end=s_ln,
                    evidence_type=EvidenceType.INFERRED.value,
                    path_params=p_params,
                )
            )

        # 4. Frontend client-side routes (React Router, navigate, history.push)
        for rm in re.finditer(
            r"""(?:<Route[^>]*\bpath\s*=\s*['"]([^'"]+)['"]|\b(?:navigate|history\.push|router\.push)\s*\(\s*['"]([^'"]+)['"])""",
            text,
        ):
            pat = (rm.group(1) or rm.group(2) or "").strip()
            if not pat or not pat.startswith("/"):
                continue
            s_ln = text[: rm.start()].count("\n") + 1
            rtype = RouteType.DYNAMIC.value if (":" in pat or "{" in pat or "*" in pat) else RouteType.CLIENT_SIDE.value
            routes.append(
                _ExtractedFrontendRoute(
                    route_pattern=pat,
                    route_type=rtype,
                    discovery_method=RouteDiscoveryMethod.ROUTER_CONFIG.value
                    if "<Route" in rm.group(0)
                    else RouteDiscoveryMethod.SCRIPT_ANALYSIS.value,
                    source_artifact_id=artifact_id,
                    line_start=s_ln,
                    line_end=s_ln,
                    evidence_type=EvidenceType.PARSED.value,
                    confidence=0.9,
                    status=RouteStatus.CANDIDATE.value,
                )
            )

        return endpoints, routes

    def _extract_from_python(
        self,
        text: str,
        *,
        rel_path: str,
        artifact_id: str,
        source_file_id: str | None,
    ) -> list[_ExtractedEndpoint]:
        endpoints: list[_ExtractedEndpoint] = []
        try:
            tree = ast.parse(text, filename=rel_path)
        except SyntaxError:
            return endpoints

        # Detect Flask Blueprint url_prefix assignments
        bp_prefixes: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                func_name = ast.unparse(node.value.func) if hasattr(ast, "unparse") else ""
                if func_name.endswith("Blueprint"):
                    prefix = ""
                    for kw in node.value.keywords:
                        if kw.arg == "url_prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            prefix = kw.value.value
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            bp_prefixes[tgt.id] = prefix

        # Extract Flask routes from decorated functions
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            dec_names: list[str] = []
            route_specs: list[tuple[str, list[str]]] = []
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    attr = dec.func.attr.lower()
                    recv = ast.unparse(dec.func.value)
                    if attr in {"route", "get", "post", "put", "delete", "patch"} and dec.args:
                        first_arg = dec.args[0]
                        if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                            raw_route = first_arg.value
                            if recv in bp_prefixes and bp_prefixes[recv] and not raw_route.startswith(bp_prefixes[recv]):
                                raw_route = bp_prefixes[recv].rstrip("/") + "/" + raw_route.lstrip("/")
                            methods = [attr.upper()] if attr != "route" else ["GET"]
                            if attr == "route":
                                for kw in dec.keywords:
                                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                                        extracted_m = [
                                            str(elt.value).upper()
                                            for elt in kw.value.elts
                                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                                        ]
                                        if extracted_m:
                                            methods = extracted_m
                            route_specs.append((raw_route, methods))
                            continue
                dec_names.append(ast.unparse(dec))

            if not route_specs:
                continue

            body_src = ast.get_source_segment(text, node) or ""
            body_low = body_src.lower()
            mws = [d.split("(")[0].lstrip("@") for d in dec_names]
            has_authn = any(_classify_middleware(mw) in {MiddlewareType.AUTHENTICATION.value, MiddlewareType.AUTHORIZATION.value} for mw in mws)
            has_authz = any(_classify_middleware(mw) == MiddlewareType.AUTHORIZATION.value for mw in mws)
            if not has_authn and any(k in body_low for k in ("current_user", "session.get(", "session[", "request.headers.get(\"authorization\"", "verify_jwt")):
                has_authn = True
            if not has_authz and any(k in body_low for k in (".role", "is_admin", "admin_required")):
                has_authz = True

            q_params = re.findall(r"""request\.args\.get\(\s*['"]([A-Za-z0-9_]+)['"]""", body_src)
            b_params = re.findall(r"""request\.(?:json|form)(?:\.get\(\s*['"]|\[['"])([A-Za-z0-9_]+)['"]""", body_src)

            for raw_route, methods in route_specs:
                norm_path, p_params = _normalize_path_pattern(raw_route)
                for meth in methods:
                    endpoints.append(
                        _ExtractedEndpoint(
                            http_method=meth,
                            path_pattern=norm_path,
                            discovery_source=EndpointDiscoverySource.FRAMEWORK_ROUTE.value,
                            endpoint_kind=EndpointKind.API.value,
                            auth_indicator=IndicatorState.PRESENT.value if has_authn else IndicatorState.ABSENT.value,
                            authorization_indicator=IndicatorState.PRESENT.value if has_authz else IndicatorState.ABSENT.value,
                            resolution_status=ResolutionStatus.RESOLVED.value,
                            confidence=0.95,
                            source_artifact_id=artifact_id,
                            source_file_id=source_file_id,
                            line_start=node.lineno,
                            line_end=node.end_lineno or node.lineno,
                            evidence_type=EvidenceType.PARSED.value,
                            middlewares=mws,
                            path_params=p_params,
                            query_params=list(dict.fromkeys(q_params)),
                            body_params=list(dict.fromkeys(b_params)),
                        )
                    )

        # Django path('...', view) / re_path('...', view)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"path", "re_path"}:
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    raw_p = node.args[0].value
                    norm_path, p_params = _normalize_path_pattern(raw_p)
                    endpoints.append(
                        _ExtractedEndpoint(
                            http_method="ANY",
                            path_pattern=norm_path,
                            discovery_source=EndpointDiscoverySource.FRAMEWORK_ROUTE.value,
                            endpoint_kind=EndpointKind.API.value,
                            auth_indicator=IndicatorState.UNKNOWN.value,
                            authorization_indicator=IndicatorState.UNKNOWN.value,
                            resolution_status=ResolutionStatus.RESOLVED.value,
                            confidence=0.85,
                            source_artifact_id=artifact_id,
                            source_file_id=source_file_id,
                            line_start=node.lineno,
                            line_end=node.end_lineno or node.lineno,
                            evidence_type=EvidenceType.PARSED.value,
                            path_params=p_params,
                        )
                    )

        return endpoints

    def _extract_from_php(
        self,
        text: str,
        *,
        artifact_id: str,
        source_file_id: str | None,
    ) -> list[_ExtractedEndpoint]:
        endpoints: list[_ExtractedEndpoint] = []
        for m in re.finditer(
            r"""Route::(get|post|put|delete|patch|any)\s*\(\s*['"]([^'"]+)['"]""",
            text,
            re.IGNORECASE,
        ):
            norm_path, p_params = _normalize_path_pattern(m.group(2))
            ln = text[: m.start()].count("\n") + 1
            line_tail = text[m.end() : text.find(";", m.end()) if ";" in text[m.end() :] else m.end() + 120]
            mw_m = re.search(r"""->middleware\(\s*\[?([^\])]+)\]?\s*\)""", line_tail)
            mws = (
                [s.strip().strip("'\"") for s in mw_m.group(1).split(",") if s.strip().strip("'\"")]
                if mw_m
                else []
            )
            has_authn = any(_classify_middleware(mw) in {MiddlewareType.AUTHENTICATION.value, MiddlewareType.AUTHORIZATION.value} for mw in mws)
            has_authz = any(_classify_middleware(mw) == MiddlewareType.AUTHORIZATION.value for mw in mws)
            endpoints.append(
                _ExtractedEndpoint(
                    http_method=m.group(1).upper(),
                    path_pattern=norm_path,
                    discovery_source=EndpointDiscoverySource.FRAMEWORK_ROUTE.value,
                    endpoint_kind=EndpointKind.API.value,
                    auth_indicator=IndicatorState.PRESENT.value if has_authn else IndicatorState.ABSENT.value,
                    authorization_indicator=IndicatorState.PRESENT.value if has_authz else IndicatorState.ABSENT.value,
                    resolution_status=ResolutionStatus.RESOLVED.value,
                    confidence=0.9,
                    source_artifact_id=artifact_id,
                    source_file_id=source_file_id,
                    line_start=ln,
                    line_end=ln,
                    evidence_type=EvidenceType.PARSED.value,
                    middlewares=mws,
                    path_params=p_params,
                )
            )
        return endpoints

    def _extract_from_java(
        self,
        text: str,
        *,
        artifact_id: str,
        source_file_id: str | None,
    ) -> list[_ExtractedEndpoint]:
        endpoints: list[_ExtractedEndpoint] = []
        class_prefix = ""
        cls_m = re.search(r"""@RequestMapping\s*\(\s*(?:value\s*=\s*)?['"]([^'"]+)['"]""", text)
        if cls_m and cls_m.start() < (text.find("class ") if "class " in text else len(text)):
            class_prefix = cls_m.group(1)

        map_re = re.compile(
            r"""@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\s*\(\s*(?:value\s*=\s*)?['"]([^'"]+)['"]"""
        )
        method_map = {
            "GetMapping": "GET",
            "PostMapping": "POST",
            "PutMapping": "PUT",
            "DeleteMapping": "DELETE",
            "PatchMapping": "PATCH",
        }
        for m in map_re.finditer(text):
            raw_p = m.group(2)
            if class_prefix and not raw_p.startswith(class_prefix):
                raw_p = class_prefix.rstrip("/") + "/" + raw_p.lstrip("/")
            norm_path, p_params = _normalize_path_pattern(raw_p)
            ln = text[: m.start()].count("\n") + 1
            ctx_window = text[max(0, m.start() - 150) : m.end() + 150]
            mws = re.findall(r"@(PreAuthorize|Secured|RolesAllowed)\b", ctx_window)
            has_authz = bool(mws)
            endpoints.append(
                _ExtractedEndpoint(
                    http_method=method_map[m.group(1)],
                    path_pattern=norm_path,
                    discovery_source=EndpointDiscoverySource.FRAMEWORK_ROUTE.value,
                    endpoint_kind=EndpointKind.API.value,
                    auth_indicator=IndicatorState.PRESENT.value if has_authz else IndicatorState.ABSENT.value,
                    authorization_indicator=IndicatorState.PRESENT.value if has_authz else IndicatorState.ABSENT.value,
                    resolution_status=ResolutionStatus.RESOLVED.value,
                    confidence=0.9,
                    source_artifact_id=artifact_id,
                    source_file_id=source_file_id,
                    line_start=ln,
                    line_end=ln,
                    evidence_type=EvidenceType.PARSED.value,
                    middlewares=mws,
                    path_params=p_params,
                )
            )
        return endpoints

    def _extract_from_html(
        self,
        text: str,
        *,
        artifact_id: str,
    ) -> list[_ExtractedFrontendRoute]:
        routes: list[_ExtractedFrontendRoute] = []
        for m in re.finditer(r"""<(?:a|form)\b[^>]*(?:href|action)\s*=\s*['"]([^'"]+)['"]""", text, re.IGNORECASE):
            href = m.group(1).strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "http://", "https://")):
                continue
            if any(href.lower().endswith(ext) for ext in (".css", ".js", ".png", ".jpg", ".svg", ".woff2", ".ico")):
                continue
            ln = text[: m.start()].count("\n") + 1
            routes.append(
                _ExtractedFrontendRoute(
                    route_pattern=href.split("?", 1)[0],
                    route_type=RouteType.STATIC.value,
                    discovery_method=RouteDiscoveryMethod.LINK.value,
                    source_artifact_id=artifact_id,
                    line_start=ln,
                    line_end=ln,
                    evidence_type=EvidenceType.PARSED.value,
                    confidence=0.8,
                    status=RouteStatus.CANDIDATE.value,
                )
            )
        return routes

    def list_endpoints(self, project_id: str, version_id: str) -> dict[str, Any]:
        """Return strictly separated frontend_routes, api_endpoints, observed_requests, and correlations."""
        self.projects.get_version(project_id, version_id)

        fr_rows = self.db.fetch_all(
            "SELECT * FROM frontend_routes WHERE project_version_id = ? ORDER BY route_pattern ASC",
            (version_id,),
        )
        ep_rows = self.db.fetch_all(
            "SELECT * FROM api_endpoints WHERE project_version_id = ? ORDER BY path_pattern ASC, http_method ASC",
            (version_id,),
        )
        obs_rows = self.db.fetch_all(
            "SELECT * FROM observed_requests WHERE project_version_id = ? ORDER BY observed_at ASC",
            (version_id,),
        )
        corr_rows = self.db.fetch_all(
            """
            SELECT eo.*
            FROM endpoint_observations eo
            JOIN api_endpoints ae ON ae.id = eo.endpoint_id
            WHERE ae.project_version_id = ?
            ORDER BY eo.created_at ASC
            """,
            (version_id,),
        )

        return {
            "frontend_routes": [
                FrontendRoute(
                    id=r["id"],
                    project_version_id=r["project_version_id"],
                    route_pattern=r["route_pattern"],
                    route_type=r["route_type"],
                    discovery_method=r["discovery_method"],
                    evidence_type=r["evidence_type"],
                    status=r["status"],
                    source_artifact_id=r["source_artifact_id"],
                    source_line_start=r["source_line_start"],
                    source_line_end=r["source_line_end"],
                    confidence=r["confidence"],
                ).to_dict()
                for r in fr_rows
            ],
            "api_endpoints": [self._row_to_endpoint(r).to_dict() for r in ep_rows],
            "observed_requests": [
                ObservedRequest(
                    id=r["id"],
                    project_version_id=r["project_version_id"],
                    acquisition_run_id=r["acquisition_run_id"],
                    url=r["url"],
                    url_hash=r["url_hash"],
                    http_method=r["http_method"],
                    sensitive_data_status=r["sensitive_data_status"],
                    observed_at=r["observed_at"],
                    page_id=r["page_id"],
                    initiator_artifact_id=r["initiator_artifact_id"],
                    resource_type=r["resource_type"],
                    request_headers_redacted_json=r["request_headers_redacted_json"],
                    request_content_type=r["request_content_type"],
                    request_body_artifact_id=r["request_body_artifact_id"],
                    response_status=r["response_status"],
                    response_content_type=r["response_content_type"],
                    response_size_bytes=r["response_size_bytes"],
                    response_body_artifact_id=r["response_body_artifact_id"],
                    duration_ms=r["duration_ms"],
                    is_cross_origin=int(r["is_cross_origin"]),
                    was_blocked_by_scope=int(r["was_blocked_by_scope"]),
                ).to_dict()
                for r in obs_rows
            ],
            "correlations": [
                EndpointObservation(
                    id=r["id"],
                    endpoint_id=r["endpoint_id"],
                    evidence_type=r["evidence_type"],
                    created_at=r["created_at"],
                    observed_request_id=r["observed_request_id"],
                    source_artifact_id=r["source_artifact_id"],
                    source_line_start=r["source_line_start"],
                    source_line_end=r["source_line_end"],
                    confidence=r["confidence"],
                ).to_dict()
                for r in corr_rows
            ],
        }

    def compute_auth_diff(self, project_id: str, version_id: str) -> dict[str, Any]:
        """Group related endpoints by resource prefix and flag auth/middleware inconsistencies as review leads."""
        self.projects.get_version(project_id, version_id)
        ep_rows = self.db.fetch_all(
            """
            SELECT * FROM api_endpoints
            WHERE project_version_id = ?
            ORDER BY path_pattern ASC, http_method ASC
            """,
            (version_id,),
        )
        endpoints = [self._row_to_endpoint(r) for r in ep_rows]

        mw_rows = self.db.fetch_all(
            """
            SELECT em.*, m.name AS middleware_name, m.middleware_type
            FROM endpoint_middleware em
            JOIN middleware m ON m.id = em.middleware_id
            JOIN api_endpoints ae ON ae.id = em.endpoint_id
            WHERE ae.project_version_id = ?
            ORDER BY em.endpoint_id ASC, em.execution_order ASC
            """,
            (version_id,),
        )
        mw_by_ep: dict[str, list[EndpointMiddleware]] = {}
        mw_names_by_ep: dict[str, tuple[str, ...]] = {}
        temp_names: dict[str, list[str]] = {}
        em_fields = EndpointMiddleware.__dataclass_fields__
        for r in mw_rows:
            em_kwargs: dict[str, Any] = {
                "id": r["id"],
                "endpoint_id": r["endpoint_id"],
                "middleware_id": r["middleware_id"],
                "execution_order": int(r["execution_order"]),
                "evidence_type": r["evidence_type"],
                "confidence": r["confidence"],
            }
            if "middleware_name" in em_fields:
                em_kwargs["middleware_name"] = r["middleware_name"]
            if "middleware_type" in em_fields:
                em_kwargs["middleware_type"] = r["middleware_type"]
            em_dto = EndpointMiddleware(**em_kwargs)
            mw_by_ep.setdefault(r["endpoint_id"], []).append(em_dto)
            temp_names.setdefault(r["endpoint_id"], []).append(r["middleware_name"])
        for eid, names in temp_names.items():
            mw_names_by_ep[eid] = tuple(names)

        any_endpoint_has_auth = any(
            ep.auth_indicator == IndicatorState.PRESENT.value for ep in endpoints
        )

        grouped: dict[str, list[ApiEndpoint]] = {}
        for ep in endpoints:
            prefix = _resource_prefix(ep.path_pattern)
            grouped.setdefault(prefix, []).append(ep)

        groups_out: list[dict[str, Any]] = []
        for prefix, eps in sorted(grouped.items()):
            auth_states = {ep.auth_indicator for ep in eps}
            authz_states = {ep.authorization_indicator for ep in eps}
            mw_signatures = {mw_names_by_ep.get(ep.id, ()) for ep in eps}
            group_mw_map = {ep.id: mw_by_ep.get(ep.id, []) for ep in eps}

            reasons: list[str] = []
            if len(eps) > 1:
                if len(auth_states) > 1:
                    reasons.append(f"differing auth_indicator values ({sorted(auth_states)})")
                if len(authz_states) > 1:
                    reasons.append(f"differing authorization_indicator values ({sorted(authz_states)})")
                if len(mw_signatures) > 1:
                    reasons.append("differing middleware chains across sibling endpoints")

            # Flag sensitive/debug/admin resource lacking auth when sibling endpoints in app enforce auth
            for ep in eps:
                low_path = ep.path_pattern.lower()
                is_sensitive_route = any(
                    seg in low_path for seg in ("/admin", "/debug", "/internal", "/delete", "/users")
                )
                if ep.auth_indicator == IndicatorState.ABSENT.value and (
                    is_sensitive_route or (any_endpoint_has_auth and ep.http_method in {"POST", "PUT", "DELETE", "PATCH"})
                ):
                    reasons.append(
                        f"{ep.http_method} {ep.path_pattern} shows absent auth indicator (review lead)"
                    )

            if reasons:
                review_status = "potential_inconsistency"
                notes = "Review lead (not a confirmed vulnerability): " + "; ".join(dict.fromkeys(reasons))
            else:
                review_status = "consistent"
                notes = "Consistent authentication/authorization indicators across grouped endpoints."

            dto = AuthDiffGroupDTO(
                resource_prefix=prefix,
                endpoints=eps,
                middleware_by_endpoint=group_mw_map,
                review_status=review_status,
                notes=notes,
            )
            groups_out.append(dto.to_dict())

        return {"groups": groups_out}

    @staticmethod
    def _row_to_endpoint(row: Any) -> ApiEndpoint:
        return ApiEndpoint(
            id=row["id"],
            project_version_id=row["project_version_id"],
            http_method=row["http_method"],
            path_pattern=row["path_pattern"],
            host_pattern=row["host_pattern"],
            discovery_source=row["discovery_source"],
            endpoint_kind=row["endpoint_kind"],
            auth_indicator=row["auth_indicator"],
            authorization_indicator=row["authorization_indicator"],
            resolution_status=row["resolution_status"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            handler_symbol_id=row["handler_symbol_id"],
            confidence=row["confidence"],
        )
