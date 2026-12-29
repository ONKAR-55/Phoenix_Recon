"""FastAPI application factory, loopback security middleware, and error envelope handlers."""

from __future__ import annotations

import hmac
import os
import re
import secrets
import threading
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from backend.api.routes import router as api_router
from backend.application.agent_inspector import AgentSecurityInspector, AgentToolRegistry
from backend.application.code_intel import CodeIntelligenceService
from backend.application.dependency_analysis import DependencyAnalysisService
from backend.application.endpoint_intel import EndpointIntelligenceService
from backend.application.live_capture import LiveCaptureService
from backend.application.projects import ProjectService
from backend.application.reporting import ReportingService
from backend.application.security_analysis import SecurityAnalysisService
from backend.application.source_acquisition import SourceAcquisitionService
from backend.application.tasks import TaskManager
from backend.core.config import Settings, load_settings
from backend.core.errors import PhoenixError
from backend.core.security import redact_secrets
from backend.infrastructure.db import DatabaseManager
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.logging_config import close_logging_handlers, configure_logging
from backend.infrastructure.storage import StorageManager

_HOST_PORT_RE = re.compile(r"^([A-Za-z0-9.-]+)(?::(\d{1,5}))?$")


def _error_response(
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": str(redact_secrets(message)),
                "details": redact_secrets(details) if details is not None else None,
            }
        },
    )


def is_allowed_host(host_header: str | None, *, allow_testserver: bool = False) -> bool:
    """Validate Host header against strict loopback allowlist."""
    if not host_header:
        return False
    cleaned = host_header.strip().lower()
    m = _HOST_PORT_RE.match(cleaned)
    if not m:
        return False
    hostname = m.group(1)
    port_str = m.group(2)
    if port_str is not None:
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            return False

    allowed_hosts = {"127.0.0.1", "localhost"}
    if allow_testserver:
        allowed_hosts.add("testserver")
    return hostname in allowed_hosts


def is_allowed_origin(origin_header: str) -> bool:
    """Validate Origin header when present: allow only explicit local loopback or Electron app origins."""
    cleaned = origin_header.strip()
    if not cleaned or cleaned.lower() == "null":
        return False
    if cleaned == "app://phoenix-recon":
        return True
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return False
    if parsed.scheme.lower() != "http":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return False
    host = (parsed.hostname or "").lower()
    if host not in {"127.0.0.1", "localhost"}:
        return False
    if parsed.port is not None and (parsed.port < 1 or parsed.port > 65535):
        return False
    return True


class LoopbackSecurityMiddleware(BaseHTTPMiddleware):
    """Enforces Host allowlist, Origin validation, and constant-time X-Phoenix-Token auth."""

    def __init__(
        self,
        app: Any,
        *,
        session_token: str,
        allow_testserver: bool = False,
    ) -> None:
        super().__init__(app)
        self._session_token = session_token
        self._allow_testserver = allow_testserver

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        # Dynamic check allows PHOENIX_TESTING=1 set in environment or via Settings
        allow_ts = self._allow_testserver or (
            os.environ.get("PHOENIX_TESTING", "").strip() == "1"
        )

        # 1. Host header validation
        host_val = request.headers.get("host")
        if not is_allowed_host(host_val, allow_testserver=allow_ts):
            return _error_response(
                403,
                "invalid_host",
                "Rejected request with untrusted Host header.",
                {"host": host_val},
            )

        # 2. Origin header validation (when present, including Origin: null)
        origin_val = request.headers.get("origin")
        origin_allowed = False
        if origin_val is not None:
            if not is_allowed_origin(origin_val):
                return _error_response(
                    403,
                    "invalid_origin",
                    "Rejected request with untrusted Origin header.",
                    {"origin": origin_val},
                )
            origin_allowed = True

        # Handle CORS preflight cleanly for verified loopback origins
        if request.method == "OPTIONS" and origin_allowed:
            return Response(
                status_code=204,
                headers={
                    "Access-Control-Allow-Origin": origin_val or "",
                    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": "Content-Type, X-Phoenix-Token",
                    "Vary": "Origin",
                },
            )

        # 3. Session token authentication on all /api/* except GET /api/health
        path = request.url.path
        is_health = path == "/api/health" and request.method == "GET"
        if path.startswith("/api") and not is_health:
            provided_token = request.headers.get("x-phoenix-token")
            if not provided_token or not hmac.compare_digest(
                provided_token.encode("utf-8"),
                self._session_token.encode("utf-8"),
            ):
                return _error_response(
                    401,
                    "unauthorized",
                    "Missing or invalid X-Phoenix-Token header.",
                )

        response = await call_next(request)
        if origin_allowed and origin_val:
            response.headers["Access-Control-Allow-Origin"] = origin_val
            response.headers["Vary"] = "Origin"
        return response


def create_app(
    *,
    settings: Settings | None = None,
    db: DatabaseManager | None = None,
    storage: StorageManager | None = None,
    session_token: str | None = None,
    shutdown_event: threading.Event | None = None,
) -> FastAPI:
    """Construct and wire the Phoenix Recon FastAPI application."""
    cfg = settings or load_settings()
    token = session_token or os.environ.get("PHOENIX_API_TOKEN") or secrets.token_urlsafe(32)
    allow_testserver = bool(cfg.testing) or (
        os.environ.get("PHOENIX_TESTING", "").strip() == "1"
    )

    storage_mgr = storage or StorageManager(cfg.data_dir)
    storage_mgr.ensure_base_layout()
    configure_logging(level=cfg.log_level, log_dir=storage_mgr.logs_dir)

    db_mgr = db or DatabaseManager(cfg.db_path)
    db_mgr.initialize(run_migrations=True)

    fts_svc = FTSIndexService(db_mgr)
    task_mgr = TaskManager(db_mgr)
    projects_svc = ProjectService(db_mgr, storage_mgr, fts=fts_svc)
    source_acq_svc = SourceAcquisitionService(
        db_mgr, storage_mgr, project_service=projects_svc, fts=fts_svc
    )
    live_capture_svc = LiveCaptureService(
        db_mgr, storage_mgr, project_service=projects_svc, fts=fts_svc
    )
    code_intel_svc = CodeIntelligenceService(
        db_mgr, storage_mgr, project_service=projects_svc, fts=fts_svc
    )
    endpoint_intel_svc = EndpointIntelligenceService(
        db_mgr, storage_mgr, project_service=projects_svc, fts=fts_svc
    )
    security_svc = SecurityAnalysisService(
        db_mgr, storage_mgr, project_service=projects_svc, fts=fts_svc
    )
    dependency_svc = DependencyAnalysisService(
        db_mgr,
        storage_mgr,
        project_service=projects_svc,
        online_advisories=cfg.online_advisories,
    )
    reporting_svc = ReportingService(
        db_mgr,
        storage_mgr,
        project_service=projects_svc,
        endpoint_service=endpoint_intel_svc,
        security_service=security_svc,
        dependency_service=dependency_svc,
    )
    tool_registry = AgentToolRegistry(
        db_mgr,
        storage_mgr,
        fts=fts_svc,
        project_service=projects_svc,
        code_service=code_intel_svc,
        endpoint_service=endpoint_intel_svc,
        security_service=security_svc,
        dependency_service=dependency_svc,
    )
    agent_inspector = AgentSecurityInspector(tool_registry)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        # Crash recovery on startup for any orphaned running/cancelling runs/tasks
        app_instance.state.db.recover_orphaned_runs()
        try:
            yield
        finally:
            app_instance.state.task_manager.shutdown(wait=True, timeout=5.0)
            app_instance.state.db.checkpoint()
            close_logging_handlers()

    app = FastAPI(
        title="Phoenix Recon Local API",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.session_token = token
    app.state.shutdown_event = shutdown_event or threading.Event()
    app.state.shutdown_requested = False
    app.state.uvicorn_server = None
    app.state.db = db_mgr
    app.state.storage = storage_mgr
    app.state.fts = fts_svc
    app.state.task_manager = task_mgr
    app.state.projects = projects_svc
    app.state.source_acq = source_acq_svc
    app.state.live_capture = live_capture_svc
    app.state.code_intel = code_intel_svc
    app.state.endpoint_intel = endpoint_intel_svc
    app.state.security = security_svc
    app.state.dependencies = dependency_svc
    app.state.reporting = reporting_svc
    app.state.tool_registry = tool_registry
    app.state.agent_inspector = agent_inspector

    app.add_middleware(
        LoopbackSecurityMiddleware,
        session_token=token,
        allow_testserver=allow_testserver,
    )

    @app.exception_handler(PhoenixError)
    async def _handle_phoenix_error(_req: Request, exc: PhoenixError) -> JSONResponse:
        return _error_response(exc.http_status, exc.code, exc.message, exc.details)

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(_req: Request, exc: RequestValidationError) -> JSONResponse:
        return _error_response(
            400,
            "validation_error",
            "Request validation failed.",
            {"errors": exc.errors()},
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(_req: Request, exc: StarletteHTTPException) -> JSONResponse:
        code_map = {
            400: "bad_request",
            401: "unauthorized",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
            409: "conflict",
        }
        return _error_response(
            exc.status_code,
            code_map.get(exc.status_code, "http_error"),
            str(exc.detail),
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_req: Request, exc: Exception) -> JSONResponse:
        return _error_response(
            500,
            "internal_error",
            f"Internal server error: {exc}",
        )

    app.include_router(api_router)
    return app
