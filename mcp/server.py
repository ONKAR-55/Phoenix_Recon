"""Read-only, project-scoped stdio JSON-RPC 2.0 MCP server for Phoenix Recon."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, TextIO

from backend.application.agent_inspector import READ_ONLY_TOOL_NAMES, AgentToolRegistry
from backend.core.config import load_settings
from backend.core.errors import ForbiddenError, NotFoundError, PathSecurityError, PhoenixError, ValidationError
from backend.infrastructure.db import DatabaseManager
from backend.infrastructure.storage import StorageManager

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603
JSONRPC_FORBIDDEN = -32003
JSONRPC_NOT_FOUND = -32004

MCP_PROTOCOL_VERSION = "2024-11-05"


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class McpServer:
    """Stdio JSON-RPC 2.0 MCP server strictly enforcing read-only, project-scoped profiles."""

    def __init__(
        self,
        db: DatabaseManager,
        storage: StorageManager,
        *,
        project_id: str,
        registry: AgentToolRegistry | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        if not project_id or not str(project_id).strip():
            raise ValidationError("project_id is required to initialize McpServer.")
        self.db = db
        self.storage = storage
        self.project_id = str(project_id).strip()
        self.registry = registry or AgentToolRegistry(db, storage)
        self._environ = environ

    def _check_env_enabled(self) -> tuple[bool, str | None]:
        env_map = self._environ if self._environ is not None else os.environ
        raw = env_map.get("PHOENIX_MCP_ENABLED")
        if raw is not None and raw.strip().lower() in {"0", "false", "no", "off"}:
            return False, "MCP server is disabled via PHOENIX_MCP_ENABLED=0."
        return True, None

    def _get_active_profile(self) -> dict[str, Any]:
        """Verify that the scoped project has an enabled read_only profile."""
        env_ok, env_reason = self._check_env_enabled()
        if not env_ok:
            raise ForbiddenError(env_reason or "MCP server is disabled.", code="mcp_disabled")

        rows = self.db.fetch_all(
            """
            SELECT aap.*
            FROM agent_access_profiles aap
            JOIN projects p ON p.id = aap.project_id
            WHERE aap.project_id = ?
              AND p.deleted_at IS NULL
            ORDER BY aap.updated_at DESC
            """,
            (self.project_id,),
        )
        if not rows:
            raise ForbiddenError(
                f"No agent access profile exists for project {self.project_id!r}; MCP is disabled by default.",
                code="mcp_disabled",
            )

        enabled_ro = [
            r for r in rows if int(r["enabled"]) == 1 and r["access_mode"] == "read_only"
        ]
        if not enabled_ro:
            raise ForbiddenError(
                f"MCP access is disabled for project {self.project_id!r} (enable a read_only profile first).",
                code="mcp_disabled",
            )

        profile = enabled_ro[0]
        allowed_tools: set[str] | None = None
        if profile["allowed_tools_json"]:
            try:
                parsed = json.loads(profile["allowed_tools_json"])
                if isinstance(parsed, list):
                    allowed_tools = {str(t) for t in parsed} & set(READ_ONLY_TOOL_NAMES)
            except Exception:
                allowed_tools = set()

        return {
            "id": profile["id"],
            "project_id": profile["project_id"],
            "name": profile["name"],
            "access_mode": profile["access_mode"],
            "allowed_tools": allowed_tools,
        }

    def handle_raw_line(self, raw_line: str) -> str | None:
        """Process one JSON-RPC 2.0 line and return serialized response (or None for notifications)."""
        text = raw_line.strip()
        if not text:
            return None
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            return json.dumps(
                _jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc}")
            )
        resp = self.handle_message(payload)
        if resp is None:
            return None
        return json.dumps(resp)

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        """Handle a parsed JSON-RPC 2.0 request or notification."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            req_id = message.get("id") if isinstance(message, dict) else None
            return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC 2.0 request.")

        method = message.get("method")
        if not isinstance(method, str) or not method.strip():
            return _jsonrpc_error(
                message.get("id"), JSONRPC_INVALID_REQUEST, "Missing JSON-RPC method."
            )

        has_id = "id" in message
        req_id = message.get("id")
        params = message.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            if not has_id:
                return None
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "params must be an object.")

        # Notifications
        if method == "notifications/initialized":
            return _jsonrpc_result(req_id, {}) if has_id else None

        if not has_id:
            # Other notifications produce no response
            return None

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "initialize":
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": "phoenix-recon-mcp",
                        "version": "1.0.0",
                    },
                },
            )

        if method == "tools/list":
            try:
                profile = self._get_active_profile()
                tools = self.registry.get_tool_definitions(
                    allowed_tools=profile["allowed_tools"]
                )
                return _jsonrpc_result(req_id, {"tools": tools})
            except ForbiddenError as exc:
                return _jsonrpc_error(
                    req_id, JSONRPC_FORBIDDEN, exc.message, {"code": exc.code}
                )
            except Exception as exc:
                return _jsonrpc_error(req_id, JSONRPC_INTERNAL_ERROR, str(exc))

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _jsonrpc_error(
                    req_id, JSONRPC_INVALID_PARAMS, "tools/call requires a 'name' string."
                )
            if not isinstance(arguments, dict):
                return _jsonrpc_error(
                    req_id, JSONRPC_INVALID_PARAMS, "tools/call 'arguments' must be an object."
                )

            try:
                profile = self._get_active_profile()
                if tool_name not in READ_ONLY_TOOL_NAMES:
                    return _jsonrpc_error(
                        req_id,
                        JSONRPC_FORBIDDEN,
                        f"Tool {tool_name!r} is forbidden: only allowlisted read-only tools are permitted.",
                        {"code": "tool_not_allowed", "tool": tool_name},
                    )
                if (
                    profile["allowed_tools"] is not None
                    and tool_name not in profile["allowed_tools"]
                ):
                    return _jsonrpc_error(
                        req_id,
                        JSONRPC_FORBIDDEN,
                        f"Tool {tool_name!r} is not enabled in this project's MCP profile.",
                        {"code": "tool_not_allowed", "tool": tool_name},
                    )

                result = self.registry.call_tool(
                    tool_name,
                    arguments,
                    scoped_project_id=self.project_id,
                    allowed_tools=profile["allowed_tools"],
                )
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(result)}],
                        "structuredContent": result,
                        "isError": False,
                    },
                )
            except ForbiddenError as exc:
                return _jsonrpc_error(
                    req_id, JSONRPC_FORBIDDEN, exc.message, {"code": exc.code}
                )
            except NotFoundError as exc:
                return _jsonrpc_error(
                    req_id, JSONRPC_NOT_FOUND, exc.message, {"code": exc.code}
                )
            except (ValidationError, PathSecurityError) as exc:
                return _jsonrpc_error(
                    req_id, JSONRPC_INVALID_PARAMS, exc.message, {"code": exc.code}
                )
            except PhoenixError as exc:
                return _jsonrpc_error(
                    req_id, JSONRPC_INTERNAL_ERROR, exc.message, {"code": exc.code}
                )
            except Exception as exc:
                return _jsonrpc_error(req_id, JSONRPC_INTERNAL_ERROR, str(exc))

        return _jsonrpc_error(
            req_id,
            JSONRPC_METHOD_NOT_FOUND,
            f"Method {method!r} not found.",
        )

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Run line-delimited JSON-RPC 2.0 loop over stdin/stdout until EOF."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for line in in_stream:
            response_line = self.handle_raw_line(line)
            if response_line is not None:
                out_stream.write(response_line + "\n")
                out_stream.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phoenix Recon Read-Only MCP Server (stdio)")
    parser.add_argument("--project-id", required=True, help="Scoped project ID")
    parser.add_argument("--data-dir", default=None, help="Override PHOENIX_DATA_DIR")
    parser.add_argument("--db-path", default=None, help="Override PHOENIX_DB_PATH")
    args = parser.parse_args(argv)

    settings = load_settings()
    data_dir = Path(args.data_dir).resolve() if args.data_dir else settings.data_dir
    db_path = Path(args.db_path).resolve() if args.db_path else (
        (data_dir / "phoenix-recon.db").resolve() if args.data_dir else settings.db_path
    )

    db = DatabaseManager(db_path)
    db.initialize(run_migrations=True)
    storage = StorageManager(data_dir)
    storage.ensure_base_layout()

    server = McpServer(db, storage, project_id=args.project_id)
    try:
        server.serve_stdio()
    finally:
        db.checkpoint()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
