"""Typed exception hierarchy for Phoenix Recon."""

from __future__ import annotations

from typing import Any


class PhoenixError(Exception):
    """Base application exception carrying a stable error code and HTTP status."""

    code: str = "internal_error"
    http_status: int = 500

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        http_status: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if http_status is not None:
            self.http_status = http_status
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "details": self.details,
            }
        }


class ValidationError(PhoenixError):
    code = "validation_error"
    http_status = 400


class UnauthorizedError(PhoenixError):
    code = "unauthorized"
    http_status = 401


class ForbiddenError(PhoenixError):
    code = "forbidden"
    http_status = 403


class NotFoundError(PhoenixError):
    code = "not_found"
    http_status = 404


class ConflictError(PhoenixError):
    code = "conflict"
    http_status = 409


class ScopeViolationError(PhoenixError):
    code = "scope_violation"
    http_status = 403


class PathSecurityError(PhoenixError):
    code = "path_security_error"
    http_status = 400


class MigrationIntegrityError(PhoenixError):
    code = "migration_integrity_error"
    http_status = 500


class ExternalToolError(PhoenixError):
    code = "external_tool_error"
    http_status = 502
