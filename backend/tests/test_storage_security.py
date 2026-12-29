"""Tests for path confinement, managed deletion, secret redaction, subprocesses, logging, and git hygiene."""

from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path

import pytest

from backend.core.errors import ExternalToolError, PathSecurityError
from backend.core.security import (
    REDACTED,
    is_sensitive_key,
    redact_secrets,
    redact_url,
    resolve_safe_path,
    sanitize_filename_segment,
)
from backend.domain.models import EndpointMiddleware
from backend.infrastructure.logging_config import close_logging_handlers, configure_logging
from backend.infrastructure.storage import StorageManager
from backend.infrastructure.subprocess_manager import SubprocessManager

_REPO_ROOT = Path(__file__).resolve().parents[2]


def test_resolve_safe_path_rejects_traversal_and_absolute_paths(tmp_path: Path) -> None:
    root = tmp_path / "managed"
    root.mkdir()

    safe = resolve_safe_path(root, "source/assets/scripts/app.js")
    assert safe == (root / "source" / "assets" / "scripts" / "app.js").resolve()

    bad_inputs = [
        "",
        "   ",
        "a\x00b",
        "/etc/passwd",
        "\\Windows\\System32\\drivers\\etc\\hosts",
        "C:\\temp\\evil.txt",
        "\\\\server\\share\\file",
        "../outside.txt",
        "source/../../outside.txt",
        "source\\..\\..\\outside.txt",
        ".",
    ]
    for bad in bad_inputs:
        with pytest.raises(PathSecurityError):
            resolve_safe_path(root, bad)


def test_resolve_safe_path_rejects_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "managed"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top-secret", encoding="utf-8")

    link_path = root / "escape_link"
    try:
        os.symlink(outside, link_path, target_is_directory=True)
    except OSError as exc:  # pragma: no cover - Windows without symlink privilege fallback
        pytest.skip(f"Symlink creation not permitted in current environment: {exc}")

    with pytest.raises(PathSecurityError, match="Symlink escape"):
        resolve_safe_path(root, "escape_link/secret.txt")


def test_resolve_safe_path_rejects_windows_reserved_and_trailing_dot_space(tmp_path: Path) -> None:
    root = tmp_path / "managed"
    root.mkdir()

    # Valid hidden dotfiles must remain permitted
    assert resolve_safe_path(root, ".gitignore") == (root / ".gitignore").resolve()
    assert resolve_safe_path(root, "app/.env.example") == (root / "app" / ".env.example").resolve()

    bad_windows_paths = [
        "nul",
        "app/nul",
        "CON.txt",
        "com1.log",
        "LPT9.tar.gz",
        "foo.txt ",
        "sub./file.txt",
        "sub /file.txt",
        "app/...",
    ]
    for bad in bad_windows_paths:
        with pytest.raises(PathSecurityError):
            resolve_safe_path(root, bad)


def test_sanitize_filename_segment_windows_safety() -> None:
    assert sanitize_filename_segment("CON") == "_CON"
    assert sanitize_filename_segment("nul.txt") == "_nul.txt"
    assert sanitize_filename_segment("COM1") == "_COM1"
    assert sanitize_filename_segment('a<b>c:d"e|f?g*h. ') == "a_b_c_d_e_f_g_h"
    long_name = "a" * 160 + ".js"
    sanitized = sanitize_filename_segment(long_name, max_length=120)
    assert len(sanitized) <= 120
    assert sanitized.endswith(".js")


def test_storage_manager_layout_and_confined_deletion(
    storage_manager: StorageManager,
    tmp_path: Path,
) -> None:
    project_id = "proj-123"
    version_id = "ver-001"
    proj_root = storage_manager.create_project_layout(
        project_id,
        {"id": project_id, "Authorization": "Bearer TOP_SECRET_TOKEN"},
    )
    proj_json = (proj_root / "project.json").read_text(encoding="utf-8")
    assert "TOP_SECRET_TOKEN" not in proj_json
    assert REDACTED in proj_json

    dirs = storage_manager.create_version_layout(project_id, version_id)
    for key in ("source", "captures", "deobfuscated", "parsed", "indexes", "reports"):
        assert dirs[key].is_dir()

    # Refuses deletion outside managed projects directory
    outside = tmp_path / "do_not_delete"
    outside.mkdir()
    with pytest.raises(PathSecurityError):
        storage_manager.delete_project_storage(project_id, str(outside))
    assert outside.exists()

    storage_manager.delete_version_storage(project_id, version_id)
    assert not dirs["root"].exists()

    storage_manager.delete_project_storage(project_id, str(proj_root))
    assert not proj_root.exists()


def test_secret_redaction_headers_urls_tokens_and_keys() -> None:
    assert is_sensitive_key("Set-Cookie") is True
    assert is_sensitive_key("X-API-Key") is True
    assert is_sensitive_key("otp") is True
    assert is_sensitive_key("content-type") is False

    redacted_url = redact_url(
        "https://alice:s3cr3tPass@example.com/callback?token=tok123&sig=abc&page=2&api_key=k999"
    )
    assert "alice" not in redacted_url
    assert "s3cr3tPass" not in redacted_url
    assert "tok123" not in redacted_url
    assert "k999" not in redacted_url
    assert "page=2" in redacted_url

    payload = {
        "headers": {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456",
            "Cookie": "session=SUPER_SECRET_COOKIE_VALUE_123",
            "Content-Type": "application/json",
        },
        "nested": [
            "password=MyPassword123!",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAL...\n-----END RSA PRIVATE KEY-----",
            "otp: 482910",
            'const INTERNAL_DEBUG_KEY = "phx_test_debug_key_9911";',
            "signing_key: sig_secret_9876",
            "internal_key=int_secret_5432",
        ],
    }
    cleaned = redact_secrets(payload)
    serialized = repr(cleaned)
    assert "SUPER_SECRET_COOKIE_VALUE_123" not in serialized
    assert "eyJhbGciOiJIUzI1NiJ9" not in serialized
    assert "MyPassword123!" not in serialized
    assert "MIIBOgIBAAJBAL" not in serialized
    assert "482910" not in serialized
    assert "phx_test_debug_key_9911" not in serialized
    assert "sig_secret_9876" not in serialized
    assert "int_secret_5432" not in serialized
    assert "application/json" in serialized

    # Plain English messages mentioning X-Phoenix-Token must not be mangled
    msg = "Missing or invalid X-Phoenix-Token header."
    assert redact_secrets(msg) == msg
    # Actual Token <cred> scheme and Authorization header are still redacted cleanly without trailing ']'
    assert redact_secrets("Token tok_real_12345") == "Token [REDACTED]"
    assert redact_secrets("Authorization: Token tok_real_12345") == "Authorization: [REDACTED]"

    em = EndpointMiddleware(
        id="em-1",
        endpoint_id="ep-1",
        middleware_id="mw-1",
        execution_order=0,
        evidence_type="parsed",
        confidence=0.9,
        middleware_name="requireAuth",
        middleware_type="authentication",
    )
    assert em.to_dict()["middleware_name"] == "requireAuth"
    assert em.to_dict()["middleware_type"] == "authentication"


def test_logging_filter_redacts_secrets(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    logger = configure_logging(log_dir=log_dir, level="INFO", logger_name="phoenix_test_logger")
    logger.info(
        "Observed request to %s with header Authorization: Bearer SECRET_BEARER_XYZ and cookie=%s",
        "https://example.com/cb?token=URL_SECRET_999&tab=main",
        "SID_SECRET_777",
    )
    close_logging_handlers("phoenix_test_logger")

    log_file = log_dir / "phoenix-recon.log"
    log_text = log_file.read_text(encoding="utf-8")
    assert "SECRET_BEARER_XYZ" not in log_text
    assert "URL_SECRET_999" not in log_text
    assert "SID_SECRET_777" not in log_text
    assert "tab=main" in log_text
    assert REDACTED in log_text

    # Confirm Windows file handle is released and file can be unlinked cleanly
    log_file.unlink()
    assert not log_file.exists()


def test_subprocess_manager_allowlist_and_git_askpass_cleanup() -> None:
    mgr = SubprocessManager()
    with pytest.raises(ExternalToolError, match="not in the allowlist"):
        mgr.run("powershell", ["-Command", "Write-Host hi"])

    if mgr.is_available("git"):
        res = mgr.run("git", ["--version"])
        assert res.returncode == 0
        assert "git version" in res.stdout.lower()

        res2 = mgr.run_git_with_credentials(["--version"], username="u", token="tok_secret")
        assert res2.returncode == 0


def test_git_check_ignore_on_reference_docs_and_env() -> None:
    expected_ignored = [
        "Phoenix_Recon_PRD_v1.0.md",
        "Phoenix_Recon_ARCHITECTURE_v1.0.md",
        "phoenix_recon_database_schema_v1.0.md",
        "Phoenix_Recon_Phase-Wise_Development_Plan_(PWD).md",
        ".env",
        ".venv/",
    ]
    proc = subprocess.run(
        ["git", "check-ignore", "-v", *expected_ignored],
        cwd=str(_REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"git check-ignore failed: {proc.stderr}"
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == len(expected_ignored)
