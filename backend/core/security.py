"""Path confinement, filename sanitization, and secret redaction primitives."""

from __future__ import annotations

import hashlib
import ntpath
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from backend.core.errors import PathSecurityError

REDACTED = "[REDACTED]"

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_SENSITIVE_KEY_EXACT = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookie2",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-phoenix-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-id",
        "x-debug-auth",
        "x-amz-security-token",
        "x-amz-signature",
        "x-goog-signature",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "token",
        "bearer",
        "jwt",
        "otp",
        "totp",
        "mfa_code",
        "verification_code",
        "private_key",
        "privkey",
        "ssh_key",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "jsessionid",
        "phpsessid",
        "connect.sid",
        "sig",
        "signature",
        "auth",
        "credential",
        "credentials",
        "aws_secret_access_key",
        "aws_session_token",
    }
)

_SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "api_key",
    "apikey",
    "debug_key",
    "internal_key",
    "signing_key",
    "private_key",
    "privkey",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "session_id",
    "sessionid",
    "cookie",
    "authorization",
    "signature",
    "totp",
    "otp",
)

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_BEARER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(Bearer|Basic|Token)\s+(?!\[REDACTED\])([A-Za-z0-9._~+/=-]{6,})"
)
_TOKEN_SYMBOL_RE = re.compile(r"[0-9_~+/=-]|\.[A-Za-z0-9]")
_HEADER_LINE_RE = re.compile(
    r"(?im)^((?:set-)?cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-phoenix-token|x-debug-auth)\s*:\s*(.+)$"
)
_KV_SECRET_RE = re.compile(
    r'(?i)(?<![A-Za-z0-9_-])(["\']?(?:[A-Za-z0-9_]*?(?:password|passwd|passphrase|api[_-]?key|debug[_-]?key|internal[_-]?key|signing[_-]?key|private[_-]?key|secret|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|token|otp|totp|session[_-]?id|sessionid|cookie|authorization))["\']?\s*[:=]\s*)(["\']?)([^"\'\s,;}\]&]+)\2'
)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>()]+", re.IGNORECASE)
_DRIVE_OR_UNC_RE = re.compile(r"^(?:[A-Za-z]:|\\\\|//)")
_INVALID_WIN_CHARS_RE = re.compile(r'[<>:"|?*\x00-\x1f/\\]')


def is_sensitive_key(key: str) -> bool:
    """Return True if a header, query param, or JSON field name may carry secrets."""
    normalized = key.strip().lower().replace("-", "_")
    raw_lower = key.strip().lower()
    if raw_lower in _SENSITIVE_KEY_EXACT or normalized in _SENSITIVE_KEY_EXACT:
        return True
    return any(frag in normalized for frag in _SENSITIVE_KEY_FRAGMENTS)


def resolve_safe_path(base_root: Path | str, rel_path: str) -> Path:
    """Resolve `rel_path` strictly inside `base_root`, rejecting traversal and symlink escapes."""
    if not isinstance(rel_path, str):
        raise PathSecurityError("Relative path must be a string.")
    if "\x00" in rel_path:
        raise PathSecurityError("Null byte is not permitted in paths.")

    if not rel_path or not rel_path.strip():
        raise PathSecurityError("Path must not be empty.")
    stripped = rel_path.strip()
    if stripped.startswith(("/", "\\")) or _DRIVE_OR_UNC_RE.match(stripped) or ntpath.isabs(stripped):
        raise PathSecurityError(f"Absolute or drive-prefixed path rejected: {rel_path!r}")

    posix_norm = rel_path.replace("\\", "/")
    parts = [p for p in PurePosixPath(posix_norm).parts if p not in ("", ".")]
    if not parts:
        raise PathSecurityError("Path resolves to base root without a relative target.")
    if any(part == ".." for part in parts):
        raise PathSecurityError(f"Path traversal ('..') rejected: {rel_path!r}")

    for part in parts:
        if part != part.rstrip(". "):
            raise PathSecurityError(
                f"Trailing dot or space in path segment rejected: {rel_path!r}"
            )
        if part.partition(".")[0].rstrip(" ").upper() in _WINDOWS_RESERVED_NAMES:
            raise PathSecurityError(f"Windows reserved device name rejected: {rel_path!r}")

    root_resolved = Path(base_root).resolve()

    # Check intermediate directories for symlink escapes before resolving full path.
    cursor = root_resolved
    for part in parts:
        cursor = cursor / part
        if os.path.lexists(cursor) and cursor.is_symlink():
            target_resolved = cursor.resolve()
            if not _is_within_root(target_resolved, root_resolved):
                raise PathSecurityError(f"Symlink escape outside managed root: {rel_path!r}")

    candidate = root_resolved.joinpath(*parts)
    candidate_resolved = candidate.resolve()
    if not _is_within_root(candidate_resolved, root_resolved):
        raise PathSecurityError(f"Resolved path escapes managed root: {rel_path!r}")
    if candidate_resolved == root_resolved:
        raise PathSecurityError("Path must point inside managed root, not to the root itself.")
    return candidate_resolved


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def sanitize_filename_segment(segment: str, max_length: int = 120) -> str:
    """Make a single path segment safe on Windows and POSIX filesystems."""
    if not isinstance(segment, str):
        segment = str(segment)
    cleaned = _INVALID_WIN_CHARS_RE.sub("_", segment)
    cleaned = cleaned.rstrip(". ")
    if not cleaned or cleaned in {".", ".."}:
        return "_"

    stem, dot, ext = cleaned.partition(".")
    if stem.upper() in _WINDOWS_RESERVED_NAMES:
        cleaned = f"_{cleaned}"

    if len(cleaned) > max_length:
        digest = hashlib.sha256(segment.encode("utf-8", errors="replace")).hexdigest()[:8]
        if dot and ext and len(ext) <= 16:
            keep = max(1, max_length - len(digest) - 1 - len(ext) - 1)
            cleaned = f"{stem[:keep]}_{digest}.{ext}"
        else:
            keep = max(1, max_length - len(digest) - 1)
            cleaned = f"{cleaned[:keep]}_{digest}"
        cleaned = cleaned.rstrip(". ")
    return cleaned or "_"


def redact_url(url: str) -> str:
    """Remove embedded credentials and redact sensitive query parameter values in a URL."""
    if not url or not isinstance(url, str):
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        return REDACTED

    netloc = parsed.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"{REDACTED}@{host_part}"

    if parsed.query:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if is_sensitive_key(k):
                redacted_pairs.append((k, REDACTED))
            else:
                redacted_pairs.append((k, _redact_string_tokens(v)))
        query = urlencode(redacted_pairs, doseq=True)
    else:
        query = ""

    return urlunsplit((parsed.scheme, netloc, parsed.path, query, ""))


def _redact_bearer_match(match: re.Match[str]) -> str:
    scheme, cred = match.group(1), match.group(2)
    if scheme.lower() == "token":
        stripped = cred.rstrip(".")
        if len(stripped) < 10 and not _TOKEN_SYMBOL_RE.search(stripped):
            return match.group(0)
    return f"{scheme} {REDACTED}"


def _redact_kv_match(match: re.Match[str]) -> str:
    prefix, quote, val = match.group(1), match.group(2), match.group(3)
    if val in {REDACTED, "[REDACTED", "%5BREDACTED%5D"} or val.startswith("[REDACTED"):
        return match.group(0)
    if val.lower() in {"bearer", "basic", "token"}:
        return match.group(0)
    return f"{prefix}{quote}{REDACTED}{quote}"


def _redact_string_tokens(text: str) -> str:
    result = _PEM_PRIVATE_KEY_RE.sub(REDACTED, text)
    result = _URL_IN_TEXT_RE.sub(lambda m: redact_url(m.group(0)), result)
    result = _HEADER_LINE_RE.sub(lambda m: f"{m.group(1)}: {REDACTED}", result)
    result = _BEARER_RE.sub(_redact_bearer_match, result)
    result = _JWT_RE.sub(REDACTED, result)
    result = _KV_SECRET_RE.sub(_redact_kv_match, result)
    return result


def redact_secrets(value: Any) -> Any:
    """Recursively redact sensitive keys, headers, tokens, private keys, and URLs."""
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if is_sensitive_key(key_str):
                out[k] = REDACTED
            else:
                out[k] = redact_secrets(v)
        return out
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_secrets(item) for item in value)
    if isinstance(value, str):
        return _redact_string_tokens(value)
    return value
