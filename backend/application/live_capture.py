"""Mode 2 Scoped Live Application Reconstruction, ScopePolicyGate, Source-Map Extraction, and JS/CSS Beautifier."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import json
import mimetypes
import re
import socket
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from backend.application.projects import ProjectService
from backend.application.tasks import CancellationToken, TaskCancelledError, TaskContext, TaskManager
from backend.core.errors import PathSecurityError, ScopeViolationError, ValidationError
from backend.core.security import (
    is_sensitive_key,
    redact_secrets,
    redact_url,
    resolve_safe_path,
    sanitize_filename_segment,
)
from backend.domain.enums import (
    ArtifactRelationshipType,
    ArtifactType,
    AssetLoadStatus,
    AssetRole,
    CompletenessStatus,
    EvidenceType,
    OriginType,
    PageDiscoveryMethod,
    PageVisitStatus,
    ProvenanceType,
    RouteDiscoveryMethod,
    RouteStatus,
    RouteType,
    RunStatus,
    SensitiveDataStatus,
    SourceMapStatus,
)
from backend.domain.models import ScopeConfigDTO
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService, MAX_EXCERPT_CHARS
from backend.infrastructure.storage import StorageManager

_SOURCE_MAP_MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB
_SOURCE_MAP_MAX_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MB
_LINK_LOCAL_V4_NET = ipaddress.ip_network("169.254.0.0/16")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV4_MAPPED_V6_NET = ipaddress.ip_network("::ffff:0:0/96")
_IPV6_LINK_LOCAL_NET = ipaddress.ip_network("fe80::/10")

_SOURCE_MAP_COMMENT_RE = re.compile(
    r"(?m)^\s*(?://[#@]|/\*[#@])\s*sourceMappingURL\s*=\s*([^\s*]+?)(?:\s*\*/)?\s*$"
)
_CSS_URL_RE = re.compile(r"""url\(\s*(['"]?)([^'")\s]+)\1\s*\)""", re.IGNORECASE)
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

_BROWSER_EXTENSION_SCHEMES = (
    "chrome-extension://",
    "moz-extension://",
    "ms-browser-extension://",
    "safari-extension://",
    "safari-web-extension://",
    "chrome://",
    "edge://",
    "devtools://",
    "about:",
    "view-source:",
    "blob:",
)

_BUNDLER_RUNTIME_PATH_MARKERS = (
    "/@vite/client",
    "/@vite/env",
    "/@react-refresh",
    "/__vite_ping",
    "/__webpack_hmr",
    "/webpack-dev-server",
    "/sockjs-node/",
    "/_next/static/development/",
)

_AUTOMATION_CONTENT_MARKERS = (
    "__playwright__binding__",
    "__pwinitscripts",
    "__pw_manual",
    "window.__playwright",
    "cdc_adoqpoasnfa76pfczlmcfl",
    "__webdriver_evaluate",
    "__selenium_evaluate",
    "__driver_evaluate",
    "callphantom",
    "_phantom",
)

_EXTENSION_CONTENT_MARKERS = (
    "sourceurl=chrome-extension://",
    "sourceurl=moz-extension://",
    "sourceurl=devtools://",
    "sourceurl=edge://",
    "__react_devtools_global_hook__",
    "__vue_devtools_global_hook__",
    "__redux_devtools_extension__",
)

_INLINE_SCRIPT_TAG_RE = re.compile(
    r"<script\b([^>]*)>([\s\S]*?)</script\s*>",
    re.IGNORECASE,
)

_ACTIVE_DISCOVERY_MAX_PROBES = 150
_ACTIVE_DISCOVERY_MINIMUM_REQUESTS = 8
_ACTIVE_DISCOVERY_SOFT_404_SIMILARITY = 0.90


@dataclass(frozen=True, slots=True)
class ScriptOriginClassification:
    """Distinguishes real application JS from browser/automation/bundler-generated code."""

    category: str  # app_code | automation_injected | extension_injected | bundler_runtime | browser_polyfill
    is_browser_generated: bool
    reason: str
    confidence: float
    subfolder: str = ""


def classify_script_origin(
    url: str,
    content: bytes | str = b"",
    *,
    content_type: str | None = None,
) -> ScriptOriginClassification:
    """Classify whether a JS script is real app code or browser/runtime-generated boilerplate."""
    del content_type
    url_lower = (url or "").strip().lower()
    path_lower = urlsplit(url_lower).path if "://" in url_lower else url_lower

    # 1. URL-scheme checks (browser internals, extensions, devtools)
    for scheme in _BROWSER_EXTENSION_SCHEMES:
        if url_lower.startswith(scheme):
            if "extension" in scheme or scheme in {"devtools://", "chrome://", "edge://"}:
                return ScriptOriginClassification(
                    category="extension_injected",
                    is_browser_generated=True,
                    reason=f"browser_or_extension_scheme:{scheme}",
                    confidence=0.99,
                    subfolder="extensions",
                )
            return ScriptOriginClassification(
                category="bundler_runtime",
                is_browser_generated=True,
                reason=f"synthetic_scheme:{scheme}",
                confidence=0.85,
                subfolder="inline-runtime",
            )

    # 2. Dev-server / HMR / bundler runtime URL patterns
    for marker in _BUNDLER_RUNTIME_PATH_MARKERS:
        if marker in path_lower:
            return ScriptOriginClassification(
                category="bundler_runtime",
                is_browser_generated=True,
                reason=f"dev_runtime_path:{marker}",
                confidence=0.96,
                subfolder="bundler-runtime",
            )
    if path_lower.endswith(".hot-update.js") or "/hot-update." in path_lower:
        return ScriptOriginClassification(
            category="bundler_runtime",
            is_browser_generated=True,
            reason="hmr_hot_update_chunk",
            confidence=0.97,
            subfolder="bundler-runtime",
        )

    # 3. Content signature checks (case-insensitive on leading sample + full text capped)
    text = (
        content.decode("utf-8", errors="replace")
        if isinstance(content, (bytes, bytearray))
        else str(content or "")
    )
    sample = text[:200_000].lower()

    for marker in _AUTOMATION_CONTENT_MARKERS:
        if marker in sample:
            return ScriptOriginClassification(
                category="automation_injected",
                is_browser_generated=True,
                reason=f"automation_signature:{marker}",
                confidence=0.98,
                subfolder="automation",
            )

    for marker in _EXTENSION_CONTENT_MARKERS:
        if marker in sample:
            # Avoid false positive if a huge app bundle merely checks for devtools hook.
            if marker.startswith("sourceurl=") or len(text) < 20_000:
                return ScriptOriginClassification(
                    category="extension_injected",
                    is_browser_generated=True,
                    reason=f"extension_signature:{marker}",
                    confidence=0.92,
                    subfolder="extensions",
                )

    # Vite HMR / React Fast Refresh runtime boilerplate
    if (
        ("createhotcontext" in sample and "vite" in sample and len(text) < 120_000)
        or ("$refreshreg$" in sample and "$refreshsig$" in sample and "performreactrefresh" in sample)
        or ("webpackhotupdate" in sample and len(text) < 50_000)
    ):
        return ScriptOriginClassification(
            category="bundler_runtime",
            is_browser_generated=True,
            reason="hmr_or_refresh_runtime",
            confidence=0.9,
            subfolder="bundler-runtime",
        )

    # Standalone polyfill / regenerator runtime (only when clearly dedicated polyfill code)
    has_app_io = any(tok in sample for tok in ("fetch(", "xmlhttprequest", "/api/", "document.queryselector", "express(", "router."))
    if not has_app_io and len(text) < 80_000:
        if ("regeneratorruntime" in sample and "mark(" in sample and "wrap(" in sample) or (
            "core-js" in sample and "polyfill" in sample
        ):
            return ScriptOriginClassification(
                category="browser_polyfill",
                is_browser_generated=True,
                reason="standalone_polyfill_runtime",
                confidence=0.82,
                subfolder="polyfills",
            )

    return ScriptOriginClassification(
        category="app_code",
        is_browser_generated=False,
        reason="application_resource",
        confidence=0.9,
        subfolder="",
    )


def strip_browser_injected_html_scripts(
    html_text: str,
    *,
    page_url: str = "",
) -> tuple[str, list[dict[str, str]]]:
    """Remove Playwright/extension/devtools-injected <script> tags from a captured DOM snapshot."""
    stripped: list[dict[str, str]] = []

    def _replace(match: re.Match[str]) -> str:
        attrs = match.group(1) or ""
        body = match.group(2) or ""
        attrs_lower = attrs.lower()

        src_match = re.search(r"""src\s*=\s*['"]?([^'">\s]+)""", attrs, re.IGNORECASE)
        src_val = src_match.group(1) if src_match else ""
        src_lower = src_val.lower()

        reason = ""
        category = ""
        if any(src_lower.startswith(s) for s in _BROWSER_EXTENSION_SCHEMES if s != "blob:"):
            reason = f"injected_script_src:{src_lower[:64]}"
            category = "extension_injected"
        elif 'data-pw-' in attrs_lower or 'id="__playwright' in attrs_lower or "id='__playwright" in attrs_lower:
            reason = "playwright_dom_script_attribute"
            category = "automation_injected"
        elif not src_val and body.strip():
            cls = classify_script_origin(page_url, body)
            if cls.is_browser_generated and cls.category in {"automation_injected", "extension_injected"}:
                reason = cls.reason
                category = cls.category

        if reason:
            stripped.append(
                {
                    "category": category,
                    "reason": reason,
                    "src": redact_url(src_val) if src_val else "",
                    "inline_preview": body.strip()[:160],
                }
            )
            return ""
        return match.group(0)

    cleaned = _INLINE_SCRIPT_TAG_RE.sub(_replace, html_text)
    return cleaned, stripped


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    allowed: bool
    reason: str
    normalized_url: str
    resolved_ips: tuple[str, ...] = ()
    is_cross_origin: bool = False


def validate_scope_config(scope: ScopeConfigDTO) -> None:
    """Validate live capture scope and authorization before creating any project version."""
    if not isinstance(scope, ScopeConfigDTO):
        raise ValidationError("scope must be a ScopeConfigDTO instance.")

    if not scope.authorization_confirmed:
        raise ValidationError(
            "Explicit authorization confirmation is required before starting live capture.",
            code="authorization_required",
        )

    raw_url = (scope.root_url or "").strip()
    if not raw_url or any(ch in raw_url for ch in ("\x00", "\r", "\n")):
        raise ValidationError("root_url must be a valid non-empty HTTP/HTTPS URL.")

    try:
        parsed = urlsplit(raw_url)
    except ValueError as exc:
        raise ValidationError(f"Invalid root_url: {raw_url!r}") from exc

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValidationError(
            f"root_url must use http or https with a valid hostname: {raw_url!r}"
        )

    if not scope.allowed_hosts or not any(h.strip() for h in scope.allowed_hosts):
        raise ValidationError("allowed_hosts must contain at least one allowed hostname.")

    if scope.max_depth < 0:
        raise ValidationError("max_depth must be >= 0.")
    if scope.max_pages < 1:
        raise ValidationError("max_pages must be >= 1.")
    if scope.max_requests < 1:
        raise ValidationError("max_requests must be >= 1.")
    if scope.max_duration_seconds < 1:
        raise ValidationError("max_duration_seconds must be >= 1.")
    if scope.max_response_bytes < 1:
        raise ValidationError("max_response_bytes must be >= 1.")
    if scope.request_rate_per_second <= 0:
        raise ValidationError("request_rate_per_second must be > 0.")


def _normalize_host_entry(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")]
    elif ":" in cleaned and cleaned.count(":") == 1:
        cleaned = cleaned.split(":", 1)[0]
    return cleaned


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_blocked_non_public_ip(
    raw_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[bool, bool]:
    """Return (is_unconditionally_blocked, is_local_or_private)."""
    if isinstance(raw_ip, ipaddress.IPv6Address) and raw_ip in _IPV4_MAPPED_V6_NET:
        raw_ip = _unwrap_ip(raw_ip)

    if isinstance(raw_ip, ipaddress.IPv4Address) and raw_ip in _LINK_LOCAL_V4_NET:
        return True, True

    if raw_ip.is_multicast:
        return True, True

    if raw_ip.is_loopback or raw_ip.is_unspecified or raw_ip.is_private or raw_ip.is_link_local or raw_ip.is_reserved:
        return False, True

    if isinstance(raw_ip, ipaddress.IPv4Address) and raw_ip in _CGNAT_NET:
        return False, True

    if isinstance(raw_ip, ipaddress.IPv6Address) and raw_ip in _IPV6_LINK_LOCAL_NET:
        return False, True

    return False, False


def _match_path_pattern(path: str, pattern: str) -> bool:
    pat = (pattern or "").strip()
    if not pat:
        return False
    if pat == "/*":
        return path.startswith("/")
    if "*" in pat or "?" in pat or "[" in pat:
        return fnmatch.fnmatchcase(path, pat)
    if pat.endswith("/"):
        return path.startswith(pat) or path == pat.rstrip("/")
    return path == pat or path.startswith(f"{pat}/")


class ScopePolicyGate:
    """Enforces URL scheme, exact host/subdomain boundary, path rules, and DNS/SSRF IP checks."""

    def __init__(self, scope: ScopeConfigDTO, *, allow_local_targets: bool = False) -> None:
        validate_scope_config(scope)
        self.scope = scope
        self.allow_local_targets = bool(allow_local_targets)
        self.root_parsed = urlsplit(scope.root_url.strip())
        self.root_origin = (
            self.root_parsed.scheme.lower(),
            (self.root_parsed.hostname or "").lower().rstrip("."),
            self.root_parsed.port or (443 if self.root_parsed.scheme.lower() == "https" else 80),
        )
        self.allowed_hosts = frozenset(
            _normalize_host_entry(h) for h in scope.allowed_hosts if h.strip()
        )
        self.allowed_path_patterns = list(scope.allowed_path_patterns or ["/*"])
        self.excluded_path_patterns = list(scope.excluded_path_patterns or [])

    def _host_matches(self, host: str) -> tuple[bool, bool]:
        """Return (is_allowed_host, is_exact_listed_host)."""
        if host in self.allowed_hosts:
            return True, True
        if self.scope.include_subdomains:
            for allowed in self.allowed_hosts:
                if host.endswith(f".{allowed}"):
                    return True, False
        return False, False

    def _resolve_ips(self, host: str, port: int) -> list[str]:
        try:
            literal = ipaddress.ip_address(host)
            return [str(literal)]
        except ValueError:
            pass

        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        seen: list[str] = []
        for info in infos:
            addr = info[4][0]
            # Strip IPv6 scope zone ID if present (e.g., fe80::1%eth0)
            if "%" in addr:
                addr = addr.split("%", 1)[0]
            if addr not in seen:
                seen.append(addr)
        return seen

    def check_url(self, url: str, *, resolve_dns: bool = True) -> ScopeDecision:
        if not isinstance(url, str) or not url.strip() or any(c in url for c in ("\x00", "\r", "\n")):
            return ScopeDecision(False, "invalid_url", "")

        try:
            parsed = urlsplit(url.strip())
        except ValueError:
            return ScopeDecision(False, "invalid_url", "")

        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return ScopeDecision(False, f"disallowed_scheme:{scheme}", "")

        if not parsed.hostname:
            return ScopeDecision(False, "missing_hostname", "")

        if parsed.username is not None or parsed.password is not None:
            return ScopeDecision(False, "embedded_credentials_disallowed", redact_url(url))

        host = parsed.hostname.lower().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
        normalized_url = urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
        is_cross_origin = (scheme, host, port) != self.root_origin

        host_allowed, is_exact_host = self._host_matches(host)
        if not host_allowed:
            return ScopeDecision(
                False,
                f"host_out_of_scope:{host}",
                normalized_url,
                is_cross_origin=is_cross_origin,
            )

        path = parsed.path or "/"
        for excl in self.excluded_path_patterns:
            if _match_path_pattern(path, excl):
                return ScopeDecision(
                    False,
                    f"path_excluded:{excl}",
                    normalized_url,
                    is_cross_origin=is_cross_origin,
                )

        if self.allowed_path_patterns and not any(
            _match_path_pattern(path, pat) for pat in self.allowed_path_patterns
        ):
            return ScopeDecision(
                False,
                "path_not_in_allowed_patterns",
                normalized_url,
                is_cross_origin=is_cross_origin,
            )

        resolved_ips: list[str] = []
        if resolve_dns:
            try:
                resolved_ips = self._resolve_ips(host, port)
            except OSError as exc:
                return ScopeDecision(
                    False,
                    f"dns_resolution_failed:{exc}",
                    normalized_url,
                    is_cross_origin=is_cross_origin,
                )
            if not resolved_ips:
                return ScopeDecision(
                    False,
                    "dns_no_addresses",
                    normalized_url,
                    is_cross_origin=is_cross_origin,
                )

            for ip_str in resolved_ips:
                ip_obj = ipaddress.ip_address(ip_str)
                uncond_blocked, is_local_private = _is_blocked_non_public_ip(ip_obj)
                if uncond_blocked:
                    return ScopeDecision(
                        False,
                        f"ssrf_blocked_ip:{ip_str}",
                        normalized_url,
                        resolved_ips=tuple(resolved_ips),
                        is_cross_origin=is_cross_origin,
                    )
                if is_local_private:
                    if not (self.allow_local_targets and is_exact_host):
                        return ScopeDecision(
                            False,
                            f"ssrf_local_or_private_ip_blocked:{ip_str}",
                            normalized_url,
                            resolved_ips=tuple(resolved_ips),
                            is_cross_origin=is_cross_origin,
                        )

        return ScopeDecision(
            True,
            "allowed",
            normalized_url,
            resolved_ips=tuple(resolved_ips),
            is_cross_origin=is_cross_origin,
        )

    def assert_allowed(self, url: str, *, resolve_dns: bool = True) -> ScopeDecision:
        decision = self.check_url(url, resolve_dns=resolve_dns)
        if not decision.allowed:
            raise ScopeViolationError(
                f"URL blocked by ScopePolicyGate ({decision.reason}): {redact_url(url)}",
                details={"reason": decision.reason, "url": redact_url(url)},
            )
        return decision


class JsBeautifier:
    """Original tokenizer-based JavaScript and CSS formatter."""

    _REGEX_PREV_KEYWORDS = frozenset(
        {"return", "throw", "case", "else", "do", "typeof", "void", "delete", "in", "of", "await", "yield"}
    )
    _REGEX_PREV_PUNCT = frozenset({"(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "+", "-", "*", "/", "%", "~", "^", "<", ">"})

    @classmethod
    def beautify_js(cls, code: str, *, indent_size: int = 2) -> str:
        """Format minified/compact JavaScript deterministically without executing it."""
        tokens = cls._tokenize_js(code)
        out: list[str] = []
        indent = 0
        paren_depth = 0
        at_line_start = True
        indent_str = " " * indent_size

        def emit_newline() -> None:
            nonlocal at_line_start
            if out and out[-1].endswith(" "):
                out[-1] = out[-1].rstrip(" ")
            out.append("\n")
            at_line_start = True

        def emit_indent() -> None:
            nonlocal at_line_start
            if at_line_start:
                if indent > 0:
                    out.append(indent_str * indent)
                at_line_start = False

        n = len(tokens)
        for idx, (kind, val) in enumerate(tokens):
            next_kind, next_val = tokens[idx + 1] if idx + 1 < n else ("", "")

            if kind == "line_comment":
                emit_indent()
                out.append(val)
                emit_newline()
                continue

            if kind == "block_comment":
                emit_indent()
                out.append(val)
                if "\n" in val or next_val not in {";", ",", ")", "]"}:
                    emit_newline()
                else:
                    out.append(" ")
                continue

            if kind == "punct":
                if val == "{":
                    if not at_line_start and out and not out[-1].endswith((" ", "\n")):
                        out.append(" ")
                    emit_indent()
                    out.append("{")
                    if next_val == "}":
                        continue
                    indent += 1
                    emit_newline()
                elif val == "}":
                    prev_val = tokens[idx - 1][1] if idx > 0 else ""
                    if prev_val == "{":
                        out.append("}")
                    else:
                        indent = max(0, indent - 1)
                        if not at_line_start:
                            emit_newline()
                        emit_indent()
                        out.append("}")
                    if next_val not in {";", ",", ")", "]", "else", "catch", "finally", "while"}:
                        emit_newline()
                    elif next_val in {"else", "catch", "finally", "while"}:
                        out.append(" ")
                elif val == ";":
                    emit_indent()
                    out.append(";")
                    if paren_depth == 0:
                        emit_newline()
                    else:
                        out.append(" ")
                elif val == ",":
                    emit_indent()
                    out.append(",")
                    if next_kind != "punct" or next_val not in {")", "]"}:
                        out.append(" ")
                elif val == "(":
                    paren_depth += 1
                    emit_indent()
                    out.append("(")
                elif val == ")":
                    paren_depth = max(0, paren_depth - 1)
                    emit_indent()
                    out.append(")")
                    if next_val == "{":
                        out.append(" ")
                elif val in {"[", "]", "."}:
                    emit_indent()
                    out.append(val)
                elif val == ":":
                    emit_indent()
                    out.append(": ")
                elif val in {"=>", "==", "===", "!=", "!==", "<=", ">=", "&&", "||", "??", "=", "+=", "-=", "*=", "/="}:
                    if not at_line_start and out and not out[-1].endswith((" ", "\n")):
                        out.append(" ")
                    emit_indent()
                    out.append(val + " ")
                else:
                    emit_indent()
                    out.append(val)
            else:
                # identifier, keyword, number, string, regex
                if not at_line_start and out:
                    last = out[-1]
                    if last and not last.endswith((" ", "\n", "(", "[", ".", "!", "~")):
                        if kind != "punct":
                            out.append(" ")
                emit_indent()
                out.append(val)
                if next_kind in {"ident", "number", "string", "regex"} or next_val in {"{", "=>"}:
                    if val in {"if", "for", "while", "switch", "catch", "else", "return", "const", "let", "var", "function", "async", "await", "throw", "new", "typeof", "import", "export", "from", "class", "extends"}:
                        out.append(" ")

        formatted = "".join(out).strip() + "\n"
        return formatted

    @classmethod
    def _tokenize_js(cls, code: str) -> list[tuple[str, str]]:
        tokens: list[tuple[str, str]] = []
        i = 0
        n = len(code)
        last_sig: tuple[str, str] = ("", "")

        while i < n:
            ch = code[i]
            if ch.isspace():
                i += 1
                continue

            # Line comment
            if ch == "/" and i + 1 < n and code[i + 1] == "/":
                end = code.find("\n", i)
                if end == -1:
                    end = n
                tokens.append(("line_comment", code[i:end]))
                i = end
                continue

            # Block comment
            if ch == "/" and i + 1 < n and code[i + 1] == "*":
                end = code.find("*/", i + 2)
                end = n if end == -1 else end + 2
                tokens.append(("block_comment", code[i:end]))
                i = end
                continue

            # String or template literal
            if ch in {"'", '"', "`"}:
                quote = ch
                j = i + 1
                escaped = False
                while j < n:
                    c = code[j]
                    if escaped:
                        escaped = False
                    elif c == "\\":
                        escaped = True
                    elif c == quote:
                        j += 1
                        break
                    j += 1
                tok = ("string", code[i:j])
                tokens.append(tok)
                last_sig = tok
                i = j
                continue

            # Regex literal heuristic
            if ch == "/" and (
                last_sig == ("", "")
                or (last_sig[0] == "punct" and last_sig[1] in cls._REGEX_PREV_PUNCT)
                or (last_sig[0] == "ident" and last_sig[1] in cls._REGEX_PREV_KEYWORDS)
            ):
                j = i + 1
                escaped = False
                in_class = False
                closed = False
                while j < n:
                    c = code[j]
                    if escaped:
                        escaped = False
                    elif c == "\\":
                        escaped = True
                    elif c == "[" and not in_class:
                        in_class = True
                    elif c == "]" and in_class:
                        in_class = False
                    elif c == "/" and not in_class:
                        j += 1
                        closed = True
                        break
                    elif c in {"\n", "\r"}:
                        break
                    j += 1
                if closed:
                    while j < n and code[j].isalpha():
                        j += 1
                    tok = ("regex", code[i:j])
                    tokens.append(tok)
                    last_sig = tok
                    i = j
                    continue

            # Multi-char operators
            matched_op = None
            for op in ("===", "!==", ">>>", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "++", "--", "+=", "-=", "*=", "/=", "**", "<<", ">>"):
                if code.startswith(op, i):
                    matched_op = op
                    break
            if matched_op:
                tok = ("punct", matched_op)
                tokens.append(tok)
                last_sig = tok
                i += len(matched_op)
                continue

            if ch.isalpha() or ch in {"_", "$"}:
                j = i + 1
                while j < n and (code[j].isalnum() or code[j] in {"_", "$"}):
                    j += 1
                tok = ("ident", code[i:j])
                tokens.append(tok)
                last_sig = tok
                i = j
                continue

            if ch.isdigit():
                j = i + 1
                while j < n and (code[j].isalnum() or code[j] in {".", "_"}):
                    j += 1
                tok = ("number", code[i:j])
                tokens.append(tok)
                last_sig = tok
                i = j
                continue

            tok = ("punct", ch)
            tokens.append(tok)
            last_sig = tok
            i += 1

        return tokens

    @classmethod
    def beautify_css(cls, css: str, *, indent_size: int = 2) -> str:
        """Format CSS stylesheets deterministically."""
        out: list[str] = []
        indent = 0
        indent_str = " " * indent_size
        i = 0
        n = len(css)
        at_line_start = True

        def ensure_indent() -> None:
            nonlocal at_line_start
            if at_line_start:
                if indent > 0:
                    out.append(indent_str * indent)
                at_line_start = False

        while i < n:
            ch = css[i]
            if ch.isspace():
                if not at_line_start and out and not out[-1].endswith((" ", "\n")):
                    out.append(" ")
                i += 1
                continue

            if ch == "/" and i + 1 < n and css[i + 1] == "*":
                end = css.find("*/", i + 2)
                end = n if end == -1 else end + 2
                ensure_indent()
                out.append(css[i:end])
                out.append("\n")
                at_line_start = True
                i = end
                continue

            if ch in {"'", '"'}:
                quote = ch
                j = i + 1
                escaped = False
                while j < n:
                    c = css[j]
                    if escaped:
                        escaped = False
                    elif c == "\\":
                        escaped = True
                    elif c == quote:
                        j += 1
                        break
                    j += 1
                ensure_indent()
                out.append(css[i:j])
                i = j
                continue

            if ch == "{":
                if not at_line_start and out and not out[-1].endswith(" "):
                    out.append(" ")
                ensure_indent()
                out.append("{\n")
                indent += 1
                at_line_start = True
                i += 1
                continue

            if ch == "}":
                indent = max(0, indent - 1)
                if not at_line_start:
                    out.append("\n")
                at_line_start = True
                ensure_indent()
                out.append("}\n")
                at_line_start = True
                i += 1
                continue

            if ch == ";":
                ensure_indent()
                out.append(";\n")
                at_line_start = True
                i += 1
                continue

            if ch == ":":
                ensure_indent()
                out.append(": ")
                i += 1
                continue

            ensure_indent()
            out.append(ch)
            i += 1

        return "".join(out).strip() + "\n"


class _HtmlLinkExtractor(HTMLParser):
    """Extracts page title, anchor links, forms, frames, srcset, and passive static asset URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.title_parts: list[str] = []
        self.links: list[str] = []
        self.assets: list[tuple[str, str]] = []  # (url, asset_role)
        self.form_actions: list[str] = []
        self.meta_generator: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs if v is not None}

        if tag_l == "title":
            self.in_title = True
        elif tag_l == "a" and "href" in attr_map:
            self.links.append(attr_map["href"])
        elif tag_l == "form" and attr_map.get("action"):
            self.form_actions.append(attr_map["action"])
        elif tag_l == "iframe" and attr_map.get("src"):
            self.links.append(attr_map["src"])
        elif tag_l == "meta":
            http_equiv = (attr_map.get("http-equiv") or "").lower()
            name_attr = (attr_map.get("name") or "").lower()
            content_attr = attr_map.get("content") or ""
            if http_equiv == "refresh" and "url=" in content_attr.lower():
                m = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)", content_attr, re.IGNORECASE)
                if m:
                    self.links.append(m.group(1))
            elif name_attr == "generator" and content_attr.strip():
                self.meta_generator = content_attr.strip()[:120]
        elif tag_l == "script" and "src" in attr_map:
            self.assets.append((attr_map["src"], AssetRole.SCRIPT.value))
        elif tag_l == "link" and "href" in attr_map:
            rel = (attr_map.get("rel") or "").lower()
            as_attr = (attr_map.get("as") or "").lower()
            if "stylesheet" in rel:
                self.assets.append((attr_map["href"], AssetRole.STYLESHEET.value))
            elif "icon" in rel:
                self.assets.append((attr_map["href"], AssetRole.IMAGE.value))
            elif as_attr == "font" or attr_map["href"].lower().endswith((".woff", ".woff2", ".ttf", ".otf")):
                self.assets.append((attr_map["href"], AssetRole.FONT.value))
            elif as_attr == "script":
                self.assets.append((attr_map["href"], AssetRole.SCRIPT.value))
            elif as_attr == "style":
                self.assets.append((attr_map["href"], AssetRole.STYLESHEET.value))
        elif tag_l == "img":
            if "src" in attr_map:
                self.assets.append((attr_map["src"], AssetRole.IMAGE.value))
            if attr_map.get("srcset"):
                for part in attr_map["srcset"].split(","):
                    candidate = part.strip().split()[0] if part.strip() else ""
                    if candidate and not candidate.startswith("data:"):
                        self.assets.append((candidate, AssetRole.IMAGE.value))
        elif tag_l in {"source", "video", "audio"} and "src" in attr_map:
            self.assets.append((attr_map["src"], AssetRole.MEDIA.value))

        # Passive data-* navigation/API references (never executed)
        for data_attr in ("data-href", "data-url"):
            if attr_map.get(data_attr) and not attr_map[data_attr].startswith(("#", "data:", "javascript:")):
                self.links.append(attr_map[data_attr])

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)

    @property
    def title(self) -> str | None:
        joined = "".join(self.title_parts).strip()
        return joined or None


_JS_FETCH_RE = re.compile(
    r"""\bfetch\s*\(\s*(['"`])([^'"`\n\\]{1,300})\1""",
)
_JS_AXIOS_RE = re.compile(
    r"""\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*(['"`])([^'"`\n\\]{1,300})\2""",
    re.IGNORECASE,
)
_JS_XHR_OPEN_RE = re.compile(
    r"""\.open\s*\(\s*(['"])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"`])([^'"`\n\\]{1,300})\3""",
    re.IGNORECASE,
)
_JS_WS_RE = re.compile(
    r"""\bnew\s+(?:WebSocket|EventSource)\s*\(\s*(['"`])([^'"`\n\\]{1,300})\1""",
)
_JS_REL_API_RE = re.compile(
    r"""(['"`])(/(?:api|v[0-9]+|graphql|rest|oauth|auth)/[A-Za-z0-9_./:-]{0,200})\1""",
    re.IGNORECASE,
)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_ROBOTS_PATH_RE = re.compile(r"(?im)^\s*(allow|disallow|sitemap)\s*:\s*(\S+)")

_SECURITY_HEADER_NAMES = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "access-control-allow-origin",
)
_SERVER_HEADER_NAMES = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-generator",
    "via",
)


class PassiveEndpointExtractor:
    """Katana-style passive endpoint and URL extractor over already-fetched resources."""

    @staticmethod
    def extract_from_js(js_text: str, source_url: str = "") -> list[dict[str, str]]:
        """Extract inferred API/WebSocket endpoint references statically from JS source."""
        seen: set[tuple[str, str]] = set()
        found: list[dict[str, str]] = []
        sample = js_text[:500_000]

        def _add(method: str, raw_target: str, kind: str) -> None:
            target = (raw_target or "").strip()
            if not target or "${" in target or target.startswith(("data:", "javascript:", "mailto:")):
                return
            key = (method.upper(), target)
            if key in seen:
                return
            seen.add(key)
            found.append(
                {
                    "http_method": method.upper(),
                    "target": redact_url(target),
                    "kind": kind,
                    "source_url": redact_url(source_url) if source_url else "",
                    "provenance": "inferred",
                }
            )

        for m in _JS_FETCH_RE.finditer(sample):
            _add("GET", m.group(2), "fetch")
        for m in _JS_AXIOS_RE.finditer(sample):
            _add(m.group(1), m.group(3), "axios")
        for m in _JS_XHR_OPEN_RE.finditer(sample):
            _add(m.group(2), m.group(4), "xhr")
        for m in _JS_WS_RE.finditer(sample):
            _add("WS", m.group(2), "realtime")
        for m in _JS_REL_API_RE.finditer(sample):
            _add("UNKNOWN", m.group(2), "path_literal")
        return found

    @staticmethod
    def parse_robots_txt(robots_text: str, base_url: str) -> tuple[list[str], list[str]]:
        """Return (page_urls, sitemap_urls) extracted passively from robots.txt."""
        pages: list[str] = []
        sitemaps: list[str] = []
        for directive, value in _ROBOTS_PATH_RE.findall(robots_text[:200_000]):
            d_low = directive.lower()
            val = value.strip()
            if not val or "*" in val:
                continue
            if d_low == "sitemap":
                sitemaps.append(urljoin(base_url, val))
            elif val.startswith("/"):
                pages.append(urljoin(base_url, val))
        return list(dict.fromkeys(pages)), list(dict.fromkeys(sitemaps))

    @staticmethod
    def parse_sitemap_xml(xml_text: str) -> list[str]:
        """Extract <loc> URLs passively from sitemap.xml."""
        urls = [loc.strip() for loc in _SITEMAP_LOC_RE.findall(xml_text[:500_000]) if loc.strip()]
        return list(dict.fromkeys(urls))


def build_http_metadata_record(
    *,
    url: str,
    status_code: int,
    headers: dict[str, str],
    body_bytes: bytes,
    duration_ms: int,
    redirect_chain: list[str] | None = None,
    title: str | None = None,
    meta_generator: str | None = None,
) -> dict[str, Any]:
    """httpx-style passive HTTP metadata & security-header profiler on already-fetched responses."""
    lower_headers = {k.lower(): str(v) for k, v in headers.items()}
    ctype = lower_headers.get("content-type", "").split(";")[0].strip().lower()

    server_headers: dict[str, str] = {}
    for name in _SERVER_HEADER_NAMES:
        if name in lower_headers:
            server_headers[name] = str(redact_secrets(lower_headers[name]))[:200]

    security_headers: dict[str, str | None] = {}
    missing_security: list[str] = []
    for name in _SECURITY_HEADER_NAMES:
        if name in lower_headers:
            security_headers[name] = str(redact_secrets(lower_headers[name]))[:300]
        else:
            security_headers[name] = None
            if "html" in ctype and name != "access-control-allow-origin":
                missing_security.append(name)

    tech_hints: list[str] = []
    joined_srv = " ".join(server_headers.values()).lower()
    for token, label in (
        ("express", "Express"),
        ("next.js", "Next.js"),
        ("django", "Django"),
        ("flask", "Flask"),
        ("werkzeug", "Flask/Werkzeug"),
        ("php", "PHP"),
        ("laravel", "Laravel"),
        ("asp.net", "ASP.NET"),
        ("nginx", "Nginx"),
        ("apache", "Apache"),
        ("cloudflare", "Cloudflare"),
    ):
        if token in joined_srv and label not in tech_hints:
            tech_hints.append(label)

    if meta_generator:
        tech_hints.append(meta_generator[:80])

    if "html" in ctype or "javascript" in ctype:
        body_sample = body_bytes[:80_000].decode("utf-8", errors="replace").lower()
        for token, label in (
            ("__next_data__", "Next.js"),
            ("data-reactroot", "React"),
            ("ng-version", "Angular"),
            ("data-v-", "Vue.js"),
            ("wp-content", "WordPress"),
        ):
            if token in body_sample and label not in tech_hints:
                tech_hints.append(label)

    return {
        "url": redact_url(url),
        "status_code": status_code,
        "content_type": ctype or None,
        "content_length": len(body_bytes),
        "duration_ms": duration_ms,
        "title": title,
        "redirect_chain": [redact_url(r) for r in (redirect_chain or [])],
        "server_headers": server_headers,
        "security_headers": security_headers,
        "missing_security_headers": missing_security,
        "tech_hints": tech_hints,
        "provenance": "observed_metadata",
    }


class HistoricalUrlDiscovery:
    """gau-style passive historical URL parser & scope filter (offline-safe, opt-in only)."""

    @staticmethod
    def parse_cdx_urls(payload_json: str, gate: ScopePolicyGate) -> list[dict[str, str]]:
        """Parse Wayback CDX JSON rows into deduplicated, redacted, in-scope URL candidates."""
        try:
            rows = json.loads(payload_json)
        except (ValueError, TypeError):
            return []
        if not isinstance(rows, list) or len(rows) < 2:
            return []

        header = rows[0] if isinstance(rows[0], list) else []
        orig_idx = header.index("original") if "original" in header else 0
        seen: set[str] = set()
        results: list[dict[str, str]] = []
        for row in rows[1:]:
            if not isinstance(row, list) or orig_idx >= len(row):
                continue
            raw_url = str(row[orig_idx]).strip()
            decision = gate.check_url(raw_url, resolve_dns=False)
            if not decision.allowed or not decision.normalized_url:
                continue
            safe = redact_url(decision.normalized_url)
            if safe in seen:
                continue
            seen.add(safe)
            results.append({"url": safe, "source": "cdx_archive", "provenance": "inferred"})
        return results


def _classify_asset_type_and_folder(url: str, content_type: str | None, asset_role: str | None = None) -> tuple[str, str]:
    parsed = urlsplit(url)
    ext = Path(parsed.path).suffix.lower()
    ctype = (content_type or "").split(";")[0].strip().lower()

    if ext == ".map":
        return ArtifactType.OTHER.value, "source-maps/raw"
    if asset_role == AssetRole.SCRIPT.value or ext in {".js", ".mjs", ".cjs", ".jsx"} or "javascript" in ctype:
        return ArtifactType.JAVASCRIPT.value, "assets/scripts"
    if asset_role == AssetRole.STYLESHEET.value or ext in {".css", ".scss"} or ctype == "text/css":
        return ArtifactType.STYLESHEET.value, "assets/styles"
    if asset_role == AssetRole.IMAGE.value or ext in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico"} or ctype.startswith("image/"):
        return ArtifactType.IMAGE.value, "assets/images"
    if asset_role == AssetRole.FONT.value or ext in {".woff", ".woff2", ".ttf", ".otf", ".eot"} or "font" in ctype:
        return ArtifactType.FONT.value, "assets/fonts"
    if "html" in ctype or ext in {".html", ".htm"}:
        return ArtifactType.HTML.value, "pages"
    return ArtifactType.OTHER.value, "assets/other"


def normalize_url_to_source_path(
    url: str,
    *,
    is_page: bool,
    artifact_type: str | None = None,
    content_type: str | None = None,
    asset_role: str | None = None,
    used_paths: set[str] | None = None,
) -> str:
    """Map an HTTP/HTTPS URL deterministically into the code-editor hierarchy under source/."""
    parsed = urlsplit(url)
    raw_segments = [seg for seg in (parsed.path or "/").split("/") if seg and seg != "."]
    safe_segments = [sanitize_filename_segment(seg) for seg in raw_segments]
    q_suffix = (
        f"__q_{hashlib.sha256(parsed.query.encode('utf-8')).hexdigest()[:8]}"
        if parsed.query
        else ""
    )

    if is_page:
        if not safe_segments:
            if q_suffix:
                rel = f"source/pages/{q_suffix}/index.html"
            else:
                rel = "source/pages/index.html"
        else:
            if q_suffix:
                safe_segments[-1] = sanitize_filename_segment(f"{safe_segments[-1]}{q_suffix}")
            rel = "source/pages/" + "/".join(safe_segments) + "/index.html"
    else:
        art_type_resolved, folder = _classify_asset_type_and_folder(url, content_type, asset_role)
        if not safe_segments:
            ext = ".js" if folder == "assets/scripts" else ".css" if folder == "assets/styles" else ".bin"
            safe_segments = [f"index{ext}"]

        last = safe_segments[-1]
        p_last = Path(last)
        if not p_last.suffix:
            inferred_ext = ""
            if art_type_resolved == ArtifactType.JAVASCRIPT.value or asset_role == AssetRole.SCRIPT.value:
                inferred_ext = ".js"
            elif art_type_resolved == ArtifactType.STYLESHEET.value or asset_role == AssetRole.STYLESHEET.value:
                inferred_ext = ".css"
            elif art_type_resolved == ArtifactType.HTML.value:
                inferred_ext = ".html"
            elif content_type:
                guessed = mimetypes.guess_extension(content_type.split(";")[0].strip().lower())
                inferred_ext = guessed or ""
            if not inferred_ext and folder == "assets/other":
                inferred_ext = ".bin"
            if inferred_ext:
                last = sanitize_filename_segment(f"{last}{inferred_ext}")
                p_last = Path(last)
                safe_segments[-1] = last

        if q_suffix:
            if p_last.suffix:
                last = sanitize_filename_segment(f"{p_last.stem}{q_suffix}{p_last.suffix}")
            else:
                last = sanitize_filename_segment(f"{last}{q_suffix}")
            safe_segments[-1] = last

        rel = f"source/{folder}/" + "/".join(safe_segments)

    if used_paths is not None:
        lower_used = {p.lower() for p in used_paths}

        # Avoid file-vs-directory collisions when an ancestor segment was already used as a file
        rel_parts = rel.split("/")
        for idx in range(2, len(rel_parts)):
            prefix = "/".join(rel_parts[:idx])
            if prefix.lower() in lower_used:
                orig_seg = rel_parts[idx - 1]
                new_seg = sanitize_filename_segment(f"{orig_seg}__dir")
                dir_counter = 1
                while "/".join([*rel_parts[: idx - 1], new_seg]).lower() in lower_used:
                    new_seg = sanitize_filename_segment(f"{orig_seg}__dir_{dir_counter}")
                    dir_counter += 1
                rel_parts[idx - 1] = new_seg
        candidate = "/".join(rel_parts)

        p_cand = PurePosixPath(candidate)
        parent_str = p_cand.parent.as_posix()
        counter = 1
        while (
            candidate.lower() in lower_used
            or any(existing.startswith(candidate.lower() + "/") for existing in lower_used)
        ):
            is_dir_clash = any(existing.startswith(candidate.lower() + "/") for existing in lower_used)
            tag = f"__file_{counter}" if is_dir_clash else f"_{counter}"
            new_name = sanitize_filename_segment(f"{p_cand.stem}{tag}{p_cand.suffix}")
            candidate = f"{parent_str}/{new_name}" if parent_str != "." else new_name
            counter += 1
        used_paths.add(candidate.lower())
        return candidate

    return rel


def _extract_source_map_reference(text: str, headers: dict[str, str]) -> str | None:
    for h_key, h_val in headers.items():
        if h_key.lower() in {"sourcemap", "x-sourcemap"} and h_val.strip():
            return h_val.strip()
    matches = _SOURCE_MAP_COMMENT_RE.findall(text)
    if matches:
        return matches[-1].strip()
    return None


def _sanitize_source_map_entry_path(raw_entry: str) -> str | None:
    """Strip webpack:// / file:// schemes and validate relative extraction path safely."""
    if not isinstance(raw_entry, str) or not raw_entry.strip() or "\x00" in raw_entry:
        return None
    cleaned = _URI_SCHEME_RE.sub("", raw_entry.strip())
    cleaned = cleaned.replace("\\", "/")
    cleaned = cleaned.lstrip("/")
    cleaned = _DRIVE_PREFIX_RE.sub("", cleaned)
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return None

    parts = [p for p in cleaned.split("/") if p not in {"", "."}]
    if not parts or any(p == ".." for p in parts):
        return None

    safe_parts = [sanitize_filename_segment(p) for p in parts]
    return "/".join(safe_parts)


def _headers_have_sensitive_values(headers: dict[str, str]) -> bool:
    for k in headers:
        if is_sensitive_key(k):
            return True
    return False


@dataclass(slots=True)
class _FetchedHttpResponse:
    final_url: str
    status_code: int
    headers: dict[str, str]
    body: bytes
    duration_ms: int
    redirect_chain: list[str] = field(default_factory=list)


class _RateLimiter:
    def __init__(self, rate_per_second: float) -> None:
        self._min_interval = 1.0 / max(0.1, float(rate_per_second))
        self._last_ts = 0.0

    def wait(self, token: CancellationToken | None = None) -> None:
        now = time.monotonic()
        elapsed = now - self._last_ts
        remaining = self._min_interval - elapsed
        if remaining > 0:
            step = 0.05
            while remaining > 0:
                if token and token.is_cancelled:
                    token.raise_if_cancelled()
                chunk = min(step, remaining)
                time.sleep(chunk)
                remaining -= chunk
        self._last_ts = time.monotonic()


class _CaptureSessionState:
    """Shared persistence & budget state for HTTP and Playwright reconstruction engines."""

    def __init__(
        self,
        *,
        db: DatabaseManager,
        storage: StorageManager,
        fts: FTSIndexService,
        project_id: str,
        version_id: str,
        run_id: str,
        scope: ScopeConfigDTO,
        gate: ScopePolicyGate,
        capture_bodies: bool,
        token: CancellationToken | None,
        task_ctx: TaskContext | None,
    ) -> None:
        self.db = db
        self.storage = storage
        self.fts = fts
        self.project_id = project_id
        self.version_id = version_id
        self.run_id = run_id
        self.scope = scope
        self.gate = gate
        self.capture_bodies = capture_bodies
        self.token = token
        self.task_ctx = task_ctx
        self.version_root = storage.get_version_root(project_id, version_id)
        self.start_monotonic = time.monotonic()
        self.rate_limiter = _RateLimiter(scope.request_rate_per_second)

        self.used_paths: set[str] = set()
        self.used_dir_prefixes: set[str] = set()
        self.used_map_folders: set[str] = set()
        self.visited_pages: set[str] = set()
        self.fetched_assets: dict[str, str] = {}  # url -> artifact_id
        self.observed_api_records: list[dict[str, Any]] = []
        self.discovered_endpoints: list[dict[str, str]] = []
        self._discovered_endpoint_keys: set[tuple[str, str]] = set()
        self.http_metadata_records: list[dict[str, Any]] = []
        self._http_metadata_urls: set[str] = set()
        self.frontend_route_records: list[dict[str, Any]] = []
        self.script_classifications: list[dict[str, Any]] = []
        self.stripped_inline_scripts: list[dict[str, Any]] = []
        self.pages_visited_count = 0
        self.requests_count = 0
        self.errors: list[str] = []

    def add_discovered_endpoint(self, entry: dict[str, str]) -> None:
        key = (entry.get("http_method", "UNKNOWN"), entry.get("target", ""))
        if not key[1] or key in self._discovered_endpoint_keys:
            return
        self._discovered_endpoint_keys.add(key)
        self.discovered_endpoints.append(entry)

    def add_http_metadata(self, record: dict[str, Any]) -> None:
        url = str(record.get("url") or "")
        if not url or url in self._http_metadata_urls:
            return
        self._http_metadata_urls.add(url)
        self.http_metadata_records.append(record)

    def check_budgets(self, *, for_page: bool = False) -> str | None:
        if self.token and self.token.is_cancelled:
            raise TaskCancelledError("Live capture cancelled.")
        if (time.monotonic() - self.start_monotonic) >= self.scope.max_duration_seconds:
            return "max_duration_seconds_reached"
        if self.requests_count >= self.scope.max_requests:
            return "max_requests_reached"
        if for_page and self.pages_visited_count >= self.scope.max_pages:
            return "max_pages_reached"
        return None

    def log_event(self, event_type: str, message: str, details: dict[str, Any] | None = None) -> None:
        safe_msg = str(redact_secrets(message))
        safe_details = json.dumps(redact_secrets(details), default=str) if details is not None else None
        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO acquisition_events (
                    id, acquisition_run_id, event_type, message, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), self.run_id, event_type, safe_msg, safe_details, utc_now_iso()),
            )


    def record_observed_request(
        self,
        *,
        url: str,
        http_method: str,
        resource_type: str,
        request_headers: dict[str, str] | None = None,
        response_headers: dict[str, str] | None = None,
        response_status: int | None = None,
        response_content_type: str | None = None,
        response_body: bytes | None = None,
        duration_ms: int | None = None,
        page_id: str | None = None,
        initiator_artifact_id: str | None = None,
        is_cross_origin: bool = False,
        was_blocked_by_scope: bool = False,
    ) -> str:
        req_id = str(uuid.uuid4())
        safe_url = redact_url(url)
        url_hash = hashlib.sha256(safe_url.encode("utf-8")).hexdigest()
        req_headers_dict = dict(request_headers or {})
        resp_headers_dict = dict(response_headers or {})

        redacted_req_headers = redact_secrets(req_headers_dict)
        has_sensitive = (
            _headers_have_sensitive_values(req_headers_dict)
            or _headers_have_sensitive_values(resp_headers_dict)
            or safe_url != url
        )

        response_body_artifact_id: str | None = None
        if self.capture_bodies and response_body is not None and not was_blocked_by_scope:
            body_text = response_body.decode("utf-8", errors="replace")
            redacted_body = str(redact_secrets(body_text))
            if redacted_body != body_text:
                has_sensitive = True
            body_rel = f"captures/bodies/{req_id}.txt"
            body_path = resolve_safe_path(self.version_root, body_rel)
            body_path.parent.mkdir(parents=True, exist_ok=True)
            body_bytes = redacted_body.encode("utf-8")
            body_path.write_bytes(body_bytes)
            body_sha = hashlib.sha256(body_bytes).hexdigest()
            response_body_artifact_id = str(uuid.uuid4())

            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO artifacts (
                        id, project_id, project_version_id, acquisition_run_id,
                        artifact_type, provenance_type, relative_path, original_url,
                        mime_type, size_bytes, sha256, http_status,
                        source_map_exposed, is_sensitive, is_excluded_from_analysis, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, 1, ?)
                    """,
                    (
                        response_body_artifact_id,
                        self.project_id,
                        self.version_id,
                        self.run_id,
                        ArtifactType.RESPONSE_BODY.value,
                        ProvenanceType.OBSERVED_METADATA.value,
                        body_rel,
                        safe_url,
                        response_content_type,
                        len(body_bytes),
                        body_sha,
                        response_status,
                        utc_now_iso(),
                    ),
                )
            sensitive_status = SensitiveDataStatus.REDACTED.value
        else:
            if has_sensitive:
                sensitive_status = SensitiveDataStatus.REDACTED.value
            elif response_body is not None and not self.capture_bodies:
                sensitive_status = SensitiveDataStatus.EXCLUDED.value
            else:
                sensitive_status = SensitiveDataStatus.CLEAR.value

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO observed_requests (
                    id, project_version_id, acquisition_run_id, page_id, initiator_artifact_id,
                    url, url_hash, http_method, resource_type, request_headers_redacted_json,
                    request_content_type, request_body_artifact_id,
                    response_status, response_content_type, response_size_bytes,
                    response_body_artifact_id, duration_ms, is_cross_origin,
                    was_blocked_by_scope, sensitive_data_status, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req_id,
                    self.version_id,
                    self.run_id,
                    page_id,
                    initiator_artifact_id,
                    safe_url,
                    url_hash,
                    http_method.upper(),
                    resource_type,
                    json.dumps(redacted_req_headers, sort_keys=True),
                    response_status,
                    response_content_type,
                    len(response_body) if response_body is not None else None,
                    response_body_artifact_id,
                    duration_ms,
                    1 if is_cross_origin else 0,
                    1 if was_blocked_by_scope else 0,
                    sensitive_status,
                    utc_now_iso(),
                ),
            )

        if resource_type in {"xhr", "fetch", "api"} and not was_blocked_by_scope:
            parsed = urlsplit(safe_url)
            self.observed_api_records.append(
                {
                    "http_method": http_method.upper(),
                    "path": parsed.path or "/",
                    "url": safe_url,
                    "response_status": response_status,
                    "response_content_type": response_content_type,
                }
            )
        return req_id

    def _register_reserved_path(self, rel_path: str) -> None:
        norm = rel_path.replace("\\", "/").strip("/")
        if not norm:
            return
        parts = [p for p in norm.split("/") if p not in ("", ".")]
        self.used_paths.add(norm.lower())
        for i in range(1, len(parts)):
            self.used_dir_prefixes.add("/".join(parts[:i]).lower())

    def reserve_unique_relative_path(self, rel_path: str, content: bytes) -> str:
        """Reserve a case-insensitive, file-vs-directory collision-free relative path under version_root."""
        norm_rel = rel_path.replace("\\", "/").strip("/")
        parts = [p for p in norm_rel.split("/") if p not in ("", ".")]
        if not parts:
            raise PathSecurityError("Relative path must not be empty.")

        sha8 = hashlib.sha256(content).hexdigest()[:8]

        # 1. File-then-directory collision: rename any ancestor segment that is already a file
        for idx in range(1, len(parts)):
            prefix = "/".join(parts[:idx])
            prefix_lower = prefix.lower()
            prefix_disk = resolve_safe_path(self.version_root, prefix)
            if prefix_lower in self.used_paths or (prefix_disk.exists() and prefix_disk.is_file()):
                orig_seg = parts[idx - 1]
                new_seg = sanitize_filename_segment(f"{orig_seg}__dir")
                counter = 1
                while True:
                    test_prefix = "/".join([*parts[: idx - 1], new_seg])
                    test_prefix_lower = test_prefix.lower()
                    test_disk = resolve_safe_path(self.version_root, test_prefix)
                    if test_prefix_lower not in self.used_paths and not (
                        test_disk.exists() and test_disk.is_file()
                    ):
                        break
                    new_seg = sanitize_filename_segment(f"{orig_seg}__dir_{counter}")
                    counter += 1
                parts[idx - 1] = new_seg

        # 2. Case-insensitive duplicate file & directory-then-file collision checks on leaf
        parent_parts = parts[:-1]
        p_file = PurePosixPath(parts[-1])
        candidate = "/".join(parts)

        def _check_collision(cand: str) -> tuple[bool, bool]:
            c_low = cand.lower()
            cand_disk = resolve_safe_path(self.version_root, cand)
            is_dir = (
                c_low in self.used_dir_prefixes
                or any(p.startswith(c_low + "/") for p in self.used_paths)
                or (cand_disk.exists() and cand_disk.is_dir())
            )
            is_dup = c_low in self.used_paths or (cand_disk.exists() and cand_disk.is_file())
            return is_dup, is_dir

        is_dup, is_dir = _check_collision(candidate)
        if is_dup or is_dir:
            tag = f"__file_{sha8}" if is_dir else f"_{sha8}"
            counter = 0
            while True:
                suffix_tag = tag if counter == 0 else f"{tag}_{counter}"
                new_name = sanitize_filename_segment(f"{p_file.stem}{suffix_tag}{p_file.suffix}")
                candidate = "/".join([*parent_parts, new_name]) if parent_parts else new_name
                is_dup2, is_dir2 = _check_collision(candidate)
                if not is_dup2 and not is_dir2:
                    break
                counter += 1

        self._register_reserved_path(candidate)
        return candidate

    def save_source_artifact(
        self,
        *,
        relative_path: str,
        content: bytes,
        artifact_type: str,
        provenance_type: str,
        original_url: str | None = None,
        mime_type: str | None = None,
        http_status: int | None = None,
        source_map_url: str | None = None,
        source_map_exposed: int = 0,
        source_map_status: str | None = None,
        deobfuscated_relative_path: str | None = None,
        is_excluded_from_analysis: bool = False,
        index_in_fts: bool = True,
    ) -> str:
        dest = resolve_safe_path(self.version_root, relative_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        self._register_reserved_path(relative_path)

        sha256_hex = hashlib.sha256(content).hexdigest()
        size_bytes = len(content)
        art_id = str(uuid.uuid4())
        safe_url = redact_url(original_url) if original_url else None
        now = utc_now_iso()

        excerpt = ""
        if index_in_fts and artifact_type in {
            ArtifactType.SOURCE_FILE.value,
            ArtifactType.HTML.value,
            ArtifactType.JAVASCRIPT.value,
            ArtifactType.STYLESHEET.value,
            ArtifactType.MANIFEST.value,
        }:
            if b"\x00" not in content[:2048]:
                decoded = content[:4000].decode("utf-8", errors="replace")
                excerpt = str(redact_secrets(decoded))[:MAX_EXCERPT_CHARS]

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO artifacts (
                    id, project_id, project_version_id, acquisition_run_id,
                    artifact_type, provenance_type, relative_path, deobfuscated_relative_path,
                    original_url, mime_type, size_bytes, sha256, http_status,
                    source_map_url, source_map_exposed, source_map_status,
                    is_sensitive, is_excluded_from_analysis, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    art_id,
                    self.project_id,
                    self.version_id,
                    self.run_id,
                    artifact_type,
                    provenance_type,
                    relative_path,
                    deobfuscated_relative_path,
                    safe_url,
                    mime_type,
                    size_bytes,
                    sha256_hex,
                    http_status,
                    source_map_url,
                    source_map_exposed,
                    source_map_status,
                    1 if is_excluded_from_analysis else 0,
                    now,
                ),
            )
            if index_in_fts:
                self.fts.upsert_entry(
                    conn,
                    project_version_id=self.version_id,
                    entity_type="artifact",
                    entity_id=art_id,
                    path_or_route=relative_path,
                    symbol_or_title=Path(relative_path).name,
                    excerpt=excerpt,
                )

        return art_id

    def beautify_artifact(
        self,
        *,
        artifact_id: str,
        source_rel_path: str,
        content: bytes,
        artifact_type: str,
    ) -> str | None:
        if artifact_type not in {ArtifactType.JAVASCRIPT.value, ArtifactType.STYLESHEET.value}:
            return None
        text = content.decode("utf-8", errors="replace")
        if artifact_type == ArtifactType.JAVASCRIPT.value:
            beautified = JsBeautifier.beautify_js(text)
        else:
            beautified = JsBeautifier.beautify_css(text)

        inner_rel = (
            source_rel_path[len("source/") :]
            if source_rel_path.startswith("source/")
            else source_rel_path
        )
        deobf_rel = f"derived/deobfuscated/{inner_rel}"
        deobf_path = resolve_safe_path(self.version_root, deobf_rel)
        deobf_path.parent.mkdir(parents=True, exist_ok=True)
        deobf_path.write_text(beautified, encoding="utf-8")

        with self.db.write_transaction() as conn:
            conn.execute(
                "UPDATE artifacts SET deobfuscated_relative_path = ? WHERE id = ?",
                (deobf_rel, artifact_id),
            )
        return deobf_rel

    def add_relationship(
        self,
        *,
        from_artifact_id: str,
        to_artifact_id: str,
        relationship_type: str,
        evidence_type: str,
        confidence: float = 1.0,
    ) -> None:
        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO artifact_relationships (
                    id, from_artifact_id, to_artifact_id, relationship_type,
                    evidence_type, confidence, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    from_artifact_id,
                    to_artifact_id,
                    relationship_type,
                    evidence_type,
                    confidence,
                    utc_now_iso(),
                ),
            )

    def fetch_with_policy(
        self,
        client: httpx.Client,
        url: str,
        *,
        method: str = "GET",
        resource_type: str = "document",
        page_id: str | None = None,
        initiator_artifact_id: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> _FetchedHttpResponse | None:
        """Fetch URL via manual redirect hop loop enforcing ScopePolicyGate on every hop."""
        current_url = url
        redirect_chain: list[str] = []
        max_hops = 10

        for _hop in range(max_hops + 1):
            budget_stop = self.check_budgets()
            if budget_stop:
                return None

            decision = self.gate.check_url(current_url, resolve_dns=True)
            if not decision.allowed:
                self.record_observed_request(
                    url=current_url,
                    http_method=method,
                    resource_type=resource_type,
                    request_headers=extra_headers,
                    page_id=page_id,
                    initiator_artifact_id=initiator_artifact_id,
                    is_cross_origin=decision.is_cross_origin,
                    was_blocked_by_scope=True,
                )
                self.log_event(
                    "request_blocked",
                    f"Blocked out-of-scope or SSRF request ({decision.reason}): {redact_url(current_url)}",
                    {"reason": decision.reason, "url": redact_url(current_url)},
                )
                return None

            self.rate_limiter.wait(self.token)
            self.requests_count += 1
            started = time.monotonic()

            try:
                with client.stream(method, decision.normalized_url, headers=extra_headers) as resp:
                    status = resp.status_code
                    resp_headers = {k: v for k, v in resp.headers.items()}
                    ctype = resp.headers.get("content-type")

                    # Check redirect before downloading body
                    if 300 <= status < 400 and "location" in resp.headers:
                        duration_ms = int((time.monotonic() - started) * 1000)
                        location = resp.headers["location"]
                        next_url = urljoin(decision.normalized_url, location)
                        self.record_observed_request(
                            url=decision.normalized_url,
                            http_method=method,
                            resource_type=resource_type,
                            request_headers=extra_headers,
                            response_headers=resp_headers,
                            response_status=status,
                            response_content_type=ctype,
                            duration_ms=duration_ms,
                            page_id=page_id,
                            initiator_artifact_id=initiator_artifact_id,
                            is_cross_origin=decision.is_cross_origin,
                            was_blocked_by_scope=False,
                        )
                        if not self.scope.follow_redirects:
                            self.log_event(
                                "redirect_aborted",
                                f"Aborted redirect (follow_redirects=0) from {redact_url(decision.normalized_url)} to {redact_url(next_url)}",
                            )
                            return None

                        next_decision = self.gate.check_url(next_url, resolve_dns=True)
                        if not next_decision.allowed:
                            self.record_observed_request(
                                url=next_url,
                                http_method="GET",
                                resource_type=resource_type,
                                page_id=page_id,
                                initiator_artifact_id=initiator_artifact_id,
                                is_cross_origin=next_decision.is_cross_origin,
                                was_blocked_by_scope=True,
                            )
                            self.log_event(
                                "request_blocked",
                                f"Blocked redirect target ({next_decision.reason}): {redact_url(next_url)}",
                                {"reason": next_decision.reason, "url": redact_url(next_url)},
                            )
                            return None

                        redirect_chain.append(decision.normalized_url)
                        current_url = next_decision.normalized_url
                        method = "GET"
                        continue

                    chunks: list[bytes] = []
                    total = 0
                    truncated_size = False
                    for chunk in resp.iter_bytes(chunk_size=32768):
                        if self.token and self.token.is_cancelled:
                            raise TaskCancelledError("Live capture cancelled during download.")
                        if total + len(chunk) > self.scope.max_response_bytes:
                            allowed_slice = self.scope.max_response_bytes - total
                            if allowed_slice > 0:
                                chunks.append(chunk[:allowed_slice])
                            truncated_size = True
                            break
                        chunks.append(chunk)
                        total += len(chunk)

                    body = b"".join(chunks)
                    duration_ms = int((time.monotonic() - started) * 1000)

                    if truncated_size:
                        self.log_event(
                            "response_truncated",
                            f"Response exceeded max_response_bytes ({self.scope.max_response_bytes}) at {redact_url(decision.normalized_url)}",
                        )

                    self.record_observed_request(
                        url=decision.normalized_url,
                        http_method=method,
                        resource_type=resource_type,
                        request_headers=extra_headers,
                        response_headers=resp_headers,
                        response_status=status,
                        response_content_type=ctype,
                        response_body=body,
                        duration_ms=duration_ms,
                        page_id=page_id,
                        initiator_artifact_id=initiator_artifact_id,
                        is_cross_origin=decision.is_cross_origin,
                        was_blocked_by_scope=False,
                    )
                    return _FetchedHttpResponse(
                        final_url=decision.normalized_url,
                        status_code=status,
                        headers=resp_headers,
                        body=body,
                        duration_ms=duration_ms,
                        redirect_chain=redirect_chain,
                    )
            except TaskCancelledError:
                raise
            except (httpx.HTTPError, OSError) as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                err_msg = str(redact_secrets(str(exc)))
                self.errors.append(f"{redact_url(decision.normalized_url)}: {err_msg}")
                self.record_observed_request(
                    url=decision.normalized_url,
                    http_method=method,
                    resource_type=resource_type,
                    request_headers=extra_headers,
                    response_status=None,
                    duration_ms=duration_ms,
                    page_id=page_id,
                    initiator_artifact_id=initiator_artifact_id,
                    is_cross_origin=decision.is_cross_origin,
                    was_blocked_by_scope=False,
                )
                self.log_event(
                    "request_error",
                    f"HTTP error fetching {redact_url(decision.normalized_url)}: {err_msg}",
                )
                return None

        self.log_event("redirect_limit", f"Exceeded max redirect hops from {redact_url(url)}")
        return None

    def process_source_map(
        self,
        *,
        client: httpx.Client,
        js_artifact_id: str,
        js_url: str,
        js_bytes: bytes,
        js_headers: dict[str, str],
        page_id: str | None = None,
    ) -> None:
        """Detect, fetch, validate, and safely extract source map references for a JS artifact."""
        js_text = js_bytes.decode("utf-8", errors="replace")
        map_ref = _extract_source_map_reference(js_text, js_headers)
        if not map_ref:
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE artifacts
                    SET source_map_exposed = 0, source_map_status = ?
                    WHERE id = ?
                    """,
                    (SourceMapStatus.NOT_REFERENCED.value, js_artifact_id),
                )
            return

        # Source map reference IS discovered -> source_map_exposed = 1
        raw_map_bytes: bytes | None = None
        map_http_status: int | None = None
        resolved_map_url: str

        if map_ref.startswith("data:"):
            resolved_map_url = "data:application/json"
            if ";base64," in map_ref:
                try:
                    raw_map_bytes = base64.b64decode(map_ref.split(";base64,", 1)[1])
                    map_http_status = 200
                except Exception:
                    raw_map_bytes = None
        else:
            resolved_map_url = urljoin(js_url, map_ref)
            decision = self.gate.check_url(resolved_map_url, resolve_dns=True)
            if not decision.allowed:
                self.record_observed_request(
                    url=resolved_map_url,
                    http_method="GET",
                    resource_type="source_map",
                    page_id=page_id,
                    initiator_artifact_id=js_artifact_id,
                    is_cross_origin=decision.is_cross_origin,
                    was_blocked_by_scope=True,
                )
                self.log_event(
                    "source_map_blocked",
                    f"Blocked out-of-scope source map ({decision.reason}): {redact_url(resolved_map_url)}",
                )
                with self.db.write_transaction() as conn:
                    conn.execute(
                        """
                        UPDATE artifacts
                        SET source_map_exposed = 1,
                            source_map_status = ?,
                            source_map_url = ?
                        WHERE id = ?
                        """,
                        (
                            SourceMapStatus.BLOCKED_BY_SCOPE.value,
                            redact_url(resolved_map_url),
                            js_artifact_id,
                        ),
                    )
                return

            fetched = self.fetch_with_policy(
                client,
                resolved_map_url,
                resource_type="source_map",
                page_id=page_id,
                initiator_artifact_id=js_artifact_id,
            )
            if fetched is None or fetched.status_code != 200:
                with self.db.write_transaction() as conn:
                    conn.execute(
                        """
                        UPDATE artifacts
                        SET source_map_exposed = 1,
                            source_map_status = ?,
                            source_map_url = ?
                        WHERE id = ?
                        """,
                        (
                            SourceMapStatus.REFERENCED_UNAVAILABLE.value,
                            redact_url(resolved_map_url),
                            js_artifact_id,
                        ),
                    )
                return
            raw_map_bytes = fetched.body
            map_http_status = fetched.status_code

        if raw_map_bytes is None:
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE artifacts
                    SET source_map_exposed = 1,
                        source_map_status = ?,
                        source_map_url = ?
                    WHERE id = ?
                    """,
                    (
                        SourceMapStatus.RETRIEVED_INVALID.value,
                        redact_url(resolved_map_url),
                        js_artifact_id,
                    ),
                )
            return

        try:
            map_data = json.loads(raw_map_bytes.decode("utf-8"))
        except Exception:
            map_data = None

        is_valid = (
            isinstance(map_data, dict)
            and map_data.get("version") == 3
            and isinstance(map_data.get("sources"), list)
        )
        if not is_valid:
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE artifacts
                    SET source_map_exposed = 1,
                        source_map_status = ?,
                        source_map_url = ?
                    WHERE id = ?
                    """,
                    (
                        SourceMapStatus.RETRIEVED_INVALID.value,
                        redact_url(resolved_map_url),
                        js_artifact_id,
                    ),
                )
            return

        # Save valid raw source map under source/source-maps/raw/
        if resolved_map_url.startswith("data:"):
            js_parsed = urlsplit(js_url)
            synth_map_url = urlunsplit(
                (
                    js_parsed.scheme,
                    js_parsed.netloc,
                    (js_parsed.path or "/index") + ".map",
                    js_parsed.query,
                    "",
                )
            )
            raw_map_rel = normalize_url_to_source_path(
                synth_map_url,
                is_page=False,
                used_paths=None,
            )
        else:
            raw_map_rel = normalize_url_to_source_path(
                resolved_map_url,
                is_page=False,
                used_paths=None,
            )
            if not raw_map_rel.startswith("source/source-maps/raw/"):
                fname = sanitize_filename_segment(Path(urlsplit(resolved_map_url).path).name or "source.map")
                if not fname.endswith(".map"):
                    fname = f"{fname}.map"
                raw_map_rel = f"source/source-maps/raw/{fname}"

        raw_map_rel = self.reserve_unique_relative_path(raw_map_rel, raw_map_bytes)

        map_artifact_id = self.save_source_artifact(
            relative_path=raw_map_rel,
            content=raw_map_bytes,
            artifact_type=ArtifactType.OTHER.value,
            provenance_type=ProvenanceType.DOWNLOADED.value,
            original_url=resolved_map_url,
            mime_type="application/json",
            http_status=map_http_status,
            index_in_fts=False,
        )
        self.add_relationship(
            from_artifact_id=map_artifact_id,
            to_artifact_id=js_artifact_id,
            relationship_type=ArtifactRelationshipType.SOURCE_MAP_FOR.value,
            evidence_type=EvidenceType.OBSERVED.value,
        )
        with self.db.write_transaction() as conn:
            conn.execute(
                """
                UPDATE artifacts
                SET source_map_exposed = 1,
                    source_map_status = ?,
                    source_map_url = ?
                WHERE id = ?
                """,
                (
                    SourceMapStatus.RETRIEVED_VALID.value,
                    redact_url(resolved_map_url),
                    js_artifact_id,
                ),
            )

        # Safely extract sourcesContent into source/source-maps/extracted/<map_name>/
        base_map_folder = sanitize_filename_segment(Path(raw_map_rel).stem or "map")
        map_sha8 = hashlib.sha256(raw_map_bytes).hexdigest()[:8]
        map_folder = base_map_folder
        if (
            map_folder.lower() in self.used_map_folders
            or f"source/source-maps/extracted/{map_folder}".lower() in self.used_paths
        ):
            map_folder = sanitize_filename_segment(f"{base_map_folder}_{map_sha8}")
            counter = 1
            while (
                map_folder.lower() in self.used_map_folders
                or f"source/source-maps/extracted/{map_folder}".lower() in self.used_paths
            ):
                map_folder = sanitize_filename_segment(f"{base_map_folder}_{map_sha8}_{counter}")
                counter += 1
        self.used_map_folders.add(map_folder.lower())
        extracted_base_rel = f"source/source-maps/extracted/{map_folder}"
        self.used_dir_prefixes.add(extracted_base_rel.lower())
        extracted_base_dir = resolve_safe_path(self.version_root, extracted_base_rel)
        extracted_base_dir.mkdir(parents=True, exist_ok=True)

        sources = map_data.get("sources") or []
        sources_content = map_data.get("sourcesContent")
        total_extracted = 0

        if isinstance(sources_content, list):
            for idx, src_entry in enumerate(sources):
                if idx >= len(sources_content):
                    break
                src_text = sources_content[idx]
                if not isinstance(src_text, str):
                    continue

                safe_inner = _sanitize_source_map_entry_path(str(src_entry))
                if not safe_inner:
                    self.log_event(
                        "source_map_entry_skipped",
                        f"Skipped unsafe source-map entry path in {raw_map_rel}",
                    )
                    continue

                src_bytes = src_text.encode("utf-8")
                if len(src_bytes) > _SOURCE_MAP_MAX_FILE_BYTES:
                    self.log_event(
                        "source_map_entry_skipped",
                        f"Skipped oversized source-map entry ({len(src_bytes)} bytes): {safe_inner}",
                    )
                    continue
                if total_extracted + len(src_bytes) > _SOURCE_MAP_MAX_TOTAL_BYTES:
                    self.log_event(
                        "source_map_extraction_capped",
                        f"Reached 100 MB source-map extraction limit for {raw_map_rel}",
                    )
                    break

                # Verify confinement inside extracted/<map_name>/ before creating full path
                try:
                    resolve_safe_path(extracted_base_dir, safe_inner)
                except PathSecurityError:
                    self.log_event(
                        "source_map_entry_skipped",
                        f"Rejected unsafe source-map path: {safe_inner}",
                    )
                    continue

                raw_full_rel = f"{extracted_base_rel}/{safe_inner}"
                full_rel = self.reserve_unique_relative_path(raw_full_rel, src_bytes)
                if full_rel != raw_full_rel:
                    self.log_event(
                        "source_map_path_disambiguated",
                        f"Disambiguated colliding source-map path {raw_full_rel} -> {full_rel}",
                    )
                total_extracted += len(src_bytes)

                mime, _ = mimetypes.guess_type(safe_inner)
                ext_art_id = self.save_source_artifact(
                    relative_path=full_rel,
                    content=src_bytes,
                    artifact_type=ArtifactType.SOURCE_FILE.value,
                    provenance_type=ProvenanceType.GENERATED.value,
                    original_url=None,
                    mime_type=mime or "text/plain",
                    http_status=None,
                    index_in_fts=True,
                )
                self.add_relationship(
                    from_artifact_id=ext_art_id,
                    to_artifact_id=map_artifact_id,
                    relationship_type=ArtifactRelationshipType.GENERATED_FROM.value,
                    evidence_type=EvidenceType.PARSED.value,
                )


class HttpReconstructionEngine:
    """Pure-Python passive HTTP crawler & asset/source-map reconstructor."""

    def capture(self, state: _CaptureSessionState) -> str | None:
        stop_reason: str | None = None
        queue: deque[tuple[str, int, str, str | None]] = deque(
            [(state.scope.root_url.strip(), 0, PageDiscoveryMethod.MANUAL_SEED.value, None)]
        )

        with httpx.Client(follow_redirects=False, timeout=httpx.Timeout(10.0)) as client:
            # Passive well-known metadata seeding (robots.txt & sitemap.xml) inside ScopePolicyGate
            root_parsed = urlsplit(state.scope.root_url.strip())
            origin_base = f"{root_parsed.scheme}://{root_parsed.netloc}"
            self._seed_passive_well_known(state, client, origin_base, queue)

            while queue:
                budget_stop = state.check_budgets(for_page=True)
                if budget_stop:
                    stop_reason = budget_stop
                    break

                url, depth, disc_method, parent_page_id = queue.popleft()
                decision = state.gate.check_url(url, resolve_dns=False)
                norm_url = decision.normalized_url or url
                if norm_url in state.visited_pages:
                    continue
                if not decision.allowed:
                    state.record_observed_request(
                        url=url,
                        http_method="GET",
                        resource_type="document",
                        page_id=parent_page_id,
                        is_cross_origin=decision.is_cross_origin,
                        was_blocked_by_scope=True,
                    )
                    state.log_event(
                        "request_blocked",
                        f"Skipped out-of-scope page link ({decision.reason}): {redact_url(url)}",
                    )
                    continue

                state.visited_pages.add(norm_url)
                fetched = state.fetch_with_policy(
                    client,
                    norm_url,
                    method="GET",
                    resource_type="document",
                    page_id=parent_page_id,
                )
                if fetched is None:
                    self._record_page(
                        state,
                        url=norm_url,
                        title=None,
                        html_artifact_id=None,
                        parent_page_id=parent_page_id,
                        discovery_method=disc_method,
                        http_status=None,
                        depth=depth,
                        visit_status=PageVisitStatus.FAILED.value,
                    )
                    continue

                state.visited_pages.add(fetched.final_url)
                state.pages_visited_count += 1
                ctype = (fetched.headers.get("content-type") or "").lower()
                is_html = "html" in ctype or fetched.body.lstrip().startswith((b"<!", b"<html", b"<HTML"))

                if is_html:
                    html_text = fetched.body.decode("utf-8", errors="replace")
                    parser = _HtmlLinkExtractor()
                    try:
                        parser.feed(html_text)
                    except Exception:
                        pass

                    state.add_http_metadata(
                        build_http_metadata_record(
                            url=fetched.final_url,
                            status_code=fetched.status_code,
                            headers=fetched.headers,
                            body_bytes=fetched.body,
                            duration_ms=fetched.duration_ms,
                            redirect_chain=fetched.redirect_chain,
                            title=parser.title,
                            meta_generator=parser.meta_generator,
                        )
                    )
                    for action in parser.form_actions:
                        state.add_discovered_endpoint(
                            {
                                "http_method": "FORM",
                                "target": redact_url(urljoin(fetched.final_url, action)),
                                "kind": "html_form_action",
                                "source_url": redact_url(fetched.final_url),
                                "provenance": "inferred",
                            }
                        )

                    raw_page_rel = normalize_url_to_source_path(
                        fetched.final_url,
                        is_page=True,
                        used_paths=None,
                    )
                    page_rel = state.reserve_unique_relative_path(raw_page_rel, fetched.body)
                    html_art_id = state.save_source_artifact(
                        relative_path=page_rel,
                        content=fetched.body,
                        artifact_type=ArtifactType.HTML.value,
                        provenance_type=ProvenanceType.DOWNLOADED.value,
                        original_url=fetched.final_url,
                        mime_type=ctype.split(";")[0].strip() or "text/html",
                        http_status=fetched.status_code,
                        index_in_fts=True,
                    )
                    page_id = self._record_page(
                        state,
                        url=fetched.final_url,
                        title=parser.title,
                        html_artifact_id=html_art_id,
                        parent_page_id=parent_page_id,
                        discovery_method=disc_method,
                        http_status=fetched.status_code,
                        depth=depth,
                        visit_status=(
                            PageVisitStatus.VISITED.value
                            if fetched.status_code < 400
                            else PageVisitStatus.FAILED.value
                        ),
                    )
                    self._record_frontend_route(
                        state,
                        url=fetched.final_url,
                        discovery_method=RouteDiscoveryMethod.LINK.value,
                        artifact_id=html_art_id,
                    )

                    # Download linked static assets
                    for asset_ref, role in parser.assets:
                        if state.check_budgets():
                            break
                        asset_url = urljoin(fetched.final_url, asset_ref)
                        self._download_asset(
                            state,
                            client,
                            asset_url=asset_url,
                            asset_role=role,
                            page_id=page_id,
                            html_artifact_id=html_art_id,
                        )

                    # Enqueue in-scope HTML links
                    if depth + 1 <= state.scope.max_depth:
                        for link_ref in parser.links:
                            if link_ref.startswith(("#", "mailto:", "javascript:", "tel:")):
                                continue
                            abs_link = urljoin(fetched.final_url, link_ref)
                            link_dec = state.gate.check_url(abs_link, resolve_dns=False)
                            norm_link = link_dec.normalized_url or abs_link
                            if not link_dec.allowed:
                                state.record_observed_request(
                                    url=abs_link,
                                    http_method="GET",
                                    resource_type="document",
                                    page_id=page_id,
                                    is_cross_origin=link_dec.is_cross_origin,
                                    was_blocked_by_scope=True,
                                )
                                state.log_event(
                                    "request_blocked",
                                    f"Blocked out-of-scope link ({link_dec.reason}): {redact_url(abs_link)}",
                                )
                                continue
                            if norm_link not in state.visited_pages:
                                queue.append((norm_link, depth + 1, PageDiscoveryMethod.LINK.value, page_id))
                else:
                    # Non-HTML root/document
                    art_type, _ = _classify_asset_type_and_folder(fetched.final_url, ctype)
                    raw_rel_path = normalize_url_to_source_path(
                        fetched.final_url,
                        is_page=False,
                        artifact_type=art_type,
                        content_type=ctype,
                        used_paths=None,
                    )
                    rel_path = state.reserve_unique_relative_path(raw_rel_path, fetched.body)
                    state.save_source_artifact(
                        relative_path=rel_path,
                        content=fetched.body,
                        artifact_type=art_type,
                        provenance_type=ProvenanceType.DOWNLOADED.value,
                        original_url=fetched.final_url,
                        mime_type=ctype.split(";")[0].strip() or None,
                        http_status=fetched.status_code,
                        index_in_fts=True,
                    )
                    self._record_page(
                        state,
                        url=fetched.final_url,
                        title=None,
                        html_artifact_id=None,
                        parent_page_id=parent_page_id,
                        discovery_method=disc_method,
                        http_status=fetched.status_code,
                        depth=depth,
                        visit_status=PageVisitStatus.VISITED.value,
                    )

                if state.task_ctx:
                    pct = min(90, 10 + int(80 * (state.pages_visited_count / max(1, state.scope.max_pages))))
                    state.task_ctx.update_progress(pct, f"Captured {state.pages_visited_count} pages")

        return stop_reason

    def _seed_passive_well_known(
        self,
        state: _CaptureSessionState,
        client: httpx.Client,
        origin_base: str,
        queue: deque[tuple[str, int, str, str | None]],
    ) -> None:
        """Passively inspect robots.txt and sitemap.xml if in scope and within budget."""
        if state.scope.max_requests <= 4:
            return
        sitemap_candidates: list[str] = [f"{origin_base}/sitemap.xml"]
        robots_url = f"{origin_base}/robots.txt"
        if not state.check_budgets():
            robots_resp = state.fetch_with_policy(
                client, robots_url, method="GET", resource_type="other"
            )
            if robots_resp and robots_resp.status_code == 200 and robots_resp.body:
                robots_text = robots_resp.body.decode("utf-8", errors="replace")
                pages, sitemaps = PassiveEndpointExtractor.parse_robots_txt(robots_text, origin_base)
                for sm in sitemaps:
                    if sm not in sitemap_candidates:
                        sitemap_candidates.append(sm)
                for p_url in pages[:25]:
                    dec = state.gate.check_url(p_url, resolve_dns=False)
                    if dec.allowed and dec.normalized_url not in state.visited_pages:
                        state.add_discovered_endpoint(
                            {
                                "http_method": "GET",
                                "target": redact_url(dec.normalized_url),
                                "kind": "robots_txt",
                                "source_url": redact_url(robots_url),
                                "provenance": "inferred",
                            }
                        )
                        if state.scope.max_depth >= 1:
                            queue.append((dec.normalized_url, 1, PageDiscoveryMethod.MANUAL_SEED.value, None))

        for sm_url in sitemap_candidates[:3]:
            if state.check_budgets():
                break
            sm_dec = state.gate.check_url(sm_url, resolve_dns=False)
            if not sm_dec.allowed:
                continue
            sm_resp = state.fetch_with_policy(
                client, sm_dec.normalized_url, method="GET", resource_type="other"
            )
            if sm_resp and sm_resp.status_code == 200 and b"<loc>" in sm_resp.body.lower():
                sm_text = sm_resp.body.decode("utf-8", errors="replace")
                for loc_url in PassiveEndpointExtractor.parse_sitemap_xml(sm_text)[:40]:
                    l_dec = state.gate.check_url(loc_url, resolve_dns=False)
                    if l_dec.allowed and l_dec.normalized_url not in state.visited_pages:
                        state.add_discovered_endpoint(
                            {
                                "http_method": "GET",
                                "target": redact_url(l_dec.normalized_url),
                                "kind": "sitemap_xml",
                                "source_url": redact_url(sm_dec.normalized_url),
                                "provenance": "inferred",
                            }
                        )
                        if state.scope.max_depth >= 1:
                            queue.append((l_dec.normalized_url, 1, PageDiscoveryMethod.MANUAL_SEED.value, None))

    def _download_asset(
        self,
        state: _CaptureSessionState,
        client: httpx.Client,
        *,
        asset_url: str,
        asset_role: str,
        page_id: str,
        html_artifact_id: str,
    ) -> None:
        dec = state.gate.check_url(asset_url, resolve_dns=False)
        norm_asset = dec.normalized_url or asset_url
        if norm_asset in state.fetched_assets:
            self._record_page_asset(
                state,
                page_id=page_id,
                artifact_id=state.fetched_assets[norm_asset],
                reference_url=norm_asset,
                asset_role=asset_role,
                load_status=AssetLoadStatus.LOADED.value,
            )
            state.add_relationship(
                from_artifact_id=html_artifact_id,
                to_artifact_id=state.fetched_assets[norm_asset],
                relationship_type=ArtifactRelationshipType.LOADS.value,
                evidence_type=EvidenceType.OBSERVED.value,
            )
            return

        if not dec.allowed:
            state.record_observed_request(
                url=asset_url,
                http_method="GET",
                resource_type=asset_role,
                page_id=page_id,
                initiator_artifact_id=html_artifact_id,
                is_cross_origin=dec.is_cross_origin,
                was_blocked_by_scope=True,
            )
            state.log_event(
                "request_blocked",
                f"Blocked out-of-scope asset ({dec.reason}): {redact_url(asset_url)}",
            )
            return

        fetched = state.fetch_with_policy(
            client,
            norm_asset,
            method="GET",
            resource_type=asset_role,
            page_id=page_id,
            initiator_artifact_id=html_artifact_id,
        )
        if fetched is None or fetched.status_code >= 400:
            return

        ctype = (fetched.headers.get("content-type") or "").split(";")[0].strip().lower()
        art_type, _ = _classify_asset_type_and_folder(fetched.final_url, ctype, asset_role)
        raw_rel_path = normalize_url_to_source_path(
            fetched.final_url,
            is_page=False,
            artifact_type=art_type,
            content_type=ctype,
            asset_role=asset_role,
            used_paths=None,
        )
        is_browser_gen = False
        provenance = ProvenanceType.DOWNLOADED.value
        if art_type == ArtifactType.JAVASCRIPT.value:
            script_cls = classify_script_origin(fetched.final_url, fetched.body, content_type=ctype)
            if script_cls.is_browser_generated:
                is_browser_gen = True
                provenance = ProvenanceType.INFERRED.value
                sub_name = Path(raw_rel_path).name
                raw_rel_path = f"source/browser-generated/{script_cls.subfolder}/{sub_name}"
                state.log_event(
                    "browser_generated_script_separated",
                    f"Separated {script_cls.category} script ({script_cls.reason}): {redact_url(fetched.final_url)}",
                )
            state.script_classifications.append(
                {
                    "url": redact_url(fetched.final_url),
                    "category": script_cls.category,
                    "is_browser_generated": script_cls.is_browser_generated,
                    "reason": script_cls.reason,
                    "confidence": script_cls.confidence,
                    "target_path": raw_rel_path,
                }
            )
        rel_path = state.reserve_unique_relative_path(raw_rel_path, fetched.body)
        if state.script_classifications and art_type == ArtifactType.JAVASCRIPT.value:
            state.script_classifications[-1]["target_path"] = rel_path
        art_id = state.save_source_artifact(
            relative_path=rel_path,
            content=fetched.body,
            artifact_type=art_type,
            provenance_type=provenance,
            original_url=fetched.final_url,
            mime_type=ctype or None,
            http_status=fetched.status_code,
            is_excluded_from_analysis=is_browser_gen,
            index_in_fts=(
                art_type in {ArtifactType.JAVASCRIPT.value, ArtifactType.STYLESHEET.value}
                and not is_browser_gen
            ),
        )
        state.fetched_assets[norm_asset] = art_id
        self._record_page_asset(
            state,
            page_id=page_id,
            artifact_id=art_id,
            reference_url=fetched.final_url,
            asset_role=asset_role,
            load_status=AssetLoadStatus.LOADED.value,
        )
        state.add_relationship(
            from_artifact_id=html_artifact_id,
            to_artifact_id=art_id,
            relationship_type=ArtifactRelationshipType.LOADS.value,
            evidence_type=EvidenceType.OBSERVED.value,
        )

        if art_type in {ArtifactType.JAVASCRIPT.value, ArtifactType.STYLESHEET.value} and not is_browser_gen:
            state.beautify_artifact(
                artifact_id=art_id,
                source_rel_path=rel_path,
                content=fetched.body,
                artifact_type=art_type,
            )

        if art_type == ArtifactType.JAVASCRIPT.value and not is_browser_gen:
            js_text = fetched.body.decode("utf-8", errors="replace")
            for ep in PassiveEndpointExtractor.extract_from_js(js_text, fetched.final_url):
                state.add_discovered_endpoint(ep)
            state.process_source_map(
                client=client,
                js_artifact_id=art_id,
                js_url=fetched.final_url,
                js_bytes=fetched.body,
                js_headers=fetched.headers,
                page_id=page_id,
            )
        elif art_type == ArtifactType.STYLESHEET.value:
            css_text = fetched.body.decode("utf-8", errors="replace")
            for _, ref_url in _CSS_URL_RE.findall(css_text):
                if ref_url.startswith("data:") or state.check_budgets():
                    continue
                sub_url = urljoin(fetched.final_url, ref_url)
                sub_role = (
                    AssetRole.FONT.value
                    if Path(urlsplit(sub_url).path).suffix.lower() in {".woff", ".woff2", ".ttf", ".otf", ".eot"}
                    else AssetRole.IMAGE.value
                )
                self._download_asset(
                    state,
                    client,
                    asset_url=sub_url,
                    asset_role=sub_role,
                    page_id=page_id,
                    html_artifact_id=art_id,
                )

    def _record_page(
        self,
        state: _CaptureSessionState,
        *,
        url: str,
        title: str | None,
        html_artifact_id: str | None,
        parent_page_id: str | None,
        discovery_method: str,
        http_status: int | None,
        depth: int,
        visit_status: str,
    ) -> str:
        page_id = str(uuid.uuid4())
        safe_url = redact_url(url)
        url_hash = hashlib.sha256(safe_url.encode("utf-8")).hexdigest()
        now = utc_now_iso()
        with state.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO pages (
                    id, project_version_id, acquisition_run_id, url, url_hash,
                    title, html_artifact_id, parent_page_id, discovery_method,
                    http_status, depth, visit_status, first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    page_id,
                    state.version_id,
                    state.run_id,
                    safe_url,
                    url_hash,
                    title,
                    html_artifact_id,
                    parent_page_id,
                    discovery_method,
                    http_status,
                    depth,
                    visit_status,
                    now,
                    now,
                ),
            )
        return page_id

    def _record_page_asset(
        self,
        state: _CaptureSessionState,
        *,
        page_id: str,
        artifact_id: str,
        reference_url: str,
        asset_role: str,
        load_status: str,
    ) -> None:
        with state.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO page_assets (
                    id, page_id, artifact_id, reference_url, asset_role, load_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    page_id,
                    artifact_id,
                    redact_url(reference_url),
                    asset_role,
                    load_status,
                    utc_now_iso(),
                ),
            )

    def _record_frontend_route(
        self,
        state: _CaptureSessionState,
        *,
        url: str,
        discovery_method: str,
        artifact_id: str | None,
    ) -> None:
        parsed = urlsplit(redact_url(url))
        route_pat = parsed.path or "/"
        state.frontend_route_records.append(
            {
                "route_pattern": route_pat,
                "route_type": RouteType.STATIC.value,
                "discovery_method": discovery_method,
                "url": redact_url(url),
            }
        )
        with state.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO frontend_routes (
                    id, project_version_id, route_pattern, route_type, discovery_method,
                    source_artifact_id, evidence_type, confidence, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1.0, ?)
                """,
                (
                    str(uuid.uuid4()),
                    state.version_id,
                    route_pat,
                    RouteType.STATIC.value,
                    discovery_method,
                    artifact_id,
                    EvidenceType.OBSERVED.value,
                    RouteStatus.CONFIRMED.value,
                ),
            )


class PlaywrightCaptureEngine:
    """Headless Chromium passive capture engine with route interception and redirect revalidation."""

    def _launch_browser(self, playwright_obj: Any) -> Any:
        errors: list[str] = []
        for kwargs in (
            {"headless": True},
            {"headless": True, "channel": "chrome"},
            {"headless": True, "channel": "msedge"},
        ):
            try:
                return playwright_obj.chromium.launch(**kwargs)
            except Exception as exc:
                errors.append(str(exc))
        raise RuntimeError("Unable to launch Playwright Chromium: " + " | ".join(errors))

    def capture(self, state: _CaptureSessionState) -> str | None:
        from playwright.sync_api import sync_playwright

        stop_reason: str | None = None
        queue: deque[tuple[str, int, str, str | None]] = deque(
            [(state.scope.root_url.strip(), 0, PageDiscoveryMethod.BROWSER_NAVIGATION.value, None)]
        )
        http_helper = HttpReconstructionEngine()

        with sync_playwright() as pw, httpx.Client(
            follow_redirects=False, timeout=httpx.Timeout(10.0)
        ) as client:
            browser = self._launch_browser(pw)
            context = browser.new_context()
            page = context.new_page()

            current_page_id: str | None = None
            current_html_art_id: str | None = None
            captured_asset_queue: list[tuple[str, str, str, str]] = []
            captured_js_queue: list[tuple[str, str, bytes, dict[str, str], str | None]] = []

            def handle_route(route: Any) -> None:
                req = route.request
                req_url = req.url
                res_type = req.resource_type or "other"

                if state.check_budgets():
                    route.abort("aborted")
                    return

                # Never auto-allow state-changing mutations from form submissions; allow passive GET/HEAD
                # or passive JS XHR/fetch observed on load.
                fetched = state.fetch_with_policy(
                    client,
                    req_url,
                    method=req.method,
                    resource_type=res_type,
                    page_id=current_page_id,
                    initiator_artifact_id=current_html_art_id,
                    extra_headers=dict(req.headers),
                )
                if fetched is None:
                    route.abort("blockedbyclient")
                    return

                ctype = (fetched.headers.get("content-type") or "").split(";")[0].strip().lower()
                if res_type == "document" and fetched.status_code < 400:
                    doc_title: str | None = None
                    doc_gen: str | None = None
                    if "html" in ctype:
                        doc_parser = _HtmlLinkExtractor()
                        try:
                            doc_parser.feed(fetched.body.decode("utf-8", errors="replace"))
                            doc_title = doc_parser.title
                            doc_gen = doc_parser.meta_generator
                        except Exception:
                            pass
                        for action in doc_parser.form_actions:
                            state.add_discovered_endpoint(
                                {
                                    "http_method": "FORM",
                                    "target": redact_url(urljoin(fetched.final_url, action)),
                                    "kind": "html_form_action",
                                    "source_url": redact_url(fetched.final_url),
                                    "provenance": "inferred",
                                }
                            )
                    state.add_http_metadata(
                        build_http_metadata_record(
                            url=fetched.final_url,
                            status_code=fetched.status_code,
                            headers=fetched.headers,
                            body_bytes=fetched.body,
                            duration_ms=fetched.duration_ms,
                            redirect_chain=fetched.redirect_chain,
                            title=doc_title,
                            meta_generator=doc_gen,
                        )
                    )
                # Save static subresources captured via browser interception
                if res_type != "document" and fetched.status_code < 400:
                    norm_asset = fetched.final_url
                    if res_type in {
                        "script",
                        "stylesheet",
                        "image",
                        "font",
                        "media",
                    }:
                        role_map = {
                            "script": AssetRole.SCRIPT.value,
                            "stylesheet": AssetRole.STYLESHEET.value,
                            "image": AssetRole.IMAGE.value,
                            "font": AssetRole.FONT.value,
                            "media": AssetRole.MEDIA.value,
                        }
                        asset_role = role_map.get(res_type, AssetRole.OTHER.value)
                        if norm_asset not in state.fetched_assets:
                            art_type, _ = _classify_asset_type_and_folder(norm_asset, ctype, asset_role)
                            raw_rel_path = normalize_url_to_source_path(
                                norm_asset,
                                is_page=False,
                                artifact_type=art_type,
                                content_type=ctype,
                                asset_role=asset_role,
                                used_paths=None,
                            )
                            is_browser_gen = False
                            provenance = ProvenanceType.DOWNLOADED.value
                            if art_type == ArtifactType.JAVASCRIPT.value:
                                script_cls = classify_script_origin(norm_asset, fetched.body, content_type=ctype)
                                if script_cls.is_browser_generated:
                                    is_browser_gen = True
                                    provenance = ProvenanceType.INFERRED.value
                                    sub_name = Path(raw_rel_path).name
                                    raw_rel_path = f"source/browser-generated/{script_cls.subfolder}/{sub_name}"
                                    state.log_event(
                                        "browser_generated_script_separated",
                                        f"Separated {script_cls.category} script ({script_cls.reason}): {redact_url(norm_asset)}",
                                    )
                                state.script_classifications.append(
                                    {
                                        "url": redact_url(norm_asset),
                                        "category": script_cls.category,
                                        "is_browser_generated": script_cls.is_browser_generated,
                                        "reason": script_cls.reason,
                                        "confidence": script_cls.confidence,
                                        "target_path": raw_rel_path,
                                    }
                                )
                            rel_path = state.reserve_unique_relative_path(raw_rel_path, fetched.body)
                            if state.script_classifications and art_type == ArtifactType.JAVASCRIPT.value:
                                state.script_classifications[-1]["target_path"] = rel_path
                            art_id = state.save_source_artifact(
                                relative_path=rel_path,
                                content=fetched.body,
                                artifact_type=art_type,
                                provenance_type=provenance,
                                original_url=norm_asset,
                                mime_type=ctype or None,
                                http_status=fetched.status_code,
                                is_excluded_from_analysis=is_browser_gen,
                                index_in_fts=(
                                    art_type in {ArtifactType.JAVASCRIPT.value, ArtifactType.STYLESHEET.value}
                                    and not is_browser_gen
                                ),
                            )
                            state.fetched_assets[norm_asset] = art_id
                            if art_type in {ArtifactType.JAVASCRIPT.value, ArtifactType.STYLESHEET.value} and not is_browser_gen:
                                state.beautify_artifact(
                                    artifact_id=art_id,
                                    source_rel_path=rel_path,
                                    content=fetched.body,
                                    artifact_type=art_type,
                                )
                            if art_type == ArtifactType.JAVASCRIPT.value and not is_browser_gen:
                                js_text = fetched.body.decode("utf-8", errors="replace")
                                for ep in PassiveEndpointExtractor.extract_from_js(js_text, norm_asset):
                                    state.add_discovered_endpoint(ep)
                                captured_js_queue.append(
                                    (art_id, norm_asset, fetched.body, fetched.headers, current_page_id)
                                )
                        captured_asset_queue.append(
                            (state.fetched_assets[norm_asset], norm_asset, asset_role, AssetLoadStatus.LOADED.value)
                        )

                fulfill_headers = {
                    k: v
                    for k, v in fetched.headers.items()
                    if k.lower() not in {"content-encoding", "transfer-encoding", "content-length"}
                }
                route.fulfill(
                    status=fetched.status_code,
                    headers=fulfill_headers,
                    body=fetched.body,
                )

            page.route("**/*", handle_route)

            try:
                root_parsed = urlsplit(state.scope.root_url.strip())
                origin_base = f"{root_parsed.scheme}://{root_parsed.netloc}"
                http_helper._seed_passive_well_known(state, client, origin_base, queue)

                while queue:
                    budget_stop = state.check_budgets(for_page=True)
                    if budget_stop:
                        stop_reason = budget_stop
                        break

                    url, depth, disc_method, parent_page_id = queue.popleft()
                    dec = state.gate.check_url(url, resolve_dns=False)
                    norm_url = dec.normalized_url or url
                    if norm_url in state.visited_pages:
                        continue
                    if not dec.allowed:
                        state.record_observed_request(
                            url=url,
                            http_method="GET",
                            resource_type="document",
                            page_id=parent_page_id,
                            is_cross_origin=dec.is_cross_origin,
                            was_blocked_by_scope=True,
                        )
                        continue

                    state.visited_pages.add(norm_url)
                    current_page_id = None
                    current_html_art_id = None
                    captured_asset_queue.clear()
                    captured_js_queue.clear()

                    try:
                        resp = page.goto(norm_url, wait_until="networkidle", timeout=15000)
                    except TaskCancelledError:
                        raise
                    except Exception as exc:
                        captured_asset_queue.clear()
                        captured_js_queue.clear()
                        state.errors.append(f"{redact_url(norm_url)}: {redact_secrets(str(exc))}")
                        http_helper._record_page(
                            state,
                            url=norm_url,
                            title=None,
                            html_artifact_id=None,
                            parent_page_id=parent_page_id,
                            discovery_method=disc_method,
                            http_status=None,
                            depth=depth,
                            visit_status=PageVisitStatus.FAILED.value,
                        )
                        continue

                    if resp is None:
                        continue

                    final_url = urlunsplit(urlsplit(page.url)[:4] + ("",))
                    state.visited_pages.add(final_url)
                    state.pages_visited_count += 1
                    cleaned_html, stripped_scripts = strip_browser_injected_html_scripts(
                        page.content(), page_url=final_url
                    )
                    if stripped_scripts:
                        for entry in stripped_scripts:
                            state.stripped_inline_scripts.append(
                                {"page_url": redact_url(final_url), **entry}
                            )
                        state.log_event(
                            "browser_injected_dom_stripped",
                            f"Stripped {len(stripped_scripts)} browser/automation-injected <script> tag(s) from {redact_url(final_url)}",
                        )
                    html_content = cleaned_html.encode("utf-8")
                    title = page.title() or None

                    raw_page_rel = normalize_url_to_source_path(
                        final_url,
                        is_page=True,
                        used_paths=None,
                    )
                    page_rel = state.reserve_unique_relative_path(raw_page_rel, html_content)
                    html_art_id = state.save_source_artifact(
                        relative_path=page_rel,
                        content=html_content,
                        artifact_type=ArtifactType.HTML.value,
                        provenance_type=ProvenanceType.DOWNLOADED.value,
                        original_url=final_url,
                        mime_type="text/html",
                        http_status=resp.status,
                        index_in_fts=True,
                    )
                    current_html_art_id = html_art_id
                    page_id = http_helper._record_page(
                        state,
                        url=final_url,
                        title=title,
                        html_artifact_id=html_art_id,
                        parent_page_id=parent_page_id,
                        discovery_method=disc_method,
                        http_status=resp.status,
                        depth=depth,
                        visit_status=(
                            PageVisitStatus.VISITED.value
                            if resp.status < 400
                            else PageVisitStatus.FAILED.value
                        ),
                    )
                    current_page_id = page_id
                    http_helper._record_frontend_route(
                        state,
                        url=final_url,
                        discovery_method=RouteDiscoveryMethod.BROWSER_NAVIGATION.value,
                        artifact_id=html_art_id,
                    )

                    # Record page_assets and LOADS relationships for all captured subresources
                    while captured_asset_queue:
                        a_id, a_url, a_role, a_status = captured_asset_queue.pop(0)
                        http_helper._record_page_asset(
                            state,
                            page_id=page_id,
                            artifact_id=a_id,
                            reference_url=a_url,
                            asset_role=a_role,
                            load_status=a_status,
                        )
                        state.add_relationship(
                            from_artifact_id=html_art_id,
                            to_artifact_id=a_id,
                            relationship_type=ArtifactRelationshipType.LOADS.value,
                            evidence_type=EvidenceType.OBSERVED.value,
                        )

                    # Process queued JS source maps outside route handler
                    while captured_js_queue:
                        js_art_id, js_u, js_b, js_h, p_id = captured_js_queue.pop(0)
                        state.process_source_map(
                            client=client,
                            js_artifact_id=js_art_id,
                            js_url=js_u,
                            js_bytes=js_b,
                            js_headers=js_h,
                            page_id=p_id or page_id,
                        )

                    # Discover anchor links passively without clicking/submitting forms
                    if depth + 1 <= state.scope.max_depth:
                        hrefs: list[str] = page.eval_on_selector_all(
                            "a[href]",
                            "els => els.map(e => e.getAttribute('href')).filter(Boolean)",
                        )
                        for href in hrefs:
                            if href.startswith(("#", "mailto:", "javascript:", "tel:")):
                                continue
                            abs_link = urljoin(final_url, href)
                            link_dec = state.gate.check_url(abs_link, resolve_dns=False)
                            norm_link = link_dec.normalized_url or abs_link
                            if not link_dec.allowed:
                                state.record_observed_request(
                                    url=abs_link,
                                    http_method="GET",
                                    resource_type="document",
                                    page_id=page_id,
                                    is_cross_origin=link_dec.is_cross_origin,
                                    was_blocked_by_scope=True,
                                )
                                continue
                            if norm_link not in state.visited_pages:
                                queue.append(
                                    (norm_link, depth + 1, PageDiscoveryMethod.BROWSER_NAVIGATION.value, page_id)
                                )
            finally:
                try:
                    context.close()
                except Exception:
                    pass
                try:
                    browser.close()
                except Exception:
                    pass

        return stop_reason


class ActiveContentDiscovery:
    """Authorized background path discovery for live acquisitions.

    Uses the existing scope gate, request budget, rate limiter, cancellation
    token, and observed-request persistence rather than adding a separate
    acquisition workflow.
    """

    def __init__(self, state: _CaptureSessionState) -> None:
        self.state = state
        self.wordlist_path = Path(__file__).with_name("live_content_wordlist.txt")

    def _load_words(self) -> list[str]:
        try:
            lines = self.wordlist_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            self.state.log_event(
                "active_discovery_error",
                f"Unable to load active discovery wordlist: {redact_secrets(str(exc))}",
            )
            return []

        words: list[str] = []
        seen: set[str] = set()
        for raw_line in lines:
            word = raw_line.strip()
            if not word or word.startswith("#"):
                continue
            if word.startswith("/") or word.startswith("\\") or ".." in word:
                continue
            if any(char in word for char in ("\x00", "\r", "\n", "?")):
                continue
            key = word.lower()
            if key not in seen:
                seen.add(key)
                words.append(word)
        return words

    def _base_url(self) -> str:
        parsed = urlsplit(self.state.scope.root_url.strip())
        root_path = (parsed.path or "/").rstrip("/")
        base_path = f"{root_path}/" if root_path else "/"
        return urlunsplit((parsed.scheme, parsed.netloc, base_path, "", ""))

    def _baseline_probe(
        self,
        client: httpx.Client,
        base_url: str,
    ) -> tuple[int | None, bytes]:
        probe = urljoin(base_url, f".phoenix-recon-missing-{uuid.uuid4().hex}")
        fetched = self.state.fetch_with_policy(
            client,
            probe,
            method="GET",
            resource_type="active_discovery",
        )
        if fetched is None:
            return None, b""
        return fetched.status_code, fetched.body

    def _is_soft_404(
        self,
        candidate_body: bytes,
        baseline_body: bytes,
    ) -> bool:
        if not baseline_body:
            return False
        candidate_text = b" ".join(candidate_body[:4096].split()).lower()
        baseline_text = b" ".join(baseline_body[:4096].split()).lower()
        if not candidate_text or not baseline_text:
            return False
        return (
            SequenceMatcher(None, candidate_text, baseline_text).ratio()
            >= _ACTIVE_DISCOVERY_SOFT_404_SIMILARITY
        )

    def discover(self) -> str | None:
        """Probe a bounded, scope-gated wordlist and add discovered endpoints."""
        budget_remaining = self.state.scope.max_requests - self.state.requests_count
        if budget_remaining < _ACTIVE_DISCOVERY_MINIMUM_REQUESTS:
            return "active_discovery_request_budget_reached"

        words = self._load_words()
        if not words:
            return None

        base_url = self._base_url()
        probed = 0
        interesting = 0
        stop_reason: str | None = None

        self.state.log_event(
            "active_discovery_started",
            f"Started bounded active content discovery against {redact_url(base_url)}",
            {"wordlist_entries": len(words), "probe_limit": _ACTIVE_DISCOVERY_MAX_PROBES},
        )

        with httpx.Client(follow_redirects=False, timeout=httpx.Timeout(10.0)) as client:
            baseline_status, baseline_body = self._baseline_probe(client, base_url)

            for word in words:
                if probed >= _ACTIVE_DISCOVERY_MAX_PROBES:
                    stop_reason = "active_discovery_probe_limit_reached"
                    break
                if self.state.check_budgets() is not None:
                    stop_reason = self.state.check_budgets()
                    break

                candidate_url = urljoin(base_url, word)
                fetched = self.state.fetch_with_policy(
                    client,
                    candidate_url,
                    method="GET",
                    resource_type="active_discovery",
                )
                probed += 1
                if fetched is None:
                    continue

                status = fetched.status_code
                if status == 404:
                    continue
                if status == baseline_status and self._is_soft_404(fetched.body, baseline_body):
                    continue

                interesting += 1
                target = redact_url(fetched.final_url)
                self.state.add_discovered_endpoint(
                    {
                        "http_method": "GET",
                        "target": target,
                        "kind": "active_content_discovery",
                        "http_status": str(status),
                    }
                )
                self.state.log_event(
                    "active_discovery_finding",
                    f"Active discovery found {target} (HTTP {status})",
                    {"url": target, "status": status, "word": word},
                )

        self.state.log_event(
            "active_discovery_finished",
            f"Active discovery finished after {probed} probes with {interesting} findings",
            {
                "probes": probed,
                "findings": interesting,
                "stop_reason": stop_reason,
            },
        )
        return stop_reason


class LiveCaptureService:
    """Coordinates scoped live capture, reconstruction hierarchy, source maps, and beautification."""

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

    def _prepare_run_and_version(
        self,
        project_id: str,
        *,
        scope: ScopeConfigDTO,
        allow_local_targets: bool,
        capture_bodies: bool,
        engine: str,
        label: str | None,
    ) -> tuple[str, str, ScopePolicyGate]:
        if engine not in {"auto", "playwright", "http"}:
            raise ValidationError("engine must be 'auto', 'playwright', or 'http'.")

        validate_scope_config(scope)
        self.projects.get_project_summary(project_id)
        gate = ScopePolicyGate(scope, allow_local_targets=allow_local_targets)

        # Enforce root_url against ScopePolicyGate (including IP/SSRF checks) before creating versions.
        # Allow transient DNS resolution failures to proceed so unreachable targets record failed runs cleanly.
        decision = gate.check_url(scope.root_url.strip(), resolve_dns=True)
        if not decision.allowed and not decision.reason.startswith(
            ("dns_resolution_failed", "dns_no_addresses")
        ):
            raise ScopeViolationError(
                f"URL blocked by ScopePolicyGate ({decision.reason}): {redact_url(scope.root_url)}",
                details={"reason": decision.reason, "url": redact_url(scope.root_url)},
            )

        run_id = str(uuid.uuid4())
        scope_id = str(uuid.uuid4())
        version = self.projects.create_version(
            project_id,
            OriginType.LIVE_WEB.value,
            label=label,
            completeness_status=CompletenessStatus.UNKNOWN.value,
            created_by_run_id=None,
            set_as_default=True,
        )
        now = utc_now_iso()
        config_json = json.dumps(
            {
                "allow_local_targets": bool(allow_local_targets),
                "capture_bodies": bool(capture_bodies),
                "engine": engine,
            },
            sort_keys=True,
        )

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO acquisition_runs (
                    id, project_id, project_version_id, mode, status,
                    source_reference, configuration_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    project_id,
                    version.id,
                    OriginType.LIVE_WEB.value,
                    RunStatus.QUEUED.value,
                    redact_url(scope.root_url.strip()),
                    config_json,
                ),
            )
            conn.execute(
                """
                INSERT INTO acquisition_scopes (
                    id, acquisition_run_id, root_url, allowed_hosts_json,
                    allowed_path_patterns_json, excluded_path_patterns_json,
                    max_depth, max_pages, max_requests, max_duration_seconds,
                    max_response_bytes, request_rate_per_second,
                    include_subdomains, follow_redirects,
                    authorization_confirmed_at, authorization_note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scope_id,
                    run_id,
                    redact_url(scope.root_url.strip()),
                    json.dumps(list(scope.allowed_hosts)),
                    json.dumps(list(scope.allowed_path_patterns)),
                    json.dumps(list(scope.excluded_path_patterns)),
                    int(scope.max_depth),
                    int(scope.max_pages),
                    int(scope.max_requests),
                    int(scope.max_duration_seconds),
                    int(scope.max_response_bytes),
                    float(scope.request_rate_per_second),
                    1 if scope.include_subdomains else 0,
                    1 if scope.follow_redirects else 0,
                    now,
                    scope.authorization_note,
                ),
            )
            conn.execute(
                "UPDATE project_versions SET created_by_run_id = ? WHERE id = ?",
                (run_id, version.id),
            )
            conn.execute(
                "UPDATE projects SET primary_target = COALESCE(primary_target, ?), updated_at = ? WHERE id = ?",
                (redact_url(scope.root_url.strip()), now, project_id),
            )

        return run_id, version.id, gate

    def start_live_capture(
        self,
        project_id: str,
        task_manager: TaskManager,
        *,
        scope: ScopeConfigDTO,
        allow_local_targets: bool = False,
        capture_bodies: bool = False,
        engine: str = "auto",
        label: str | None = None,
    ) -> dict[str, str]:
        """Validate scope & authorization, persist run/scope, and enqueue background capture task."""
        run_id, version_id, gate = self._prepare_run_and_version(
            project_id,
            scope=scope,
            allow_local_targets=allow_local_targets,
            capture_bodies=capture_bodies,
            engine=engine,
            label=label,
        )

        task = task_manager.submit_task(
            "live_capture",
            lambda ctx: self._execute_capture(
                project_id=project_id,
                version_id=version_id,
                run_id=run_id,
                scope=scope,
                gate=gate,
                capture_bodies=capture_bodies,
                engine=engine,
                token=ctx.token,
                task_ctx=ctx,
            ),
            project_id=project_id,
            project_version_id=version_id,
            message=f"Queued live capture for {redact_url(scope.root_url)}",
        )
        return {
            "task_id": task.id,
            "acquisition_run_id": run_id,
            "project_version_id": version_id,
        }

    def capture_live(
        self,
        project_id: str,
        *,
        scope: ScopeConfigDTO,
        allow_local_targets: bool = False,
        capture_bodies: bool = False,
        engine: str = "auto",
        label: str | None = None,
        token: CancellationToken | None = None,
        task_ctx: TaskContext | None = None,
    ) -> dict[str, Any]:
        """Run Mode 2 scoped live reconstruction synchronously."""
        run_id, version_id, gate = self._prepare_run_and_version(
            project_id,
            scope=scope,
            allow_local_targets=allow_local_targets,
            capture_bodies=capture_bodies,
            engine=engine,
            label=label,
        )
        return self._execute_capture(
            project_id=project_id,
            version_id=version_id,
            run_id=run_id,
            scope=scope,
            gate=gate,
            capture_bodies=capture_bodies,
            engine=engine,
            token=token,
            task_ctx=task_ctx,
        )

    def _execute_capture(
        self,
        *,
        project_id: str,
        version_id: str,
        run_id: str,
        scope: ScopeConfigDTO,
        gate: ScopePolicyGate,
        capture_bodies: bool,
        engine: str,
        token: CancellationToken | None,
        task_ctx: TaskContext | None,
    ) -> dict[str, Any]:
        started_at = utc_now_iso()
        with self.db.write_transaction() as conn:
            conn.execute(
                "UPDATE acquisition_runs SET status = ?, started_at = ? WHERE id = ?",
                (RunStatus.RUNNING.value, started_at, run_id),
            )

        state = _CaptureSessionState(
            db=self.db,
            storage=self.storage,
            fts=self.fts,
            project_id=project_id,
            version_id=version_id,
            run_id=run_id,
            scope=scope,
            gate=gate,
            capture_bodies=capture_bodies,
            token=token,
            task_ctx=task_ctx,
        )
        state.log_event("capture_started", f"Started live capture ({engine}) at {redact_url(scope.root_url)}")

        stop_reason: str | None = None
        used_engine = engine
        cancelled = False

        try:
            if engine == "http":
                used_engine = "http"
                stop_reason = HttpReconstructionEngine().capture(state)
            elif engine == "playwright":
                used_engine = "playwright"
                stop_reason = PlaywrightCaptureEngine().capture(state)
            else:
                try:
                    used_engine = "playwright"
                    stop_reason = PlaywrightCaptureEngine().capture(state)
                except TaskCancelledError:
                    raise
                except Exception as pw_exc:
                    state.log_event(
                        "engine_fallback",
                        f"Playwright engine unavailable ({redact_secrets(str(pw_exc))}); falling back to HttpReconstructionEngine.",
                    )
                    used_engine = "http"
                    stop_reason = HttpReconstructionEngine().capture(state)
        except TaskCancelledError:
            cancelled = True
            stop_reason = "cancelled"
        except Exception as exc:
            err_msg = str(redact_secrets(str(exc)))
            state.errors.append(err_msg)
            state.log_event("capture_error", f"Live capture encountered error: {err_msg}")

        if not cancelled:
            errors_before_active_discovery = len(state.errors)
            try:
                ActiveContentDiscovery(state).discover()
            except TaskCancelledError:
                cancelled = True
                stop_reason = "cancelled"
            except Exception as exc:
                err_msg = str(redact_secrets(str(exc)))
                state.log_event(
                    "active_discovery_error",
                    f"Active content discovery encountered error: {err_msg}",
                )
            finally:
                del state.errors[errors_before_active_discovery:]

        # Write structured code-editor inventory files & manifest under source/
        self._write_reconstruction_outputs(state, used_engine=used_engine, stop_reason=stop_reason)

        # Determine final completeness and run status gracefully
        successful_pages = self.db.fetch_one(
            """
            SELECT COUNT(*) AS cnt FROM pages
            WHERE project_version_id = ? AND visit_status = ?
            """,
            (version_id, PageVisitStatus.VISITED.value),
        )
        visited_ok = int(successful_pages["cnt"]) if successful_pages else 0

        if cancelled:
            run_status = RunStatus.CANCELLED.value
            completeness = (
                CompletenessStatus.PARTIAL.value
                if visited_ok > 0 or state.fetched_assets
                else CompletenessStatus.FAILED.value
            )
        elif visited_ok == 0 and not state.fetched_assets:
            run_status = RunStatus.FAILED.value
            completeness = CompletenessStatus.FAILED.value
        elif stop_reason is not None or state.errors:
            run_status = RunStatus.PARTIAL.value
            completeness = CompletenessStatus.PARTIAL.value
        else:
            run_status = RunStatus.COMPLETED.value
            completeness = CompletenessStatus.COMPLETE.value

        finished_at = utc_now_iso()
        summary = {
            "engine": used_engine,
            "pages_visited": visited_ok,
            "requests_observed": state.requests_count,
            "assets_captured": len(state.fetched_assets),
            "stop_reason": stop_reason,
            "errors_count": len(state.errors),
            "completeness_status": completeness,
            "provenance_notice": (
                "Live web reconstruction captures observed client-side code, assets, and metadata only. "
                "It does not recover private server-side source code."
            ),
        }

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                UPDATE project_versions
                SET completeness_status = ?,
                    manifest_path = 'source/reconstruction-manifest.json'
                WHERE id = ?
                """,
                (completeness, version_id),
            )
            conn.execute(
                """
                UPDATE acquisition_runs
                SET status = ?,
                    finished_at = ?,
                    summary_json = ?,
                    error_code = ?,
                    error_message = ?
                WHERE id = ?
                """,
                (
                    run_status,
                    finished_at,
                    json.dumps(summary),
                    "capture_failed" if run_status == RunStatus.FAILED.value else None,
                    "; ".join(state.errors[:5]) if state.errors else None,
                    run_id,
                ),
            )

        state.log_event(
            "capture_finished",
            f"Live capture finished with status={run_status}, completeness={completeness}",
            summary,
        )

        return {
            "status": (
                "cancelled"
                if cancelled
                else "partial"
                if run_status == RunStatus.PARTIAL.value
                else "failed"
                if run_status == RunStatus.FAILED.value
                else "completed"
            ),
            "completeness_status": completeness,
            "project_id": project_id,
            "project_version_id": version_id,
            "acquisition_run_id": run_id,
            "engine": used_engine,
            "pages_visited": visited_ok,
            "requests_observed": state.requests_count,
            "assets_captured": len(state.fetched_assets),
            "stop_reason": stop_reason,
            "errors": state.errors,
        }

    def _write_reconstruction_outputs(
        self,
        state: _CaptureSessionState,
        *,
        used_engine: str,
        stop_reason: str | None,
    ) -> None:
        # Ensure standard code-editor hierarchy folders exist under source/
        for folder in (
            "source/pages",
            "source/assets/scripts",
            "source/assets/styles",
            "source/assets/images",
            "source/assets/fonts",
            "source/assets/other",
            "source/browser-generated",
            "source/source-maps/raw",
            "source/source-maps/extracted",
            "source/routes",
            "source/api-endpoints",
        ):
            resolve_safe_path(state.version_root, folder).mkdir(parents=True, exist_ok=True)

        app_scripts = [c for c in state.script_classifications if not c["is_browser_generated"]]
        gen_scripts = [c for c in state.script_classifications if c["is_browser_generated"]]
        classification_payload = json.dumps(
            {
                "project_version_id": state.version_id,
                "summary": {
                    "app_scripts_count": len(app_scripts),
                    "browser_generated_scripts_count": len(gen_scripts),
                    "stripped_inline_dom_scripts_count": len(state.stripped_inline_scripts),
                },
                "app_scripts": app_scripts,
                "browser_generated_scripts": gen_scripts,
                "stripped_inline_dom_scripts": state.stripped_inline_scripts,
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        state.save_source_artifact(
            relative_path="source/browser-generated/classification-manifest.json",
            content=classification_payload,
            artifact_type=ArtifactType.MANIFEST.value,
            provenance_type=ProvenanceType.INFERRED.value,
            mime_type="application/json",
            is_excluded_from_analysis=True,
            index_in_fts=False,
        )

        routes_payload = json.dumps(
            {
                "project_version_id": state.version_id,
                "routes": state.frontend_route_records,
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        state.save_source_artifact(
            relative_path="source/routes/frontend-routes.json",
            content=routes_payload,
            artifact_type=ArtifactType.MANIFEST.value,
            provenance_type=ProvenanceType.GENERATED.value,
            mime_type="application/json",
            index_in_fts=True,
        )

        apis_payload = json.dumps(
            redact_secrets(
                {
                    "project_version_id": state.version_id,
                    "note": "Observed runtime API requests only (metadata redacted).",
                    "observed_apis": state.observed_api_records,
                }
            ),
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        state.save_source_artifact(
            relative_path="source/api-endpoints/observed-apis.json",
            content=apis_payload,
            artifact_type=ArtifactType.MANIFEST.value,
            provenance_type=ProvenanceType.GENERATED.value,
            mime_type="application/json",
            index_in_fts=True,
        )

        discovered_payload = json.dumps(
            redact_secrets(
                {
                    "project_version_id": state.version_id,
                    "note": "Statically inferred endpoint & URL candidates (Katana-style passive extraction).",
                    "discovered_count": len(state.discovered_endpoints),
                    "discovered_endpoints": state.discovered_endpoints,
                }
            ),
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        state.save_source_artifact(
            relative_path="source/api-endpoints/discovered-endpoints.json",
            content=discovered_payload,
            artifact_type=ArtifactType.MANIFEST.value,
            provenance_type=ProvenanceType.INFERRED.value,
            mime_type="application/json",
            index_in_fts=True,
        )

        http_meta_payload = json.dumps(
            {
                "project_version_id": state.version_id,
                "note": "Passive HTTP response metadata, tech hints, and security headers (httpx-style).",
                "records_count": len(state.http_metadata_records),
                "records": state.http_metadata_records,
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        state.save_source_artifact(
            relative_path="source/http-metadata.json",
            content=http_meta_payload,
            artifact_type=ArtifactType.MANIFEST.value,
            provenance_type=ProvenanceType.OBSERVED_METADATA.value,
            mime_type="application/json",
            index_in_fts=True,
        )

        manifest_payload = json.dumps(
            {
                "project_id": state.project_id,
                "project_version_id": state.version_id,
                "acquisition_run_id": state.run_id,
                "origin_type": OriginType.LIVE_WEB.value,
                "engine": used_engine,
                "root_url": redact_url(state.scope.root_url),
                "pages_visited": state.pages_visited_count,
                "requests_observed": state.requests_count,
                "assets_captured": len(state.fetched_assets),
                "stop_reason": stop_reason,
                "limitations_notice": (
                    "Phoenix Recon live web reconstruction captures observed client-side pages, "
                    "static assets, exposed source maps, and redacted request metadata. "
                    "It does not recover private server-side source code."
                ),
                "generated_at": utc_now_iso(),
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        state.save_source_artifact(
            relative_path="source/reconstruction-manifest.json",
            content=manifest_payload,
            artifact_type=ArtifactType.MANIFEST.value,
            provenance_type=ProvenanceType.GENERATED.value,
            mime_type="application/json",
            index_in_fts=True,
        )
