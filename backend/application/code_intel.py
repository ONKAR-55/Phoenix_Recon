"""Code Intelligence Service: multi-language static parsing, symbol extraction, call graph, and FTS sync."""

from __future__ import annotations

import ast
import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.application.projects import ProjectService
from backend.application.tasks import CancellationToken, TaskContext
from backend.core.errors import NotFoundError
from backend.core.security import redact_secrets, resolve_safe_path
from backend.domain.enums import (
    ArtifactRelationshipType,
    EvidenceType,
    ExtractionStatus,
    ParseStatus,
    ProvenanceType,
    ResolutionStatus,
    RunStatus,
    SourceMapStatus,
    SymbolRelationshipType,
    SymbolType,
    Visibility,
)
from backend.domain.models import CodeSymbol, SourceFile, SymbolParameter, SymbolRelationship
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager

PARSER_VERSION = "1.0.0"

_EXT_LANGUAGE_MAP: dict[str, str] = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".py": "python",
    ".php": "php",
    ".phtml": "php",
    ".java": "java",
    ".html": "html",
    ".htm": "html",
    ".xhtml": "html",
    ".css": "css",
    ".scss": "css",
    ".sass": "css",
    ".less": "css",
    ".json": "json",
}

_INDEXABLE_ARTIFACT_TYPES = frozenset(
    {"source_file", "javascript", "html", "stylesheet", "manifest"}
)

_JS_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "do",
        "switch",
        "case",
        "default",
        "try",
        "catch",
        "finally",
        "return",
        "throw",
        "new",
        "typeof",
        "void",
        "delete",
        "await",
        "yield",
        "import",
        "export",
        "super",
        "this",
    }
)


@dataclass(slots=True)
class _ParsedParam:
    position: int
    name: str
    type_annotation: str | None = None
    default_value: str | None = None
    is_optional: int = 0
    is_rest: int = 0
    source_status: str = "explicit"


@dataclass(slots=True)
class _ParsedSymbol:
    temp_id: str
    symbol_type: str
    name: str
    qualified_name: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    signature: str | None = None
    return_type: str | None = None
    visibility: str = Visibility.PUBLIC.value
    is_async: int = 0
    is_exported: int = 0
    extraction_status: str = ExtractionStatus.PARSER_CONFIRMED.value
    parent_temp_id: str | None = None
    parser_metadata: dict[str, Any] = field(default_factory=dict)
    parameters: list[_ParsedParam] = field(default_factory=list)


@dataclass(slots=True)
class _ParsedRelation:
    from_temp_id: str
    relationship_type: str
    target_name: str
    line_number: int
    to_temp_id: str | None = None
    resolution_status: str = ResolutionStatus.UNRESOLVED.value
    evidence_type: str = EvidenceType.PARSED.value
    confidence: float = 0.85


@dataclass(slots=True)
class _FileParseOutput:
    language: str | None
    framework_hint: str | None
    parser_name: str
    parse_status: str
    line_count: int
    is_minified: int
    symbols: list[_ParsedSymbol] = field(default_factory=list)
    relationships: list[_ParsedRelation] = field(default_factory=list)


class TreeSitterAdapter:
    """Optional tree-sitter adapter hook when native wheels are available."""

    @staticmethod
    def is_available() -> bool:
        try:
            import tree_sitter  # type: ignore  # noqa: F401

            return True
        except ImportError:
            return False


def detect_language(rel_path: str, content: str | None = None) -> str | None:
    suffix = Path(rel_path).suffix.lower()
    if suffix in _EXT_LANGUAGE_MAP:
        return _EXT_LANGUAGE_MAP[suffix]
    if content:
        head = content.lstrip()[:200]
        if head.startswith("<?php"):
            return "php"
        if head.startswith(("<!doctype html", "<!DOCTYPE html", "<html")):
            return "html"
    return None


def detect_framework(language: str | None, content: str, rel_path: str = "") -> str | None:
    if not content:
        return None
    lower = content.lower()
    if language in {"javascript", "typescript"}:
        if "fastify(" in lower or "from 'fastify'" in lower or 'from "fastify"' in lower or "require('fastify')" in lower or 'require("fastify")' in lower:
            return "fastify"
        if "express(" in lower or "from 'express'" in lower or 'from "express"' in lower or "require('express')" in lower or 'require("express")' in lower or "express.router" in lower:
            return "express"
        if "next/" in lower or "getserversideprops" in lower or "nextrequest" in lower:
            return "nextjs"
        if "from 'react'" in lower or 'from "react"' in lower or "react.createelement" in lower or "usestate(" in lower or "dangerouslysetinnerhtml" in lower:
            return "react"
    elif language == "python":
        if "from flask import" in lower or "import flask" in lower or "flask(__name__)" in lower or "blueprint(" in lower:
            return "flask"
        if "from django" in lower or "import django" in lower or "urlpatterns" in lower:
            return "django"
    elif language == "php":
        if "illuminate\\" in lower or "route::" in lower or "artisan" in lower:
            return "laravel"
    elif language == "java":
        if "@springbootapplication" in lower or "@restcontroller" in lower or "@requestmapping" in lower or "org.springframework" in lower:
            return "spring_boot"
    return None


def _detect_minified(rel_path: str, content: str) -> int:
    name = Path(rel_path).name.lower()
    if ".min." in name:
        return 1
    lines = content.splitlines()
    if not lines:
        return 0
    avg_len = len(content) / max(1, len(lines))
    if len(lines) <= 10 and len(content) > 300 and avg_len > 150:
        return 1
    if max((len(line) for line in lines), default=0) > 600:
        return 1
    return 0


def _strip_js_comments_and_strings(text: str) -> str:
    """Replace string, template literal text, and comment interiors with spaces preserving line/column coordinates."""
    out = list(text)
    i = 0
    n = len(text)
    # Stack of active `${ ... }` brace depths; empty when not inside a template expression.
    template_expr_depths: list[int] = []
    in_template = False
    template_escaped = False

    while i < n:
        ch = text[i]
        if in_template:
            if ch != "\n":
                out[i] = " "
            if template_escaped:
                template_escaped = False
                i += 1
            elif ch == "\\":
                template_escaped = True
                i += 1
            elif ch == "`":
                in_template = False
                i += 1
            elif ch == "$" and i + 1 < n and text[i + 1] == "{":
                out[i + 1] = " "
                template_expr_depths.append(1)
                in_template = False
                i += 2
            else:
                i += 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            continue

        if ch in {"'", '"'}:
            quote = ch
            out[i] = " "
            i += 1
            escaped = False
            while i < n:
                c = text[i]
                if c != "\n":
                    out[i] = " "
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == quote:
                    i += 1
                    break
                i += 1
            continue

        if ch == "`":
            out[i] = " "
            in_template = True
            template_escaped = False
            i += 1
            continue

        if template_expr_depths:
            if ch == "{":
                template_expr_depths[-1] += 1
            elif ch == "}":
                template_expr_depths[-1] -= 1
                if template_expr_depths[-1] == 0:
                    template_expr_depths.pop()
                    out[i] = " "
                    in_template = True
                    template_escaped = False

        i += 1

    return "".join(out)


def _offset_to_line_col(line_starts: list[int], offset: int) -> tuple[int, int]:
    """Convert 0-based char offset to 1-based (line, column)."""
    lo, hi = 0, len(line_starts) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if line_starts[mid] <= offset:
            lo = mid + 1
        else:
            hi = mid - 1
    line_idx = max(0, hi)
    return line_idx + 1, (offset - line_starts[line_idx]) + 1


def _compute_line_starts(text: str) -> list[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _find_matching_paren(masked: str, open_idx: int) -> int:
    depth = 0
    n = len(masked)
    for i in range(open_idx, n):
        ch = masked[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _find_matching_brace(masked: str, open_idx: int) -> int:
    depth = 0
    n = len(masked)
    for i in range(open_idx, n):
        ch = masked[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_params_raw(raw_params: str) -> list[str]:
    if not raw_params.strip():
        return []
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in raw_params:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur.clear()
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_js_ts_params(raw_params: str) -> list[_ParsedParam]:
    out: list[_ParsedParam] = []
    for pos, item in enumerate(_split_params_raw(raw_params)):
        cleaned = item.strip()
        is_rest = 1 if cleaned.startswith("...") else 0
        if is_rest:
            cleaned = cleaned[3:].strip()
        default_val: str | None = None
        if "=" in cleaned:
            lhs, rhs = cleaned.split("=", 1)
            cleaned = lhs.strip()
            default_val = rhs.strip()
        type_ann: str | None = None
        if ":" in cleaned and not cleaned.startswith("{") and not cleaned.startswith("["):
            lhs, rhs = cleaned.split(":", 1)
            cleaned = lhs.strip()
            type_ann = rhs.strip()
        is_opt = 1 if (default_val is not None or cleaned.endswith("?")) else 0
        name = cleaned.rstrip("?").strip() or f"arg{pos}"
        out.append(
            _ParsedParam(
                position=pos,
                name=name,
                type_annotation=type_ann,
                default_value=default_val,
                is_optional=is_opt,
                is_rest=is_rest,
                source_status="explicit",
            )
        )
    return out


class _PythonAstParser:
    """Original pure-Python AST parser using stdlib `ast` (never executes code)."""

    @staticmethod
    def parse(content: str, rel_path: str) -> _FileParseOutput:
        lines = content.splitlines()
        line_count = len(lines)
        framework = detect_framework("python", content, rel_path)
        module_name = Path(rel_path).stem

        try:
            tree = ast.parse(content, filename=rel_path)
        except SyntaxError:
            return _FileParseOutput(
                language="python",
                framework_hint=framework,
                parser_name="python_ast",
                parse_status=ParseStatus.FAILED.value,
                line_count=line_count,
                is_minified=0,
            )

        mod_temp = "sym_module"
        mod_sym = _ParsedSymbol(
            temp_id=mod_temp,
            symbol_type=SymbolType.MODULE.value,
            name=module_name,
            qualified_name=module_name,
            start_line=1,
            start_column=1,
            end_line=max(1, line_count),
            end_column=len(lines[-1]) + 1 if lines else 1,
            signature=f"module {module_name}",
            visibility=Visibility.PUBLIC.value,
            is_exported=1,
            extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
        )
        symbols: list[_ParsedSymbol] = [mod_sym]
        relations: list[_ParsedRelation] = []
        defined_names: dict[str, str] = {}
        imported_names: set[str] = set()
        counter = 0

        def next_id() -> str:
            nonlocal counter
            counter += 1
            return f"py_{counter}"

        # Collect imports at module level and inside blocks
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    target = alias.name
                    local = alias.asname or alias.name.split(".")[0]
                    imported_names.add(local)
                    relations.append(
                        _ParsedRelation(
                            from_temp_id=mod_temp,
                            relationship_type=SymbolRelationshipType.IMPORTS.value,
                            target_name=target,
                            line_number=getattr(node, "lineno", 1),
                            resolution_status="partial",
                            evidence_type=EvidenceType.PARSED.value,
                            confidence=0.95,
                        )
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for alias in node.names:
                    target = f"{mod}.{alias.name}" if mod else alias.name
                    local = alias.asname or alias.name
                    imported_names.add(local)
                    relations.append(
                        _ParsedRelation(
                            from_temp_id=mod_temp,
                            relationship_type=SymbolRelationshipType.IMPORTS.value,
                            target_name=target,
                            line_number=getattr(node, "lineno", 1),
                            resolution_status="partial",
                            evidence_type=EvidenceType.PARSED.value,
                            confidence=0.95,
                        )
                    )

        def _extract_decorators(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> list[str]:
            decs: list[str] = []
            for dec in node.decorator_list:
                try:
                    decs.append(ast.unparse(dec))
                except Exception:
                    decs.append(type(dec).__name__)
            return decs

        def _is_route_decorator(dec_str: str) -> bool:
            low = dec_str.lower()
            return any(
                k in low
                for k in (".route(", ".get(", ".post(", ".put(", ".delete(", ".patch(", "api_view(")
            )

        def _visit_func(
            node: ast.FunctionDef | ast.AsyncFunctionDef,
            parent_temp: str,
            parent_qname: str,
            in_class: bool,
        ) -> None:
            tid = next_id()
            qname = f"{parent_qname}.{node.name}" if parent_qname else node.name
            decs = _extract_decorators(node)
            is_route = any(_is_route_decorator(d) for d in decs)
            sym_type = (
                SymbolType.ROUTE_HANDLER.value
                if is_route
                else (SymbolType.METHOD.value if in_class else SymbolType.FUNCTION.value)
            )
            vis = (
                Visibility.PRIVATE.value
                if node.name.startswith("__") and not node.name.endswith("__")
                else (Visibility.PROTECTED.value if node.name.startswith("_") else Visibility.PUBLIC.value)
            )

            params: list[_ParsedParam] = []
            pos = 0
            all_pos = list(node.args.posonlyargs) + list(node.args.args)
            defaults = list(node.args.defaults)
            num_no_default = len(all_pos) - len(defaults)
            for idx, arg in enumerate(all_pos):
                ann = ast.unparse(arg.annotation) if arg.annotation is not None else None
                d_idx = idx - num_no_default
                d_val = ast.unparse(defaults[d_idx]) if d_idx >= 0 else None
                params.append(
                    _ParsedParam(
                        position=pos,
                        name=arg.arg,
                        type_annotation=ann,
                        default_value=d_val,
                        is_optional=1 if d_val is not None else 0,
                        is_rest=0,
                        source_status="explicit",
                    )
                )
                pos += 1
            if node.args.vararg is not None:
                ann = ast.unparse(node.args.vararg.annotation) if node.args.vararg.annotation else None
                params.append(
                    _ParsedParam(
                        position=pos,
                        name=node.args.vararg.arg,
                        type_annotation=ann,
                        is_optional=1,
                        is_rest=1,
                        source_status="explicit",
                    )
                )
                pos += 1
            for kw_idx, kw_arg in enumerate(node.args.kwonlyargs):
                ann = ast.unparse(kw_arg.annotation) if kw_arg.annotation else None
                kw_def = node.args.kw_defaults[kw_idx]
                d_val = ast.unparse(kw_def) if kw_def is not None else None
                params.append(
                    _ParsedParam(
                        position=pos,
                        name=kw_arg.arg,
                        type_annotation=ann,
                        default_value=d_val,
                        is_optional=1 if d_val is not None else 0,
                        is_rest=0,
                        source_status="explicit",
                    )
                )
                pos += 1
            if node.args.kwarg is not None:
                ann = ast.unparse(node.args.kwarg.annotation) if node.args.kwarg.annotation else None
                params.append(
                    _ParsedParam(
                        position=pos,
                        name=node.args.kwarg.arg,
                        type_annotation=ann,
                        is_optional=1,
                        is_rest=1,
                        source_status="explicit",
                    )
                )

            ret_ann = ast.unparse(node.returns) if node.returns is not None else None
            sig_args = ", ".join(
                f"{'*' if p.is_rest else ''}{p.name}{': ' + p.type_annotation if p.type_annotation else ''}"
                for p in params
            )
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            sig = f"{prefix} {node.name}({sig_args})" + (f" -> {ret_ann}" if ret_ann else "")

            sym = _ParsedSymbol(
                temp_id=tid,
                symbol_type=sym_type,
                name=node.name,
                qualified_name=qname,
                start_line=node.lineno,
                start_column=node.col_offset + 1,
                end_line=node.end_lineno or node.lineno,
                end_column=(node.end_col_offset or node.col_offset) + 1,
                signature=sig,
                return_type=ret_ann,
                visibility=vis,
                is_async=1 if isinstance(node, ast.AsyncFunctionDef) else 0,
                is_exported=1 if (not in_class and not node.name.startswith("_")) else 0,
                extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                parent_temp_id=parent_temp,
                parser_metadata={"decorators": decs} if decs else {},
                parameters=params,
            )
            symbols.append(sym)
            defined_names.setdefault(node.name, tid)
            defined_names[qname] = tid

            if is_route:
                for dec_str in decs:
                    if _is_route_decorator(dec_str):
                        relations.append(
                            _ParsedRelation(
                                from_temp_id=tid,
                                relationship_type=SymbolRelationshipType.REGISTERS_ROUTE.value,
                                target_name=dec_str[:200],
                                line_number=node.lineno,
                                resolution_status=ResolutionStatus.RESOLVED.value,
                                evidence_type=EvidenceType.PARSED.value,
                                confidence=0.95,
                            )
                        )

            # Extract calls inside function body (without descending into nested defs)
            for child in ast.walk(node):
                if child is not node and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(child, ast.Call):
                    target_name, is_dynamic = _describe_py_call(child.func)
                    relations.append(
                        _ParsedRelation(
                            from_temp_id=tid,
                            relationship_type=SymbolRelationshipType.CALLS.value,
                            target_name=target_name,
                            line_number=getattr(child, "lineno", node.lineno),
                            resolution_status=(
                                ResolutionStatus.UNRESOLVED.value
                                if is_dynamic
                                else ResolutionStatus.UNRESOLVED.value
                            ),
                            evidence_type=EvidenceType.PARSED.value,
                            confidence=0.4 if is_dynamic else 0.8,
                        )
                    )

            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_func(stmt, tid, qname, in_class=False)

        def _visit_class(node: ast.ClassDef, parent_temp: str, parent_qname: str) -> None:
            tid = next_id()
            qname = f"{parent_qname}.{node.name}" if parent_qname else node.name
            bases = [ast.unparse(b) for b in node.bases]
            sym = _ParsedSymbol(
                temp_id=tid,
                symbol_type=SymbolType.CLASS.value,
                name=node.name,
                qualified_name=qname,
                start_line=node.lineno,
                start_column=node.col_offset + 1,
                end_line=node.end_lineno or node.lineno,
                end_column=(node.end_col_offset or node.col_offset) + 1,
                signature=f"class {node.name}({', '.join(bases)})" if bases else f"class {node.name}",
                visibility=Visibility.PUBLIC.value if not node.name.startswith("_") else Visibility.PROTECTED.value,
                is_exported=1 if not node.name.startswith("_") else 0,
                extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                parent_temp_id=parent_temp,
                parser_metadata={"bases": bases} if bases else {},
            )
            symbols.append(sym)
            defined_names.setdefault(node.name, tid)
            defined_names[qname] = tid
            for base in bases:
                relations.append(
                    _ParsedRelation(
                        from_temp_id=tid,
                        relationship_type=SymbolRelationshipType.EXTENDS.value,
                        target_name=base,
                        line_number=node.lineno,
                        resolution_status=ResolutionStatus.UNRESOLVED.value,
                        evidence_type=EvidenceType.PARSED.value,
                        confidence=0.9,
                    )
                )
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_func(stmt, tid, qname, in_class=True)
                elif isinstance(stmt, ast.ClassDef):
                    _visit_class(stmt, tid, qname)

        for stmt in tree.body:
            if isinstance(stmt, ast.ClassDef):
                _visit_class(stmt, mod_temp, module_name)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _visit_func(stmt, mod_temp, module_name, in_class=False)

        # Resolve intra-file call and inheritance targets honestly
        for rel in relations:
            if rel.relationship_type in {
                SymbolRelationshipType.CALLS.value,
                SymbolRelationshipType.EXTENDS.value,
            }:
                if rel.target_name in defined_names:
                    rel.to_temp_id = defined_names[rel.target_name]
                    rel.resolution_status = ResolutionStatus.RESOLVED.value
                    rel.confidence = 0.95
                elif "." in rel.target_name:
                    short = rel.target_name.split(".")[-1]
                    if short in defined_names and not rel.target_name.startswith("<dynamic"):
                        rel.to_temp_id = defined_names[short]
                        rel.resolution_status = "partial"
                        rel.confidence = 0.7
                elif rel.target_name in imported_names:
                    rel.resolution_status = "partial"
                    rel.confidence = 0.75

        return _FileParseOutput(
            language="python",
            framework_hint=framework,
            parser_name="python_ast",
            parse_status=ParseStatus.SUCCESS.value,
            line_count=line_count,
            is_minified=0,
            symbols=symbols,
            relationships=relations,
        )


def _describe_py_call(func_node: ast.AST) -> tuple[str, bool]:
    if isinstance(func_node, ast.Name):
        is_dyn = func_node.id in {"eval", "exec", "getattr", "__import__"}
        return func_node.id, is_dyn
    if isinstance(func_node, ast.Attribute):
        try:
            return ast.unparse(func_node), False
        except Exception:
            return func_node.attr, False
    if isinstance(func_node, ast.Subscript):
        return "<dynamic_subscript_call>", True
    return "<dynamic_call>", True


class _JsTsStructuralParser:
    """Original deterministic lexical/structural parser for JavaScript and TypeScript."""

    _CLASS_RE = re.compile(
        r"\b(export\s+(?:default\s+)?)?(?:abstract\s+)?(class|interface)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
        r"(?:\s+extends\s+([A-Za-z0-9_$.]+))?(?:\s+implements\s+([A-Za-z0-9_$.\s,]+))?\s*\{"
    )
    _FUNC_DECL_RE = re.compile(
        r"\b(export\s+(?:default\s+)?)?(async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
    )
    _VAR_FUNC_RE = re.compile(
        r"\b(export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(async\s+)?(?:function\s*\(|\()"
    )
    _ROUTE_RE = re.compile(
        r"\b([A-Za-z_$][A-Za-z0-9_$.]*)\.(get|post|put|delete|patch|all|use|route)\s*\(",
        re.IGNORECASE,
    )
    _IMPORT_RE = re.compile(
        r"""(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
    )
    _CALL_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$.]*)\s*\(")
    _DYN_CALL_RE = re.compile(r"\]\s*\(|\b(?:eval|Function)\s*\(")

    @classmethod
    def parse(cls, content: str, rel_path: str, language: str) -> _FileParseOutput:
        lines = content.splitlines()
        line_count = len(lines)
        framework = detect_framework(language, content, rel_path)
        is_min = _detect_minified(rel_path, content)
        masked = _strip_js_comments_and_strings(content)
        line_starts = _compute_line_starts(content)
        mod_name = Path(rel_path).stem

        mod_temp = "sym_module"
        symbols: list[_ParsedSymbol] = [
            _ParsedSymbol(
                temp_id=mod_temp,
                symbol_type=SymbolType.MODULE.value,
                name=mod_name,
                qualified_name=mod_name,
                start_line=1,
                start_column=1,
                end_line=max(1, line_count),
                end_column=len(lines[-1]) + 1 if lines else 1,
                signature=f"module {mod_name}",
                is_exported=1,
                extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
            )
        ]
        relations: list[_ParsedRelation] = []
        defined_names: dict[str, str] = {}
        occupied_spans: list[tuple[int, int, str]] = []
        counter = 0

        def next_id() -> str:
            nonlocal counter
            counter += 1
            return f"js_{counter}"

        # Imports
        for m in cls._IMPORT_RE.finditer(content):
            target = m.group(1) or m.group(2)
            if target:
                ln, _ = _offset_to_line_col(line_starts, m.start())
                relations.append(
                    _ParsedRelation(
                        from_temp_id=mod_temp,
                        relationship_type=SymbolRelationshipType.IMPORTS.value,
                        target_name=target,
                        line_number=ln,
                        resolution_status="partial",
                        evidence_type=EvidenceType.PARSED.value,
                        confidence=0.9,
                    )
                )

        # Classes & Interfaces
        for m in cls._CLASS_RE.finditer(masked):
            brace_idx = m.end() - 1
            close_brace = _find_matching_brace(masked, brace_idx)
            if close_brace == -1:
                close_brace = len(content) - 1
            s_ln, s_col = _offset_to_line_col(line_starts, m.start())
            e_ln, e_col = _offset_to_line_col(line_starts, close_brace)
            kind = m.group(2)
            name = m.group(3)
            is_exp = 1 if m.group(1) else 0
            tid = next_id()
            sym_type = SymbolType.INTERFACE.value if kind == "interface" else SymbolType.CLASS.value
            symbols.append(
                _ParsedSymbol(
                    temp_id=tid,
                    symbol_type=sym_type,
                    name=name,
                    qualified_name=name,
                    start_line=s_ln,
                    start_column=s_col,
                    end_line=max(s_ln, e_ln),
                    end_column=e_col,
                    signature=content[m.start() : brace_idx].strip()[:200],
                    is_exported=is_exp,
                    extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                    parent_temp_id=mod_temp,
                )
            )
            defined_names.setdefault(name, tid)
            occupied_spans.append((m.start(), close_brace, tid))

            if m.group(4):
                relations.append(
                    _ParsedRelation(
                        from_temp_id=tid,
                        relationship_type=SymbolRelationshipType.EXTENDS.value,
                        target_name=m.group(4).strip(),
                        line_number=s_ln,
                        resolution_status=ResolutionStatus.UNRESOLVED.value,
                        evidence_type=EvidenceType.PARSED.value,
                        confidence=0.9,
                    )
                )
            if m.group(5):
                for impl in m.group(5).split(","):
                    impl_name = impl.strip()
                    if impl_name:
                        relations.append(
                            _ParsedRelation(
                                from_temp_id=tid,
                                relationship_type=SymbolRelationshipType.IMPLEMENTS.value,
                                target_name=impl_name,
                                line_number=s_ln,
                                resolution_status=ResolutionStatus.UNRESOLVED.value,
                                evidence_type=EvidenceType.PARSED.value,
                                confidence=0.9,
                            )
                        )

            # Extract methods inside class body
            if kind == "class":
                body_start = brace_idx + 1
                method_re = re.compile(
                    r"(?:^|\n|\s)(?:(public|private|protected)\s+)?(?:(static)\s+)?(?:(async)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
                )
                for mm in method_re.finditer(masked[body_start:close_brace]):
                    mname = mm.group(4)
                    if mname in _JS_CONTROL_KEYWORDS:
                        continue
                    abs_start = body_start + mm.start()
                    paren_open = body_start + mm.end() - 1
                    paren_close = _find_matching_paren(masked, paren_open)
                    if paren_close == -1:
                        continue
                    tail = masked[paren_close + 1 : close_brace]
                    brace_rel = tail.find("{")
                    if brace_rel == -1 or "=>" in tail[:brace_rel] or ";" in tail[:brace_rel]:
                        continue
                    m_brace = paren_close + 1 + brace_rel
                    m_close = _find_matching_brace(masked, m_brace)
                    if m_close == -1:
                        m_close = close_brace
                    ms_ln, ms_col = _offset_to_line_col(line_starts, abs_start)
                    me_ln, me_col = _offset_to_line_col(line_starts, m_close)
                    mtid = next_id()
                    raw_params = content[paren_open + 1 : paren_close]
                    vis = mm.group(1) or Visibility.PUBLIC.value
                    symbols.append(
                        _ParsedSymbol(
                            temp_id=mtid,
                            symbol_type=SymbolType.METHOD.value,
                            name=mname,
                            qualified_name=f"{name}.{mname}",
                            start_line=ms_ln,
                            start_column=ms_col,
                            end_line=max(ms_ln, me_ln),
                            end_column=me_col,
                            signature=content[abs_start : paren_close + 1].strip()[:200],
                            visibility=vis,
                            is_async=1 if mm.group(3) else 0,
                            is_exported=0,
                            extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                            parent_temp_id=tid,
                            parameters=_parse_js_ts_params(raw_params),
                        )
                    )
                    defined_names[f"{name}.{mname}"] = mtid
                    cls._collect_calls(
                        masked[m_brace:m_close], m_brace, line_starts, mtid, relations
                    )

        # Function declarations
        for m in cls._FUNC_DECL_RE.finditer(masked):
            name = m.group(3)
            if name in _JS_CONTROL_KEYWORDS:
                continue
            paren_open = m.end() - 1
            paren_close = _find_matching_paren(masked, paren_open)
            if paren_close == -1:
                continue
            brace_open = masked.find("{", paren_close)
            if brace_open == -1:
                continue
            brace_close = _find_matching_brace(masked, brace_open)
            if brace_close == -1:
                brace_close = len(content) - 1
            s_ln, s_col = _offset_to_line_col(line_starts, m.start())
            e_ln, e_col = _offset_to_line_col(line_starts, brace_close)
            tid = next_id()
            raw_params = content[paren_open + 1 : paren_close]
            is_exp = 1 if m.group(1) else 0
            symbols.append(
                _ParsedSymbol(
                    temp_id=tid,
                    symbol_type=SymbolType.FUNCTION.value,
                    name=name,
                    qualified_name=name,
                    start_line=s_ln,
                    start_column=s_col,
                    end_line=max(s_ln, e_ln),
                    end_column=e_col,
                    signature=content[m.start() : paren_close + 1].strip()[:200],
                    is_async=1 if m.group(2) else 0,
                    is_exported=is_exp,
                    extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                    parent_temp_id=mod_temp,
                    parameters=_parse_js_ts_params(raw_params),
                )
            )
            defined_names.setdefault(name, tid)
            cls._collect_calls(masked[brace_open:brace_close], brace_open, line_starts, tid, relations)

        # const fn = (args) => { ... } or const fn = function(args) { ... }
        for m in cls._VAR_FUNC_RE.finditer(masked):
            name = m.group(2)
            paren_open = m.end() - 1
            paren_close = _find_matching_paren(masked, paren_open)
            if paren_close == -1:
                continue
            after = masked[paren_close + 1 : paren_close + 80]
            if "function" not in m.group(0) and "=>" not in after:
                continue
            brace_open = masked.find("{", paren_close)
            if brace_open == -1 or brace_open - paren_close > 120:
                continue
            brace_close = _find_matching_brace(masked, brace_open)
            if brace_close == -1:
                brace_close = len(content) - 1
            s_ln, s_col = _offset_to_line_col(line_starts, m.start())
            e_ln, e_col = _offset_to_line_col(line_starts, brace_close)
            tid = next_id()
            raw_params = content[paren_open + 1 : paren_close]
            symbols.append(
                _ParsedSymbol(
                    temp_id=tid,
                    symbol_type=SymbolType.FUNCTION.value,
                    name=name,
                    qualified_name=name,
                    start_line=s_ln,
                    start_column=s_col,
                    end_line=max(s_ln, e_ln),
                    end_column=e_col,
                    signature=content[m.start() : paren_close + 1].strip()[:200],
                    is_async=1 if m.group(3) else 0,
                    is_exported=1 if m.group(1) else 0,
                    extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                    parent_temp_id=mod_temp,
                    parameters=_parse_js_ts_params(raw_params),
                )
            )
            defined_names.setdefault(name, tid)
            cls._collect_calls(masked[brace_open:brace_close], brace_open, line_starts, tid, relations)

        # Express / Fastify route registrations
        for m in cls._ROUTE_RE.finditer(masked):
            receiver = m.group(1).split(".")[-1].lower()
            method = m.group(2).upper()
            if receiver not in {"app", "router", "fastify", "server", "api", "adminrouter", "userrouter"} and "route" not in receiver:
                continue
            paren_open = m.end() - 1
            paren_close = _find_matching_paren(masked, paren_open)
            if paren_close == -1:
                continue
            raw_call = content[m.start() : paren_close + 1]
            path_match = re.search(r"""['"]([^'"]+)['"]""", raw_call)
            if not path_match:
                continue
            route_path = path_match.group(1)
            s_ln, s_col = _offset_to_line_col(line_starts, m.start())
            e_ln, e_col = _offset_to_line_col(line_starts, paren_close)
            tid = next_id()
            handler_name = f"{method} {route_path}"
            is_async_handler = 1 if "async" in raw_call else 0
            symbols.append(
                _ParsedSymbol(
                    temp_id=tid,
                    symbol_type=SymbolType.ROUTE_HANDLER.value,
                    name=handler_name,
                    qualified_name=handler_name,
                    start_line=s_ln,
                    start_column=s_col,
                    end_line=max(s_ln, e_ln),
                    end_column=e_col,
                    signature=raw_call.splitlines()[0][:200],
                    is_async=is_async_handler,
                    is_exported=0,
                    extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                    parent_temp_id=mod_temp,
                )
            )
            relations.append(
                _ParsedRelation(
                    from_temp_id=mod_temp,
                    to_temp_id=tid,
                    relationship_type=SymbolRelationshipType.REGISTERS_ROUTE.value,
                    target_name=handler_name,
                    line_number=s_ln,
                    resolution_status=ResolutionStatus.RESOLVED.value,
                    evidence_type=EvidenceType.PARSED.value,
                    confidence=0.95,
                )
            )
            cls._collect_calls(masked[paren_open:paren_close], paren_open, line_starts, tid, relations)

        # Module-level calls if not already inside another symbol
        cls._collect_calls(masked, 0, line_starts, mod_temp, relations, limit_top_level=True)

        # Resolve call & inheritance targets within the file
        for rel in relations:
            if rel.relationship_type in {
                SymbolRelationshipType.CALLS.value,
                SymbolRelationshipType.EXTENDS.value,
                SymbolRelationshipType.IMPLEMENTS.value,
            }:
                if rel.target_name in defined_names:
                    rel.to_temp_id = defined_names[rel.target_name]
                    rel.resolution_status = ResolutionStatus.RESOLVED.value
                    rel.confidence = 0.95
                elif "." in rel.target_name:
                    short = rel.target_name.split(".")[-1]
                    if short in defined_names:
                        rel.to_temp_id = defined_names[short]
                        rel.resolution_status = "partial"
                        rel.confidence = 0.7

        return _FileParseOutput(
            language=language,
            framework_hint=framework,
            parser_name="phoenix_js_ts_parser",
            parse_status=ParseStatus.SUCCESS.value,
            line_count=line_count,
            is_minified=is_min,
            symbols=symbols,
            relationships=relations,
        )

    @classmethod
    def _collect_calls(
        cls,
        slice_masked: str,
        base_offset: int,
        line_starts: list[int],
        from_temp_id: str,
        relations: list[_ParsedRelation],
        *,
        limit_top_level: bool = False,
    ) -> None:
        seen: set[tuple[str, int]] = set()
        for m in cls._CALL_RE.finditer(slice_masked):
            target = m.group(1)
            short = target.split(".")[-1]
            if short in _JS_CONTROL_KEYWORDS:
                continue
            abs_off = base_offset + m.start()
            ln, _ = _offset_to_line_col(line_starts, abs_off)
            if limit_top_level and len(seen) >= 40:
                break
            key = (target, ln)
            if key in seen:
                continue
            seen.add(key)
            is_dyn = short in {"eval", "Function"}
            relations.append(
                _ParsedRelation(
                    from_temp_id=from_temp_id,
                    relationship_type=SymbolRelationshipType.CALLS.value,
                    target_name=target,
                    line_number=ln,
                    resolution_status=ResolutionStatus.UNRESOLVED.value,
                    evidence_type=EvidenceType.PARSED.value,
                    confidence=0.4 if is_dyn else 0.75,
                )
            )
        for dm in cls._DYN_CALL_RE.finditer(slice_masked):
            ln, _ = _offset_to_line_col(line_starts, base_offset + dm.start())
            if ("<dynamic_call>", ln) not in seen:
                seen.add(("<dynamic_call>", ln))
                relations.append(
                    _ParsedRelation(
                        from_temp_id=from_temp_id,
                        relationship_type=SymbolRelationshipType.CALLS.value,
                        target_name="<dynamic_call>",
                        line_number=ln,
                        resolution_status=ResolutionStatus.UNRESOLVED.value,
                        evidence_type=EvidenceType.INFERRED.value,
                        confidence=0.35,
                    )
                )


class _PhpJavaParser:
    """Original deterministic structural parser for PHP and Java."""

    _PHP_CLASS_RE = re.compile(
        r"\b(class|interface)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+extends\s+([A-Za-z0-9_\\]+))?(?:\s+implements\s+([A-Za-z0-9_\\,\s]+))?\s*\{"
    )
    _PHP_FUNC_RE = re.compile(
        r"(?:(public|protected|private)\s+)?(?:static\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
    )
    _JAVA_CLASS_RE = re.compile(
        r"(?:(public|protected|private)\s+)?(?:abstract\s+)?(class|interface)\s+([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s+extends\s+([A-Za-z0-9_.<>]+))?(?:\s+implements\s+([A-Za-z0-9_.,<>\s]+))?\s*\{"
    )
    _JAVA_METHOD_RE = re.compile(
        r"(?:(public|protected|private)\s+)?(?:static\s+)?(?:final\s+)?([A-Za-z0-9_<>\[\]]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
    )

    @classmethod
    def parse(cls, content: str, rel_path: str, language: str) -> _FileParseOutput:
        lines = content.splitlines()
        line_count = len(lines)
        framework = detect_framework(language, content, rel_path)
        masked = _strip_js_comments_and_strings(content)
        line_starts = _compute_line_starts(content)
        mod_name = Path(rel_path).stem

        mod_temp = "sym_module"
        symbols: list[_ParsedSymbol] = [
            _ParsedSymbol(
                temp_id=mod_temp,
                symbol_type=SymbolType.MODULE.value,
                name=mod_name,
                qualified_name=mod_name,
                start_line=1,
                start_column=1,
                end_line=max(1, line_count),
                end_column=len(lines[-1]) + 1 if lines else 1,
                signature=f"module {mod_name}",
                is_exported=1,
                extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
            )
        ]
        relations: list[_ParsedRelation] = []
        counter = 0

        def next_id() -> str:
            nonlocal counter
            counter += 1
            return f"{language}_{counter}"

        if language == "php":
            for m in cls._PHP_CLASS_RE.finditer(masked):
                brace_open = m.end() - 1
                brace_close = _find_matching_brace(masked, brace_open)
                if brace_close == -1:
                    brace_close = len(content) - 1
                s_ln, s_col = _offset_to_line_col(line_starts, m.start())
                e_ln, e_col = _offset_to_line_col(line_starts, brace_close)
                cname = m.group(2)
                tid = next_id()
                symbols.append(
                    _ParsedSymbol(
                        temp_id=tid,
                        symbol_type=SymbolType.INTERFACE.value if m.group(1) == "interface" else SymbolType.CLASS.value,
                        name=cname,
                        qualified_name=cname,
                        start_line=s_ln,
                        start_column=s_col,
                        end_line=max(s_ln, e_ln),
                        end_column=e_col,
                        signature=content[m.start() : brace_open].strip()[:200],
                        is_exported=1,
                        extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                        parent_temp_id=mod_temp,
                    )
                )
                if m.group(3):
                    relations.append(
                        _ParsedRelation(
                            from_temp_id=tid,
                            relationship_type=SymbolRelationshipType.EXTENDS.value,
                            target_name=m.group(3).strip(),
                            line_number=s_ln,
                        )
                    )
            for m in cls._PHP_FUNC_RE.finditer(masked):
                paren_open = m.end() - 1
                paren_close = _find_matching_paren(masked, paren_open)
                if paren_close == -1:
                    continue
                brace_open = masked.find("{", paren_close)
                if brace_open == -1:
                    continue
                brace_close = _find_matching_brace(masked, brace_open)
                if brace_close == -1:
                    brace_close = len(content) - 1
                s_ln, s_col = _offset_to_line_col(line_starts, m.start())
                e_ln, e_col = _offset_to_line_col(line_starts, brace_close)
                fname = m.group(2)
                tid = next_id()
                vis = m.group(1) or Visibility.PUBLIC.value
                symbols.append(
                    _ParsedSymbol(
                        temp_id=tid,
                        symbol_type=SymbolType.FUNCTION.value,
                        name=fname,
                        qualified_name=fname,
                        start_line=s_ln,
                        start_column=s_col,
                        end_line=max(s_ln, e_ln),
                        end_column=e_col,
                        signature=content[m.start() : paren_close + 1].strip()[:200],
                        visibility=vis,
                        is_exported=1 if vis == Visibility.PUBLIC.value else 0,
                        extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                        parent_temp_id=mod_temp,
                        parameters=_parse_js_ts_params(content[paren_open + 1 : paren_close]),
                    )
                )
        else:  # java
            for m in cls._JAVA_CLASS_RE.finditer(masked):
                brace_open = m.end() - 1
                brace_close = _find_matching_brace(masked, brace_open)
                if brace_close == -1:
                    brace_close = len(content) - 1
                s_ln, s_col = _offset_to_line_col(line_starts, m.start())
                e_ln, e_col = _offset_to_line_col(line_starts, brace_close)
                cname = m.group(3)
                tid = next_id()
                symbols.append(
                    _ParsedSymbol(
                        temp_id=tid,
                        symbol_type=SymbolType.INTERFACE.value if m.group(2) == "interface" else SymbolType.CLASS.value,
                        name=cname,
                        qualified_name=cname,
                        start_line=s_ln,
                        start_column=s_col,
                        end_line=max(s_ln, e_ln),
                        end_column=e_col,
                        signature=content[m.start() : brace_open].strip()[:200],
                        visibility=m.group(1) or Visibility.PUBLIC.value,
                        is_exported=1,
                        extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                        parent_temp_id=mod_temp,
                    )
                )
                for mm in cls._JAVA_METHOD_RE.finditer(masked[brace_open + 1 : brace_close]):
                    mname = mm.group(3)
                    if mname in {"if", "for", "while", "switch", "catch", "return", "new"}:
                        continue
                    abs_start = brace_open + 1 + mm.start()
                    p_open = brace_open + 1 + mm.end() - 1
                    p_close = _find_matching_paren(masked, p_open)
                    if p_close == -1:
                        continue
                    mb_open = masked.find("{", p_close, brace_close)
                    if mb_open == -1:
                        continue
                    mb_close = _find_matching_brace(masked, mb_open)
                    if mb_close == -1:
                        mb_close = brace_close
                    ms_ln, ms_col = _offset_to_line_col(line_starts, abs_start)
                    me_ln, me_col = _offset_to_line_col(line_starts, mb_close)
                    mtid = next_id()
                    pre_ctx = content[max(0, abs_start - 120) : abs_start]
                    is_route = any(
                        ann in pre_ctx
                        for ann in ("@GetMapping", "@PostMapping", "@PutMapping", "@DeleteMapping", "@PatchMapping", "@RequestMapping")
                    )
                    symbols.append(
                        _ParsedSymbol(
                            temp_id=mtid,
                            symbol_type=SymbolType.ROUTE_HANDLER.value if is_route else SymbolType.METHOD.value,
                            name=mname,
                            qualified_name=f"{cname}.{mname}",
                            start_line=ms_ln,
                            start_column=ms_col,
                            end_line=max(ms_ln, me_ln),
                            end_column=me_col,
                            signature=content[abs_start : p_close + 1].strip()[:200],
                            return_type=mm.group(2),
                            visibility=mm.group(1) or Visibility.PUBLIC.value,
                            is_exported=1 if (mm.group(1) or "public") == "public" else 0,
                            extraction_status=ExtractionStatus.PARSER_CONFIRMED.value,
                            parent_temp_id=tid,
                            parameters=_parse_js_ts_params(content[p_open + 1 : p_close]),
                        )
                    )

        return _FileParseOutput(
            language=language,
            framework_hint=framework,
            parser_name=f"phoenix_{language}_parser",
            parse_status=ParseStatus.SUCCESS.value,
            line_count=line_count,
            is_minified=0,
            symbols=symbols,
            relationships=relations,
        )


def parse_source_content(content: str, rel_path: str) -> _FileParseOutput:
    """Parse source text into structural symbols and relationships without executing code."""
    language = detect_language(rel_path, content)
    line_count = len(content.splitlines())
    is_min = _detect_minified(rel_path, content)
    framework = detect_framework(language, content, rel_path)

    if language == "python":
        return _PythonAstParser.parse(content, rel_path)
    if language in {"javascript", "typescript"}:
        return _JsTsStructuralParser.parse(content, rel_path, language)
    if language in {"php", "java"}:
        return _PhpJavaParser.parse(content, rel_path, language)
    if language == "html":
        mod_name = Path(rel_path).name
        symbols = [
            _ParsedSymbol(
                temp_id="sym_module",
                symbol_type=SymbolType.MODULE.value,
                name=mod_name,
                qualified_name=mod_name,
                start_line=1,
                start_column=1,
                end_line=max(1, line_count),
                end_column=1,
                signature=f"html {mod_name}",
                is_exported=1,
                extraction_status=ExtractionStatus.PARTIAL.value,
            )
        ]
        # Extract inline script functions if present
        inline_re = re.compile(r"<script\b[^>]*>([\s\S]*?)</script>", re.IGNORECASE)
        for idx, m in enumerate(inline_re.finditer(content)):
            inner = m.group(1).strip()
            if inner:
                parsed_js = _JsTsStructuralParser.parse(inner, f"{rel_path}#script{idx}", "javascript")
                offset_line = content[: m.start(1)].count("\n")
                for s in parsed_js.symbols:
                    if s.symbol_type == SymbolType.MODULE.value:
                        continue
                    s.temp_id = f"html_js_{idx}_{s.temp_id}"
                    s.parent_temp_id = "sym_module"
                    s.start_line += offset_line
                    s.end_line += offset_line
                    symbols.append(s)
        return _FileParseOutput(
            language="html",
            framework_hint=framework,
            parser_name="phoenix_html_parser",
            parse_status=ParseStatus.SUCCESS.value,
            line_count=line_count,
            is_minified=is_min,
            symbols=symbols,
        )
    if language in {"css", "json"}:
        status = ParseStatus.SUCCESS.value
        if language == "json":
            try:
                json.loads(content)
            except Exception:
                status = ParseStatus.PARTIAL.value
        return _FileParseOutput(
            language=language,
            framework_hint=framework,
            parser_name=f"phoenix_{language}_parser",
            parse_status=status,
            line_count=line_count,
            is_minified=is_min,
        )

    return _FileParseOutput(
        language=language,
        framework_hint=framework,
        parser_name="phoenix_generic_parser",
        parse_status=ParseStatus.UNSUPPORTED.value,
        line_count=line_count,
        is_minified=is_min,
    )


class CodeIntelligenceService:
    """Multi-language code indexer extracting symbols, parameters, relationships, and FTS5 entries."""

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

    def _state_file_path(self, project_id: str, version_id: str) -> Path:
        return self.storage.resolve_version_path(
            project_id, version_id, "derived/parsed/code_index_state.json"
        )

    def _load_index_state(self, project_id: str, version_id: str) -> dict[str, str]:
        p = self._state_file_path(project_id, version_id)
        if not p.is_file():
            return {}
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items()}
        except Exception:
            pass
        return {}

    def _save_index_state(self, project_id: str, version_id: str, state: dict[str, str]) -> None:
        p = self._state_file_path(project_id, version_id)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    def analyze_version(
        self,
        project_id: str,
        version_id: str,
        *,
        rebuild: bool = False,
        token: CancellationToken | None = None,
        task_ctx: TaskContext | None = None,
    ) -> dict[str, Any]:
        """Index source files and extracted source-map sources into code intelligence tables."""
        self.projects.get_version(project_id, version_id)
        run_id = str(uuid.uuid4())
        started_at = utc_now_iso()

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO analysis_runs (
                    id, project_id, project_version_id, analysis_type, tool_name,
                    tool_version, ruleset_version, status, started_at
                ) VALUES (?, ?, ?, 'parse', 'phoenix_code_intel', ?, ?, ?, ?)
                """,
                (run_id, project_id, version_id, PARSER_VERSION, PARSER_VERSION, RunStatus.RUNNING.value, started_at),
            )

        try:
            prev_state = {} if rebuild else self._load_index_state(project_id, version_id)
            next_state: dict[str, str] = {}

            artifact_rows = self.db.fetch_all(
                """
                SELECT * FROM artifacts
                WHERE project_id = ?
                  AND project_version_id = ?
                  AND is_sensitive = 0
                  AND is_excluded_from_analysis = 0
                  AND relative_path IS NOT NULL
                  AND artifact_type IN ('source_file', 'javascript', 'html', 'stylesheet', 'manifest')
                ORDER BY relative_path ASC
                """,
                (project_id, version_id),
            )

            # Map generated extracted artifacts to their .map artifact if available
            rel_rows = self.db.fetch_all(
                """
                SELECT ar.from_artifact_id, ar.to_artifact_id
                FROM artifact_relationships ar
                JOIN artifacts a ON a.id = ar.from_artifact_id
                WHERE a.project_version_id = ?
                  AND ar.relationship_type = ?
                """,
                (version_id, ArtifactRelationshipType.GENERATED_FROM.value),
            )
            source_map_by_artifact = {r["from_artifact_id"]: r["to_artifact_id"] for r in rel_rows}

            if rebuild:
                with self.db.write_transaction() as conn:
                    # Remove existing symbol FTS entries for this version
                    conn.execute(
                        """
                        DELETE FROM search_index_fts
                        WHERE project_version_id = ? AND entity_type = 'symbol'
                        """,
                        (version_id,),
                    )
                    conn.execute(
                        """
                        DELETE FROM source_files
                        WHERE artifact_id IN (
                            SELECT id FROM artifacts WHERE project_version_id = ?
                        )
                        """,
                        (version_id,),
                    )

            indexed_count = 0
            skipped_unchanged = 0
            symbols_count = 0
            relationships_count = 0

            existing_sf_rows = self.db.fetch_all(
                """
                SELECT sf.id, sf.artifact_id
                FROM source_files sf
                JOIN artifacts a ON a.id = sf.artifact_id
                WHERE a.project_version_id = ?
                """,
                (version_id,),
            )
            existing_sf_by_art = {r["artifact_id"]: r["id"] for r in existing_sf_rows}

            total = max(1, len(artifact_rows))
            for idx, art in enumerate(artifact_rows):
                if token:
                    token.raise_if_cancelled()

                art_id = art["id"]
                rel_path = art["relative_path"]
                sha = art["sha256"] or ""

                if not rebuild and sha and prev_state.get(art_id) == sha and art_id in existing_sf_by_art:
                    next_state[art_id] = sha
                    skipped_unchanged += 1
                    continue

                # Choose beautified copy for minified JS without valid source map while anchoring source_file to art_id
                parse_rel = rel_path
                used_beautified = False
                if (
                    art["artifact_type"] == "javascript"
                    and art["deobfuscated_relative_path"]
                    and art["source_map_status"] != SourceMapStatus.RETRIEVED_VALID.value
                ):
                    try:
                        deobf_abs = self.storage.resolve_version_path(
                            project_id, version_id, art["deobfuscated_relative_path"]
                        )
                        if deobf_abs.is_file():
                            parse_rel = art["deobfuscated_relative_path"]
                            used_beautified = True
                    except Exception:
                        pass

                file_path = self.storage.resolve_version_path(project_id, version_id, parse_rel)
                if not file_path.is_file():
                    continue
                raw_bytes = file_path.read_bytes()
                if b"\x00" in raw_bytes[:2048]:
                    continue
                content = raw_bytes.decode("utf-8", errors="replace")

                parsed = parse_source_content(content, rel_path)
                is_generated = (
                    1
                    if (
                        art["provenance_type"] == ProvenanceType.GENERATED.value
                        or "source-maps/extracted/" in rel_path.replace("\\", "/")
                    )
                    else 0
                )
                sf_id = existing_sf_by_art.get(art_id) or str(uuid.uuid4())
                now = utc_now_iso()

                with self.db.write_transaction() as conn:
                    # Clean old symbols for this artifact if re-indexing incrementally
                    if art_id in existing_sf_by_art:
                        old_sym_ids = [
                            r["id"]
                            for r in conn.execute(
                                "SELECT id FROM code_symbols WHERE source_file_id = ?", (sf_id,)
                            ).fetchall()
                        ]
                        for osid in old_sym_ids:
                            self.fts.delete_entry(
                                conn,
                                project_version_id=version_id,
                                entity_type="symbol",
                                entity_id=osid,
                            )
                        conn.execute("DELETE FROM source_files WHERE id = ?", (sf_id,))

                    conn.execute(
                        """
                        INSERT INTO source_files (
                            id, artifact_id, language, framework_hint, parser_name,
                            parser_version, parse_status, line_count, is_generated,
                            is_minified, source_map_artifact_id, last_indexed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            sf_id,
                            art_id,
                            parsed.language,
                            parsed.framework_hint,
                            parsed.parser_name,
                            PARSER_VERSION,
                            parsed.parse_status,
                            parsed.line_count,
                            is_generated,
                            parsed.is_minified,
                            source_map_by_artifact.get(art_id),
                            now,
                        ),
                    )

                    temp_to_real: dict[str, str] = {}
                    for sym in parsed.symbols:
                        real_sym_id = str(uuid.uuid4())
                        temp_to_real[sym.temp_id] = real_sym_id

                    for sym in parsed.symbols:
                        real_sym_id = temp_to_real[sym.temp_id]
                        parent_real_id = (
                            temp_to_real.get(sym.parent_temp_id) if sym.parent_temp_id else None
                        )
                        meta = dict(sym.parser_metadata)
                        if used_beautified:
                            meta["parsed_from_beautified"] = True
                        conn.execute(
                            """
                            INSERT INTO code_symbols (
                                id, source_file_id, parent_symbol_id, symbol_type,
                                name, qualified_name, start_line, start_column,
                                end_line, end_column, signature, return_type,
                                visibility, is_async, is_exported, extraction_status,
                                parser_metadata_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                real_sym_id,
                                sf_id,
                                parent_real_id,
                                sym.symbol_type,
                                sym.name,
                                sym.qualified_name,
                                sym.start_line,
                                sym.start_column,
                                max(sym.start_line, sym.end_line),
                                sym.end_column,
                                sym.signature,
                                sym.return_type,
                                sym.visibility,
                                sym.is_async,
                                sym.is_exported,
                                sym.extraction_status,
                                json.dumps(redact_secrets(meta)) if meta else None,
                            ),
                        )
                        symbols_count += 1

                        for param in sym.parameters:
                            conn.execute(
                                """
                                INSERT INTO symbol_parameters (
                                    id, symbol_id, position, name, type_annotation,
                                    default_value, is_optional, is_rest, source_status
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    str(uuid.uuid4()),
                                    real_sym_id,
                                    param.position,
                                    param.name,
                                    param.type_annotation,
                                    str(redact_secrets(param.default_value))
                                    if param.default_value is not None
                                    else None,
                                    param.is_optional,
                                    param.is_rest,
                                    param.source_status,
                                ),
                            )

                        self.fts.upsert_entry(
                            conn,
                            project_version_id=version_id,
                            entity_type="symbol",
                            entity_id=real_sym_id,
                            path_or_route=rel_path,
                            symbol_or_title=sym.qualified_name or sym.name,
                            excerpt=sym.signature or sym.name,
                        )

                    for rel in parsed.relationships:
                        from_real = temp_to_real.get(rel.from_temp_id)
                        if not from_real:
                            continue
                        to_real = temp_to_real.get(rel.to_temp_id) if rel.to_temp_id else None
                        conn.execute(
                            """
                            INSERT INTO symbol_relationships (
                                id, from_symbol_id, to_symbol_id, relationship_type,
                                target_name, source_file_id, line_number,
                                resolution_status, evidence_type, confidence
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                str(uuid.uuid4()),
                                from_real,
                                to_real,
                                rel.relationship_type,
                                rel.target_name,
                                sf_id,
                                rel.line_number,
                                rel.resolution_status,
                                rel.evidence_type,
                                rel.confidence,
                            ),
                        )
                        relationships_count += 1

                next_state[art_id] = sha
                indexed_count += 1
                if task_ctx and idx % 10 == 0:
                    task_ctx.update_progress(
                        10 + int(85 * (idx + 1) / total),
                        f"Indexed {indexed_count} source files",
                    )

            # Cross-file call/import resolution pass
            cross_resolved = self._resolve_cross_file_relationships(version_id)
            self._save_index_state(project_id, version_id, next_state)

            summary = {
                "files_indexed": indexed_count,
                "files_skipped_unchanged": skipped_unchanged,
                "symbols_extracted": symbols_count,
                "relationships_extracted": relationships_count,
                "cross_file_resolved": cross_resolved,
                "tree_sitter_available": TreeSitterAdapter.is_available(),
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

    def _resolve_cross_file_relationships(self, version_id: str) -> int:
        """Resolve unresolved symbol_relationships against exported symbols in the same version."""
        sym_rows = self.db.fetch_all(
            """
            SELECT cs.id, cs.name, cs.qualified_name, cs.is_exported, cs.symbol_type
            FROM code_symbols cs
            JOIN source_files sf ON sf.id = cs.source_file_id
            JOIN artifacts a ON a.id = sf.artifact_id
            WHERE a.project_version_id = ?
              AND cs.symbol_type != 'module'
            """,
            (version_id,),
        )
        by_name: dict[str, list[str]] = {}
        for r in sym_rows:
            by_name.setdefault(r["name"], []).append(r["id"])
            if r["qualified_name"]:
                by_name.setdefault(r["qualified_name"], []).append(r["id"])

        unresolved = self.db.fetch_all(
            """
            SELECT sr.id, sr.target_name, sr.relationship_type
            FROM symbol_relationships sr
            JOIN source_files sf ON sf.id = sr.source_file_id
            JOIN artifacts a ON a.id = sf.artifact_id
            WHERE a.project_version_id = ?
              AND sr.to_symbol_id IS NULL
              AND sr.target_name IS NOT NULL
              AND sr.relationship_type IN ('calls', 'extends', 'implements')
            """,
            (version_id,),
        )
        resolved_count = 0
        updates: list[tuple[str, str, float, str]] = []
        for rel in unresolved:
            tname = rel["target_name"]
            if not tname or tname.startswith("<dynamic"):
                continue
            candidates = by_name.get(tname) or by_name.get(tname.split(".")[-1], [])
            if len(candidates) == 1:
                updates.append((candidates[0], ResolutionStatus.RESOLVED.value, 0.85, rel["id"]))
                resolved_count += 1
        if updates:
            with self.db.write_transaction() as conn:
                for to_id, res_status, conf, rel_id in updates:
                    conn.execute(
                        """
                        UPDATE symbol_relationships
                        SET to_symbol_id = ?, resolution_status = ?, confidence = ?
                        WHERE id = ?
                        """,
                        (to_id, res_status, conf, rel_id),
                    )
        return resolved_count

    def list_source_files(self, project_id: str, version_id: str) -> list[dict[str, Any]]:
        self.projects.get_version(project_id, version_id)
        rows = self.db.fetch_all(
            """
            SELECT sf.*, a.relative_path, a.provenance_type
            FROM source_files sf
            JOIN artifacts a ON a.id = sf.artifact_id
            WHERE a.project_id = ? AND a.project_version_id = ?
            ORDER BY a.relative_path ASC
            """,
            (project_id, version_id),
        )
        return [
            {
                **SourceFile(
                    id=r["id"],
                    artifact_id=r["artifact_id"],
                    language=r["language"],
                    framework_hint=r["framework_hint"],
                    parser_name=r["parser_name"],
                    parser_version=r["parser_version"],
                    parse_status=r["parse_status"],
                    line_count=r["line_count"],
                    is_generated=int(r["is_generated"]),
                    is_minified=int(r["is_minified"]),
                    source_map_artifact_id=r["source_map_artifact_id"],
                    last_indexed_at=r["last_indexed_at"],
                ).to_dict(),
                "relative_path": r["relative_path"],
                "provenance_type": r["provenance_type"],
            }
            for r in rows
        ]

    def list_symbols(
        self,
        project_id: str,
        version_id: str,
        *,
        file_path: str | None = None,
        query: str | None = None,
        symbol_type: str | None = None,
    ) -> dict[str, Any]:
        """List extracted code symbols and relationships matching API_CONTRACT.md."""
        self.projects.get_version(project_id, version_id)
        clauses = ["a.project_id = ?", "a.project_version_id = ?"]
        params: list[Any] = [project_id, version_id]

        if file_path:
            clauses.append("a.relative_path = ?")
            params.append(file_path.strip().replace("\\", "/"))
        if symbol_type:
            clauses.append("cs.symbol_type = ?")
            params.append(symbol_type.strip())
        if query:
            clauses.append("(cs.name LIKE ? OR cs.qualified_name LIKE ?)")
            like = f"%{query.strip()}%"
            params.extend([like, like])

        where_sql = " AND ".join(clauses)
        sym_rows = self.db.fetch_all(
            f"""
            SELECT cs.*, a.relative_path, sf.language
            FROM code_symbols cs
            JOIN source_files sf ON sf.id = cs.source_file_id
            JOIN artifacts a ON a.id = sf.artifact_id
            WHERE {where_sql}
            ORDER BY a.relative_path ASC, cs.start_line ASC
            """,
            tuple(params),
        )

        sym_ids = [r["id"] for r in sym_rows]
        params_by_sym: dict[str, list[dict[str, Any]]] = {}
        if sym_ids:
            placeholders = ",".join("?" for _ in sym_ids)
            p_rows = self.db.fetch_all(
                f"""
                SELECT * FROM symbol_parameters
                WHERE symbol_id IN ({placeholders})
                ORDER BY symbol_id, position ASC
                """,
                tuple(sym_ids),
            )
            for pr in p_rows:
                params_by_sym.setdefault(pr["symbol_id"], []).append(
                    SymbolParameter(
                        id=pr["id"],
                        symbol_id=pr["symbol_id"],
                        position=int(pr["position"]),
                        name=pr["name"],
                        type_annotation=pr["type_annotation"],
                        default_value=pr["default_value"],
                        is_optional=int(pr["is_optional"]),
                        is_rest=int(pr["is_rest"]),
                        source_status=pr["source_status"],
                    ).to_dict()
                )

        symbols_out: list[dict[str, Any]] = []
        for r in sym_rows:
            sym_dict = CodeSymbol(
                id=r["id"],
                source_file_id=r["source_file_id"],
                parent_symbol_id=r["parent_symbol_id"],
                symbol_type=r["symbol_type"],
                name=r["name"],
                qualified_name=r["qualified_name"],
                start_line=int(r["start_line"]),
                start_column=r["start_column"],
                end_line=int(r["end_line"]),
                end_column=r["end_column"],
                signature=r["signature"],
                return_type=r["return_type"],
                visibility=r["visibility"],
                is_async=int(r["is_async"]),
                is_exported=int(r["is_exported"]),
                extraction_status=r["extraction_status"],
                parser_metadata_json=r["parser_metadata_json"],
            ).to_dict()
            sym_dict["relative_path"] = r["relative_path"]
            sym_dict["language"] = r["language"]
            sym_dict["parameters"] = params_by_sym.get(r["id"], [])
            symbols_out.append(sym_dict)

        rel_out = self._fetch_relationships(project_id, version_id, symbol_ids=sym_ids if file_path or query or symbol_type else None)
        return {"symbols": symbols_out, "relationships": rel_out}

    def get_call_graph(
        self,
        project_id: str,
        version_id: str,
        *,
        symbol_id: str | None = None,
    ) -> dict[str, Any]:
        """Return symbols and call/inheritance/route relationships for call-graph visualization."""
        self.projects.get_version(project_id, version_id)
        if symbol_id is not None:
            exists = self.db.fetch_one(
                """
                SELECT cs.id
                FROM code_symbols cs
                JOIN source_files sf ON sf.id = cs.source_file_id
                JOIN artifacts a ON a.id = sf.artifact_id
                WHERE cs.id = ? AND a.project_id = ? AND a.project_version_id = ?
                """,
                (symbol_id, project_id, version_id),
            )
            if exists is None:
                raise NotFoundError(f"Symbol {symbol_id!r} was not found in version {version_id!r}.")
            rels = self.db.fetch_all(
                """
                SELECT sr.*
                FROM symbol_relationships sr
                JOIN source_files sf ON sf.id = sr.source_file_id
                JOIN artifacts a ON a.id = sf.artifact_id
                WHERE a.project_version_id = ?
                  AND (sr.from_symbol_id = ? OR sr.to_symbol_id = ?)
                ORDER BY sr.line_number ASC
                """,
                (version_id, symbol_id, symbol_id),
            )
            involved_ids = {symbol_id}
            for r in rels:
                involved_ids.add(r["from_symbol_id"])
                if r["to_symbol_id"]:
                    involved_ids.add(r["to_symbol_id"])
            all_data = self.list_symbols(project_id, version_id)
            filtered_syms = [s for s in all_data["symbols"] if s["id"] in involved_ids]
            filtered_rels = [
                SymbolRelationship(
                    id=r["id"],
                    from_symbol_id=r["from_symbol_id"],
                    to_symbol_id=r["to_symbol_id"],
                    relationship_type=r["relationship_type"],
                    target_name=r["target_name"],
                    source_file_id=r["source_file_id"],
                    line_number=r["line_number"],
                    resolution_status=r["resolution_status"],
                    evidence_type=r["evidence_type"],
                    confidence=r["confidence"],
                ).to_dict()
                for r in rels
            ]
            return {"symbols": filtered_syms, "relationships": filtered_rels}

        return self.list_symbols(project_id, version_id)

    def _fetch_relationships(
        self,
        project_id: str,
        version_id: str,
        *,
        symbol_ids: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        if symbol_ids is not None:
            if not symbol_ids:
                return []
            placeholders = ",".join("?" for _ in symbol_ids)
            rows = self.db.fetch_all(
                f"""
                SELECT sr.*
                FROM symbol_relationships sr
                JOIN source_files sf ON sf.id = sr.source_file_id
                JOIN artifacts a ON a.id = sf.artifact_id
                WHERE a.project_id = ? AND a.project_version_id = ?
                  AND (sr.from_symbol_id IN ({placeholders}) OR sr.to_symbol_id IN ({placeholders}))
                ORDER BY sr.line_number ASC
                """,
                (project_id, version_id, *symbol_ids, *symbol_ids),
            )
        else:
            rows = self.db.fetch_all(
                """
                SELECT sr.*
                FROM symbol_relationships sr
                JOIN source_files sf ON sf.id = sr.source_file_id
                JOIN artifacts a ON a.id = sf.artifact_id
                WHERE a.project_id = ? AND a.project_version_id = ?
                ORDER BY sr.line_number ASC
                """,
                (project_id, version_id),
            )
        return [
            SymbolRelationship(
                id=r["id"],
                from_symbol_id=r["from_symbol_id"],
                to_symbol_id=r["to_symbol_id"],
                relationship_type=r["relationship_type"],
                target_name=r["target_name"],
                source_file_id=r["source_file_id"],
                line_number=r["line_number"],
                resolution_status=r["resolution_status"],
                evidence_type=r["evidence_type"],
                confidence=r["confidence"],
            ).to_dict()
            for r in rows
        ]
