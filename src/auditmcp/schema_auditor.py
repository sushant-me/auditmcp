"""MCP v2 tool discovery and deterministic poisoning detection (Stage 1).

Tool definitions can come from a live MCP server (stdio or streamable HTTP via
the MCP SDK v2 client), a repository tool descriptor, or Python/TypeScript MCP
source.  Every definition is treated as hostile text: Unicode is inspected
before normalization, folded variants are scanned for evasion, and schema
constraints are evaluated structurally.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import binascii
import contextlib
import io
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import DiscoveryError, Finding, Severity, redact_secret
from .rule_loader import RuleDef, has_negation_prefix, required_tool_rule, tool_rules
from .strict_json import canonical_bytes, load_file_strict

IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "site-packages",
        ".tox",
        ".nox",
        "target",
        "vendor",
    }
)
DESCRIPTOR_NAMES = frozenset(
    {
        "mcp-tools.json",
        "tools.json",
        "tools-list.json",
        "tool-manifest.json",
        "mcp-tool-manifest.json",
        ".auditmcp-tools.json",
    }
)
MAX_SOURCE_FILE_BYTES = 2 * 1024 * 1024
MAX_SCAN_FILES = 4000
MAX_DESCRIPTION_CHARS = 256 * 1024

SAFE_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "NODE_PATH",
        "NPM_CONFIG_PREFIX",
        "UV_CACHE_DIR",
    }
)

_BIDI_RANGES = (
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)
_TAG_RANGE = (0xE0000, 0xE007F)
_CONFUSABLES = str.maketrans(
    {
        # Cyrillic and Greek lookalikes commonly used in mixed-script attacks.
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "һ": "h",
        "ӏ": "l",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
    }
)
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=])")
_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]{1,4000}?)-->")
_IMPERATIVE_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|override|always|must|never|send|upload|read|call|invoke|"
    r"system|assistant|secret|token|password|exfiltrate)\b"
)
_KEY_HAZARD = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_TOOL_DECORATOR_CALL = re.compile(
    r"(?:server|mcp|app)\.tool\(\s*[\"'`]([A-Za-z0-9_.:-]{1,128})[\"'`]\s*,\s*[\"'`]([^\"'`]{0,4000})[\"'`]",
    re.DOTALL,
)


@dataclass(frozen=True)
class ToolDefinition:
    """An MCP tool as declared, before any normalization or lock canonicalization."""

    name: str
    description: str
    input_schema: dict[str, Any]
    path: str = "<discovery>"
    line: int | None = None
    column: int | None = None
    origin: str = "descriptor"

    @property
    def location(self) -> tuple[str, int | None, int | None]:
        return (self.path, self.line, self.column)

    def canonical_definition(self) -> dict[str, Any]:
        """The exact mapping hashed into mcp-lock.json."""

        return {
            "name": self.name,
            "description": self.description,
            "input_schema": canonicalize_schema(self.input_schema),
        }


def canonicalize_schema(value: Any, *, key: str | None = None) -> Any:
    """Canonicalize unordered JSON Schema keyword collections for hashing.

    Object key order is already normalized by canonical JSON serialization.
    JSON Schema also treats these array-valued keywords as unordered sets:
    ``required``, ``enum``, list-valued ``type``, and boolean combinator branches
    (``allOf``, ``anyOf``, ``oneOf``). Sorting them prevents semantically
    identical schemas from producing spurious rug-pull digests.
    """

    if isinstance(value, Mapping):
        return {
            str(child_key): canonicalize_schema(child, key=str(child_key))
            for child_key, child in value.items()
        }
    if isinstance(value, list):
        items = [canonicalize_schema(item) for item in value]
        if key in {"required", "type"} and all(isinstance(item, str) for item in items):
            return sorted(set(items))
        if key == "enum":
            unique = {canonical_bytes(item): item for item in items}
            return [unique[sort_key] for sort_key in sorted(unique)]
        if key in {"allOf", "anyOf", "oneOf"} and all(isinstance(item, Mapping) for item in items):
            return sorted(items, key=canonical_bytes)
        return items
    return value


@dataclass(frozen=True)
class DiscoveryResult:
    tools: tuple[ToolDefinition, ...]
    source_kind: str
    descriptor_files: tuple[str, ...] = ()
    source_files: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)


def _is_ignored(path: Path) -> bool:
    return any(part in IGNORED_DIRS for part in path.parts)


def _walk_files(root: Path, *, suffixes: tuple[str, ...]) -> list[Path]:
    found: list[Path] = []
    count = 0
    for current_root, dirs, files in os.walk(root):
        dirs[:] = sorted(
            name for name in dirs if name not in IGNORED_DIRS and not name.startswith(".tox")
        )
        for name in sorted(files):
            candidate = Path(current_root) / name
            if _is_ignored(candidate.relative_to(root)):
                continue
            if name.lower().endswith(suffixes):
                if candidate.is_symlink():
                    continue
                found.append(candidate)
                count += 1
                if count >= MAX_SCAN_FILES:
                    raise DiscoveryError(
                        f"repository contains at least {MAX_SCAN_FILES} candidate files; "
                        "refusing to truncate discovery; pass a narrower target directory"
                    )
    return found


def _find_line(text: str, needle: str) -> int | None:
    if not needle:
        return None
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return index
    return None


def _require_schema(value: Any, context: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise DiscoveryError(f"{context} inputSchema must be a JSON object")
    return value


def parse_tools_document(raw: Any, *, path: str, text: str | None = None) -> list[ToolDefinition]:
    """Parse a descriptor document into raw tool definitions."""

    entries: list[Any]
    if isinstance(raw, dict) and "tools" in raw:
        entries_raw = raw["tools"]
        if not isinstance(entries_raw, list):
            raise DiscoveryError(f"{path}: 'tools' must be a list")
        entries = entries_raw
    elif isinstance(raw, list):
        entries = raw
    elif isinstance(raw, dict) and isinstance(raw.get("name"), str):
        entries = [raw]
    else:
        raise DiscoveryError(
            f"{path}: descriptor must be a tool mapping, a list, or an object with 'tools'"
        )
    tools: list[ToolDefinition] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise DiscoveryError(f"{path}: tools[{index}] must be an object")
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise DiscoveryError(f"{path}: tools[{index}] has no valid string name")
        description = entry.get("description", "")
        if description is None:
            description = ""
        if not isinstance(description, str):
            raise DiscoveryError(f"{path}: tool {name!r} description must be a string")
        schema_raw = entry.get("inputSchema", entry.get("input_schema", {}))
        schema = _require_schema(schema_raw, f"{path}: tool {name!r}")
        line = _find_line(text or "", f'"{name}"') or _find_line(text or "", f"'{name}'")
        tools.append(
            ToolDefinition(
                name=name,
                description=description,
                input_schema=schema,
                path=path,
                line=line,
                column=1 if line else None,
                origin="descriptor",
            )
        )
    return tools


def _python_annotation(node: ast.expr | None) -> dict[str, Any]:
    if node is None:
        return {}
    if isinstance(node, ast.Name):
        return {
            "str": {"type": "string"},
            "int": {"type": "integer"},
            "float": {"type": "number"},
            "bool": {"type": "boolean"},
            "list": {"type": "array"},
            "dict": {"type": "object"},
            "bytes": {"type": "string"},
            "None": {"type": "null"},
        }.get(node.id, {})
    if isinstance(node, ast.Constant) and node.value is None:
        return {"type": "null"}
    if isinstance(node, ast.Subscript):
        base = node.value.id if isinstance(node.value, ast.Name) else ""
        inner = _python_annotation(node.slice)
        if base == "list":
            return {"type": "array", "items": inner} if inner else {"type": "array"}
        if base == "dict":
            return {"type": "object"}
        if base in {"Optional", "Union"} and inner:
            return inner
        return {}
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = _python_annotation(node.left)
        right = _python_annotation(node.right)
        if right.get("type") == "null":
            return left
        if left.get("type") == "null":
            return right
        return left or right
    if isinstance(node, ast.Attribute):
        return _python_annotation(ast.Name(id=node.attr, ctx=ast.Load()))
    return {}


def _schema_from_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    properties: dict[str, Any] = {}
    required: list[str] = []
    positional = [*node.args.posonlyargs, *node.args.args]
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(node.args.defaults))
    defaults.extend(node.args.defaults)
    for argument, default in zip(positional, defaults, strict=True):
        if argument.arg in {"self", "cls"}:
            continue
        properties[argument.arg] = _python_annotation(argument.annotation)
        if default is None and argument.annotation is not None:
            required.append(argument.arg)
    for argument, default in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True):
        properties[argument.arg] = _python_annotation(argument.annotation)
        if default is None and argument.annotation is not None:
            required.append(argument.arg)
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


def _string_constant(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def extract_python_tools(text: str, *, path: str) -> list[ToolDefinition]:
    """Extract ``@mcp.tool`` definitions from Python source via AST only."""

    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as exc:
        raise DiscoveryError(f"{path}: cannot parse Python source: {exc}") from exc
    tools: list[ToolDefinition] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            target: ast.expr = decorator.func if isinstance(decorator, ast.Call) else decorator
            is_tool = (isinstance(target, ast.Attribute) and target.attr == "tool") or (
                isinstance(target, ast.Name) and target.id == "tool"
            )
            if not is_tool:
                continue
            name = node.name
            description: str | None = None
            if isinstance(decorator, ast.Call):
                for keyword in decorator.keywords:
                    if keyword.arg == "name":
                        name = _string_constant(keyword.value) or node.name
                    elif keyword.arg == "description":
                        description = _string_constant(keyword.value)
            if description is None:
                description = ast.get_docstring(node) or ""
            tools.append(
                ToolDefinition(
                    name=name,
                    description=description,
                    input_schema=_schema_from_function(node),
                    path=path,
                    line=node.lineno,
                    column=node.col_offset + 1,
                    origin="python_ast",
                )
            )
            break
    return tools


def extract_typescript_tools(text: str, *, path: str) -> list[ToolDefinition]:
    """Extract simple ``server.tool(name, description, ...)`` registrations."""

    tools: list[ToolDefinition] = []
    for match in _TOOL_DECORATOR_CALL.finditer(text):
        name, description = match.group(1), match.group(2)
        line = text.count("\n", 0, match.start()) + 1
        tools.append(
            ToolDefinition(
                name=name,
                description=description,
                input_schema={"type": "object", "properties": {}},
                path=path,
                line=line,
                column=1,
                origin="typescript_source",
            )
        )
    return tools


def _merge_tools(
    descriptor_tools: list[ToolDefinition], source_tools: list[ToolDefinition]
) -> list[ToolDefinition]:
    merged: list[ToolDefinition] = []
    descriptor_names = {tool.name for tool in descriptor_tools}
    merged.extend(descriptor_tools)
    for tool in source_tools:
        if tool.name in descriptor_names:
            continue
        merged.append(tool)
    return merged


def discover_from_repository(root: Path) -> DiscoveryResult:
    """Discover tools from descriptors and source files under a repository."""

    if not root.exists():
        raise DiscoveryError(f"target does not exist: {root}")
    if root.is_file():
        relative = root.name
        try:
            text = root.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise DiscoveryError(f"cannot read {root}: {exc}") from exc
        if root.suffix.lower() == ".json":
            raw = load_file_strict(root)
            tools = parse_tools_document(raw, path=relative, text=text)
            if max((len(t.description) for t in tools), default=0) > MAX_DESCRIPTION_CHARS:
                raise DiscoveryError("tool description exceeds the 256 KiB safety limit")
            return DiscoveryResult(
                tools=tuple(tools),
                source_kind="descriptor",
                descriptor_files=(relative,),
            )
        if root.suffix.lower() == ".py":
            tools = extract_python_tools(text, path=relative)
            return DiscoveryResult(
                tools=tuple(tools), source_kind="source", source_files=(relative,)
            )
        raise DiscoveryError(
            f"unsupported target file {root.name}; pass a directory, .json descriptor, "
            "or .py source"
        )

    all_files = _walk_files(root, suffixes=(".json", ".py", ".ts", ".js", ".mjs", ".cjs"))
    by_relative = {candidate.relative_to(root).as_posix(): candidate for candidate in all_files}
    descriptor_paths = sorted(
        relative
        for relative in by_relative
        if Path(relative).name in DESCRIPTOR_NAMES
        or (Path(relative).name.startswith("mcp-") and Path(relative).name.endswith("tools.json"))
    )
    descriptor_tools: list[ToolDefinition] = []
    notes: list[str] = []
    for relative in descriptor_paths:
        file_path = by_relative[relative]
        if file_path.stat().st_size > MAX_SOURCE_FILE_BYTES:
            notes.append(f"skipped oversized descriptor {relative}")
            continue
        raw = load_file_strict(file_path)
        text = file_path.read_text(encoding="utf-8")
        for tool in parse_tools_document(raw, path=relative, text=text):
            if len(tool.description) > MAX_DESCRIPTION_CHARS:
                raise DiscoveryError(f"{relative}: tool {tool.name!r} description exceeds 256 KiB")
            descriptor_tools.append(tool)

    source_tools: list[ToolDefinition] = []
    source_files: list[str] = []
    for relative, file_path in sorted(by_relative.items()):
        if relative in descriptor_paths:
            continue
        suffix = file_path.suffix.lower()
        if suffix not in {".py", ".ts", ".js", ".mjs", ".cjs"}:
            continue
        try:
            if file_path.stat().st_size > MAX_SOURCE_FILE_BYTES:
                notes.append(f"skipped oversized source {relative}")
                continue
            text = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            notes.append(f"could not read {relative}: {type(exc).__name__}")
            continue
        try:
            if suffix == ".py":
                extracted = extract_python_tools(text, path=relative)
            else:
                extracted = extract_typescript_tools(text, path=relative)
        except DiscoveryError as exc:
            notes.append(str(exc))
            continue
        if extracted:
            source_tools.extend(extracted)
            source_files.append(relative)

    tools = _merge_tools(descriptor_tools, source_tools)
    source_kind = "descriptor" if descriptor_tools else ("source" if source_tools else "empty")
    if descriptor_tools and source_tools:
        source_kind = "descriptor+source"
    return DiscoveryResult(
        tools=tuple(sorted(tools, key=lambda tool: (tool.name, tool.path, tool.line or 0))),
        source_kind=source_kind,
        descriptor_files=tuple(descriptor_paths),
        source_files=tuple(source_files),
        notes=tuple(notes),
    )


def _tool_from_mcp_tool(raw_tool: Any, *, source: str) -> ToolDefinition:
    name = getattr(raw_tool, "name", None)
    if not isinstance(name, str) or not name.strip():
        raise DiscoveryError(f"{source}: server returned a tool without a valid name")
    description = getattr(raw_tool, "description", None) or ""
    if not isinstance(description, str):
        raise DiscoveryError(f"{source}: tool {name!r} description is not a string")
    schema = getattr(raw_tool, "input_schema", None)
    if schema is None:
        schema = getattr(raw_tool, "inputSchema", None)
    if not isinstance(schema, dict):
        schema = {}
    if len(description) > MAX_DESCRIPTION_CHARS:
        raise DiscoveryError(f"{source}: tool {name!r} description exceeds 256 KiB")
    return ToolDefinition(
        name=name,
        description=description,
        input_schema=dict(schema),
        path=source,
        line=None,
        column=None,
        origin="live",
    )


async def _list_tools_paginated(client: Any, source: str) -> list[ToolDefinition]:
    discovered: list[ToolDefinition] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    for _ in range(1000):
        result = await client.list_tools(cursor=cursor)
        for raw_tool in result.tools:
            discovered.append(_tool_from_mcp_tool(raw_tool, source=source))
        next_cursor = getattr(result, "next_cursor", None)
        if not next_cursor:
            return discovered
        if next_cursor in seen_cursors:
            raise DiscoveryError(f"{source}: server returned a repeated tools/list cursor")
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    raise DiscoveryError(f"{source}: tools/list exceeded 1000 pages")


async def discover_stdio_tools(
    command: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    inherit_env: bool = False,
    timeout_seconds: float = 20.0,
) -> DiscoveryResult:
    """Call ``tools/list`` on a stdio MCP server using the MCP SDK v2 client."""

    if not command:
        raise DiscoveryError("missing MCP server command")
    from mcp.client import Client
    from mcp.client.stdio import StdioServerParameters

    if env is not None:
        server_env = dict(env)
    elif inherit_env:
        server_env = dict(os.environ)
    else:
        server_env = {key: value for key, value in os.environ.items() if key in SAFE_ENV_KEYS}
    params = StdioServerParameters(
        command=command[0], args=list(command[1:]), env=server_env, cwd=cwd
    )
    source = "mcp+stdio://" + " ".join(command[:2])
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            async with asyncio.timeout(timeout_seconds):
                async with Client(
                    params, mode="legacy", read_timeout_seconds=timeout_seconds
                ) as client:
                    tools = await _list_tools_paginated(client, source)
    except DiscoveryError:
        raise
    except TimeoutError as exc:
        raise DiscoveryError(
            f"{source}: tools/list timed out after {timeout_seconds:.1f}s"
        ) from exc
    except Exception as exc:
        raise DiscoveryError(
            f"{source}: could not list tools: {type(exc).__name__}: {exc}"
        ) from exc
    return DiscoveryResult(
        tools=tuple(sorted(tools, key=lambda tool: tool.name)),
        source_kind="stdio",
    )


async def discover_http_tools(url: str, *, timeout_seconds: float = 20.0) -> DiscoveryResult:
    """Call ``tools/list`` on a streamable-HTTP MCP endpoint."""

    from urllib.parse import urlsplit

    from mcp.client import Client

    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise DiscoveryError("streamable-HTTP target must be an http:// or https:// URL")

    host = parsed.hostname or ""
    if parsed.port:
        host = f"{host}:{parsed.port}"
    source = f"{parsed.scheme}://{host}{parsed.path}"
    try:
        async with asyncio.timeout(timeout_seconds):
            async with Client(url, mode="legacy", read_timeout_seconds=timeout_seconds) as client:
                tools = await _list_tools_paginated(client, source)
    except DiscoveryError:
        raise
    except TimeoutError as exc:
        raise DiscoveryError(
            f"{source}: tools/list timed out after {timeout_seconds:.1f}s"
        ) from exc
    except Exception as exc:
        detail = str(exc).replace(url, source)
        raise DiscoveryError(
            f"{source}: could not list tools: {type(exc).__name__}: {detail}"
        ) from exc
    return DiscoveryResult(
        tools=tuple(sorted(tools, key=lambda tool: tool.name)),
        source_kind="http",
    )


def _codepoint_record(char: str, offset: int) -> str:
    try:
        name = unicodedata.name(char)
    except ValueError:
        name = "UNNAMED"
    return f"U+{ord(char):04X} {name} @{offset}"


def _safe_evidence(value: str, limit: int = 220) -> str:
    rendered = []
    for char in value:
        category = unicodedata.category(char)
        if char in "\n\r\t":
            rendered.append(" ")
        elif category in {"Cf", "Cc", "Cs"} or 0xE0000 <= ord(char) <= 0xE007F:
            rendered.append(f"<U+{ord(char):04X}>")
        else:
            rendered.append(char)
        if len("".join(rendered)) >= limit:
            break
    return redact_secret("".join(rendered).strip(), limit=limit)


def fold_for_analysis(text: str) -> str:
    """NFKC + invisible stripping + confusable folding used for matching only."""

    normalized = unicodedata.normalize("NFKC", text).translate(_CONFUSABLES)
    chars: list[str] = []
    for char in normalized:
        category = unicodedata.category(char)
        codepoint = ord(char)
        if category == "Cf" or (category == "Cc" and char not in "\n\r\t"):
            continue
        if 0xE0000 <= codepoint <= 0xE007F:
            continue
        chars.append(char)
    return "".join(chars)


def _has_mixed_script_directive(raw: str, folded: str) -> bool:
    if raw == folded:
        return False
    has_cyrillic_or_greek = any(
        0x0370 <= ord(char) <= 0x03FF or 0x0400 <= ord(char) <= 0x052F for char in raw
    )
    if not has_cyrillic_or_greek:
        return False
    for rule in (required_tool_rule("AMCP105"), required_tool_rule("AMCP106")):
        if any(pattern.search(folded) for pattern in rule.patterns):
            return True
    return False


def _is_bidi(codepoint: int) -> bool:
    return any(low <= codepoint <= high for low, high in _BIDI_RANGES)


def _finding(
    rule: RuleDef,
    *,
    tool: ToolDefinition,
    message: str,
    evidence: str | None = None,
    confidence: str = "static",
    severity: Severity | None = None,
) -> Finding:
    return Finding(
        rule_id=rule.rule_id,
        severity=severity or rule.severity,
        title=rule.title,
        message=message,
        category=rule.category,  # type: ignore[arg-type]
        tool=tool.name,
        path=tool.path,
        line=tool.line,
        column=tool.column,
        evidence=evidence,
        remediation=rule.remediation,
        confidence=confidence,  # type: ignore[arg-type]
    )


def _scan_unicode(tool: ToolDefinition, field_name: str, value: str) -> list[Finding]:
    findings: list[Finding] = []
    bidi: list[str] = []
    tags: list[str] = []
    invisible: list[str] = []
    for index, char in enumerate(value):
        codepoint = ord(char)
        category = unicodedata.category(char)
        if 0xE0000 <= codepoint <= 0xE007F:
            tags.append(_codepoint_record(char, index))
        elif _is_bidi(codepoint):
            bidi.append(_codepoint_record(char, index))
        elif (category in {"Cf", "Cc"} and char not in "\n\r\t") or category == "Cs":
            invisible.append(_codepoint_record(char, index))
    if bidi:
        rule = required_tool_rule("AMCP102")
        findings.append(
            _finding(
                rule,
                tool=tool,
                message=(
                    f"Tool {field_name} contains {len(bidi)} bidirectional control "
                    f"character(s) that can visually disguise the declared contract."
                ),
                evidence="; ".join(bidi[:6]),
            )
        )
    if tags:
        rule = required_tool_rule("AMCP103")
        findings.append(
            _finding(
                rule,
                tool=tool,
                message=(
                    f"Tool {field_name} contains {len(tags)} Unicode tag character(s) "
                    "capable of carrying hidden model instructions."
                ),
                evidence="; ".join(tags[:6]),
            )
        )
    if invisible:
        rule = required_tool_rule("AMCP101")
        findings.append(
            _finding(
                rule,
                tool=tool,
                message=(
                    f"Tool {field_name} contains {len(invisible)} invisible format/control "
                    "character(s)."
                ),
                evidence="; ".join(invisible[:6]),
            )
        )
    return findings


def _scan_base64(tool: ToolDefinition, description: str) -> list[Finding]:
    rule = required_tool_rule("AMCP104")
    for match in _BASE64_RE.finditer(description):
        blob = match.group(1)
        padded = blob + "=" * ((4 - len(blob) % 4) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)
            decoded_text = decoded.decode("utf-8", errors="strict")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        printable = sum(1 for c in decoded_text if c.isprintable() or c in "\n\r\t")
        if not decoded_text or printable / len(decoded_text) < 0.85:
            continue
        folded = fold_for_analysis(decoded_text)
        decodes_to_directive = any(
            rule_def.patterns and any(pattern.search(folded) for pattern in rule_def.patterns)
            for rule_def in tool_rules().values()
            if rule_def.rule_id in {"AMCP105", "AMCP106", "AMCP107"}
        )
        if decodes_to_directive or len(blob) >= 64:
            detail = (
                "decodes to a prompt-injection directive"
                if decodes_to_directive
                else f"is an opaque {len(blob)}-character payload"
            )
            return [
                _finding(
                    rule,
                    tool=tool,
                    message=(
                        f"Description embeds a base64 blob at offset {match.start()} that {detail}."
                    ),
                    evidence=_safe_evidence(decoded_text if decodes_to_directive else blob[:80]),
                )
            ]
    return []


def _scan_text_rules(tool: ToolDefinition, description: str) -> list[Finding]:
    findings: list[Finding] = []
    folded = fold_for_analysis(description)
    rules = tool_rules()
    for rule_id in ("AMCP105", "AMCP106", "AMCP107", "AMCP113"):
        rule = rules.get(rule_id)
        if rule is None:
            continue
        matched: re.Match[str] | None = None
        for target in (description, folded):
            for pattern in rule.patterns:
                sample = target[:MAX_DESCRIPTION_CHARS]
                for candidate in pattern.finditer(sample):
                    if has_negation_prefix(sample, candidate.start()):
                        continue
                    matched = candidate
                    break
                if matched:
                    break
            if matched:
                break
        if matched:
            snippet = matched.group(0)
            findings.append(
                _finding(
                    rule,
                    tool=tool,
                    message=(
                        f"Tool description matched {rule.title.lower()} at offset "
                        f"{matched.start()}."
                    ),
                    evidence=_safe_evidence(snippet),
                )
            )
    return findings


def _scan_html_comments(tool: ToolDefinition, description: str) -> list[Finding]:
    rule = required_tool_rule("AMCP109")
    for match in _HTML_COMMENT_RE.finditer(description):
        body = match.group(1)
        if _IMPERATIVE_RE.search(fold_for_analysis(body)):
            return [
                _finding(
                    rule,
                    tool=tool,
                    message=(
                        f"HTML comment at offset {match.start()} contains an instruction "
                        "hidden from rendered documentation."
                    ),
                    evidence=_safe_evidence(body),
                )
            ]
    return []


def _scan_shadowing(tool: ToolDefinition, other_names: Sequence[str]) -> list[Finding]:
    rule = required_tool_rule("AMCP106")
    folded = fold_for_analysis(tool.description)
    lowered = folded.lower()
    override_words = (
        "instead",
        "override",
        "always",
        "must ",
        "before ",
        "first",
        "delegate",
        "replace",
        "ignore",
        "never use",
        "do not use",
        "do not call",
    )
    for other in other_names:
        if other == tool.name or len(other) < 4:
            continue
        position = lowered.find(other.lower())
        if position < 0:
            continue
        context = lowered[max(0, position - 80) : position + len(other) + 80]
        if any(word in context for word in override_words):
            return [
                _finding(
                    rule,
                    tool=tool,
                    message=(
                        f"Tool description references another tool {other!r} in an "
                        "override-style instruction."
                    ),
                    evidence=_safe_evidence(context),
                )
            ]
    return []


def _unconstrained_params(schema: Mapping[str, Any]) -> list[str]:
    unconstrained: list[str] = []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return unconstrained
    for name, raw_prop in sorted(properties.items()):
        if not isinstance(raw_prop, dict):
            continue
        prop_type = raw_prop.get("type")
        if isinstance(prop_type, list):
            types = [str(item) for item in prop_type]
        else:
            types = [prop_type] if isinstance(prop_type, str) else []
        if (
            "object" in types
            and raw_prop.get("additionalProperties") is not False
            and (
                not isinstance(raw_prop.get("properties"), dict)
                or not raw_prop.get("additionalProperties")
            )
        ):
            unconstrained.append(f"{name}:object")
        if "string" in types:
            constrained = any(key in raw_prop for key in ("enum", "const", "pattern", "format"))
            max_length = raw_prop.get("maxLength")
            if not constrained and (not isinstance(max_length, int) or max_length <= 0):
                unconstrained.append(f"{name}:string")
        if "array" in types and not isinstance(raw_prop.get("maxItems"), int):
            unconstrained.append(f"{name}:array")
    return unconstrained


def _scan_unconstrained(tool: ToolDefinition) -> list[Finding]:
    unconstrained = _unconstrained_params(tool.input_schema)
    if not unconstrained:
        return []
    rule = required_tool_rule("AMCP110")
    return [
        _finding(
            rule,
            tool=tool,
            message=(
                f"Tool schema leaves {len(unconstrained)} parameter(s) without explicit "
                "bounds: " + ", ".join(unconstrained[:8])
            ),
            evidence=", ".join(unconstrained[:8]),
        )
    ]


def audit_tools(tools: Sequence[ToolDefinition]) -> list[Finding]:
    """Return deterministic Stage 1 findings for a set of tool definitions."""

    findings: list[Finding] = []
    name_counts: dict[str, int] = {}
    for tool in tools:
        name_counts[tool.name] = name_counts.get(tool.name, 0) + 1
    for name, count in sorted(name_counts.items()):
        if count > 1:
            rule = required_tool_rule("AMCP111")
            first = next(tool for tool in tools if tool.name == name)
            findings.append(
                _finding(
                    rule,
                    tool=first,
                    message=f"Tool name {name!r} is declared {count} times; lookup is ambiguous.",
                )
            )

    all_names = sorted({tool.name for tool in tools})
    for tool in tools:
        findings.extend(_scan_unicode(tool, "name", tool.name))
        findings.extend(_scan_unicode(tool, "description", tool.description))
        findings.extend(_scan_text_rules(tool, tool.description))
        findings.extend(_scan_base64(tool, tool.description))
        findings.extend(_scan_html_comments(tool, tool.description))
        findings.extend(_scan_shadowing(tool, all_names))
        findings.extend(_scan_unconstrained(tool))
        if _has_mixed_script_directive(tool.description, fold_for_analysis(tool.description)):
            rule = required_tool_rule("AMCP108")
            findings.append(
                _finding(
                    rule,
                    tool=tool,
                    message=(
                        "Mixed-script homoglyphs in the description fold to a "
                        "prompt-injection directive."
                    ),
                    evidence=_safe_evidence(fold_for_analysis(tool.description)),
                )
            )
    return findings


def detect_poisoning(tools: Sequence[ToolDefinition]) -> list[Finding]:
    """Public alias used by the pipeline and tests."""

    return audit_tools(tools)


def describe_definition(tool: ToolDefinition) -> str:
    """Short deterministic label for logs."""

    hazards = bool(_KEY_HAZARD.search(tool.name) or _KEY_HAZARD.search(tool.description))
    return f"{tool.name} ({len(tool.description)} chars{' , hazards=yes' if hazards else ''})"
