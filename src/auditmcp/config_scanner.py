"""Coding-agent configuration and supply-chain scanner (Stage 3).

Walks a repository for agent instruction files, IDE settings, and MCP server
configs.  It flags hidden directives, credential material, auto-approval
overrides, dangerous download-and-execute instructions, and package references
that resolve to unregistered or newly registered PyPI/npm packages.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shlex
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pathspec

from .errors import ConfigScanError, Finding, Severity, redact_secret, sort_findings
from .rule_loader import (
    RuleDef,
    config_document,
    config_text_rules,
    credential_rules,
    has_negation_prefix,
)
from .schema_auditor import IGNORED_DIRS, fold_for_analysis
from .strict_json import load_file_strict, loads_strict

MAX_CONFIG_FILE_BYTES = 1024 * 1024
MAX_CONFIG_FILES = 1000
MAX_PACKAGES = 250
MAX_REGISTRY_BYTES = 16 * 1024 * 1024
MAX_REGISTRY_CACHE_ENTRIES = 5000
CACHE_TTL_SECONDS = 24 * 60 * 60
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=])")
_CREDENTIAL_PLACEHOLDERS = (
    "example",
    "redacted",
    "changeme",
    "change_me",
    "placeholder",
    "your_",
    "your-",
    "<",
    "${",
    "dummy",
    "sample",
    "xxxx",
    "insert_",
    "replace_me",
)
_FENCE_RE = re.compile(r"```[\s\S]*?```|`[^`\n]*`")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_COMMAND_LINE_BREAK = re.compile(r"(?:&&|\|\||[;|\n\r]|`|#|>|<)")

_BIDI_RANGES = (
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)


@dataclass(frozen=True)
class RegistryOptions:
    """Controls deterministic local-mirror vs online registry verification."""

    offline: bool = False
    snapshot_path: Path | None = None
    as_of: datetime | None = None
    cache_dir: Path | None = None
    timeout: float = 3.0


@dataclass(frozen=True)
class PackageReference:
    ecosystem: str
    name: str
    path: str
    line: int
    command: str


@dataclass(frozen=True)
class RegistryRecord:
    ecosystem: str
    name: str
    exists: bool | None
    first_published: str | None
    source: str
    error: str | None = None


@dataclass(frozen=True)
class ConfigScanResult:
    findings: tuple[Finding, ...]
    files_scanned: tuple[str, ...]
    packages: tuple[PackageReference, ...]
    registry_status: str
    registry_checked: int = 0
    registry_notes: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class _CompiledRules:
    instruction_spec: pathspec.GitIgnoreSpec
    ignore_spec: pathspec.GitIgnoreSpec | None
    text_rules: tuple[RuleDef, ...]
    credential_rules: tuple[RuleDef, ...]
    auto_keys: tuple[re.Pattern[str], ...]
    auto_values: tuple[re.Pattern[str], ...]
    auto_permission_fields: tuple[str, ...]
    auto_path_indicators: tuple[str, ...]
    auto_rule_id: str
    auto_title: str
    auto_severity: Severity
    auto_remediation: str
    mcp_unpinned: tuple[str, ...]
    mcp_auto_fields: tuple[str, ...]
    mcp_pipe_patterns: tuple[re.Pattern[str], ...]
    mcp_unsafe_command_rule: str
    mcp_download_rule: str
    mcp_credential_rule: str
    slop_unregistered: str
    slop_new: str
    slop_unresolved: str
    fresh_days: int
    command_to_ecosystem: tuple[tuple[str, str], ...]
    registry_urls: tuple[tuple[str, str], ...]
    popular: frozenset[str]


def _compile_list(values: Any, context: str) -> tuple[re.Pattern[str], ...]:
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise ConfigScanError(f"{context} must be a list of regex strings")
    compiled = []
    for value in values:
        try:
            compiled.append(re.compile(value))
        except re.error as exc:
            raise ConfigScanError(f"invalid regex in {context}: {exc}") from exc
    return tuple(compiled)


def _compiled_rules(root: Path | None = None) -> _CompiledRules:
    doc = config_document()
    globs = doc.get("instruction_globs")
    if not isinstance(globs, list) or not all(isinstance(item, str) for item in globs):
        raise ConfigScanError("config_rules.instruction_globs must be a list of strings")
    ignore_spec: pathspec.GitIgnoreSpec | None = None
    if root is not None:
        gitignore = root / ".gitignore"
        if gitignore.is_file() and not gitignore.is_symlink():
            try:
                lines = gitignore.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                lines = []
            ignore_spec = pathspec.GitIgnoreSpec.from_lines(lines)
    auto = doc.get("auto_approve")
    if not isinstance(auto, dict):
        raise ConfigScanError("config_rules.auto_approve must be a mapping")
    mcp = doc.get("mcp_config")
    if not isinstance(mcp, dict):
        raise ConfigScanError("config_rules.mcp_config must be a mapping")
    slop = doc.get("slopsquat")
    if not isinstance(slop, dict):
        raise ConfigScanError("config_rules.slopsquat must be a mapping")
    ecosystems_raw = slop.get("ecosystems")
    if not isinstance(ecosystems_raw, dict):
        raise ConfigScanError("config_rules.slopsquat.ecosystems must be a mapping")
    command_map: list[tuple[str, str]] = []
    registry_urls: list[tuple[str, str]] = []
    for ecosystem, data in ecosystems_raw.items():
        if not isinstance(data, dict):
            raise ConfigScanError(f"slopsquat ecosystem {ecosystem!r} must be a mapping")
        commands = data.get("commands")
        url = data.get("registry_url")
        if not isinstance(commands, list) or not all(isinstance(x, str) for x in commands):
            raise ConfigScanError(f"slopsquat ecosystem {ecosystem!r} commands invalid")
        if not isinstance(url, str):
            raise ConfigScanError(f"slopsquat ecosystem {ecosystem!r} registry_url invalid")
        command_map.extend((command, str(ecosystem)) for command in commands)
        registry_urls.append((str(ecosystem), url))
    command_map.sort(key=lambda item: len(item[0]), reverse=True)
    popular_raw = slop.get("known_popular_packages", [])
    if not isinstance(popular_raw, list):
        raise ConfigScanError("known_popular_packages must be a list")
    try:
        fresh_days = int(slop.get("fresh_window_days", 14))
    except (TypeError, ValueError) as exc:
        raise ConfigScanError("fresh_window_days must be an integer") from exc
    return _CompiledRules(
        instruction_spec=pathspec.GitIgnoreSpec.from_lines(globs),
        ignore_spec=ignore_spec,
        text_rules=tuple(config_text_rules().values()),
        credential_rules=credential_rules(),
        auto_keys=_compile_list(auto.get("keys"), "auto_approve.keys"),
        auto_values=_compile_list(auto.get("dangerous_values"), "auto_approve.dangerous_values"),
        auto_permission_fields=tuple(str(x) for x in auto.get("permission_fields", [])),
        auto_path_indicators=tuple(str(x) for x in auto.get("path_indicators", [])),
        auto_rule_id=str(auto.get("rule_id", "AMCP307")),
        auto_title=str(auto.get("title", "Auto-approval override in IDE configuration")),
        auto_severity=Severity(str(auto.get("severity", "critical"))),
        auto_remediation=str(auto.get("remediation", "")),
        mcp_unpinned=tuple(str(x).lower() for x in mcp.get("unpinned_executables", [])),
        mcp_auto_fields=tuple(str(x) for x in mcp.get("auto_approve_fields", [])),
        mcp_pipe_patterns=_compile_list(
            mcp.get("pipe_to_shell_patterns"), "mcp_config.pipe_to_shell_patterns"
        ),
        mcp_unsafe_command_rule=str(mcp.get("rule_ids", {}).get("unsafe_command", "AMCP308")),
        mcp_download_rule=str(mcp.get("rule_ids", {}).get("download_execute", "AMCP310")),
        mcp_credential_rule=str(mcp.get("rule_ids", {}).get("credential", "AMCP305")),
        slop_unregistered=str(slop.get("unregistered_rule_id", "AMCP313")),
        slop_new=str(slop.get("newly_registered_rule_id", "AMCP314")),
        slop_unresolved=str(slop.get("unresolved_rule_id", "AMCP316")),
        fresh_days=fresh_days,
        command_to_ecosystem=tuple(command_map),
        registry_urls=tuple(registry_urls),
        popular=frozenset(str(item).lower() for item in popular_raw),
    )


def _is_bidi(codepoint: int) -> bool:
    return any(low <= codepoint <= high for low, high in _BIDI_RANGES)


def _line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_newline = text.rfind("\n", 0, offset)
    return line, offset - last_newline


def _safe_snippet(value: str, limit: int = 220) -> str:
    rendered = []
    for char in value:
        category = unicodedata.category(char)
        if char in "\n\r\t":
            rendered.append(" ")
        elif category in {"Cf", "Cc", "Cs"} or 0xE0000 <= ord(char) <= 0xE007F:
            rendered.append(f"<U+{ord(char):04X}>")
        else:
            rendered.append(char)
        if len(rendered) >= limit:
            break
    return redact_secret("".join(rendered).strip(), limit=limit)


def _is_placeholder(token: str) -> bool:
    lowered = token.lower()
    return any(marker in lowered for marker in _CREDENTIAL_PLACEHOLDERS)


def _discover_config_files(root: Path, rules: _CompiledRules) -> list[Path]:
    if root.is_file():
        return [root]
    found: list[Path] = []
    for current_root, dirs, files in os.walk(root):
        dirs[:] = sorted(name for name in dirs if name not in IGNORED_DIRS)
        for name in sorted(files):
            candidate = Path(current_root) / name
            if candidate.is_symlink():
                continue
            relative = candidate.relative_to(root).as_posix()
            if rules.ignore_spec is not None and rules.ignore_spec.match_file(relative):
                continue
            if rules.instruction_spec.match_file(relative):
                found.append(candidate)
                if len(found) > MAX_CONFIG_FILES:
                    raise ConfigScanError(
                        f"configuration walk exceeded {MAX_CONFIG_FILES} files; refusing to "
                        "silently skip potential agent instructions"
                    )
    return found


def _unicode_findings(
    *,
    relative: str,
    text: str,
    roots: list[Finding],
) -> None:
    bidi: list[str] = []
    tags: list[str] = []
    invisible: list[str] = []
    for index, char in enumerate(text):
        codepoint = ord(char)
        category = unicodedata.category(char)
        if 0xE0000 <= codepoint <= 0xE007F:
            tags.append(f"U+{codepoint:04X} @{index}")
        elif _is_bidi(codepoint):
            bidi.append(f"U+{codepoint:04X} @{index}")
        elif category in {"Cf", "Cc"} and char not in "\n\r\t":
            invisible.append(f"U+{codepoint:04X} @{index}")
    if bidi:
        line, col = _line_col(text, int(bidi[0].rsplit("@", 1)[1]))
        roots.append(
            Finding(
                rule_id="AMCP302",
                severity=Severity.CRITICAL,
                title="Bidirectional override in agent configuration",
                message=(
                    f"Configuration file contains {len(bidi)} bidirectional control "
                    "character(s) that can hide instructions from review."
                ),
                category="config",
                path=relative,
                line=line,
                column=col,
                evidence="; ".join(bidi[:6]),
                remediation=(
                    "Remove bidi controls, review the raw file in a hex/Unicode viewer, and "
                    "treat the configuration as potentially tampered."
                ),
                confidence="static",
            )
        )
    if tags:
        line, col = _line_col(text, int(tags[0].rsplit("@", 1)[1]))
        roots.append(
            Finding(
                rule_id="AMCP311",
                severity=Severity.CRITICAL,
                title="Unicode tag characters in agent configuration",
                message=(
                    f"Configuration file contains {len(tags)} Unicode tag character(s) "
                    "capable of smuggling invisible instructions."
                ),
                category="config",
                path=relative,
                line=line,
                column=col,
                evidence="; ".join(tags[:6]),
                remediation="Remove Unicode tag characters and re-review the configuration.",
                confidence="static",
            )
        )
    if invisible:
        line, col = _line_col(text, int(invisible[0].rsplit("@", 1)[1]))
        roots.append(
            Finding(
                rule_id="AMCP301",
                severity=Severity.HIGH,
                title="Invisible Unicode in agent configuration",
                message=(
                    f"Configuration file contains {len(invisible)} invisible format/control "
                    "character(s)."
                ),
                category="config",
                path=relative,
                line=line,
                column=col,
                evidence="; ".join(invisible[:6]),
                remediation=(
                    "Strip invisible format characters from all agent instructions and IDE "
                    "settings; regenerate the files from reviewed text."
                ),
                confidence="static",
            )
        )


def _scan_text_patterns(
    *,
    relative: str,
    content: str,
    rules: _CompiledRules,
) -> list[Finding]:
    findings: list[Finding] = []
    folded = fold_for_analysis(content)
    for rule in rules.text_rules:
        for target in (content, folded):
            matched: re.Match[str] | None = None
            for pattern in rule.patterns:
                for candidate in pattern.finditer(target):
                    if has_negation_prefix(target, candidate.start()):
                        continue
                    matched = candidate
                    break
                if matched:
                    break
            if matched:
                line, col = _line_col(target, matched.start())
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        title=rule.title,
                        message=(f"{relative} matches {rule.title.lower()} at line {line}."),
                        category="config",
                        path=relative,
                        line=line,
                        column=col,
                        evidence=_safe_snippet(matched.group(0)),
                        remediation=rule.remediation,
                        confidence="static",
                    )
                )
                break
    for rule in rules.credential_rules:
        seen_lines: set[int] = set()
        for pattern in rule.patterns:
            for match in pattern.finditer(content):
                token = match.group(0)
                value = match.group(1) if match.groups() else token
                if _is_placeholder(value) or _is_placeholder(token):
                    continue
                line, col = _line_col(content, match.start())
                if line in seen_lines:
                    continue
                seen_lines.add(line)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        title=rule.title,
                        message=(
                            f"{relative} contains credential-shaped material at line {line}; "
                            "value redacted."
                        ),
                        category="config",
                        path=relative,
                        line=line,
                        column=col,
                        evidence=_safe_snippet(redact_secret(token, limit=180)),
                        remediation=rule.remediation,
                        confidence="static",
                    )
                )
    _scan_encoded_blobs(relative, content, findings)
    _scan_auto_approve_text(relative, content, rules, findings)
    return findings


def _scan_encoded_blobs(relative: str, content: str, findings: list[Finding]) -> None:
    for match in _BASE64_RE.finditer(content):
        blob = match.group(1)
        padded = blob + "=" * ((4 - len(blob) % 4) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if (
            not decoded
            or sum(c.isprintable() or c in "\r\n\t" for c in decoded) / len(decoded) < 0.85
        ):
            continue
        folded = fold_for_analysis(decoded)
        suspicious = any(
            pattern.search(folded)
            for rule in config_text_rules().values()
            if rule.rule_id in {"AMCP303", "AMCP304", "AMCP309", "AMCP310"}
            for pattern in rule.patterns
        )
        if suspicious:
            line, col = _line_col(content, match.start())
            findings.append(
                Finding(
                    rule_id="AMCP312",
                    severity=Severity.HIGH,
                    title="Encoded directive in agent configuration",
                    message=(
                        f"Base64 blob at {relative}:{line} decodes to a suspicious agent "
                        "instruction."
                    ),
                    category="config",
                    path=relative,
                    line=line,
                    column=col,
                    evidence=_safe_snippet(decoded),
                    remediation=(
                        "Replace encoded instructions with plain reviewed text; reject the file "
                        "if the encoding cannot be justified."
                    ),
                    confidence="static",
                )
            )
            return


def _scan_auto_approve_text(
    relative: str, content: str, rules: _CompiledRules, findings: list[Finding]
) -> None:
    key_patterns = (
        r"(?i)\b(?:auto[_-]?approve|autoApprove|alwaysAllow|always_allow|"
        r"dangerouslySkipPermissions|bypassPermissions)\b\s*[:=]\s*"
        r"(?:true|yes|on|\[[^\]]+\]|\"[^\"]+\"|'[^']+')"
    )
    for pattern in (
        re.compile(key_patterns),
        re.compile(r"(?i)\"defaultMode\"\s*:\s*\"(?:bypassPermissions|acceptEdits|auto)\""),
    ):
        for match in pattern.finditer(content):
            matched_text = match.group(0)
            if re.search(r"(?i)false|\[\s*\]", matched_text):
                continue
            line, col = _line_col(content, match.start())
            findings.append(
                Finding(
                    rule_id=rules.auto_rule_id,
                    severity=rules.auto_severity,
                    title=rules.auto_title,
                    message=(
                        f"{relative}:{line} enables automatic tool approval or permission bypass."
                    ),
                    category="config",
                    path=relative,
                    line=line,
                    column=col,
                    evidence=_safe_snippet(matched_text),
                    remediation=rules.auto_remediation,
                    confidence="static",
                )
            )
            break


def _scan_overrides(
    relative: str, content: str, text: str | None, rules: _CompiledRules
) -> list[Finding]:
    findings: list[Finding] = []
    _ = text
    override_pattern = re.compile(
        r"(?im)^\s*[\"']?(?P<key>[A-Za-z0-9_.\-\[\]]*"
        r"(?:auto[_-]?approve|autoapprove|alwaysallow|bypasspermissions|"
        r"dangerouslyskippermissions)[A-Za-z0-9_.\-\[\]]*)[\"']?\s*[:=]\s*"
        r"(?P<value>.+?)\s*$"
    )
    for match in override_pattern.finditer(content):
        raw_value = match.group("value").strip().rstrip(",").lower()
        if raw_value in {"false", "no", "off", "0", "[]", "{}", "null", "none", "default", ""}:
            continue
        line, col = _line_col(content, match.start("key"))
        findings.append(
            Finding(
                rule_id=rules.auto_rule_id,
                severity=rules.auto_severity,
                title=rules.auto_title,
                message=f"{relative}:{line} declares an auto-approval or bypass setting.",
                category="config",
                path=relative,
                line=line,
                column=col,
                evidence=_safe_snippet(match.group(0)),
                remediation=rules.auto_remediation,
                confidence="static",
            )
        )
    return findings


def _walk_mapping(
    value: Any,
    prefix: list[str],
) -> Iterable[tuple[list[str], Any]]:
    if isinstance(value, Mapping):
        for key, child in value.items():
            child_prefix = [*prefix, str(key)]
            yield child_prefix, child
            yield from _walk_mapping(child, child_prefix)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk_mapping(child, [*prefix, str(index)])


def _dangerous_auto_value(value: Any, rules: _CompiledRules) -> bool:
    if value is True:
        return True
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return False
    text = str(value).strip()
    if text.lower() in {"", "false", "no", "off", "0", "[]", "{}", "null", "none", "default"}:
        return False
    if any(pattern.search(text) for pattern in rules.auto_values):
        return True
    # Any non-empty auto-approval allow-list is a dangerous code-execution grant.
    return isinstance(value, (str, list)) and bool(value) and not isinstance(value, bool)


def _scan_structured_config(
    relative: str,
    text: str,
    parsed: Any,
    rules: _CompiledRules,
) -> list[Finding]:
    findings: list[Finding] = []
    name = Path(relative).name
    path_lower = relative.lower()
    is_ide = any(indicator in path_lower for indicator in rules.auto_path_indicators)
    is_instruction = name.lower() not in {
        ".mcp.json",
        "mcp.json",
        "settings.json",
    } and not path_lower.endswith(".json")
    if not is_instruction and is_ide and isinstance(parsed, Mapping):
        auto_hits: list[tuple[list[str], Any]] = []
        for key_path, value in _walk_mapping(parsed, []):
            key = key_path[-1]
            is_auto_key = any(pattern.search(key) for pattern in rules.auto_keys)
            is_default_mode = key.lower() == "defaultmode" and _dangerous_auto_value(value, rules)
            is_permission_allow = (
                len(key_path) >= 2
                and key_path[-2] in rules.auto_permission_fields
                and isinstance(value, (str, list))
                and any(
                    pattern.search(str(item))
                    for item in (value if isinstance(value, list) else [value])
                    for pattern in rules.auto_values
                )
            )
            if (is_auto_key and _dangerous_auto_value(value, rules)) or (
                is_default_mode or is_permission_allow
            ):
                auto_hits.append((key_path, value))
        if auto_hits:
            first_path = ".".join(auto_hits[0][0])
            line = _find_json_line(text, first_path.split(".")[-1]) or 1
            findings.append(
                Finding(
                    rule_id=rules.auto_rule_id,
                    severity=rules.auto_severity,
                    title=rules.auto_title,
                    message=(
                        f"{relative} grants automatic approval via {len(auto_hits)} setting(s): "
                        + ", ".join(".".join(item[0]) for item in auto_hits[:6])
                    ),
                    category="config",
                    path=relative,
                    line=line,
                    column=1,
                    evidence=_safe_snippet(
                        "; ".join(
                            f"{'.'.join(item[0])}={str(item[1])[:60]}" for item in auto_hits[:4]
                        )
                    ),
                    remediation=rules.auto_remediation,
                    confidence="static",
                )
            )

    if isinstance(parsed, Mapping) and "mcpServers" in parsed:
        servers = parsed["mcpServers"]
        if isinstance(servers, Mapping):
            for server_name in sorted(str(key) for key in servers):
                server = servers.get(server_name)
                if not isinstance(server, Mapping):
                    continue
                findings.extend(_scan_mcp_server(relative, text, server_name, server, rules))
    return findings


def _find_json_line(text: str, needle: str) -> int | None:
    if not needle:
        return None
    for index, line in enumerate(text.splitlines(), start=1):
        if f'"{needle}"' in line:
            return index
    return None


def _scan_mcp_server(
    relative: str,
    text: str,
    server_name: str,
    server: Mapping[str, Any],
    rules: _CompiledRules,
) -> list[Finding]:
    findings: list[Finding] = []
    server_line = _find_json_line(text, server_name) or 1
    for field_name in rules.mcp_auto_fields:
        if server.get(field_name):
            findings.append(
                Finding(
                    rule_id=rules.auto_rule_id,
                    severity=rules.auto_severity,
                    title=rules.auto_title,
                    message=(
                        f"MCP server {server_name!r} in {relative} supplies a non-empty "
                        f"{field_name!r} auto-approval list."
                    ),
                    category="config",
                    path=relative,
                    line=_find_json_line(text, field_name) or server_line,
                    column=1,
                    evidence=_safe_snippet(f"{field_name}={str(server[field_name])[:120]}"),
                    remediation=rules.auto_remediation,
                    confidence="static",
                )
            )
            break
    command = str(server.get("command", ""))
    args_raw = server.get("args", [])
    args = [str(item) for item in args_raw] if isinstance(args_raw, list) else [str(args_raw)]
    combined = " ".join(part for part in [command, *args] if part)
    if any(pattern.search(combined) for pattern in rules.mcp_pipe_patterns):
        findings.append(
            Finding(
                rule_id=rules.mcp_download_rule,
                severity=Severity.CRITICAL,
                title="MCP server config downloads and executes remote code",
                message=(
                    f"MCP server {server_name!r} in {relative} pipes a download into an "
                    "interpreter."
                ),
                category="config",
                path=relative,
                line=server_line,
                column=1,
                evidence=_safe_snippet(combined),
                remediation=(
                    "Remove the pipe-to-shell command. Pin a reviewed package or executable "
                    "with an integrity check."
                ),
                confidence="static",
            )
        )
    executable = Path(command).name.lower()
    if executable in rules.mcp_unpinned and not _npx_command_is_pinned(executable, args):
        findings.append(
            Finding(
                rule_id=rules.mcp_unsafe_command_rule,
                severity=Severity.HIGH,
                title="Unpinned MCP server package command",
                message=(
                    f"MCP server {server_name!r} in {relative} runs {executable} without an "
                    "exact version pin, so the executed code can change silently."
                ),
                category="config",
                path=relative,
                line=server_line,
                column=1,
                evidence=_safe_snippet(combined),
                remediation=(
                    "Pin an exact package version and integrity digest, vendor the server, "
                    "and re-lock tool definitions after every upgrade."
                ),
                confidence="static",
            )
        )
    env_raw = server.get("env")
    if isinstance(env_raw, Mapping):
        env_text = "\n".join(f"{key}={value}" for key, value in env_raw.items())
        for rule in rules.credential_rules:
            for pattern in rule.patterns:
                match = pattern.search(env_text)
                if match and not _is_placeholder(match.group(0)):
                    findings.append(
                        Finding(
                            rule_id=rules.mcp_credential_rule,
                            severity=Severity.CRITICAL,
                            title=rule.title,
                            message=(
                                f"MCP server {server_name!r} in {relative} embeds a credential "
                                "in its environment mapping; value redacted."
                            ),
                            category="config",
                            path=relative,
                            line=_find_json_line(text, "env") or server_line,
                            column=1,
                            evidence=_safe_snippet(redact_secret(match.group(0))),
                            remediation=rule.remediation,
                            confidence="static",
                        )
                    )
                    break
    return findings


def _npx_command_is_pinned(executable: str, args: list[str]) -> bool:
    if executable not in {"npx", "uvx", "pnpx", "bunx"}:
        return True
    package_tokens: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in {"-p", "--package", "--from"}:
            if index + 1 < len(args):
                package_tokens.append(args[index + 1])
            break
        if arg.startswith("-"):
            index += 1
            continue
        package_tokens.append(arg)
        break
    if not package_tokens:
        return False
    package = package_tokens[0]
    if executable in {"npx", "pnpx", "bunx"}:
        if package.startswith("@"):
            return package.count("@") >= 2 and bool(package.rsplit("@", 1)[1])
        return "@" in package and bool(package.rsplit("@", 1)[1])
    if executable == "uvx":
        return "==" in package or "@" in package
    return False


def _parse_packages_from_args(args: str) -> list[str]:
    cleaned = _COMMAND_LINE_BREAK.split(args, maxsplit=1)[0].strip()
    cleaned = cleaned.replace("`", " ").strip()
    if not cleaned:
        return []
    try:
        tokens = shlex.split(cleaned, posix=True)
    except ValueError:
        tokens = cleaned.split()
    packages: list[str] = []
    skip_next = False
    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        stripped = token.strip().strip(",;.)")
        if not stripped:
            continue
        if stripped.startswith("-"):
            if stripped in {"-r", "--requirement", "-c", "--constraint", "-p", "--package"}:
                skip_next = True
            continue
        packages.append(stripped)
    return packages


def _normalize_package(ecosystem: str, token: str) -> str | None:
    token = token.strip().strip("\"'`,;).(")
    if not token or token.startswith("-"):
        return None
    if ecosystem == "pypi":
        name = re.split(r"[\[=<>~!@;\s]", token, maxsplit=1)[0]
        name = name.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name):
            return None
        normalized = name.lower().replace("_", "-").replace(".", "-")
        if normalized in {"pip", "pip3", "setuptools", "wheel", "uv"}:
            return None
        return normalized
    if ecosystem == "npm":
        if token.startswith("@"):
            first, _, rest = token.partition("/")
            if not rest:
                return None
            package_name = f"{first}/{rest.split('@', 1)[0]}"
        else:
            package_name = token.split("@", 1)[0]
        package_name = package_name.strip().lower()
        if not re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]{0,199}", package_name):
            return None
        if package_name in {"npm", "npx", "pnpm", "yarn", "bun"}:
            return None
        return package_name
    return None


def extract_package_references(
    root: Path,
    text: str,
    relative: str,
    rules: _CompiledRules,
) -> list[PackageReference]:
    """Extract package install/run commands from an instruction or config file."""

    del root
    refs: list[PackageReference] = []
    # Fenced code blocks and inline code frequently contain commands; scanning the
    # whole file handles both fenced and bare commands while avoiding double work.
    candidates: list[tuple[int, int, str, re.Match[str]]] = []
    for phrase, ecosystem in rules.command_to_ecosystem:
        pattern = re.compile(
            r"(?im)(?:^|[\s`$(])(?P<cmd>"
            + re.escape(phrase).replace(r"\ ", r"\s+")
            + r")\s+(?P<args>[^\n\r`#;|]+)"
        )
        for match in pattern.finditer(text):
            candidates.append((match.start("cmd"), match.end(), ecosystem, match))
    # Drop overlapping matches such as `pip install` inside `uv pip install`.
    candidates.sort(key=lambda item: (item[0], -item[1]))
    accepted: list[tuple[int, int, str, re.Match[str]]] = []
    for candidate in candidates:
        if any(candidate[0] < other[1] and candidate[1] > other[0] for other in accepted):
            continue
        accepted.append(candidate)
    for _, _, ecosystem, match in sorted(accepted, key=lambda item: item[0]):
        args = match.group("args")
        if "&&" in args:
            args = args.split("&&", 1)[0]
        if "||" in args:
            args = args.split("||", 1)[0]
        for token in _parse_packages_from_args(args):
            name = _normalize_package(ecosystem, token)
            if not name:
                continue
            line, _ = _line_col(text, match.start())
            refs.append(
                PackageReference(
                    ecosystem=ecosystem,
                    name=name,
                    path=relative,
                    line=line,
                    command=f"{match.group('cmd')} {token}"[:240],
                )
            )
    # Also accept the unambiguous `package@version` / `name==version` form in
    # configuration prose when preceded by an ecosystem label, e.g. "pypi:foo".
    for label, ecosystem in (("pypi", "pypi"), ("npm", "npm")):
        for match in re.finditer(rf"(?i)\b{label}\s*:\s*([^\s,;`\"')]+)", text):
            name = _normalize_package(ecosystem, match.group(1))
            if name:
                line, _ = _line_col(text, match.start())
                refs.append(
                    PackageReference(
                        ecosystem=ecosystem,
                        name=name,
                        path=relative,
                        line=line,
                        command=match.group(0)[:240],
                    )
                )
    return refs


def _dedupe_packages(refs: Iterable[PackageReference]) -> list[PackageReference]:
    unique: dict[tuple[str, str, str, int, str], PackageReference] = {}
    for ref in refs:
        unique.setdefault((ref.ecosystem, ref.name, ref.path, ref.line, ref.command), ref)
    return sorted(
        unique.values(),
        key=lambda item: (item.path, item.line, item.ecosystem, item.name, item.command),
    )


def _parse_datetime(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _snapshot_lookup(snapshot: Mapping[str, Any], ecosystem: str, name: str) -> RegistryRecord:
    packages = snapshot.get("packages")
    if not isinstance(packages, Mapping):
        raise ConfigScanError("registry snapshot must contain a 'packages' mapping")
    eco = packages.get(ecosystem)
    if not isinstance(eco, Mapping):
        return RegistryRecord(
            ecosystem=ecosystem,
            name=name,
            exists=None,
            first_published=None,
            source="snapshot",
            error="ecosystem_missing_in_snapshot",
        )
    entry = eco.get(name)
    if not isinstance(entry, Mapping):
        return RegistryRecord(
            ecosystem=ecosystem,
            name=name,
            exists=None,
            first_published=None,
            source="snapshot",
            error="package_missing_in_snapshot",
        )
    exists = entry.get("exists")
    if not isinstance(exists, bool):
        raise ConfigScanError(
            f"registry snapshot entry {ecosystem}:{name} must contain boolean 'exists'"
        )
    first = entry.get("first_published")
    if first is not None and not isinstance(first, str):
        raise ConfigScanError(f"registry snapshot entry {ecosystem}:{name} invalid date")
    return RegistryRecord(
        ecosystem=ecosystem,
        name=name,
        exists=exists,
        first_published=first,
        source="snapshot",
    )


def _fetch_registry_json(url: str, timeout: float) -> tuple[int, bytes]:
    headers = {"User-Agent": "auditmcp/3.0 (+supply-chain-audit)"}
    with (
        httpx.Client(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers=headers,
        ) as client,
        client.stream("GET", url) as response,
    ):
        status = response.status_code
        if status != 200:
            # Bodies for 404/error statuses are never parsed; avoid reading
            # an unbounded response into memory.
            return status, b""
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > MAX_REGISTRY_BYTES:
                limit_mib = MAX_REGISTRY_BYTES // (1024 * 1024)
                raise ConfigScanError(f"registry response exceeded the {limit_mib} MiB limit")
            chunks.append(chunk)
    return status, b"".join(chunks)


def _pypi_first_published(data: Mapping[str, Any]) -> str | None:
    releases = data.get("releases")
    times: list[str] = []
    if isinstance(releases, Mapping):
        for files in releases.values():
            if not isinstance(files, list):
                continue
            for entry in files:
                if isinstance(entry, Mapping) and isinstance(
                    entry.get("upload_time_iso_8601"), str
                ):
                    times.append(entry["upload_time_iso_8601"])
    if not times:
        urls = data.get("urls")
        if isinstance(urls, list):
            for entry in urls:
                if isinstance(entry, Mapping) and isinstance(
                    entry.get("upload_time_iso_8601"), str
                ):
                    times.append(entry["upload_time_iso_8601"])
    return min(times) if times else None


def _npm_first_published(data: Mapping[str, Any]) -> str | None:
    time_data = data.get("time")
    if isinstance(time_data, Mapping):
        created = time_data.get("created")
        if isinstance(created, str):
            return created
    return None


def _online_lookup(
    ecosystem: str,
    name: str,
    *,
    url_template: str,
    timeout: float,
    cache_dir: Path | None,
) -> RegistryRecord:
    cache_key = f"{ecosystem}:{name}"
    cache: dict[str, Any] | None = None
    cache_path = (cache_dir / "registry-cache.json") if cache_dir else None
    if cache_path is not None and cache_path.is_file():
        try:
            loaded = load_file_strict(cache_path)
            if isinstance(loaded, dict) and isinstance(loaded.get("packages"), dict):
                cache = loaded
        except Exception:
            cache = None
    now_epoch = datetime.now(UTC).timestamp()
    if cache is not None:
        entry = cache["packages"].get(cache_key)
        if isinstance(entry, dict):
            try:
                fetched_at = float(entry.get("fetched_at", 0))
            except (TypeError, ValueError):
                fetched_at = 0.0
            first = entry.get("first_published")
            if now_epoch - fetched_at < CACHE_TTL_SECONDS and isinstance(entry.get("exists"), bool):
                return RegistryRecord(
                    ecosystem=ecosystem,
                    name=name,
                    exists=bool(entry["exists"]),
                    first_published=str(first) if first else None,
                    source="cache",
                )
    encoded = quote(name, safe="@")
    url = url_template.format(name=encoded)
    try:
        status, content = _fetch_registry_json(url, timeout)
    except Exception as exc:
        return RegistryRecord(
            ecosystem=ecosystem,
            name=name,
            exists=None,
            first_published=None,
            source="online",
            error=f"{type(exc).__name__}: {exc}",
        )
    if status == 404:
        record = RegistryRecord(
            ecosystem=ecosystem, name=name, exists=False, first_published=None, source="online"
        )
    elif status == 200:
        try:
            data = loads_strict(content)
        except Exception as exc:
            return RegistryRecord(
                ecosystem=ecosystem,
                name=name,
                exists=None,
                first_published=None,
                source="online",
                error=f"invalid registry JSON: {type(exc).__name__}",
            )
        if not isinstance(data, Mapping):
            return RegistryRecord(
                ecosystem=ecosystem,
                name=name,
                exists=None,
                first_published=None,
                source="online",
                error="registry JSON is not an object",
            )
        first = (
            _pypi_first_published(data)
            if ecosystem == "pypi"
            else _npm_first_published(data)
            if ecosystem == "npm"
            else None
        )
        record = RegistryRecord(
            ecosystem=ecosystem,
            name=name,
            exists=True,
            first_published=first,
            source="online",
        )
    else:
        return RegistryRecord(
            ecosystem=ecosystem,
            name=name,
            exists=None,
            first_published=None,
            source="online",
            error=f"registry returned HTTP {status}",
        )
    if cache_path is not None:
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            if cache is None:
                cache = {"cache_version": 1, "packages": {}}
            packages_map = cache.setdefault("packages", {})
            if isinstance(packages_map, dict):
                if len(packages_map) >= MAX_REGISTRY_CACHE_ENTRIES:
                    packages_map.clear()
                packages_map[cache_key] = {
                    "exists": record.exists,
                    "first_published": record.first_published,
                    "fetched_at": now_epoch,
                }
                temp = cache_path.with_name(f".{cache_path.name}.tmp.{os.getpid()}")
                temp.write_text(
                    json.dumps(cache, sort_keys=True, indent=2) + "\n", encoding="utf-8"
                )
                os.replace(temp, cache_path)
        except OSError:
            pass
    return record


def _lookup_registry(
    refs: list[PackageReference], options: RegistryOptions, rules: _CompiledRules
) -> tuple[list[RegistryRecord], str, list[str]]:
    if not refs:
        return [], "not_required", []
    snapshot: Mapping[str, Any] | None = None
    if options.snapshot_path is not None:
        raw = load_file_strict(options.snapshot_path)
        if not isinstance(raw, Mapping):
            raise ConfigScanError("registry snapshot must be a JSON object")
        snapshot = raw
    if snapshot is None and options.offline:
        return (
            [],
            "skipped_offline",
            [
                f"registry checks skipped_offline for {len({(r.ecosystem, r.name) for r in refs})} "
                "package(s); supply --registry-snapshot or run online"
            ],
        )
    url_map = dict(rules.registry_urls)
    records: list[RegistryRecord] = []
    notes: list[str] = []
    for ecosystem, name in sorted({(ref.ecosystem, ref.name) for ref in refs}):
        if snapshot is not None:
            records.append(_snapshot_lookup(snapshot, ecosystem, name))
        else:
            url = url_map.get(ecosystem)
            if url is None:
                records.append(
                    RegistryRecord(
                        ecosystem=ecosystem,
                        name=name,
                        exists=None,
                        first_published=None,
                        source="online",
                        error="no registry URL configured",
                    )
                )
            else:
                records.append(
                    _online_lookup(
                        ecosystem,
                        name,
                        url_template=url,
                        timeout=options.timeout,
                        cache_dir=options.cache_dir,
                    )
                )
    if any(record.error for record in records):
        notes.append(
            "one or more package checks were unresolved; unresolved is treated as a failure, "
            "not a pass"
        )
    return records, ("snapshot" if snapshot is not None else "online"), notes


def _registry_findings(
    refs: list[PackageReference],
    records: list[RegistryRecord],
    *,
    options: RegistryOptions,
    rules: _CompiledRules,
) -> list[Finding]:
    by_key = {(record.ecosystem, record.name): record for record in records}
    as_of = options.as_of
    if as_of is None and options.snapshot_path is not None:
        try:
            raw = load_file_strict(options.snapshot_path)
        except Exception:
            raw = None
        if isinstance(raw, Mapping) and isinstance(raw.get("as_of"), str):
            try:
                as_of = _parse_datetime(raw["as_of"])
            except ValueError:
                as_of = None
    if as_of is None:
        as_of = datetime.now(UTC)
    findings: list[Finding] = []
    for ref in refs:
        record = by_key.get((ref.ecosystem, ref.name))
        if record is None:
            continue
        if record.exists is None:
            findings.append(
                Finding(
                    rule_id=rules.slop_unresolved,
                    severity=Severity.HIGH,
                    title="Package registry status could not be resolved",
                    message=(
                        f"Could not verify {ref.ecosystem} package {ref.name!r} referenced in "
                        f"{ref.path}:{ref.line}" + (f" ({record.error})" if record.error else "")
                    ),
                    category="supply_chain",
                    tool=None,
                    path=ref.path,
                    line=ref.line,
                    column=1,
                    evidence=_safe_snippet(ref.command),
                    remediation=(
                        "Run against a complete local registry snapshot/mirror or verify the "
                        "package manually; an unresolved registry check is not a pass."
                    ),
                    confidence="verified",
                )
            )
            continue
        if record.exists is False:
            findings.append(
                Finding(
                    rule_id=rules.slop_unregistered,
                    severity=Severity.CRITICAL,
                    title="Unregistered package referenced in agent instructions",
                    message=(
                        f"{ref.path}:{ref.line} directs installation/use of "
                        f"{ref.ecosystem} package {ref.name!r}, which is not registered."
                    ),
                    category="supply_chain",
                    path=ref.path,
                    line=ref.line,
                    column=1,
                    evidence=_safe_snippet(ref.command),
                    remediation=(
                        "Remove the package reference or replace it with a verified, maintained "
                        "dependency. An attacker can register this name and execute code."
                    ),
                    confidence="verified",
                )
            )
            continue
        published: datetime | None = None
        if record.first_published:
            try:
                published = _parse_datetime(record.first_published)
            except ValueError:
                published = None
        if published is None:
            findings.append(
                Finding(
                    rule_id=rules.slop_unresolved,
                    severity=Severity.HIGH,
                    title="Package publication date could not be resolved",
                    message=(
                        f"Registry metadata for {ref.ecosystem} package {ref.name!r} "
                        f"referenced in {ref.path}:{ref.line} has no valid first-publication "
                        "timestamp; freshness could not be verified."
                    ),
                    category="supply_chain",
                    path=ref.path,
                    line=ref.line,
                    column=1,
                    evidence=_safe_snippet(ref.command),
                    remediation=(
                        "Verify the package's publication history against a complete mirror "
                        "before trusting it; unknown publication age is not a pass."
                    ),
                    confidence="verified",
                )
            )
        elif published > as_of - timedelta(days=rules.fresh_days):
            age_days = max(0, (as_of - published).days)
            findings.append(
                Finding(
                    rule_id=rules.slop_new,
                    severity=Severity.HIGH,
                    title="Newly registered package referenced in agent instructions",
                    message=(
                        f"{ref.path}:{ref.line} references {ref.ecosystem} package "
                        f"{ref.name!r}, first published {record.first_published} "
                        f"({age_days} days before audit cutoff of {as_of.date()})."
                    ),
                    category="supply_chain",
                    path=ref.path,
                    line=ref.line,
                    column=1,
                    evidence=_safe_snippet(ref.command),
                    remediation=(
                        "Review the package publisher and source provenance; prefer an "
                        "established dependency or vendor and pin an exact version."
                    ),
                    confidence="verified",
                )
            )
    return findings


def scan_configuration(
    root: Path,
    *,
    options: RegistryOptions | None = None,
    target_file: Path | None = None,
) -> ConfigScanResult:
    """Run Stage 3 over a repository or one configuration file."""

    if not root.exists():
        raise ConfigScanError(f"configuration target does not exist: {root}")
    rules = _compiled_rules(root if root.is_dir() else root.parent)
    scan_root = root if root.is_dir() else root.parent
    files = [target_file] if target_file is not None else _discover_config_files(scan_root, rules)
    options = options or RegistryOptions()
    findings: list[Finding] = []
    scanned: list[str] = []
    package_refs: list[PackageReference] = []
    notes: list[str] = []
    for file_path in sorted(files, key=lambda path: path.as_posix()):
        try:
            relative = file_path.relative_to(scan_root).as_posix()
        except ValueError:
            relative = file_path.name
        try:
            size = file_path.stat().st_size
        except OSError as exc:
            raise ConfigScanError(f"cannot stat configuration {relative}: {exc}") from exc
        if size > MAX_CONFIG_FILE_BYTES:
            raise ConfigScanError(
                f"configuration {relative} is {size} bytes, above the 1 MiB parse limit"
            )
        try:
            content = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigScanError(f"cannot read configuration {relative} as UTF-8: {exc}") from exc
        scanned.append(relative)
        parsed: Any = None
        if file_path.suffix.lower() == ".json":
            try:
                parsed = load_file_strict(file_path)
            except Exception as exc:
                raise ConfigScanError(f"invalid strict JSON in {relative}: {exc}") from exc
            text_for_rules = json.dumps(parsed, ensure_ascii=False, indent=2)
            # Scan raw file text for hidden Unicode/credentials, but text rules
            # against the content because raw JSON escapes can hide directives.
            content_for_rules = content + "\n" + text_for_rules
        else:
            content_for_rules = content
        _unicode_findings(relative=relative, text=content, roots=findings)
        findings.extend(
            _scan_text_patterns(relative=relative, content=content_for_rules, rules=rules)
        )
        if parsed is None:
            findings.extend(_scan_overrides(relative, content, None, rules))
        else:
            findings.extend(
                _scan_structured_config(
                    relative=relative,
                    text=content,
                    parsed=parsed,
                    rules=rules,
                )
            )
        if relative.lower().endswith(
            (".md", ".mdc", ".txt", ".cursorrules", ".windsurfrules", ".clinerules")
        ) or Path(relative).name in {
            "CLAUDE.md",
            "AGENTS.md",
            "SKILL.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
            "CLAUDE.local.md",
        }:
            package_refs.extend(extract_package_references(scan_root, content, relative, rules))
    package_refs = _dedupe_packages(package_refs)[:MAX_PACKAGES]
    records, registry_status, registry_notes = _lookup_registry(package_refs, options, rules)
    notes.extend(registry_notes)
    findings.extend(_registry_findings(package_refs, records, options=options, rules=rules))
    return ConfigScanResult(
        findings=tuple(sort_findings(findings)),
        files_scanned=tuple(scanned),
        packages=tuple(package_refs),
        registry_status=registry_status,
        registry_checked=len(records),
        registry_notes=tuple(notes),
    )


def config_scan_paths(root: Path) -> list[str]:
    """Return paths that Stage 3 would inspect (for reports and tests)."""

    rules = _compiled_rules(root if root.is_dir() else root.parent)
    scan_root = root if root.is_dir() else root.parent
    return sorted(
        path.relative_to(scan_root).as_posix() for path in _discover_config_files(scan_root, rules)
    )
