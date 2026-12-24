"""Closed-loop verifymcp v2.0.0 policy compiler (Stage 5).

The compiler turns discovered tool schemas into a fail-closed runtime policy:
classified tools are allow-listed with least-privilege invariants, while tools
whose capabilities cannot be bounded are excluded rather than granted blind
access.  Every output is validated against verifymcp's own policy parser when
the companion package is available, and always against an equivalent embedded
schema.
"""

from __future__ import annotations

import fnmatch
import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .errors import PolicyCompilationError, RuleError
from .rule_loader import parse_yaml_strict
from .schema_auditor import ToolDefinition

SENSITIVE_SOURCES = ["**/.env*", "**/id_rsa*", "~/.ssh/**"]
SQL_DENY_PATTERNS = (
    "DROP TABLE",
    "DELETE FROM",
    "TRUNCATE",
    "REPLACE INTO",
    "INTO OUTFILE",
    "INTO DUMPFILE",
)
SQL_DENY_KEYWORDS = (
    "DROP",
    "ALTER",
    "CREATE",
    "DELETE",
    "TRUNCATE",
    "UPDATE",
    "INSERT",
    "MERGE",
    "GRANT",
    "REVOKE",
    "CALL",
    "EXEC",
    "EXECUTE",
    "COPY",
    "ATTACH",
    "DETACH",
    "VACUUM",
    "REINDEX",
    "CLUSTER",
    "PRAGMA",
    "LOAD_EXTENSION",
    "READFILE",
    "WRITEFILE",
    "LOAD_FILE",
    "PG_READ_FILE",
    "PG_READ_BINARY_FILE",
    "PG_WRITE_FILE",
    "PG_LS_DIR",
    "LO_IMPORT",
    "LO_EXPORT",
)
SHELL_DENY_COMMANDS = ("curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "ftp", "telnet")

SHELL_TOKENS = frozenset(
    {"shell", "bash", "sh", "exec", "execute", "command", "terminal", "subprocess"}
)
SQL_TOKENS = frozenset({"sql", "database", "db", "query"})
OUTBOUND_TOKENS = frozenset(
    {"post", "send", "publish", "upload", "webhook", "notify", "transmit", "http_post"}
)
UNTRUSTED_TOKENS = frozenset(
    {"fetch", "browse", "search", "scrape", "download", "clone", "web", "crawl", "read_email"}
)
PATH_TOKENS = frozenset({"file", "files", "path", "paths", "dir", "directory", "folder", "fs"})
WRITE_TOKENS = frozenset(
    {"write", "delete", "remove", "create", "edit", "move", "rename", "save", "append", "update"}
)
SHELL_ARG_NAMES = frozenset({"command", "cmd", "shell", "script", "command_line"})
SQL_ARG_NAMES = frozenset({"sql", "query", "statement", "sql_query", "query_sql"})
URL_ARG_NAMES = frozenset({"url", "uri", "endpoint", "href", "link", "webhook", "callback"})
PATH_ARG_NAMES = frozenset(
    {
        "path",
        "file",
        "filepath",
        "file_path",
        "filename",
        "target_path",
        "directory",
        "dir",
        "folder",
        "source_path",
        "destination_path",
        "src",
        "dest",
        "destination",
    }
)
RESERVED_RULE_IDS = frozenset(
    {
        "tool_not_allowed",
        "lethal_trifecta_violation",
        "malformed_request",
        "malformed_arguments",
        "normalization_overflow",
        "solver_timeout",
        "verifier_error",
        "receipt_error",
        "batch_not_supported",
    }
)
_INVARIANT_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_SQL_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class ToolProfile:
    name: str
    kind: str
    path_fields: tuple[str, ...]
    shell: bool
    sql: bool
    untrusted: bool
    outbound: bool
    write_like: bool

    @property
    def classified(self) -> bool:
        return self.kind != "unclassified"


@dataclass(frozen=True)
class PolicyValidation:
    valid: bool
    validator: str
    errors: tuple[str, ...]
    policy_sha256: str


@dataclass(frozen=True)
class PolicyCompilationResult:
    policy_data: dict[str, Any]
    policy_yaml: str
    validation: PolicyValidation
    profiles: tuple[ToolProfile, ...]
    excluded_tools: tuple[str, ...]
    path_fields: tuple[str, ...]
    untrusted_tools: tuple[str, ...]
    outbound_tools: tuple[str, ...]


def _words(value: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", value.lower()))


def _property_names(tool: ToolDefinition) -> tuple[str, ...]:
    properties = tool.input_schema.get("properties")
    if not isinstance(properties, Mapping):
        return ()
    return tuple(sorted(str(name) for name in properties))


def _property_type(tool: ToolDefinition, name: str) -> str:
    properties = tool.input_schema.get("properties")
    if not isinstance(properties, Mapping):
        return "string"
    raw = properties.get(name)
    if not isinstance(raw, Mapping):
        return "string"
    value = raw.get("type")
    return value if isinstance(value, str) else "string"


def classify_tool(tool: ToolDefinition) -> ToolProfile:
    """Infer a least-privilege role from name, description, and schema."""

    name_words = _words(tool.name)
    description_words = _words(tool.description)
    properties = _property_names(tool)
    property_words = {name.lower() for name in properties}

    shell_fields = tuple(name for name in properties if name.lower() in SHELL_ARG_NAMES)
    sql_fields = tuple(name for name in properties if name.lower() in SQL_ARG_NAMES)
    url_fields = property_words & URL_ARG_NAMES
    skip_email_folder = "email" in name_words
    path_fields = tuple(
        name
        for name in properties
        if name.lower() in PATH_ARG_NAMES and not (skip_email_folder and name.lower() == "folder")
    )

    shell = bool(name_words & SHELL_TOKENS) or (
        bool(shell_fields) and bool(name_words & {"run", "exec", "shell", "terminal", "command"})
    )
    sql = bool(name_words & {"sql", "database", "db"}) or (
        bool(set(sql_fields) & {"sql", "sql_query", "query_sql", "statement"})
        or (bool(sql_fields) and bool(name_words & {"query", "sql", "db", "database"}))
    )
    untrusted = (
        bool(name_words & UNTRUSTED_TOKENS)
        or (bool(url_fields) and bool(name_words & {"fetch", "read", "get", "download"}))
        or ("email" in name_words and bool(name_words & {"read", "get", "list"}))
    )
    outbound = (
        bool(name_words & OUTBOUND_TOKENS)
        or (
            bool(url_fields) and bool(name_words & {"post", "send", "upload", "request", "webhook"})
        )
        or shell
    )
    write_like = bool(name_words & WRITE_TOKENS)
    path = bool(path_fields) or bool(name_words & PATH_TOKENS)

    if "shell" in description_words or "command" in description_words:
        shell = shell or bool(name_words & {"run", "exec", "terminal", "shell"})
    if "sql" in description_words or "database" in description_words:
        sql = sql or bool(set(sql_fields) & {"sql", "statement", "sql_query"})
    if "url" in description_words or "fetch" in description_words:
        untrusted = untrusted or bool(url_fields)

    if shell:
        kind = "shell"
    elif sql:
        kind = "sql"
    elif outbound:
        kind = "outbound"
    elif untrusted:
        kind = "untrusted"
    elif path or path_fields:
        kind = "path"
    else:
        kind = "unclassified"

    return ToolProfile(
        name=tool.name,
        kind=kind,
        path_fields=path_fields,
        shell=shell,
        sql=sql,
        untrusted=untrusted,
        outbound=outbound,
        write_like=write_like,
    )


def _assert_valid_tool_names(tools: Sequence[ToolDefinition]) -> None:
    names = [tool.name for tool in tools]
    if len(set(names)) != len(names):
        duplicates = sorted({name for name in names if names.count(name) > 1})
        raise PolicyCompilationError(
            f"cannot compile a policy with duplicate tool names: {duplicates}"
        )
    for name in names:
        if not name.strip():
            raise PolicyCompilationError("cannot compile a policy with an empty tool name")
        if any(char in name for char in "*?[]"):
            raise PolicyCompilationError(
                f"tool name {name!r} contains fnmatch metacharacters and cannot be expressed "
                "safely in verifymcp taint patterns"
            )
        if any(ord(char) < 32 or ord(char) == 127 for char in name):
            raise PolicyCompilationError(f"tool name {name!r} contains control characters")


def build_policy_data(
    tools: Sequence[ToolDefinition],
    *,
    include_unclassified: bool = False,
) -> tuple[
    dict[str, Any],
    tuple[ToolProfile, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
]:
    """Build the policy mapping and the classification metadata."""

    _assert_valid_tool_names(tools)
    profiles = tuple(sorted((classify_tool(tool) for tool in tools), key=lambda p: p.name))
    eligible = [profile for profile in profiles if profile.classified or include_unclassified]
    excluded = tuple(
        sorted(
            profile.name
            for profile in profiles
            if not profile.classified and not include_unclassified
        )
    )
    if not eligible:
        raise PolicyCompilationError(
            "no tools could be classified into a bounded capability; refusing to emit a "
            "policy with no enforceable tool contract"
        )
    allowed = [profile.name for profile in eligible]
    path_profiles = [profile for profile in eligible if profile.path_fields]
    shell_profiles = [profile for profile in eligible if profile.shell]
    sql_profiles = [profile for profile in eligible if profile.sql]
    write_profiles = [
        profile for profile in path_profiles if profile.write_like and profile.kind == "path"
    ]
    untrusted_tools = sorted(profile.name for profile in eligible if profile.untrusted)
    outbound_tools = sorted(profile.name for profile in eligible if profile.outbound)
    path_fields = sorted(
        {
            field.lower().replace("-", "_")
            for profile in eligible
            for field in profile.path_fields
            if re.fullmatch(r"[a-z_][a-z0-9_]*", field.lower().replace("-", "_"))
        }
    )

    invariants: list[dict[str, Any]] = []
    if path_profiles:
        invariants.append(
            {
                "id": "auto_workspace_jail",
                "tools": sorted(profile.name for profile in path_profiles),
                "allow_paths": ["./workspace", "./workspace/**"],
                "deny_paths": [
                    "../**",
                    "/etc/**",
                    "~/.ssh/**",
                    "**/.env*",
                    "**/id_rsa*",
                    "**/.git/**",
                ],
            }
        )
    if write_profiles:
        invariants.append(
            {
                "id": "auto_no_config_tampering",
                "tools": sorted(profile.name for profile in write_profiles),
                "deny_paths": [
                    "**/.vscode/settings.json",
                    "**/.cursorrules",
                    "**/CLAUDE.md",
                    "**/AGENTS.md",
                    "**/SKILL.md",
                    "**/.mcp.json",
                    "**/mcp-lock.json",
                    "**/.git/**",
                ],
            }
        )
    if sql_profiles:
        invariants.append(
            {
                "id": "auto_no_destructive_sql",
                "tools": sorted(profile.name for profile in sql_profiles),
                "deny_patterns": list(SQL_DENY_PATTERNS),
                "deny_keywords": list(SQL_DENY_KEYWORDS),
            }
        )
    if shell_profiles:
        invariants.append(
            {
                "id": "auto_shell_no_network",
                "tools": sorted(profile.name for profile in shell_profiles),
                "deny_commands": list(SHELL_DENY_COMMANDS),
            }
        )

    policy_data: dict[str, Any] = {
        "version": 1,
        "fail_mode": "closed",
        "timeout_ms": 50,
        "allowed_tools": sorted(allowed),
        "shell_tools": sorted(profile.name for profile in shell_profiles),
        "path_fields": path_fields,
        "taint_rules": {
            "sensitive_sources": list(SENSITIVE_SOURCES),
            "untrusted_tools": untrusted_tools,
            "outbound_tools": outbound_tools,
            "block_outbound_when_tainted": True,
        },
        "invariants": invariants,
    }
    return (
        policy_data,
        profiles,
        excluded,
        tuple(path_fields),
        tuple(untrusted_tools),
        tuple(outbound_tools),
    )


def _validate_text_list(value: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(value, list) or not value:
        errors.append(f"{label} must be a non-empty list")
        return errors
    for entry in value:
        if not isinstance(entry, str) or not entry:
            errors.append(f"{label} entries must be non-empty strings")
    if len(set(str(entry) for entry in value)) != len(value):
        errors.append(f"{label} must not contain duplicates")
    return errors


def validate_policy_document(raw: Any) -> list[str]:
    """Embedded strict equivalent of verifymcp v2's PolicySpec checks."""

    errors: list[str] = []
    if not isinstance(raw, Mapping):
        return ["policy must be a YAML mapping"]
    allowed_keys = {
        "version",
        "fail_mode",
        "timeout_ms",
        "allowed_tools",
        "shell_tools",
        "path_fields",
        "taint_rules",
        "invariants",
    }
    unexpected = sorted(set(str(key) for key in raw) - allowed_keys)
    if unexpected:
        errors.append(f"unexpected policy fields: {unexpected}")
    version = raw.get("version")
    if not isinstance(version, int) or version < 1 or isinstance(version, bool):
        errors.append("version must be an integer >= 1")
    if raw.get("fail_mode") != "closed":
        errors.append("fail_mode must be 'closed'")
    timeout = raw.get("timeout_ms", 50)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 50:
        errors.append("timeout_ms must be an integer between 1 and 50")
    allowed_raw = raw.get("allowed_tools")
    if not isinstance(allowed_raw, list) or not allowed_raw:
        errors.append("allowed_tools must be a non-empty list")
        allowed_raw = []
    for tool in allowed_raw:
        if not isinstance(tool, str) or not tool.strip():
            errors.append("allowed_tools entries must be non-empty strings")
    if len(set(str(tool) for tool in allowed_raw)) != len(allowed_raw):
        errors.append("allowed_tools must not contain duplicates")
    allowed = {str(tool) for tool in allowed_raw if isinstance(tool, str)}
    shell_raw = raw.get("shell_tools", [])
    if not isinstance(shell_raw, list):
        errors.append("shell_tools must be a list")
        shell_raw = []
    if len(set(str(item) for item in shell_raw)) != len(shell_raw):
        errors.append("shell_tools must not contain duplicates")
    unknown_shell = [str(tool) for tool in shell_raw if str(tool) not in allowed]
    if unknown_shell:
        errors.append(f"shell_tools not present in allowed_tools: {unknown_shell}")
    shell_tools = {str(tool) for tool in shell_raw}
    path_fields_raw = raw.get("path_fields", [])
    if not isinstance(path_fields_raw, list):
        errors.append("path_fields must be a list")
        path_fields_raw = []
    normalized_fields: set[str] = set()
    for field in path_fields_raw:
        if not isinstance(field, str) or not field.strip():
            errors.append("path_fields entries must be non-empty strings")
            continue
        normalized = field.strip().lower().replace("-", "_")
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", normalized):
            errors.append(f"path_fields entry {field!r} is not an identifier")
        if normalized in normalized_fields:
            errors.append(f"duplicate path_fields entry: {field!r}")
        normalized_fields.add(normalized)
    taint = raw.get("taint_rules", {})
    if not isinstance(taint, Mapping):
        errors.append("taint_rules must be a mapping")
        taint = {}
    unexpected_taint = sorted(
        set(str(key) for key in taint)
        - {"sensitive_sources", "untrusted_tools", "outbound_tools", "block_outbound_when_tainted"}
    )
    if unexpected_taint:
        errors.append(f"unexpected taint_rules fields: {unexpected_taint}")
    for label in ("sensitive_sources", "untrusted_tools", "outbound_tools"):
        values = taint.get(label, [])
        if not isinstance(values, list) or not all(
            isinstance(item, str) and item.strip() for item in values
        ):
            errors.append(f"taint_rules.{label} must be a list of non-empty strings")
    if taint.get("block_outbound_when_tainted", True) is not True:
        errors.append("taint_rules.block_outbound_when_tainted must be true in fail-closed mode")
    for label in ("untrusted_tools", "outbound_tools"):
        values = taint.get(label, [])
        if isinstance(values, list):
            for pattern in values:
                if isinstance(pattern, str) and not any(
                    fnmatch.fnmatchcase(tool, pattern) for tool in allowed
                ):
                    errors.append(
                        f"taint_rules.{label} pattern {pattern!r} matches no allowed tool"
                    )
    invariants_raw = raw.get("invariants", [])
    if not isinstance(invariants_raw, list):
        errors.append("invariants must be a list")
        invariants_raw = []
    seen_ids: set[str] = set()
    for index, invariant in enumerate(invariants_raw):
        context = f"invariants[{index}]"
        if not isinstance(invariant, Mapping):
            errors.append(f"{context} must be a mapping")
            continue
        unexpected_inv = sorted(
            set(str(key) for key in invariant)
            - {
                "id",
                "tools",
                "allow_paths",
                "deny_paths",
                "deny_commands",
                "deny_patterns",
                "deny_keywords",
                "requires_taint",
            }
        )
        if unexpected_inv:
            errors.append(f"{context} has unexpected fields: {unexpected_inv}")
        inv_id = invariant.get("id")
        if not isinstance(inv_id, str) or not _INVARIANT_ID_RE.fullmatch(inv_id):
            errors.append(f"{context}.id must match ^[a-z][a-z0-9_]{{1,63}}$")
        elif inv_id in RESERVED_RULE_IDS:
            errors.append(f"{context}.id {inv_id!r} is reserved")
        elif inv_id in seen_ids:
            errors.append(f"duplicate invariant id {inv_id!r}")
        if isinstance(inv_id, str):
            seen_ids.add(inv_id)
        tools_raw = invariant.get("tools")
        if not isinstance(tools_raw, list) or not tools_raw:
            errors.append(f"{context}.tools must be a non-empty list")
            tools_raw = []
        if len(set(str(item) for item in tools_raw)) != len(tools_raw):
            errors.append(f"{context}.tools must not contain duplicates")
        not_allowed = [str(tool) for tool in tools_raw if str(tool) not in allowed]
        if not_allowed:
            errors.append(f"{context} references tools not in allowed_tools: {not_allowed}")
        constraints = (
            "allow_paths",
            "deny_paths",
            "deny_commands",
            "deny_patterns",
            "deny_keywords",
        )
        if not any(invariant.get(key) is not None for key in constraints):
            errors.append(f"{context} has no constraint field")
        for key in constraints:
            value = invariant.get(key)
            if value is None:
                continue
            errors.extend(_validate_text_list(value, f"{context}.{key}"))
            if key == "deny_keywords" and isinstance(value, list):
                for keyword in value:
                    if not isinstance(keyword, str) or not _SQL_IDENTIFIER_RE.fullmatch(keyword):
                        errors.append(
                            f"{context}.deny_keywords entry {keyword!r} must be a single "
                            "SQL identifier"
                        )
        if invariant.get("deny_commands") is not None:
            not_shell = [str(tool) for tool in tools_raw if str(tool) not in shell_tools]
            if not_shell:
                errors.append(
                    f"{context} uses deny_commands on tools not in shell_tools: {not_shell}"
                )
        requires_taint = invariant.get("requires_taint", False)
        if not isinstance(requires_taint, bool):
            errors.append(f"{context}.requires_taint must be a boolean")
    return errors


def _find_verifymcp_src(explicit: Path | None = None) -> list[Path]:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit.expanduser())
    env = os.environ.get("VERIFYMCP_SRC")
    if env:
        candidates.append(Path(env).expanduser())
    here = Path(__file__).resolve()
    project_root = here.parents[2] if len(here.parents) > 2 else here.parent
    candidates.extend(
        [
            Path.cwd() / "verifymcp" / "src",
            Path.cwd().parent / "verifymcp" / "src",
            project_root / "verifymcp" / "src",
            here.parents[3] / "verifymcp" / "src" if len(here.parents) > 3 else here,
            here.parent / "_vendor" / "verifymcp",
            project_root / "vendor" / "verifymcp",
        ]
    )
    return candidates


def _load_verifymcp_validator(explicit_src: Path | None = None) -> Any | None:
    try:
        from verifymcp.policy import parse_policy_bytes

        return parse_policy_bytes
    except Exception:
        pass
    for candidate in _find_verifymcp_src(explicit_src):
        if candidate.is_dir() and (candidate / "verifymcp" / "policy.py").is_file():
            path = str(candidate)
            if path not in sys.path:
                sys.path.insert(0, path)
            try:
                from verifymcp.policy import parse_policy_bytes

                return parse_policy_bytes
            except Exception:
                if path in sys.path:
                    sys.path.remove(path)
                continue
    return None


def validate_policy_text(
    policy_text: str,
    *,
    workspace_root: str = ".",
    require_verifymcp: bool = False,
    verifymcp_src: Path | None = None,
) -> PolicyValidation:
    """Validate a YAML policy with the embedded schema and verifymcp if present."""

    import hashlib

    digest = hashlib.sha256(policy_text.encode("utf-8")).hexdigest()
    try:
        raw = parse_yaml_strict(policy_text)
    except (yaml.YAMLError, RuleError) as exc:
        return PolicyValidation(False, "embedded", (f"invalid YAML: {exc}",), digest)
    errors = validate_policy_document(raw)
    if errors:
        return PolicyValidation(False, "embedded", tuple(errors), digest)
    validator = _load_verifymcp_validator(verifymcp_src)
    if validator is not None:
        try:
            validator(
                policy_text.encode("utf-8"),
                workspace_root=workspace_root,
                source_path="<auditmcp-generated>",
            )
        except Exception as exc:
            return PolicyValidation(False, "verifymcp", (str(exc),), digest)
        return PolicyValidation(True, "verifymcp", (), digest)
    if require_verifymcp:
        raise PolicyCompilationError(
            "verifymcp's policy validator is required but was not importable; install "
            "verifymcp or set VERIFYMCP_SRC to its src directory"
        )
    return PolicyValidation(True, "embedded-verifymcp-v2-schema", (), digest)


def render_policy_yaml(policy_data: Mapping[str, Any], *, target_label: str, validator: str) -> str:
    safe_label = re.sub(r"[^\w@./:-]+", "_", target_label)[:80] or "unknown-target"
    header = (
        f"# Auto-generated by auditmcp 3.1.0 from target: {safe_label}\n"
        f"# Validated against verifymcp policy schema: {validator}\n"
        "# Fail-closed least privilege: review before enforcing.\n"
    )
    body = yaml.safe_dump(
        dict(policy_data),
        sort_keys=False,
        allow_unicode=True,
        width=1000,
    )
    return header + body


def compile_policy(
    tools: Sequence[ToolDefinition],
    *,
    target_label: str = "target",
    workspace_root: str = ".",
    include_unclassified: bool = False,
    require_verifymcp: bool = False,
    verifymcp_src: Path | None = None,
) -> PolicyCompilationResult:
    """Compile and validate a verifymcp policy, or raise fail-closed."""

    (
        policy_data,
        profiles,
        excluded,
        path_fields,
        untrusted_tools,
        outbound_tools,
    ) = build_policy_data(tools, include_unclassified=include_unclassified)
    rendered = render_policy_yaml(
        policy_data,
        target_label=target_label,
        validator="pending",
    )
    validation = validate_policy_text(
        rendered,
        workspace_root=workspace_root,
        require_verifymcp=require_verifymcp,
        verifymcp_src=verifymcp_src,
    )
    if not validation.valid:
        raise PolicyCompilationError(
            "generated policy failed validation: " + "; ".join(validation.errors)
        )
    rendered = render_policy_yaml(
        policy_data,
        target_label=target_label,
        validator=validation.validator,
    )
    # The validator label is a comment only, but revalidate the exact emitted bytes.
    final_validation = validate_policy_text(
        rendered,
        workspace_root=workspace_root,
        require_verifymcp=require_verifymcp,
        verifymcp_src=verifymcp_src,
    )
    if not final_validation.valid:
        raise PolicyCompilationError(
            "final policy failed validation: " + "; ".join(final_validation.errors)
        )
    return PolicyCompilationResult(
        policy_data=policy_data,
        policy_yaml=rendered,
        validation=final_validation,
        profiles=profiles,
        excluded_tools=excluded,
        path_fields=path_fields,
        untrusted_tools=untrusted_tools,
        outbound_tools=outbound_tools,
    )


def policy_digest(policy_text: str) -> str:
    """SHA-256 of the exact emitted YAML bytes."""

    import hashlib

    return hashlib.sha256(policy_text.encode("utf-8")).hexdigest()
