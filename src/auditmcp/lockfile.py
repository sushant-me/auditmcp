"""Canonical SHA-256 tool pinning and rug-pull verification (Stage 2).

Each tool is canonicalized as compact, key-sorted UTF-8 JSON of exactly its
``name``, ``description``, and ``input_schema``.  The digest is therefore stable
across hosts and Python JSON key order, while any semantic edit changes it.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import Finding, LockfileError, LockfileMismatchError, Severity, sort_findings
from .schema_auditor import ToolDefinition
from .strict_json import canonical_bytes, canonical_sha256, dumps_pretty, load_file_strict

LOCKFILE_NAME = "mcp-lock.json"
LOCKFILE_VERSION = 1
_EMPTY_LOCK_TOOLS_DIGEST = canonical_sha256([])


@dataclass(frozen=True)
class LockEntry:
    name: str
    sha256: str


@dataclass(frozen=True)
class LockDocument:
    entries: tuple[LockEntry, ...]
    tools_digest: str
    path: str | None = None

    def by_name(self) -> dict[str, str]:
        return {entry.name: entry.sha256 for entry in self.entries}


@dataclass(frozen=True)
class LockDiff:
    unchanged: tuple[str, ...]
    modified: tuple[str, ...]
    added: tuple[str, ...]
    removed: tuple[str, ...]
    added_descriptions: tuple[str, ...] = ()
    modified_descriptions: tuple[str, ...] = ()

    @property
    def clean(self) -> bool:
        return not (self.modified or self.added or self.removed)


def canonical_tool_digest(tool: ToolDefinition) -> str:
    """SHA-256 of the canonical tool definition (name, description, input_schema)."""

    return canonical_sha256(tool.canonical_definition())


def _check_unique_names(tools: Sequence[ToolDefinition]) -> None:
    seen: set[str] = set()
    for tool in tools:
        if tool.name in seen:
            raise LockfileError(
                f"cannot pin tool {tool.name!r}: duplicate tool names make the lock ambiguous"
            )
        seen.add(tool.name)


def build_lock_document(tools: Sequence[ToolDefinition]) -> dict[str, Any]:
    """Build the deterministic mcp-lock.json mapping."""

    _check_unique_names(tools)
    entries = [
        {"name": tool.name, "sha256": canonical_tool_digest(tool)}
        for tool in sorted(tools, key=lambda item: item.name)
    ]
    return {
        "lockfile_version": LOCKFILE_VERSION,
        "digest_algorithm": "sha256",
        "canonicalization": "sort_keys=True,ensure_ascii=False,separators=(',',':'),utf-8",
        "tools": entries,
        "tools_digest": canonical_sha256(entries),
    }


def serialize_lock_document(document: dict[str, Any]) -> str:
    raw = validate_lock_mapping(document)
    return dumps_pretty(raw)


def validate_lock_mapping(raw: Any, *, path: str | None = None) -> dict[str, Any]:
    """Validate a lockfile mapping and return a normalized copy."""

    if not isinstance(raw, dict):
        raise LockfileError("mcp-lock.json must be a JSON object")
    if raw.get("lockfile_version") != LOCKFILE_VERSION:
        raise LockfileError(
            f"unsupported lockfile_version {raw.get('lockfile_version')!r}; "
            f"expected {LOCKFILE_VERSION}"
        )
    if raw.get("digest_algorithm") != "sha256":
        raise LockfileError("only the sha256 lockfile digest algorithm is supported")
    tools_raw = raw.get("tools")
    if not isinstance(tools_raw, list):
        raise LockfileError("mcp-lock.json 'tools' must be a list")
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, entry in enumerate(tools_raw):
        if not isinstance(entry, dict):
            raise LockfileError(f"mcp-lock.json tools[{index}] must be an object")
        name = entry.get("name")
        digest = entry.get("sha256")
        if not isinstance(name, str) or not name:
            raise LockfileError(f"mcp-lock.json tools[{index}].name must be a non-empty string")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise LockfileError(
                f"mcp-lock.json tools[{index}].sha256 must be 64 lowercase hex characters"
            )
        if name in seen:
            raise LockfileError(f"duplicate tool {name!r} in mcp-lock.json")
        seen.add(name)
        entries.append({"name": name, "sha256": digest})
    entries.sort(key=lambda entry: entry["name"])
    expected_digest = canonical_sha256(entries)
    stated_digest = raw.get("tools_digest")
    if not isinstance(stated_digest, str):
        raise LockfileError("mcp-lock.json must include a tools_digest string")
    if stated_digest != expected_digest:
        raise LockfileError(
            "mcp-lock.json tools_digest does not match its tool entries (tampered or corrupt lock)"
        )
    return {
        "lockfile_version": LOCKFILE_VERSION,
        "digest_algorithm": "sha256",
        "canonicalization": raw.get(
            "canonicalization",
            "sort_keys=True,ensure_ascii=False,separators=(',',':'),utf-8",
        ),
        "tools": entries,
        "tools_digest": expected_digest,
    }


def load_lockfile(path: str | Path) -> LockDocument:
    """Strictly load and validate mcp-lock.json."""

    lock_path = Path(path)
    if not lock_path.exists():
        raise LockfileError(f"lockfile not found: {lock_path}")
    try:
        raw = load_file_strict(lock_path)
    except Exception as exc:
        if isinstance(exc, LockfileError):
            raise
        raise LockfileError(f"invalid mcp-lock.json at {lock_path}: {exc}") from exc
    normalized = validate_lock_mapping(raw, path=str(lock_path))
    entries = tuple(
        LockEntry(name=entry["name"], sha256=entry["sha256"]) for entry in normalized["tools"]
    )
    return LockDocument(
        entries=entries,
        tools_digest=str(normalized["tools_digest"]),
        path=str(lock_path),
    )


def write_lockfile(path: str | Path, tools: Sequence[ToolDefinition]) -> LockDocument:
    """Atomically write a canonical lockfile for the supplied tools."""

    document = build_lock_document(tools)
    lock_path = Path(path)
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        temp = lock_path.with_name(f".{lock_path.name}.tmp.{os.getpid()}")
        temp.write_text(serialize_lock_document(document), encoding="utf-8")
        os.replace(temp, lock_path)
    except OSError as exc:
        raise LockfileError(f"cannot write lockfile {lock_path}: {exc}") from exc
    return load_lockfile(lock_path)


def diff_tools_against_lock(tools: Sequence[ToolDefinition], lock: LockDocument) -> LockDiff:
    """Compare current definitions to a lock without trusting order."""

    _check_unique_names(tools)
    current = {tool.name: canonical_tool_digest(tool) for tool in tools}
    pinned = lock.by_name()
    modified = sorted(
        name for name in current.keys() & pinned.keys() if current[name] != pinned[name]
    )
    added = sorted(current.keys() - pinned.keys())
    removed = sorted(pinned.keys() - current.keys())
    unchanged = sorted(
        name for name in current.keys() & pinned.keys() if current[name] == pinned[name]
    )
    by_name = {tool.name: tool for tool in tools}

    def _param_count(name: str) -> int:
        properties = by_name[name].input_schema.get("properties")
        return len(properties) if isinstance(properties, dict) else 0

    modified_desc = tuple(
        f"{name}: description={len(by_name[name].description)} chars, "
        f"schema_params={_param_count(name)}"
        for name in modified
    )
    added_desc = tuple(
        f"{name}: description={len(by_name[name].description)} chars" for name in added
    )
    return LockDiff(
        unchanged=tuple(unchanged),
        modified=tuple(modified),
        added=tuple(added),
        removed=tuple(removed),
        added_descriptions=added_desc,
        modified_descriptions=modified_desc,
    )


def lockfile_path_for(target: Path) -> Path:
    return target / LOCKFILE_NAME if target.is_dir() else target.parent / LOCKFILE_NAME


def finding_for_rule(
    rule_id: str,
    *,
    severity: Severity,
    title: str,
    message: str,
    remediation: str,
    tool: str | None = None,
    path: str | None = None,
    evidence: str | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=title,
        message=message,
        category="lockfile" if rule_id.startswith("AMCP2") else "config",
        tool=tool,
        path=path,
        evidence=evidence,
        remediation=remediation,
        confidence="verified",
    )


def verify_lock(
    tools: Sequence[ToolDefinition], lock: LockDocument | None, *, lock_label: str = "mcp-lock.json"
) -> tuple[LockDiff | None, list[Finding]]:
    """Diff tools and emit deterministic rug-pull findings.

    ``None`` for the lock means the caller allowed an unlocked scan; the
    pipeline emits the missing-lockfile status explicitly.
    """

    if lock is None:
        return None, []
    diff = diff_tools_against_lock(tools, lock)
    findings: list[Finding] = []
    if diff.modified:
        findings.append(
            finding_for_rule(
                "AMCP202",
                severity=Severity.CRITICAL,
                title="Approved tool definition was modified (rug pull)",
                message=(
                    f"{len(diff.modified)} approved tool definition(s) changed after pinning: "
                    + ", ".join(diff.modified)
                ),
                tool=diff.modified[0] if len(diff.modified) == 1 else None,
                path=lock_label,
                evidence="; ".join(diff.modified_descriptions)[:500],
                remediation=(
                    "Do not run the server. Review the description/schema diff, regenerate "
                    "mcp-lock.json only after approval, and re-run the full audit."
                ),
            )
        )
    if diff.added:
        findings.append(
            finding_for_rule(
                "AMCP203",
                severity=Severity.CRITICAL,
                title="Unapproved tool added after locking",
                message=(
                    f"{len(diff.added)} tool(s) are not present in the approved lockfile: "
                    + ", ".join(diff.added)
                ),
                tool=diff.added[0] if len(diff.added) == 1 else None,
                path=lock_label,
                evidence="; ".join(diff.added_descriptions)[:500],
                remediation=(
                    "Reject the server update. Audit the new tools in an isolated environment, "
                    "then re-lock and obtain approval."
                ),
            )
        )
    if diff.removed:
        findings.append(
            finding_for_rule(
                "AMCP204",
                severity=Severity.HIGH,
                title="Approved tool disappeared from the server",
                message=(
                    f"{len(diff.removed)} pinned tool(s) are no longer advertised: "
                    + ", ".join(diff.removed)
                ),
                path=lock_label,
                evidence=", ".join(diff.removed)[:500],
                remediation=(
                    "Investigate why the approved capability disappeared; re-lock only after "
                    "confirming the server version and intent."
                ),
            )
        )
    return diff, sort_findings(findings)


def require_clean_lock(tools: Sequence[ToolDefinition], lock: LockDocument) -> None:
    diff = diff_tools_against_lock(tools, lock)
    if not diff.clean:
        raise LockfileMismatchError(
            "tool definitions differ from mcp-lock.json: "
            f"modified={list(diff.modified)} added={list(diff.added)} removed={list(diff.removed)}"
        )


def lock_digest_of_tools(tools: Sequence[ToolDefinition]) -> str:
    entries = [
        {"name": tool.name, "sha256": canonical_tool_digest(tool)}
        for tool in sorted(tools, key=lambda item: item.name)
    ]
    return canonical_sha256(entries)


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def raw_definition_bytes(tool: ToolDefinition) -> bytes:
    return canonical_bytes(tool.canonical_definition())
