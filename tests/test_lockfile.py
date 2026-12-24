from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditmcp.errors import Finding, LockfileError, Severity
from auditmcp.lockfile import (
    build_lock_document,
    canonical_tool_digest,
    diff_tools_against_lock,
    load_lockfile,
    serialize_lock_document,
    validate_lock_mapping,
    verify_lock,
    write_lockfile,
)
from auditmcp.schema_auditor import ToolDefinition
from auditmcp.strict_json import canonical_sha256

from .conftest import make_tool


def test_canonical_digest_ignores_schema_key_order_and_whitespace() -> None:
    first = ToolDefinition(
        name="t",
        description="Do work.",
        input_schema={
            "type": "object",
            "properties": {"b": {"type": "string"}, "a": {"type": "integer"}},
        },
    )
    second = ToolDefinition(
        name="t",
        description="Do work.",
        input_schema={
            "properties": {"a": {"type": "integer"}, "b": {"type": "string"}},
            "type": "object",
        },
    )
    assert canonical_tool_digest(first) == canonical_tool_digest(second)


def test_canonical_digest_ignores_unordered_schema_arrays() -> None:
    first = ToolDefinition(
        name="t",
        description="Do work.",
        input_schema={
            "type": "object",
            "properties": {
                "mode": {"type": ["string", "null"], "enum": ["read", "write"]},
                "path": {"type": "string"},
            },
            "required": ["path", "mode"],
            "anyOf": [{"required": ["path"]}, {"required": ["mode"]}],
        },
    )
    second = ToolDefinition(
        name="t",
        description="Do work.",
        input_schema={
            "type": "object",
            "properties": {
                "mode": {"type": ["null", "string"], "enum": ["write", "read"]},
                "path": {"type": "string"},
            },
            "required": ["mode", "path"],
            "anyOf": [{"required": ["mode"]}, {"required": ["path"]}],
        },
    )
    assert canonical_tool_digest(first) == canonical_tool_digest(second)


def test_reordered_required_list_does_not_trigger_rug_pull(tmp_path: Path) -> None:
    approved = make_tool(
        "t",
        "Do work.",
        {"path": {"type": "string"}, "mode": {"type": "string"}},
        required=["path", "mode"],
    )
    lock = write_lockfile(tmp_path / "mcp-lock.json", [approved])
    reordered = make_tool(
        "t",
        "Do work.",
        {"mode": {"type": "string"}, "path": {"type": "string"}},
        required=["mode", "path"],
    )
    diff, findings = verify_lock([reordered], lock)
    assert diff is not None and diff.clean
    assert findings == []


@pytest.mark.parametrize(
    "change",
    [
        {"name": "other"},
        {"description": "Changed."},
        {"input_schema": {"type": "object", "properties": {}}},
    ],
)
def test_canonical_digest_changes_for_any_definition_field(change: dict[str, object]) -> None:
    base = make_tool("t", "Do work.", {"x": {"type": "string"}})
    data = {
        "name": base.name,
        "description": base.description,
        "input_schema": base.input_schema,
    }
    data.update(change)
    changed = ToolDefinition(
        name=str(data["name"]),
        description=str(data["description"]),
        input_schema=data["input_schema"],  # type: ignore[arg-type]
    )
    assert canonical_tool_digest(base) != canonical_tool_digest(changed)


def test_build_lock_document_is_sorted_and_deterministic() -> None:
    tools = [make_tool("z_tool"), make_tool("a_tool")]
    document = build_lock_document(tools)
    assert [entry["name"] for entry in document["tools"]] == ["a_tool", "z_tool"]
    assert document["tools_digest"] == canonical_sha256(document["tools"])
    assert serialize_lock_document(document) == serialize_lock_document(
        build_lock_document(list(reversed(tools)))
    )


def test_write_and_load_lock_roundtrip(tmp_path: Path) -> None:
    tools = [make_tool("read_file", "Read."), make_tool("write_file", "Write.")]
    lock = write_lockfile(tmp_path / "mcp-lock.json", tools)
    loaded = load_lockfile(tmp_path / "mcp-lock.json")
    assert loaded.tools_digest == lock.tools_digest
    assert loaded.by_name() == {tool.name: canonical_tool_digest(tool) for tool in tools}
    raw = json.loads((tmp_path / "mcp-lock.json").read_text(encoding="utf-8"))
    assert raw["lockfile_version"] == 1
    assert raw["digest_algorithm"] == "sha256"


def test_duplicate_tool_names_cannot_be_pinned() -> None:
    with pytest.raises(LockfileError, match="duplicate"):
        build_lock_document([make_tool("dup"), make_tool("dup")])


def test_validate_lock_mapping_rejects_missing_tools_digest() -> None:
    document = build_lock_document([make_tool("t")])
    del document["tools_digest"]
    with pytest.raises(LockfileError, match="tools_digest"):
        validate_lock_mapping(document)


def test_validate_lock_mapping_rejects_wrong_tools_digest() -> None:
    document = build_lock_document([make_tool("t")])
    document["tools_digest"] = "0" * 64
    with pytest.raises(LockfileError, match="does not match"):
        validate_lock_mapping(document)


@pytest.mark.parametrize(
    "mutator,message",
    [
        (lambda d: d.update(lockfile_version=2), "unsupported lockfile_version"),
        (lambda d: d.update(digest_algorithm="md5"), "sha256"),
        (lambda d: d.update(tools="nope"), "must be a list"),
        (lambda d: d["tools"].append({"name": "x", "sha256": "zz"}), "64 lowercase"),
        (lambda d: d["tools"].append({"name": "", "sha256": "0" * 64}), "non-empty"),
        (lambda d: d["tools"].append(dict(d["tools"][0])), "duplicate tool"),
    ],
)
def test_validate_lock_mapping_rejects_malformed_documents(mutator, message: str) -> None:
    document = build_lock_document([make_tool("t")])
    mutator(document)
    with pytest.raises(LockfileError, match=message):
        validate_lock_mapping(document)


def test_lock_load_rejects_symlink_target_missing(tmp_path: Path) -> None:
    with pytest.raises(LockfileError, match="not found"):
        load_lockfile(tmp_path / "missing.json")


def test_lock_load_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    path = tmp_path / "mcp-lock.json"
    path.write_text('{"lockfile_version": 1, "lockfile_version": 1}', encoding="utf-8")
    with pytest.raises(LockfileError):
        load_lockfile(path)


def test_diff_and_verify_findings(tmp_path: Path) -> None:
    approved = [
        make_tool("read_file", "Read."),
        make_tool("write_file", "Write."),
        make_tool("removed_tool", "Removed."),
    ]
    path = tmp_path / "mcp-lock.json"
    lock = write_lockfile(path, approved)
    current = [
        make_tool("read_file", "Read changed."),
        make_tool("write_file", "Write."),
        make_tool("added_tool", "Added."),
    ]
    diff = diff_tools_against_lock(current, lock)
    assert diff.modified == ("read_file",)
    assert diff.added == ("added_tool",)
    assert diff.removed == ("removed_tool",)
    assert diff.unchanged == ("write_file",)
    assert not diff.clean
    verified_diff, findings = verify_lock(current, lock, lock_label="mcp-lock.json")
    assert verified_diff == diff
    by_rule = {finding.rule_id: finding for finding in findings}
    assert set(by_rule) == {"AMCP202", "AMCP203", "AMCP204"}
    assert by_rule["AMCP202"].severity == Severity.CRITICAL
    assert by_rule["AMCP203"].severity == Severity.CRITICAL
    assert by_rule["AMCP204"].severity == Severity.HIGH
    for finding in findings:
        assert isinstance(finding, Finding)
        assert finding.confidence == "verified"
        assert finding.path == "mcp-lock.json"


def test_verify_lock_clean_has_no_findings(tmp_path: Path) -> None:
    tools = [make_tool("read_file", "Read.")]
    lock = write_lockfile(tmp_path / "mcp-lock.json", tools)
    diff, findings = verify_lock(tools, lock)
    assert diff is not None and diff.clean
    assert findings == []


def test_verify_lock_without_lock_returns_none() -> None:
    diff, findings = verify_lock([make_tool("t")], None)
    assert diff is None
    assert findings == []


def test_verify_lock_single_modified_sets_tool_name(tmp_path: Path) -> None:
    lock = write_lockfile(tmp_path / "mcp-lock.json", [make_tool("t", "One.")])
    _, findings = verify_lock([make_tool("t", "Two.")], lock)
    assert len(findings) == 1
    assert findings[0].tool == "t"
