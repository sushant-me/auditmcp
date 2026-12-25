"""Deterministic machine-readable scan report builder."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .errors import Finding, sort_findings
from .schema_auditor import ToolDefinition
from .strict_json import canonical_bytes

REPORT_VERSION = 1


def tool_summary(tool: ToolDefinition, digest: str) -> dict[str, Any]:
    properties = tool.input_schema.get("properties")
    parameter_count = len(properties) if isinstance(properties, Mapping) else 0
    return {
        "name": tool.name,
        "sha256": digest,
        "description_chars": len(tool.description),
        "parameters": parameter_count,
        "path": tool.path,
        "line": tool.line,
        "origin": tool.origin,
    }


def build_report(
    *,
    target_label: str,
    generated_at: str,
    findings: Sequence[Finding],
    tools: Sequence[tuple[ToolDefinition, str]],
    stages: Mapping[str, Any],
    complete: bool,
    artifact_names: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build the full audit report mapping."""

    ordered = sort_findings(list(findings))
    severity_counts = {
        name: sum(1 for finding in ordered if finding.severity.value == name)
        for name in ("critical", "high", "medium", "low", "info")
    }
    report: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "tool": {"name": "auditmcp", "version": "3.1.2"},
        "target": target_label,
        "generated_at": generated_at,
        "complete": complete,
        "summary": {
            "findings": len(ordered),
            "by_severity": severity_counts,
            "tools": len(tools),
            "findings_digest": __import__("hashlib")
            .sha256(canonical_bytes([finding.to_dict() for finding in ordered]))
            .hexdigest(),
            "lockfile_status": stages.get("lockfile", {}).get("status")
            if isinstance(stages.get("lockfile"), Mapping)
            else None,
            "sandbox_status": stages.get("sandbox", {}).get("status")
            if isinstance(stages.get("sandbox"), Mapping)
            else None,
            "policy_status": stages.get("policy", {}).get("status")
            if isinstance(stages.get("policy"), Mapping)
            else None,
        },
        "tools": [
            tool_summary(tool, digest)
            for tool, digest in sorted(tools, key=lambda item: item[0].name)
        ],
        "findings": [finding.to_dict() for finding in ordered],
        "stages": dict(stages),
    }
    if artifact_names:
        report["artifacts"] = dict(sorted(artifact_names.items()))
    return report
