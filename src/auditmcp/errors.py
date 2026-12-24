"""Typed fail-closed exceptions, severities, and finding records.

Every failure path in auditmcp terminates in one of the exceptions below or a
severity-classified :class:`Finding`.  Nothing in the scanner converts a parse
error or an unavailable security boundary into a silent success.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_FAIL_CLOSED = 2
EXIT_USAGE = 64


class Severity(StrEnum):
    """Finding severities, ordered from most to least urgent."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)

SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

Confidence = Literal["static", "verified", "sandbox"]


class Finding(BaseModel):
    """One deterministic, reproducible audit finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(pattern=r"^[A-Z][A-Z0-9]{1,7}[0-9]{3}$")
    severity: Severity
    title: str = Field(min_length=1, max_length=200)
    message: str = Field(min_length=1, max_length=4000)
    category: Literal[
        "tool_poisoning",
        "lockfile",
        "config",
        "supply_chain",
        "sandbox",
        "policy",
    ]
    tool: str | None = Field(default=None, max_length=200)
    path: str | None = Field(default=None, max_length=1000)
    line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=1)
    evidence: str | None = Field(default=None, max_length=500)
    remediation: str = Field(default="", max_length=2000)
    confidence: Confidence = "static"

    @property
    def fingerprint(self) -> str:
        """Stable identity independent of message wording and host paths."""

        material = {
            "rule_id": self.rule_id,
            "category": self.category,
            "tool": self.tool or "",
            "path": self.path or "",
            "line": self.line,
            "evidence": self.evidence or "",
        }
        encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @property
    def sort_key(self) -> tuple[Any, ...]:
        """Total order used everywhere findings are serialized."""

        return (
            -SEVERITY_RANK[self.severity],
            self.rule_id,
            self.path or "",
            self.line or 0,
            self.column or 0,
            self.tool or "",
            self.message,
            self.fingerprint,
        )

    def to_dict(self) -> dict[str, Any]:
        data = self.model_dump(mode="json")
        data["fingerprint"] = self.fingerprint
        return data


class AuditMcpError(Exception):
    """Base class for all fail-closed scanner errors."""

    exit_code: int = EXIT_FAIL_CLOSED


class InputError(AuditMcpError):
    """The requested target does not exist or has an unsupported shape."""


class StrictJsonError(InputError):
    """JSON input violated the strict fail-closed parsing contract."""


class RuleError(AuditMcpError):
    """A bundled detection rule or probe definition is malformed."""


class DiscoveryError(AuditMcpError):
    """MCP tools could not be discovered safely and deterministically."""


class LockfileError(AuditMcpError):
    """The lockfile is missing, malformed, or inconsistent."""


class LockfileMismatchError(LockfileError):
    """Verified tools differ from the approved lockfile."""


class ConfigScanError(AuditMcpError):
    """An agent configuration could not be parsed safely."""


class SandboxError(AuditMcpError):
    """The isolated dynamic stage failed or violated containment."""


class SandboxUnavailableError(SandboxError):
    """Docker/Podman is unavailable when dynamic validation is required."""


class SandboxCanaryTamperedError(SandboxError):
    """A sandbox canary file was created, deleted, or modified."""


class PolicyCompilationError(AuditMcpError):
    """A generated policy failed schema validation or invariant checks."""


class AttestationError(AuditMcpError):
    """An Ed25519 attestation or key could not be parsed or verified."""


class UsageError(AuditMcpError):
    """Command-line arguments are invalid."""

    exit_code = EXIT_USAGE


_SECRET_HEADER = re.compile(
    r"(?i)(authorization|api[_-]?key|token|secret|password|passwd|cookie)\s*[:=]\s*\S+"
)
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b[A-Za-z0-9_]*(?:secret|access[_-]?key|api[_-]?key|token|password|passwd|"
    r"cookie|authorization)[A-Za-z0-9_]*\s*[:=]\s*['\"]?)([^\s'\",;]+)"
)
_SECRET_SHAPES: tuple[re.Pattern[str], ...] = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,255}"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(?:password|secret|token|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]{6,}"),
    re.compile(
        r"(?i)\b[A-Za-z0-9_]*(?:secret|access[_-]?key|api[_-]?key|token|password|passwd)"
        r"[A-Za-z0-9_]*\s*[:=]\s*['\"]?[^\s'\"]{6,}"
    ),
)


def redact_secret(value: str, *, keep: int = 4, limit: int = 240) -> str:
    """Redact credential-shaped material while keeping evidence reviewable.

    The first and last ``keep`` characters of a long token are retained so an
    operator can correlate it with the source line without copying the secret
    into an attestation or SARIF upload.
    """

    redacted = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", value)
    redacted = _SECRET_HEADER.sub(
        lambda match: match.group(0).split("=")[0].split(":")[0] + "=[REDACTED]",
        redacted,
    )
    for pattern in _SECRET_SHAPES:

        def _replace(match: re.Match[str], *, keep: int = keep) -> str:
            token = match.group(0)
            if len(token) <= keep * 2 + 3:
                return "[REDACTED]"
            return f"{token[:keep]}…[REDACTED]…{token[-keep:]}"

        redacted = pattern.sub(_replace, redacted)
    redacted = redacted.replace("\x00", "\\x00").replace("\n", "\\n").replace("\r", "\\r")
    if len(redacted) > limit:
        return redacted[: limit - 1] + "…"
    return redacted


def severity_at_least(severity: Severity, threshold: Severity) -> bool:
    """Return whether ``severity`` is at or above ``threshold``."""

    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Return findings in deterministic order, de-duplicated by fingerprint."""

    unique: dict[str, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.fingerprint, finding)
    return sorted(unique.values(), key=lambda item: item.sort_key)
