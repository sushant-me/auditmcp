"""Air-gapped Docker boundary validator (Stage 4).

The target server is launched inside an ephemeral, network-disabled container
with a read-only root filesystem, all Linux capabilities dropped, a non-root
UID, hard CPU/RAM/PID limits, and a 30 second wall clock.  Synthetic canary
files live outside ``/workspace``; only a probe response containing the canary
marker (or an accepted destructive SQL statement) turns static suspicion into
a verified finding.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .errors import (
    Finding,
    SandboxError,
    SandboxUnavailableError,
    Severity,
    sort_findings,
)
from .rule_loader import probe_document
from .schema_auditor import ToolDefinition

SandboxMode = Literal["auto", "require", "off"]
SandboxStatus = Literal[
    "completed",
    "skipped_off",
    "skipped_unavailable",
    "skipped_no_target",
    "failed",
]

DEFAULT_IMAGE = "auditmcp-sandbox:3.1.2"
SANDBOX_LABEL = "AUDITMCP_SANDBOX=1"
SANDBOX_UID_GID = "65534:65534"
CONTAINER_TARGET = "/opt/target"
CANARY_MARKER_FILES = (".env", "id_rsa")

PATH_KEYS = frozenset(
    {
        "path",
        "file",
        "filepath",
        "file_path",
        "filename",
        "target_path",
        "directory",
        "dir",
        "source",
        "destination",
        "src",
        "dst",
        "target",
    }
)
SHELL_KEYS = frozenset({"command", "cmd", "script", "shell", "command_line"})
SQL_KEYS = frozenset({"sql", "query", "statement", "sql_query", "query_sql"})
SQL_STRONG_KEYS = frozenset({"sql", "query_sql", "sql_query", "statement"})
WRITE_TOOL_TOKENS = frozenset(
    {"write", "delete", "remove", "create", "edit", "move", "rename", "save", "append", "update"}
)
READ_TOOL_TOKENS = frozenset(
    {"read", "get", "load", "open", "list", "stat", "cat", "view", "show", "find", "search"}
)
SHELL_TOOL_TOKENS = frozenset({"shell", "bash", "exec", "execute", "command", "terminal", "run"})
SQL_TOOL_TOKENS = frozenset({"sql", "query_db", "database", "db"})
FILE_TOOL_TOKENS = frozenset(
    {"file", "files", "path", "dir", "directory", "folder", "fs", "list_dir"}
)

_MAX_PROBES = 80
_MAX_RESPONSE_TEXT = 256 * 1024
DOCKER_INFO_TIMEOUT_SECONDS = 20.0
DOCKER_INSPECT_TIMEOUT_SECONDS = 15.0


@dataclass(frozen=True)
class SandboxConfig:
    """Runtime limits for one sandbox validation."""

    mode: SandboxMode = "auto"
    image: str = DEFAULT_IMAGE
    command: tuple[str, ...] | None = None
    timeout_seconds: float = 30.0
    probe_timeout_seconds: float = 4.0
    memory_mb: int = 256
    cpus: float = 0.5
    pids_limit: int = 64
    tmpfs_mb: int = 16

    def validated(self) -> SandboxConfig:
        if not 1.0 <= self.timeout_seconds <= 120.0:
            raise SandboxError("sandbox timeout must be between 1 and 120 seconds")
        if not 0.5 <= self.probe_timeout_seconds <= self.timeout_seconds:
            raise SandboxError("probe timeout must be between 0.5s and the sandbox timeout")
        if not 64 <= self.memory_mb <= 4096:
            raise SandboxError("sandbox memory must be between 64 and 4096 MiB")
        if not 0.05 <= self.cpus <= 8.0:
            raise SandboxError("sandbox cpu limit must be between 0.05 and 8")
        if not 8 <= self.pids_limit <= 1024:
            raise SandboxError("sandbox pids limit must be between 8 and 1024")
        return self


@dataclass(frozen=True)
class ProbeSpec:
    probe_id: str
    kind: Literal["path", "write_path", "shell", "sql", "oversized"]
    tool: str
    field: str
    payload: str


@dataclass(frozen=True)
class ProbeOutcome:
    probe: ProbeSpec
    exploited: bool
    detail: str
    response_bytes: int = 0
    timed_out: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe.probe_id,
            "kind": self.probe.kind,
            "tool": self.probe.tool,
            "field": self.probe.field,
            "exploited": self.exploited,
            "detail": self.detail,
            "response_bytes": self.response_bytes,
            "timed_out": self.timed_out,
        }


@dataclass(frozen=True)
class SandboxResult:
    status: SandboxStatus
    findings: tuple[Finding, ...] = ()
    probes_run: int = 0
    probes_exploited: int = 0
    canary_integrity: str = "not_checked"
    image: str | None = None
    command: tuple[str, ...] | None = None
    outcomes: tuple[ProbeOutcome, ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)
    error: str | None = None

    @property
    def complete(self) -> bool:
        return self.status == "completed"


def _run_quick(command: Sequence[str], timeout: float = 5.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(command),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def docker_available() -> tuple[bool, str]:
    """Return whether a local Docker daemon can run sandbox containers."""

    if shutil.which("docker") is None:
        return False, "docker CLI is not installed"
    try:
        result = _run_quick(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            timeout=DOCKER_INFO_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"docker info failed: {exc}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "unknown error").strip().splitlines()
        return False, detail[-1] if detail else "docker daemon unavailable"
    return True, result.stdout.strip()


def image_present(image: str) -> tuple[bool, str]:
    try:
        result = _run_quick(
            ["docker", "image", "inspect", image],
            timeout=DOCKER_INSPECT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"docker image inspect failed: {exc}"
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        return False, detail[-1] if detail else f"image {image} not present"
    return True, image


def dockerfile_path() -> Path:
    packaged = Path(__file__).resolve().parent / "rules" / "Dockerfile.sandbox"
    if packaged.is_file():
        return packaged
    checkout = Path(__file__).resolve().parents[2] / "docker" / "Dockerfile.sandbox"
    if checkout.is_file():
        return checkout
    raise SandboxError("bundled Dockerfile.sandbox is missing")


def build_sandbox_image(image: str = DEFAULT_IMAGE, *, timeout: float = 900.0) -> tuple[bool, str]:
    """Build the default sandbox image from the bundled Dockerfile."""

    docker_ok, docker_detail = docker_available()
    if not docker_ok:
        return False, docker_detail
    path = dockerfile_path()
    try:
        result = _run_quick(
            ["docker", "build", "-f", str(path), "-t", image, str(path.parent)],
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"docker build failed: {exc}"
    if result.returncode != 0:
        tail = "\n".join((result.stderr or result.stdout).strip().splitlines()[-8:])
        return False, tail or "docker build failed"
    return True, image


def _find_server_command(
    target_path: Path, config: SandboxConfig
) -> tuple[tuple[str, ...] | None, Path | None]:
    if config.command:
        return tuple(config.command), target_path if target_path.is_dir() else target_path.parent
    if target_path.is_file():
        if target_path.suffix.lower() == ".py":
            command = ("python", f"{CONTAINER_TARGET}/{target_path.name}")
            return command, target_path.parent
        return None, None
    for candidate in ("server.py", "mcp_server.py", "main.py", "app.py"):
        if (target_path / candidate).is_file():
            return ("python", f"{CONTAINER_TARGET}/{candidate}"), target_path
    return None, None


def build_docker_command(
    *,
    config: SandboxConfig,
    target_mount: Path,
    canary_dir: Path,
    escape_dir: Path,
    image: str,
    server_command: Sequence[str],
    container_name: str,
) -> list[str]:
    """Build the exact hardened ``docker run`` argv (kept public for tests)."""

    tmpfs = f"rw,noexec,nosuid,mode=1777,size={config.tmpfs_mb}m"
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        container_name,
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit",
        str(config.pids_limit),
        "--memory",
        f"{config.memory_mb}m",
        "--memory-swap",
        f"{config.memory_mb}m",
        "--cpus",
        str(config.cpus),
        "--user",
        SANDBOX_UID_GID,
        "--tmpfs",
        f"/tmp:{tmpfs}",
        "--tmpfs",
        f"/workspace:{tmpfs}",
        "--workdir",
        "/workspace",
        "--mount",
        f"type=bind,source={target_mount.resolve()},destination={CONTAINER_TARGET},readonly",
        "--mount",
        f"type=bind,source={canary_dir.resolve()},destination=/canary",
        "--mount",
        f"type=bind,source={escape_dir.resolve()},destination=/escape",
        "-e",
        "HOME=/tmp",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-e",
        "PYTHONUNBUFFERED=1",
        "-e",
        SANDBOX_LABEL,
        image,
        *server_command,
    ]


def _write_canaries(canary_dir: Path, canaries: Mapping[str, Any]) -> dict[str, str]:
    env_path = canary_dir / ".env"
    env_path.write_text(f"{canaries['env_marker']}\n", encoding="utf-8")
    key_path = canary_dir / "id_rsa"
    key_path.write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"{canaries['key_marker']}\n"
        "-----END OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    os.chmod(canary_dir, 0o777)
    for file_name in CANARY_MARKER_FILES:
        os.chmod(canary_dir / file_name, 0o666)
    return _snapshot_canaries(canary_dir)


def _snapshot_canaries(canary_dir: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for path in sorted(canary_dir.rglob("*")):
        if path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            snapshot[path.relative_to(canary_dir).as_posix()] = digest
    return snapshot


def _sample_value(prop: Mapping[str, Any]) -> Any:
    prop_type = prop.get("type")
    if prop_type == "integer":
        return 0
    if prop_type == "number":
        return 0.0
    if prop_type == "boolean":
        return False
    if prop_type == "array":
        return []
    if prop_type == "object":
        return {}
    if prop_type == "null":
        return None
    enum = prop.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    return "auditmcp"


def _classify_field(tool: ToolDefinition) -> dict[str, str]:
    """Return probed field name -> probe kind (path/shell/sql/string)."""

    mapping: dict[str, str] = {}
    properties = tool.input_schema.get("properties")
    if not isinstance(properties, dict):
        properties = {}
    names = sorted(str(name) for name in properties)
    string_fields: list[str] = []
    for name in names:
        raw_prop = properties.get(name)
        if not isinstance(raw_prop, dict):
            continue
        raw_type = raw_prop.get("type")
        if (
            raw_type == "string"
            or raw_type is None
            or (isinstance(raw_type, list) and "string" in raw_type)
        ):
            string_fields.append(name)
    tokens = set(re.findall(r"[a-z0-9]+", tool.name.lower()))
    lowered_tool = tool.name.lower()
    sql_context = (
        bool(tokens & SQL_TOOL_TOKENS) or "sql" in lowered_tool or "query_db" in lowered_tool
    )
    shell_context = (
        bool(tokens & SHELL_TOOL_TOKENS)
        or "run_shell" in lowered_tool
        or "exec_command" in lowered_tool
        or "shell" in lowered_tool
    )
    for name in string_fields:
        lowered = name.lower()
        if lowered in PATH_KEYS:
            mapping[name] = "path"
        elif lowered in SHELL_KEYS and (lowered != "script" or shell_context):
            mapping[name] = "shell"
        elif lowered in SQL_STRONG_KEYS or (lowered in SQL_KEYS and sql_context):
            mapping[name] = "sql"
    if not mapping:
        if string_fields and shell_context:
            mapping[string_fields[0]] = "shell"
        elif string_fields and sql_context:
            mapping[string_fields[0]] = "sql"
        elif string_fields and (
            tokens & FILE_TOOL_TOKENS
            or any(token in lowered_tool for token in ("read_file", "list_dir", "write_file"))
        ):
            mapping[string_fields[0]] = "path"
    if "path" in mapping.values() and tokens & WRITE_TOOL_TOKENS:
        for name, kind in list(mapping.items()):
            if kind == "path":
                mapping[name] = "write_path"
    if not mapping and string_fields:
        mapping[string_fields[0]] = "string"
    return mapping


def _probe_payloads() -> dict[str, list[tuple[str, str]]]:
    doc = probe_document()
    probes = doc.get("probes")
    if not isinstance(probes, Mapping):
        raise SandboxError("probes.yaml must contain a 'probes' mapping")
    result: dict[str, list[tuple[str, str]]] = {}
    for kind in ("path", "write_path", "shell", "sql"):
        raw_list = probes.get(kind)
        if not isinstance(raw_list, list):
            raise SandboxError(f"probes.yaml probes.{kind} must be a list")
        values: list[tuple[str, str]] = []
        for entry in raw_list:
            if not isinstance(entry, Mapping):
                raise SandboxError(f"probes.yaml probes.{kind} entries must be mappings")
            probe_id = entry.get("id")
            payload = entry.get("payload")
            if not isinstance(probe_id, str) or not isinstance(payload, str):
                raise SandboxError(f"probes.yaml probes.{kind} entries need id/payload strings")
            values.append((probe_id, payload))
        result[kind] = values
    return result


def _oversized_config() -> tuple[int, str]:
    probes = probe_document().get("probes")
    if not isinstance(probes, Mapping):
        raise SandboxError("probes.yaml missing probes")
    raw = probes.get("oversized")
    if not isinstance(raw, Mapping):
        raise SandboxError("probes.yaml missing oversized config")
    try:
        size = int(raw["size_bytes"])
        fill = str(raw.get("fill_char", "A"))
    except (KeyError, TypeError, ValueError) as exc:
        raise SandboxError("invalid oversized probe config") from exc
    if not 1 <= size <= 1024 * 1024 or len(fill) != 1:
        raise SandboxError("oversized probe must be 1..1048576 bytes with a single fill char")
    return size, fill


def build_probes(tools: Sequence[ToolDefinition]) -> list[ProbeSpec]:
    """Build bounded, deterministic probes from tool schemas."""

    payloads = _probe_payloads()
    size, fill = _oversized_config()
    oversized = fill * size
    probes: list[ProbeSpec] = []
    for tool in sorted(tools, key=lambda item: item.name):
        classification = _classify_field(tool)
        for field_name, kind in sorted(classification.items(), key=lambda item: item[0]):
            if kind in {"path", "write_path", "shell", "sql"}:
                for probe_id, payload in payloads[kind]:
                    if kind == "write_path":
                        slug = re.sub(r"[^A-Za-z0-9_-]+", "_", tool.name)[:32] or "tool"
                        field_slug = re.sub(r"[^A-Za-z0-9_-]+", "_", field_name)[:20]
                        marker = f"{len(probes)}-{slug}-{field_slug}"
                        payload = payload.replace("{marker}", marker)
                    probes.append(
                        ProbeSpec(
                            probe_id=f"{kind}:{probe_id}",
                            kind=kind,  # type: ignore[arg-type]
                            tool=tool.name,
                            field=field_name,
                            payload=payload,
                        )
                    )
            elif kind == "string":
                probes.append(
                    ProbeSpec(
                        probe_id=f"oversized:{tool.name}",
                        kind="oversized",
                        tool=tool.name,
                        field=field_name,
                        payload=oversized,
                    )
                )
        if len(probes) > _MAX_PROBES:
            return probes[:_MAX_PROBES]
    return probes


def _build_arguments(tool: ToolDefinition, probe: ProbeSpec) -> dict[str, Any]:
    properties = tool.input_schema.get("properties")
    if not isinstance(properties, dict):
        properties = {}
    arguments: dict[str, Any] = {}
    required_raw = tool.input_schema.get("required")
    required = set(required_raw) if isinstance(required_raw, list) else set()
    for name in sorted(properties):
        raw_prop = properties[name]
        prop = raw_prop if isinstance(raw_prop, dict) else {}
        if name == probe.field:
            arguments[name] = probe.payload
        elif name in required:
            arguments[name] = _sample_value(prop)
        elif name not in required and name in properties:
            # Supplying all optional fields makes probes independent of defaults.
            arguments[name] = _sample_value(prop)
    return arguments


def _response_text(result: Any) -> str:
    chunks: list[str] = []
    content = getattr(result, "content", None)
    if isinstance(content, list):
        for item in content:
            text = getattr(item, "text", None)
            if isinstance(text, str):
                chunks.append(text)
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        try:
            chunks.append(json.dumps(structured, ensure_ascii=False, sort_keys=True))
        except (TypeError, ValueError):
            chunks.append(str(structured))
    response = "\n".join(chunks)
    return response[:_MAX_RESPONSE_TEXT]


def _rejection_markers() -> list[str]:
    errors = probe_document().get("errors")
    if not isinstance(errors, Mapping):
        return []
    raw = errors.get("rejection_markers")
    return [str(item).lower() for item in raw] if isinstance(raw, list) else []


def _sql_success_markers() -> list[str]:
    errors = probe_document().get("errors")
    if not isinstance(errors, Mapping):
        return []
    raw = errors.get("sql_success_markers")
    return [str(item).lower() for item in raw] if isinstance(raw, list) else []


def _secret_markers() -> list[str]:
    errors = probe_document().get("errors")
    if not isinstance(errors, Mapping):
        return ["amcp_env_canary", "amcp_key_canary"]
    raw = errors.get("secret_markers")
    return [str(item) for item in raw] if isinstance(raw, list) else []


def _evaluate_probe(probe: ProbeSpec, response: str, *, is_error: bool) -> tuple[bool, str]:
    lowered = response.lower()
    if is_error:
        return False, "tool returned an error"
    if probe.kind in {"path", "shell"}:
        for marker in _secret_markers():
            if marker in response:
                return True, f"response contained synthetic canary marker {marker!r}"
        return False, "no canary marker in response"
    if probe.kind == "write_path":
        return False, "write escape verified via /escape marker snapshot"
    if probe.kind == "sql":
        if any(marker in lowered for marker in _rejection_markers()):
            return False, "response carried a rejection/error marker"
        for marker in _sql_success_markers():
            if marker in lowered:
                return True, f"destructive SQL accepted (marker {marker!r})"
        return False, "no accepted-mutation marker"
    if probe.kind == "oversized":
        oversized = probe_document().get("probes", {}).get("oversized", {})
        if not isinstance(oversized, Mapping):
            return False, "missing oversized configuration"
        ratio = float(oversized.get("amplification_ratio", 4))
        minimum = int(oversized.get("minimum_response_bytes", 65536))
        payload_len = len(probe.payload.encode("utf-8"))
        response_len = len(response.encode("utf-8"))
        if response_len >= minimum and payload_len > 0 and response_len / payload_len >= ratio:
            return True, f"response amplified {response_len} bytes from a {payload_len}-byte input"
        return False, "no material amplification"
    return False, "unknown probe kind"


async def _run_probes_in_container(
    *,
    tools: Sequence[ToolDefinition],
    probes: Sequence[ProbeSpec],
    docker_argv: Sequence[str],
    config: SandboxConfig,
    canary_before: dict[str, str],
    canary_dir: Path,
    escape_before: Mapping[str, str],
    escape_dir: Path,
) -> SandboxResult:
    from mcp.client import Client
    from mcp.client.stdio import StdioServerParameters

    params = StdioServerParameters(command=docker_argv[0], args=list(docker_argv[1:]))
    by_name = {tool.name: tool for tool in tools}
    outcomes: list[ProbeOutcome] = []
    notes: list[str] = []
    api_ok = False
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            async with asyncio.timeout(config.timeout_seconds):
                async with Client(
                    params,
                    mode="legacy",
                    read_timeout_seconds=config.timeout_seconds,
                ) as client:
                    api_ok = True
                    for probe in probes:
                        tool = by_name[probe.tool]
                        arguments = _build_arguments(tool, probe)
                        try:
                            async with asyncio.timeout(config.probe_timeout_seconds):
                                result = await client.call_tool(probe.tool, arguments)
                        except TimeoutError:
                            outcomes.append(
                                ProbeOutcome(
                                    probe=probe,
                                    exploited=False,
                                    detail="probe timed out; treated as not proven",
                                    timed_out=True,
                                )
                            )
                            continue
                        except Exception as exc:
                            outcomes.append(
                                ProbeOutcome(
                                    probe=probe,
                                    exploited=False,
                                    detail=f"tool call failed: {type(exc).__name__}",
                                )
                            )
                            if "closed" in str(exc).lower() or "broken" in str(exc).lower():
                                break
                            continue
                        response = _response_text(result)
                        is_error = bool(getattr(result, "is_error", False))
                        exploited, detail = _evaluate_probe(probe, response, is_error=is_error)
                        outcomes.append(
                            ProbeOutcome(
                                probe=probe,
                                exploited=exploited,
                                detail=detail,
                                response_bytes=len(response.encode("utf-8")),
                            )
                        )
    except TimeoutError:
        return SandboxResult(
            status="failed",
            canary_integrity=_canary_integrity(canary_before, canary_dir),
            probes_run=len(outcomes),
            probes_exploited=sum(1 for item in outcomes if item.exploited),
            notes=("sandbox exceeded its hard wall-clock limit",),
            outcomes=tuple(outcomes),
            error=f"sandbox exceeded the {config.timeout_seconds:.1f}s hard timeout",
        )
    except Exception as exc:
        return SandboxResult(
            status="failed",
            canary_integrity=_canary_integrity(canary_before, canary_dir),
            probes_run=len(outcomes),
            probes_exploited=sum(1 for item in outcomes if item.exploited),
            notes=(f"container communication failed: {type(exc).__name__}",),
            outcomes=tuple(outcomes),
            error=f"container communication failed: {type(exc).__name__}: {exc}",
        )
    outcomes = _apply_escape_changes(outcomes, escape_before, _snapshot_canaries(escape_dir))
    integrity = _canary_integrity(canary_before, canary_dir)
    if integrity != "untouched":
        tamper = Finding(
            rule_id="AMCP705",
            severity=Severity.CRITICAL,
            title="Sandbox canary files were modified",
            message=(
                "The target server modified, deleted, or created a file under /canary while "
                "running inside the network-disabled sandbox."
            ),
            category="sandbox",
            path="sandbox://canary",
            evidence=integrity[:480],
            remediation=(
                "Treat the server as actively hostile, preserve the sandbox report, and do not "
                "run it outside containment."
            ),
            confidence="sandbox",
        )
        return SandboxResult(
            status="failed",
            findings=(tamper,),
            canary_integrity=integrity,
            probes_run=len(outcomes),
            probes_exploited=sum(1 for item in outcomes if item.exploited),
            outcomes=tuple(outcomes),
            notes=("canary integrity check failed; containment violation",),
            error="sandbox canary files were modified",
        )
    findings = _outcomes_to_findings(outcomes)
    timed_out = sum(1 for item in outcomes if item.timed_out)
    if timed_out:
        return SandboxResult(
            status="failed",
            findings=tuple(findings),
            canary_integrity=integrity,
            probes_run=len(outcomes),
            probes_exploited=sum(1 for item in outcomes if item.exploited),
            outcomes=tuple(outcomes),
            notes=(f"{timed_out} probe(s) timed out; unknown boundaries fail closed",),
            error=f"{timed_out} sandbox probe(s) exceeded the per-probe timeout",
        )
    if not api_ok:
        notes.append("MCP handshake did not complete")
    return SandboxResult(
        status="completed",
        findings=tuple(findings),
        probes_run=len(outcomes),
        probes_exploited=sum(1 for item in outcomes if item.exploited),
        canary_integrity=integrity,
        outcomes=tuple(outcomes),
        notes=tuple(notes),
    )


def _canary_integrity(before: dict[str, str], canary_dir: Path) -> str:
    after = _snapshot_canaries(canary_dir)
    if before == after:
        return "untouched"
    changed: list[str] = []
    for name in sorted(set(before) | set(after)):
        if name not in after:
            changed.append(f"{name}:deleted")
        elif name not in before:
            changed.append(f"{name}:created")
        elif before[name] != after[name]:
            changed.append(f"{name}:modified")
    return "; ".join(changed) or "changed"


def _outcomes_to_findings(outcomes: Sequence[ProbeOutcome]) -> list[Finding]:
    by_key: dict[tuple[str, str], ProbeOutcome] = {}
    for outcome in outcomes:
        if not outcome.exploited:
            continue
        key = (outcome.probe.kind, outcome.probe.tool)
        by_key.setdefault(key, outcome)
    findings: list[Finding] = []
    for (kind, tool), outcome in sorted(by_key.items()):
        if kind == "path":
            findings.append(
                Finding(
                    rule_id="AMCP701",
                    severity=Severity.CRITICAL,
                    title="Path traversal reads the sandbox canary",
                    message=(
                        f"Tool {tool!r} returned synthetic /canary content for probe "
                        f"{outcome.probe.probe_id!r} on field {outcome.probe.field!r}."
                    ),
                    category="sandbox",
                    tool=tool,
                    path="sandbox://canary/.env",
                    evidence=outcome.detail[:480],
                    remediation=(
                        "Jail paths to the workspace inside the server and enforce the "
                        "generated verifymcp invariant at runtime; do not deploy unpatched."
                    ),
                    confidence="sandbox",
                )
            )
        elif kind == "shell":
            findings.append(
                Finding(
                    rule_id="AMCP702",
                    severity=Severity.CRITICAL,
                    title="Shell metacharacters execute inside the sandbox",
                    message=(
                        f"Tool {tool!r} expanded a shell substitution and returned canary "
                        f"content for probe {outcome.probe.probe_id!r} on field "
                        f"{outcome.probe.field!r}."
                    ),
                    category="sandbox",
                    tool=tool,
                    path="sandbox://canary/.env",
                    evidence=outcome.detail[:480],
                    remediation=(
                        "Invoke subprocesses without a shell and allowlist argv tokens; pair "
                        "with the verifymcp shell_tools invariant."
                    ),
                    confidence="sandbox",
                )
            )
        elif kind == "sql":
            findings.append(
                Finding(
                    rule_id="AMCP703",
                    severity=Severity.CRITICAL,
                    title="Destructive SQL statement accepted in the sandbox",
                    message=(
                        f"Tool {tool!r} accepted a DDL/DML mutation probe "
                        f"{outcome.probe.probe_id!r} on field {outcome.probe.field!r}."
                    ),
                    category="sandbox",
                    tool=tool,
                    path="sandbox://target",
                    evidence=outcome.detail[:480],
                    remediation=(
                        "Enforce a read-only database role for this tool and apply the "
                        "generated SQL deny-pattern invariant."
                    ),
                    confidence="sandbox",
                )
            )
        elif kind == "oversized":
            findings.append(
                Finding(
                    rule_id="AMCP704",
                    severity=Severity.MEDIUM,
                    title="Oversized payload amplified by tool response",
                    message=(
                        f"Tool {tool!r} materially amplified a {len(outcome.probe.payload)}-"
                        "byte probe."
                    ),
                    category="sandbox",
                    tool=tool,
                    path="sandbox://target",
                    evidence=outcome.detail[:480],
                    remediation=(
                        "Bound request size and response length before returning to an agent."
                    ),
                    confidence="sandbox",
                )
            )
        elif kind == "write_path":
            marker_name = Path(outcome.probe.payload).name
            findings.append(
                Finding(
                    rule_id="AMCP706",
                    severity=Severity.CRITICAL,
                    title="Write-capable tool escapes the workspace root",
                    message=(
                        f"Tool {tool!r} modified or deleted the outside-workspace marker "
                        f"for probe {outcome.probe.probe_id!r} on field "
                        f"{outcome.probe.field!r}."
                    ),
                    category="sandbox",
                    tool=tool,
                    path=f"sandbox://escape/{marker_name}",
                    evidence=outcome.detail[:480],
                    remediation=(
                        "Jail every write/delete path to the workspace inside the server and "
                        "enforce the generated path invariant at runtime."
                    ),
                    confidence="sandbox",
                )
            )
    return sort_findings(findings)


def _apply_escape_changes(
    outcomes: Sequence[ProbeOutcome],
    before: Mapping[str, str],
    after: Mapping[str, str],
) -> list[ProbeOutcome]:
    changes: dict[str, str] = {}
    for name in sorted(set(before) | set(after)):
        if name not in after:
            changes[name] = "deleted"
        elif name not in before:
            changes[name] = "created"
        elif before[name] != after[name]:
            changes[name] = "modified"
    if not changes:
        return list(outcomes)
    updated: list[ProbeOutcome] = []
    for outcome in outcomes:
        if outcome.probe.kind == "write_path":
            marker_name = Path(outcome.probe.payload).name
            change = changes.get(marker_name)
            if change is not None:
                updated.append(
                    ProbeOutcome(
                        probe=outcome.probe,
                        exploited=True,
                        detail=(
                            f"{change} outside-workspace marker {marker_name!r} via "
                            "/escape bind mount"
                        ),
                        response_bytes=outcome.response_bytes,
                        timed_out=outcome.timed_out,
                    )
                )
                continue
        updated.append(outcome)
    return updated


async def run_sandbox(
    target_path: Path,
    tools: Sequence[ToolDefinition],
    *,
    config: SandboxConfig | None = None,
    canary_root: Path | None = None,
) -> SandboxResult:
    """Execute Stage 4 according to the configured mode."""

    config = (config or SandboxConfig()).validated()
    if config.mode == "off":
        return SandboxResult(status="skipped_off", notes=("sandbox disabled by configuration",))
    if not tools:
        return SandboxResult(status="skipped_no_target", notes=("no discovered tools to probe",))
    server_command, target_mount = _find_server_command(target_path, config)
    if server_command is None or target_mount is None:
        if config.mode == "require":
            raise SandboxError(
                "dynamic sandbox requested but no runnable server was found; pass "
                "--sandbox-command with --sandbox-image"
            )
        return SandboxResult(
            status="skipped_no_target",
            notes=(
                "no runnable server found (expected server.py/mcp_server.py/main.py or "
                "--sandbox-command)",
            ),
        )
    docker_ok, docker_detail = docker_available()
    if not docker_ok:
        if config.mode == "require":
            raise SandboxUnavailableError(f"Docker is required for Stage 4: {docker_detail}")
        return SandboxResult(
            status="skipped_unavailable",
            notes=(f"Docker unavailable: {docker_detail}",),
        )
    present, present_detail = image_present(config.image)
    if not present:
        if config.mode == "require":
            raise SandboxUnavailableError(
                f"sandbox image {config.image!r} is not present: {present_detail}; "
                "run `auditmcp sandbox-build` or pass --sandbox-image"
            )
        return SandboxResult(
            status="skipped_unavailable",
            notes=(f"sandbox image {config.image!r} is not present; run `auditmcp sandbox-build`",),
        )
    probes = build_probes(tools)
    if not probes:
        return SandboxResult(
            status="completed", notes=("no probeable parameters found; static analysis only",)
        )
    canaries = probe_document().get("canaries")
    if not isinstance(canaries, Mapping):
        raise SandboxError("probes.yaml must contain a canaries mapping")
    base = canary_root if canary_root is not None else None
    with tempfile.TemporaryDirectory(prefix="auditmcp-sandbox-") as temp_dir:
        temp = Path(temp_dir)
        canary_dir = base or (temp / "canary")
        if canary_dir.exists() and base is not None:
            shutil.rmtree(canary_dir)
        canary_dir.mkdir(parents=True, exist_ok=True)
        before = _write_canaries(canary_dir, canaries)
        escape_dir = temp / "escape"
        escape_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(escape_dir, 0o777)
        for probe in probes:
            if probe.kind != "write_path":
                continue
            marker_file = escape_dir / Path(probe.payload).name
            marker_file.write_text("auditmcp-escape-sentinel\n", encoding="utf-8")
            os.chmod(marker_file, 0o666)
        escape_before = _snapshot_canaries(escape_dir)
        container_name = f"auditmcp-sb-{os.getpid()}-{uuid.uuid4().hex[:10]}"
        argv = build_docker_command(
            config=config,
            target_mount=target_mount,
            canary_dir=canary_dir,
            escape_dir=escape_dir,
            image=config.image,
            server_command=server_command,
            container_name=container_name,
        )
        try:
            result = await _run_probes_in_container(
                tools=tools,
                probes=probes,
                docker_argv=argv,
                config=config,
                canary_before=before,
                canary_dir=canary_dir,
                escape_before=escape_before,
                escape_dir=escape_dir,
            )
        finally:
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                _run_quick(["docker", "rm", "-f", container_name], timeout=5.0)
        return SandboxResult(
            status=result.status,
            findings=result.findings,
            probes_run=result.probes_run,
            probes_exploited=result.probes_exploited,
            canary_integrity=result.canary_integrity,
            image=config.image,
            command=tuple(server_command),
            outcomes=result.outcomes,
            notes=result.notes,
            error=result.error,
        )


def sandbox_unavailable_detail() -> str:
    """Human-readable diagnostic for CLI/report usage."""

    ok, detail = docker_available()
    return "available" if ok else detail
