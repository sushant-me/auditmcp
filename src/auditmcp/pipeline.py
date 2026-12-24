"""Five-stage audit orchestration and signed artifact emission."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .config_scanner import ConfigScanResult, RegistryOptions, scan_configuration
from .errors import (
    EXIT_FAIL_CLOSED,
    EXIT_FINDINGS,
    EXIT_OK,
    ConfigScanError,
    DiscoveryError,
    Finding,
    LockfileError,
    PolicyCompilationError,
    SandboxError,
    Severity,
    UsageError,
    severity_at_least,
    sort_findings,
)
from .html_report import html_report_bytes
from .lockfile import (
    LOCKFILE_NAME,
    LockDiff,
    LockDocument,
    canonical_tool_digest,
    load_lockfile,
    verify_lock,
    write_lockfile,
)
from .policy_compiler import PolicyCompilationResult, compile_policy, policy_digest
from .report import build_report
from .sandbox import SandboxConfig, SandboxResult, run_sandbox
from .sarif import (
    TOOL_NAME,
    TOOL_VERSION,
    create_attestation,
    ensure_keypair,
    findings_digest,
    sarif_json,
    severity_counts,
    write_attestation,
)
from .schema_auditor import (
    DiscoveryResult,
    ToolDefinition,
    audit_tools,
    discover_from_repository,
    discover_http_tools,
    discover_stdio_tools,
)

REPORT_FILENAME = "report.json"
HTML_FILENAME = "report.html"
SARIF_FILENAME = "sarif.json"
POLICY_FILENAME = "verifymcp.yaml"
ATTESTATION_FILENAME = "attestation.json"
PUBLIC_KEY_FILENAME = "ed25519_public.pem"


@dataclass(frozen=True)
class ScanOptions:
    """All inputs needed for one deterministic five-stage scan."""

    target: Path | None = None
    stdio_command: tuple[str, ...] | None = None
    http_url: str | None = None
    lockfile: Path | None = None
    allow_unlocked: bool = False
    registry: RegistryOptions = field(default_factory=RegistryOptions)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    fail_on: Severity | None = Severity.HIGH
    verifymcp_src: Path | None = None
    require_verifymcp: bool = False
    include_unclassified: bool = False
    cwd: Path | None = None
    timestamp: str | None = None


@dataclass(frozen=True)
class ScanOutcome:
    """Complete in-memory result of a scan."""

    target_label: str
    source_kind: str
    generated_at: str
    tools: tuple[ToolDefinition, ...]
    findings: tuple[Finding, ...]
    stages: dict[str, Any]
    report: dict[str, Any]
    sarif_text: str
    policy_yaml: str | None
    policy_result: PolicyCompilationResult | None
    complete: bool
    gating: bool
    stage_failed: bool
    exit_code: int
    sandbox_result: SandboxResult | None
    config_result: ConfigScanResult | None
    lock_doc: LockDocument | None
    lock_diff: LockDiff | None
    findings_digest: str


@dataclass(frozen=True)
class EmitPaths:
    report: Path
    html: Path
    sarif: Path
    policy: Path
    attestation: Path
    public_key: Path

    @classmethod
    def in_directory(cls, directory: Path) -> EmitPaths:
        return cls(
            report=directory / REPORT_FILENAME,
            html=directory / HTML_FILENAME,
            sarif=directory / SARIF_FILENAME,
            policy=directory / POLICY_FILENAME,
            attestation=directory / ATTESTATION_FILENAME,
            public_key=directory / PUBLIC_KEY_FILENAME,
        )


@dataclass(frozen=True)
class EmittedArtifacts:
    paths: EmitPaths
    report_sha256: str
    html_sha256: str
    sarif_sha256: str
    policy_sha256: str | None
    attestation_written: bool
    keypair_directory: Path | None


def _timestamp(override: str | None) -> str:
    if override:
        try:
            text = override[:-1] + "+00:00" if override.endswith("Z") else override
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise UsageError(f"invalid --timestamp value {override!r}: {exc}") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        try:
            parsed = datetime.fromtimestamp(int(epoch), UTC)
        except (ValueError, OSError) as exc:
            raise UsageError("invalid SOURCE_DATE_EPOCH") from exc
        return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _safe_label(value: str) -> str:
    return value.replace("\x00", "")[:300]


def _target_label(options: ScanOptions) -> str:
    cwd = (options.cwd or Path.cwd()).resolve()
    if options.stdio_command:
        command = " ".join(options.stdio_command)
        return _safe_label("stdio://" + command)
    if options.http_url:
        parts = urlsplit(options.http_url)
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        sanitized = urlunsplit((parts.scheme, host, parts.path, "", ""))
        return _safe_label(sanitized)
    if options.target is None:
        return "unknown-target"
    target = options.target.resolve()
    try:
        return target.relative_to(cwd).as_posix()
    except ValueError:
        return _safe_label(target.name)


def _lock_path(options: ScanOptions) -> Path:
    if options.lockfile is not None:
        return options.lockfile
    if options.target is not None:
        target = options.target.resolve()
        if target.is_dir():
            return target / LOCKFILE_NAME
        return target.parent / LOCKFILE_NAME
    return (options.cwd or Path.cwd()).resolve() / LOCKFILE_NAME


def _lock_label(path: Path, options: ScanOptions) -> str:
    if options.target is not None:
        target = options.target.resolve()
        root = target if target.is_dir() else target.parent
        try:
            return path.resolve().relative_to(root).as_posix()
        except ValueError:
            pass
    return path.name


async def discover_target(options: ScanOptions) -> DiscoveryResult:
    """Discover tools from the selected source (live server or repository)."""

    if options.stdio_command:
        return await discover_stdio_tools(options.stdio_command)
    if options.http_url:
        return await discover_http_tools(options.http_url)
    if options.target is None:
        raise UsageError("scan requires a target path, --stdio-cmd, or --http-url")
    return discover_from_repository(options.target.resolve())


def _missing_lock_finding(label: str) -> Finding:
    return Finding(
        rule_id="AMCP201",
        severity=Severity.MEDIUM,
        title="Dependency lockfile is missing",
        message=(
            "No mcp-lock.json was supplied for this scan; without a pin, silent post-approval "
            "tool mutation cannot be detected."
        ),
        category="lockfile",
        path=label,
        remediation=(
            "Run `auditmcp lock <target>` to pin the reviewed tool definitions, commit "
            "mcp-lock.json, and enforce verification in CI."
        ),
        confidence="verified",
    )


def _stage_failure_finding(
    rule_id: str, title: str, message: str, *, path: str | None = None
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=Severity.HIGH,
        title=title,
        message=message,
        category="sandbox" if rule_id.startswith("AMCP7") else "policy",
        path=path,
        remediation=(
            "Resolve the reported Stage failure and re-run the audit; fail-closed scans do not "
            "treat incomplete stages as passes."
        ),
        confidence="verified",
    )


async def run_scan(options: ScanOptions) -> ScanOutcome:
    """Run Stages 1-5 and return a complete outcome without writing files."""

    generated = _timestamp(options.timestamp)
    if options.target is not None:
        resolved_target = options.target.expanduser().resolve()
        if not resolved_target.exists():
            raise DiscoveryError(f"target does not exist: {resolved_target}")
        options = replace(options, target=resolved_target)
    discovery = await discover_target(options)
    tools = tuple(sorted(discovery.tools, key=lambda tool: tool.name))
    target_label = _target_label(options)
    stages: dict[str, Any] = {}
    all_findings: list[Finding] = []
    stage_failed = False

    # Stage 1
    schema_findings = audit_tools(tools)
    all_findings.extend(schema_findings)
    stages["schema"] = {
        "status": "completed",
        "source_kind": discovery.source_kind,
        "tools": len(tools),
        "descriptor_files": list(discovery.descriptor_files),
        "source_files": list(discovery.source_files),
        "notes": list(discovery.notes),
        "findings": len(schema_findings),
    }

    # Stage 2
    lock_path = _lock_path(options)
    lock_label = _lock_label(lock_path, options)
    lock_doc: LockDocument | None = None
    lock_diff: LockDiff | None = None
    lock_findings: list[Finding] = []
    if lock_path.is_file():
        try:
            lock_doc = load_lockfile(lock_path)
            lock_diff, lock_findings = verify_lock(tools, lock_doc, lock_label=lock_label)
        except LockfileError as exc:
            stages["lockfile"] = {
                "status": "failed",
                "error": str(exc),
                "path": lock_label,
            }
            stage_failed = True
            lock_doc = None
            lock_diff = None
        else:
            assert lock_diff is not None
            stages["lockfile"] = {
                "status": "verified" if lock_diff.clean else "mismatch",
                "path": lock_label,
                "tools_digest": lock_doc.tools_digest,
                "unchanged": len(lock_diff.unchanged),
                "modified": list(lock_diff.modified),
                "added": list(lock_diff.added),
                "removed": list(lock_diff.removed),
            }
            all_findings.extend(lock_findings)
    elif options.allow_unlocked:
        all_findings.append(_missing_lock_finding(lock_label))
        stages["lockfile"] = {
            "status": "missing",
            "path": lock_label,
            "note": (
                "advisory report emitted by --allow-unlocked; missing pin still fails the "
                "gate with exit code 2 and is not a verified scan"
            ),
        }
        stage_failed = True
    else:
        raise LockfileError(
            f"lockfile not found at {lock_label}; run `auditmcp lock` first, pass --lockfile, "
            "or use --allow-unlocked for an advisory report that still exits 2"
        )

    # Stage 3
    config_result: ConfigScanResult | None = None
    if options.target is not None and options.target.exists():
        scan_root = options.target if options.target.is_dir() else options.target.parent
        try:
            config_result = scan_configuration(scan_root, options=options.registry)
        except ConfigScanError as exc:
            stages["config"] = {"status": "failed", "error": str(exc), "files_scanned": []}
            stage_failed = True
        else:
            all_findings.extend(config_result.findings)
            stages["config"] = {
                "status": "completed",
                "files_scanned": list(config_result.files_scanned),
                "packages": [
                    {
                        "ecosystem": package.ecosystem,
                        "name": package.name,
                        "path": package.path,
                        "line": package.line,
                    }
                    for package in config_result.packages
                ],
                "registry_status": config_result.registry_status,
                "registry_checked": config_result.registry_checked,
                "notes": list(config_result.registry_notes),
                "findings": len(config_result.findings),
            }
    else:
        stages["config"] = {
            "status": "skipped_no_repository",
            "files_scanned": [],
            "packages": [],
            "registry_status": "not_applicable",
            "notes": ["no local repository target was provided for configuration scanning"],
        }

    # Stage 4
    sandbox_result: SandboxResult | None = None
    if options.target is not None and options.target.exists():
        try:
            sandbox_result = await run_sandbox(options.target, tools, config=options.sandbox)
        except SandboxError as exc:
            stages["sandbox"] = {
                "status": "failed",
                "error": str(exc),
                "image": options.sandbox.image,
                "probes_run": 0,
                "probes_exploited": 0,
                "canary_integrity": "not_checked",
            }
            stage_failed = True
            all_findings.append(
                _stage_failure_finding(
                    "AMCP707",
                    "Sandbox validation failed closed",
                    str(exc),
                    path="sandbox://target",
                )
            )
        else:
            all_findings.extend(sandbox_result.findings)
            stages["sandbox"] = {
                "status": sandbox_result.status,
                "image": sandbox_result.image,
                "command": list(sandbox_result.command) if sandbox_result.command else None,
                "probes_run": sandbox_result.probes_run,
                "probes_exploited": sandbox_result.probes_exploited,
                "canary_integrity": sandbox_result.canary_integrity,
                "notes": list(sandbox_result.notes),
                "error": sandbox_result.error,
                "outcomes": [outcome.to_dict() for outcome in sandbox_result.outcomes],
            }
            if sandbox_result.status == "failed":
                stage_failed = True
    else:
        stages["sandbox"] = {
            "status": "skipped_no_target",
            "image": options.sandbox.image,
            "probes_run": 0,
            "probes_exploited": 0,
            "canary_integrity": "not_checked",
            "notes": [
                "Stage 4 requires a local runnable target; live remote discovery is static-only"
            ],
        }

    # Stage 5
    policy_result: PolicyCompilationResult | None = None
    policy_yaml: str | None = None
    if not tools:
        stages["policy"] = {
            "status": "skipped_no_tools",
            "note": "no MCP tools were discovered; no allowed_tools policy can be emitted",
        }
    else:
        try:
            policy_result = compile_policy(
                tools,
                target_label=target_label,
                workspace_root=str((options.cwd or Path.cwd()).resolve()),
                include_unclassified=options.include_unclassified,
                require_verifymcp=options.require_verifymcp,
                verifymcp_src=options.verifymcp_src,
            )
        except PolicyCompilationError as exc:
            stages["policy"] = {
                "status": "failed",
                "error": str(exc),
                "validator": None,
            }
            stage_failed = True
            all_findings.append(
                _stage_failure_finding(
                    "AMCP801",
                    "verifymcp policy compilation failed closed",
                    str(exc),
                    path="verifymcp.yaml",
                )
            )
        else:
            policy_yaml = policy_result.policy_yaml
            stages["policy"] = {
                "status": "emitted",
                "validator": policy_result.validation.validator,
                "sha256": policy_digest(policy_yaml),
                "allowed_tools": len(policy_result.policy_data["allowed_tools"]),
                "excluded_tools": list(policy_result.excluded_tools),
                "path_fields": list(policy_result.path_fields),
                "shell_tools": list(policy_result.policy_data["shell_tools"]),
                "untrusted_tools": list(policy_result.untrusted_tools),
                "outbound_tools": list(policy_result.outbound_tools),
                "invariants": len(policy_result.policy_data["invariants"]),
            }

    findings = tuple(sort_findings(all_findings))
    gating = bool(
        options.fail_on is not None
        and any(severity_at_least(finding.severity, options.fail_on) for finding in findings)
    )
    lock_mismatch = bool(lock_diff is not None and not lock_diff.clean)
    if stage_failed:
        exit_code = EXIT_FAIL_CLOSED
    elif gating or lock_mismatch:
        exit_code = EXIT_FINDINGS
    else:
        exit_code = EXIT_OK
    complete = not any(
        stage.get("status") in {"failed", "missing", "error"}
        for stage in stages.values()
        if isinstance(stage, Mapping)
    )
    tool_digests = tuple((tool, canonical_tool_digest(tool)) for tool in tools)
    report = build_report(
        target_label=target_label,
        generated_at=generated,
        findings=findings,
        tools=tool_digests,
        stages=stages,
        complete=complete,
        artifact_names={
            "report": REPORT_FILENAME,
            "sarif": SARIF_FILENAME,
            "policy": POLICY_FILENAME,
            "attestation": ATTESTATION_FILENAME,
            "public_key": PUBLIC_KEY_FILENAME,
        },
    )
    report["gating"] = gating
    report["exit_code"] = exit_code
    sarif_text = sarif_json(findings, target_label=target_label)
    return ScanOutcome(
        target_label=target_label,
        source_kind=discovery.source_kind,
        generated_at=generated,
        tools=tools,
        findings=findings,
        stages=stages,
        report=report,
        sarif_text=sarif_text,
        policy_yaml=policy_yaml,
        policy_result=policy_result,
        complete=complete,
        gating=gating,
        stage_failed=stage_failed,
        exit_code=exit_code,
        sandbox_result=sandbox_result,
        config_result=config_result,
        lock_doc=lock_doc,
        lock_diff=lock_diff,
        findings_digest=findings_digest(findings),
    )


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        temp.write_bytes(data)
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink(missing_ok=True)


def emit_artifacts(
    outcome: ScanOutcome,
    paths: EmitPaths,
    *,
    sign: bool = True,
    signing_key: Path | None = None,
    key_dir: Path | None = None,
    force_key: bool = False,
) -> EmittedArtifacts:
    """Write report, SARIF, policy, and an Ed25519 attestation."""

    artifact_names: dict[str, str] = {
        "report": paths.report.name,
        "html": paths.html.name,
        "sarif": paths.sarif.name,
    }
    if outcome.policy_yaml is not None:
        artifact_names["policy"] = paths.policy.name
    if sign:
        artifact_names["attestation"] = paths.attestation.name
        artifact_names["public_key"] = paths.public_key.name
    report = dict(outcome.report)
    report["artifacts"] = artifact_names
    report_bytes = (
        __import__("json")
        .dumps(report, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False)
        .encode("utf-8")
        + b"\n"
    )
    html_bytes = html_report_bytes(report=report, policy_yaml=outcome.policy_yaml)
    sarif_bytes = outcome.sarif_text.encode("utf-8")
    policy_bytes = outcome.policy_yaml.encode("utf-8") if outcome.policy_yaml else None
    report_sha = hashlib.sha256(report_bytes).hexdigest()
    html_sha = hashlib.sha256(html_bytes).hexdigest()
    sarif_sha = hashlib.sha256(sarif_bytes).hexdigest()
    policy_sha = hashlib.sha256(policy_bytes).hexdigest() if policy_bytes is not None else None

    _atomic_write(paths.report, report_bytes)
    _atomic_write(paths.html, html_bytes)
    _atomic_write(paths.sarif, sarif_bytes)
    if policy_bytes is not None:
        _atomic_write(paths.policy, policy_bytes)

    attestation_written = False
    keypair_directory = None
    if sign:
        keypair = ensure_keypair(
            key_dir or paths.public_key.parent / "keys",
            private_key_path=signing_key,
            force=force_key,
        )
        keypair_directory = keypair.public_key_path.parent
        public_pem = keypair.public_key_pem()
        if keypair.public_key_path.resolve() != paths.public_key.resolve():
            _atomic_write(paths.public_key, public_pem)
        payload = {
            "schema": "auditmcp-attestation/1",
            "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
            "subject": {
                "target": outcome.target_label,
                "source_kind": outcome.source_kind,
            },
            "generated_at": outcome.generated_at,
            "exit_code": outcome.exit_code,
            "gating": outcome.gating,
            "complete": outcome.complete,
            "findings_count": len(outcome.findings),
            "by_severity": severity_counts(outcome.findings),
            "findings_digest": outcome.findings_digest,
            "report_sha256": report_sha,
            "html_sha256": html_sha,
            "sarif_sha256": sarif_sha,
            "policy_sha256": policy_sha,
            "policy_validator": outcome.stages.get("policy", {}).get("validator")
            if isinstance(outcome.stages.get("policy"), Mapping)
            else None,
            "lockfile_tools_digest": outcome.lock_doc.tools_digest
            if outcome.lock_doc is not None
            else None,
            "stage_statuses": {
                key: value.get("status")
                for key, value in sorted(outcome.stages.items())
                if isinstance(value, Mapping)
            },
        }
        envelope = create_attestation(payload, keypair.private_key_path)
        write_attestation(paths.attestation, envelope)
        attestation_written = True

    return EmittedArtifacts(
        paths=paths,
        report_sha256=report_sha,
        html_sha256=html_sha,
        sarif_sha256=sarif_sha,
        policy_sha256=policy_sha,
        attestation_written=attestation_written,
        keypair_directory=keypair_directory,
    )


async def lock_target(
    *,
    target: Path | None,
    stdio_command: Sequence[str] | None = None,
    http_url: str | None = None,
    output: Path | None = None,
    cwd: Path | None = None,
) -> tuple[DiscoveryResult, Path, LockDocument]:
    """Discover tools and write mcp-lock.json (the ``auditmcp lock`` command)."""

    options = ScanOptions(
        target=target,
        stdio_command=tuple(stdio_command) if stdio_command else None,
        http_url=http_url,
        cwd=cwd,
    )
    discovery = await discover_target(options)
    if not discovery.tools:
        raise DiscoveryError("no tools were discovered; refusing to create an empty trust pin")
    path = (
        output.expanduser().resolve()  # noqa: ASYNC240
        if output is not None
        else _lock_path(options)
    )
    document = write_lockfile(path, discovery.tools)
    return discovery, path, document


async def verify_lock_target(
    *,
    target: Path | None,
    stdio_command: Sequence[str] | None = None,
    http_url: str | None = None,
    lockfile: Path | None = None,
    cwd: Path | None = None,
) -> tuple[DiscoveryResult, LockDocument, LockDiff, list[Finding]]:
    """Discover tools and verify them against an existing lockfile."""

    options = ScanOptions(
        target=target,
        stdio_command=tuple(stdio_command) if stdio_command else None,
        http_url=http_url,
        lockfile=lockfile,
        cwd=cwd,
    )
    discovery = await discover_target(options)
    path = _lock_path(options)
    lock = load_lockfile(path)
    label = _lock_label(path, options)
    diff, findings = verify_lock(discovery.tools, lock, lock_label=label)
    assert diff is not None
    return discovery, lock, diff, findings


def scan_summary_lines(outcome: ScanOutcome) -> list[str]:
    """Compact human-readable summary for terminal output."""

    severity = severity_counts(outcome.findings)
    lines = [
        f"auditmcp {TOOL_VERSION} | {outcome.target_label}",
        f"tools: {len(outcome.tools)} | findings: {len(outcome.findings)} "
        f"(critical {severity['critical']}, high {severity['high']}, "
        f"medium {severity['medium']}, low {severity['low']})",
        (
            "stages: "
            + " | ".join(
                f"{name}={value.get('status')}"
                for name, value in outcome.stages.items()
                if isinstance(value, Mapping)
            )
        ),
        f"exit: {outcome.exit_code} (gating={str(outcome.gating).lower()}, "
        f"complete={str(outcome.complete).lower()})",
    ]
    return lines
