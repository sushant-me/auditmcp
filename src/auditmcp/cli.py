"""Command-line interface for auditmcp."""

from __future__ import annotations

import argparse
import asyncio
import json
import shlex
import sys
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .call_layer.cli import add_subparsers as add_call_subparsers
from .call_layer.cli import dispatch as dispatch_call_command
from .config_scanner import RegistryOptions
from .errors import (
    EXIT_FAIL_CLOSED,
    EXIT_FINDINGS,
    EXIT_OK,
    AuditMcpError,
    Severity,
    UsageError,
)
from .pipeline import (
    ScanOptions,
    emit_artifacts,
    lock_target,
    run_scan,
    scan_summary_lines,
    verify_lock_target,
)
from .policy_compiler import validate_policy_text
from .sandbox import DEFAULT_IMAGE, SandboxConfig, build_sandbox_image
from .sarif import (
    TOOL_VERSION,
    generate_keypair,
    verify_attestation_file,
)

PROGRAM = "auditmcp"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description=(
            "Deterministic, fail-closed pre-deployment scanner for MCP servers, "
            "agent skills, and repository configurations."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROGRAM} {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="run all five audit stages and emit SARIF, policy, and signed attestation",
    )
    scan.add_argument(
        "target", nargs="?", help="repository/file path, optional with --stdio-cmd/--http-url"
    )
    scan.add_argument("--stdio-cmd", help="MCP stdio server command (quoted string)")
    scan.add_argument("--http-url", help="MCP streamable-HTTP endpoint URL")
    scan.add_argument(
        "--out",
        default="auditmcp-out",
        help=(
            "output directory for report.json, sarif.json, verifymcp.yaml and "
            "attestation.json (default: auditmcp-out)"
        ),
    )
    scan.add_argument("--emit-policy", help="write the generated policy to this path instead")
    scan.add_argument("--report-out", help="override report JSON path")
    scan.add_argument("--html-out", help="override HTML report path")
    scan.add_argument("--sarif-out", help="override SARIF JSON path")
    scan.add_argument("--attestation-out", help="override attestation path")
    scan.add_argument("--public-key-out", help="override published public-key path")
    scan.add_argument("--lockfile", help="mcp-lock.json path (default: target/mcp-lock.json)")
    scan.add_argument(
        "--allow-unlocked",
        action="store_true",
        help=(
            "emit an advisory report without a lockfile; always exits 2 and marks the "
            "stage missing (use `auditmcp lock` to pin before a clean scan)"
        ),
    )
    scan.add_argument(
        "--offline",
        action="store_true",
        help="disable online registry access; use --registry-snapshot for deterministic checks",
    )
    scan.add_argument(
        "--registry-snapshot",
        help="local PyPI/npm metadata snapshot JSON for offline/slopsquatting checks",
    )
    scan.add_argument(
        "--registry-as-of",
        help="ISO-8601 cutoff for package-freshness decisions (default: snapshot as_of or now)",
    )
    scan.add_argument(
        "--registry-timeout", type=float, default=3.0, help="per-request registry timeout seconds"
    )
    scan.add_argument(
        "--sandbox",
        choices=("auto", "require", "off"),
        default="auto",
        help="Stage 4 mode; auto skips with an explicit status if Docker/image is unavailable",
    )
    scan.add_argument("--sandbox-image", default=DEFAULT_IMAGE, help="Docker image for Stage 4")
    scan.add_argument(
        "--sandbox-command",
        help="override container command (quoted string, paths inside container)",
    )
    scan.add_argument(
        "--sandbox-timeout", type=float, default=30.0, help="hard wall-clock limit for Stage 4"
    )
    scan.add_argument(
        "--probe-timeout", type=float, default=4.0, help="per-probe timeout in Stage 4"
    )
    scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default="high",
        help="minimum finding severity that makes the scan exit 1 (default: high)",
    )
    scan.add_argument("--verifymcp-src", help="path to verifymcp's src directory")
    scan.add_argument(
        "--require-verifymcp",
        action="store_true",
        help="fail unless the generated policy validates with verifymcp's own parser",
    )
    scan.add_argument(
        "--include-unclassified",
        action="store_true",
        help=(
            "include tools whose capability cannot be bounded (not least privilege; off by default)"
        ),
    )
    scan.add_argument("--signing-key", help="Ed25519 private key PEM path")
    scan.add_argument("--key-dir", help="directory holding/generated Ed25519 key pair")
    scan.add_argument("--force-key", action="store_true", help="replace an existing keypair")
    scan.add_argument("--no-sign", action="store_true", help="skip attestation signing")
    scan.add_argument("--timestamp", help="fixed ISO-8601 timestamp for reproducible artifacts")
    scan.add_argument("--json", action="store_true", help="print a compact JSON summary")
    scan.add_argument("--quiet", action="store_true", help="suppress the human summary")
    scan.add_argument("--max-findings-shown", type=int, default=10)

    lock = sub.add_parser("lock", help="discover tools and write canonical mcp-lock.json")
    lock.add_argument("target", nargs="?")
    lock.add_argument("--stdio-cmd")
    lock.add_argument("--http-url")
    lock.add_argument("--out", help="lockfile path (default: target/mcp-lock.json)")

    verify = sub.add_parser("verify-lock", help="verify discovered tools against mcp-lock.json")
    verify.add_argument("target", nargs="?")
    verify.add_argument("--stdio-cmd")
    verify.add_argument("--http-url")
    verify.add_argument("--lockfile", help="lockfile path (default: target/mcp-lock.json)")
    verify.add_argument("--quiet", action="store_true")

    keygen = sub.add_parser("keygen", help="generate an Ed25519 attestation key pair")
    keygen.add_argument("--out", default="keys", help="output directory (default: keys)")
    keygen.add_argument("--force", action="store_true")

    verify_att = sub.add_parser("verify-attestation", help="verify a signed attestation offline")
    verify_att.add_argument("attestation")
    verify_att.add_argument("--public-key", required=True)
    verify_att.add_argument("--report", help="optional report.json to cross-check")
    verify_att.add_argument("--html", help="optional report.html to cross-check")
    verify_att.add_argument("--sarif", help="optional sarif.json to cross-check")
    verify_att.add_argument("--policy", help="optional verifymcp.yaml to cross-check")

    verify_policy = sub.add_parser("verify-policy", help="validate a verifymcp YAML policy")
    verify_policy.add_argument("policy")
    verify_policy.add_argument("--verifymcp-src")
    verify_policy.add_argument("--require-verifymcp", action="store_true")

    sandbox_build = sub.add_parser("sandbox-build", help="build the default hardened sandbox image")
    sandbox_build.add_argument("--image", default=DEFAULT_IMAGE)

    add_call_subparsers(sub)

    sub.add_parser("version", help="print the version")
    return parser


def _parse_command(value: str | None, option: str) -> tuple[str, ...] | None:
    if value is None:
        return None
    try:
        parts = tuple(shlex.split(value))
    except ValueError as exc:
        raise UsageError(f"{option}: invalid shell quoting: {exc}") from exc
    if not parts:
        raise UsageError(f"{option} must not be empty")
    return parts


def _parse_severity(value: str) -> Severity | None:
    if value == "none":
        return None
    return Severity(value)


def _parse_as_of(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise UsageError(f"invalid --registry-as-of value {value!r}: {exc}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _target_or_raise(args: argparse.Namespace, *, need_source: bool = True) -> Path | None:
    target = Path(args.target).expanduser() if getattr(args, "target", None) else None
    if target is not None and not target.exists():
        raise UsageError(f"target does not exist: {target}")
    if (
        need_source
        and target is None
        and not getattr(args, "stdio_cmd", None)
        and not getattr(args, "http_url", None)
    ):
        raise UsageError("provide TARGET, --stdio-cmd, or --http-url")
    return target.resolve() if target is not None else None


def _print_error(message: str) -> None:
    print(f"{PROGRAM}: error: {message}", file=sys.stderr)


def _emit_paths(args: argparse.Namespace, out_dir: Path) -> Any:
    from .pipeline import EmitPaths

    paths = EmitPaths.in_directory(out_dir)
    overrides = {}
    if getattr(args, "emit_policy", None):
        overrides["policy"] = Path(args.emit_policy).expanduser()
    if getattr(args, "report_out", None):
        overrides["report"] = Path(args.report_out).expanduser()
    if getattr(args, "html_out", None):
        overrides["html"] = Path(args.html_out).expanduser()
    if getattr(args, "sarif_out", None):
        overrides["sarif"] = Path(args.sarif_out).expanduser()
    if getattr(args, "attestation_out", None):
        overrides["attestation"] = Path(args.attestation_out).expanduser()
    if getattr(args, "public_key_out", None):
        overrides["public_key"] = Path(args.public_key_out).expanduser()
    return replace(paths, **overrides)


async def _cmd_scan(args: argparse.Namespace) -> int:
    target = _target_or_raise(args)
    stdio_command = _parse_command(args.stdio_cmd, "--stdio-cmd")
    snapshot = Path(args.registry_snapshot).expanduser() if args.registry_snapshot else None  # noqa: ASYNC240
    if snapshot is not None and not snapshot.is_file():
        raise UsageError(f"registry snapshot does not exist: {snapshot}")
    registry = RegistryOptions(
        offline=args.offline,
        snapshot_path=snapshot.resolve() if snapshot else None,
        as_of=_parse_as_of(args.registry_as_of),
        timeout=args.registry_timeout,
        cache_dir=None if args.offline else Path.home() / ".cache" / "auditmcp",
    )
    sandbox = SandboxConfig(
        mode=args.sandbox,
        image=args.sandbox_image,
        command=_parse_command(args.sandbox_command, "--sandbox-command"),
        timeout_seconds=args.sandbox_timeout,
        probe_timeout_seconds=args.probe_timeout,
    )
    options = ScanOptions(
        target=target,
        stdio_command=stdio_command,
        http_url=args.http_url,
        lockfile=Path(args.lockfile).expanduser().resolve() if args.lockfile else None,  # noqa: ASYNC240
        allow_unlocked=args.allow_unlocked,
        registry=registry,
        sandbox=sandbox,
        fail_on=_parse_severity(args.fail_on),
        verifymcp_src=Path(args.verifymcp_src).expanduser().resolve()  # noqa: ASYNC240
        if args.verifymcp_src
        else None,
        require_verifymcp=args.require_verifymcp,
        include_unclassified=args.include_unclassified,
        timestamp=args.timestamp,
    )
    if options.verifymcp_src is not None:
        import os

        os.environ["VERIFYMCP_SRC"] = str(options.verifymcp_src)
    outcome = await run_scan(options)
    out_dir = Path(args.out).expanduser()  # noqa: ASYNC240
    paths = _emit_paths(args, out_dir)
    artifacts = emit_artifacts(
        outcome,
        paths,
        sign=not args.no_sign,
        signing_key=Path(args.signing_key).expanduser() if args.signing_key else None,  # noqa: ASYNC240
        key_dir=Path(args.key_dir).expanduser() if args.key_dir else None,  # noqa: ASYNC240
        force_key=args.force_key,
    )
    if not args.quiet:
        if args.json:
            summary: dict[str, Any] = {
                "target": outcome.target_label,
                "exit_code": outcome.exit_code,
                "gating": outcome.gating,
                "complete": outcome.complete,
                "findings_digest": outcome.findings_digest,
                "findings": len(outcome.findings),
                "stages": {
                    key: value.get("status")
                    for key, value in outcome.stages.items()
                    if isinstance(value, dict)
                },
                "artifacts": {
                    "report": str(paths.report),
                    "html": str(paths.html),
                    "sarif": str(paths.sarif),
                    "policy": str(paths.policy) if outcome.policy_yaml else None,
                    "attestation": str(paths.attestation)
                    if artifacts.attestation_written
                    else None,
                    "public_key": str(paths.public_key) if artifacts.attestation_written else None,
                },
            }
            print(json.dumps(summary, sort_keys=True, indent=2))
        else:
            for line in scan_summary_lines(outcome):
                print(line)
            shown = 0
            for finding in sorted(outcome.findings, key=lambda item: item.sort_key):
                if shown >= args.max_findings_shown:
                    break
                location = finding.path or "<global>"
                if finding.line:
                    location += f":{finding.line}"
                tool = f" [{finding.tool}]" if finding.tool else ""
                print(
                    f"  {finding.severity.value.upper():8} {finding.rule_id} "
                    f"{location}{tool} | {finding.title}"
                )
                shown += 1
            if len(outcome.findings) > shown:
                print(f"  … {len(outcome.findings) - shown} more finding(s) in report.json")
            print(f"report: {paths.report}")
            print(f"html:   {paths.html}")
            print(f"sarif:  {paths.sarif}")
            if outcome.policy_yaml:
                print(f"policy: {paths.policy}")
            if artifacts.attestation_written:
                print(f"attestation: {paths.attestation}")
                print(f"public key:  {paths.public_key}")
    return outcome.exit_code


def _cmd_lock(args: argparse.Namespace) -> int:
    target = _target_or_raise(args)
    stdio_command = _parse_command(args.stdio_cmd, "--stdio-cmd")
    try:
        discovery, path, document = asyncio.run(
            lock_target(
                target=target,
                stdio_command=stdio_command,
                http_url=args.http_url,
                output=Path(args.out).expanduser() if args.out else None,
            )
        )
    except AuditMcpError:
        raise
    print(f"pinned {len(discovery.tools)} tool(s) in {path}")
    print(f"tools_digest: {document.tools_digest}")
    return EXIT_OK


def _cmd_verify_lock(args: argparse.Namespace) -> int:
    target = _target_or_raise(args)
    stdio_command = _parse_command(args.stdio_cmd, "--stdio-cmd")
    discovery, lock, diff, findings = asyncio.run(
        verify_lock_target(
            target=target,
            stdio_command=stdio_command,
            http_url=args.http_url,
            lockfile=Path(args.lockfile).expanduser().resolve() if args.lockfile else None,
        )
    )
    if not args.quiet:
        print(f"verified {len(discovery.tools)} tool(s) against {lock.path}")
        print(
            f"unchanged={len(diff.unchanged)} modified={len(diff.modified)} "
            f"added={len(diff.added)} removed={len(diff.removed)}"
        )
        for finding in findings:
            print(f"  {finding.severity.value.upper():8} {finding.rule_id} | {finding.title}")
    return EXIT_OK if diff.clean else EXIT_FINDINGS


def _cmd_keygen(args: argparse.Namespace) -> int:
    keypair = generate_keypair(Path(args.out).expanduser(), force=args.force)
    print(f"private key: {keypair.private_key_path} (mode 0600)")
    print(f"public key:  {keypair.public_key_path}")
    print(f"public_key_sha256: {keypair.public_key_sha256}")
    return EXIT_OK


def _cmd_verify_attestation(args: argparse.Namespace) -> int:
    result = verify_attestation_file(
        Path(args.attestation).expanduser(),
        Path(args.public_key).expanduser(),
    )
    if result.valid:
        payload = result.payload or {}
        print("VALID Ed25519 attestation")
        print(f"payload_sha256: {result.payload_sha256}")
        print(f"public_key_sha256: {result.public_key_sha256}")
        print(f"tool: {payload.get('tool')}")
        print(f"subject: {payload.get('subject')}")
        print(f"findings_digest: {payload.get('findings_digest')}")
        print(f"generated_at: {payload.get('generated_at')}")
        checks = [
            ("report_sha256", args.report, "report"),
            ("html_sha256", args.html, "html"),
            ("sarif_sha256", args.sarif, "sarif"),
            ("policy_sha256", args.policy, "policy"),
        ]
        for payload_key, file_value, label in checks:
            if not file_value:
                continue
            path = Path(file_value).expanduser()
            try:
                import hashlib

                actual = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError as exc:
                print(f"INVALID: cannot read {label} artifact {path}: {exc}", file=sys.stderr)
                return EXIT_FAIL_CLOSED
            expected = payload.get(payload_key)
            if actual != expected:
                print(
                    f"INVALID: {label} artifact SHA-256 does not match the signed payload",
                    file=sys.stderr,
                )
                return EXIT_FAIL_CLOSED
            print(f"{label} artifact hash: OK")
        return EXIT_OK
    for error in result.errors:
        print(f"INVALID: {error}", file=sys.stderr)
    return EXIT_FAIL_CLOSED


def _cmd_verify_policy(args: argparse.Namespace) -> int:
    if args.verifymcp_src:
        import os

        os.environ["VERIFYMCP_SRC"] = str(Path(args.verifymcp_src).expanduser().resolve())
    path = Path(args.policy).expanduser()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError(f"cannot read policy {path}: {exc}") from exc
    validation = validate_policy_text(text, require_verifymcp=args.require_verifymcp)
    if validation.valid:
        print(f"VALID policy ({validation.validator})")
        print(f"policy_sha256: {validation.policy_sha256}")
        return EXIT_OK
    for error in validation.errors:
        print(f"INVALID: {error}", file=sys.stderr)
    return EXIT_FAIL_CLOSED


def _cmd_sandbox_build(args: argparse.Namespace) -> int:
    ok, detail = build_sandbox_image(args.image)
    if ok:
        print(f"built sandbox image: {detail}")
        return EXIT_OK
    _print_error(detail)
    return EXIT_FAIL_CLOSED


def _cmd_version() -> int:
    print(f"{PROGRAM} {TOOL_VERSION}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        call_result = dispatch_call_command(args)
        if call_result is not None:
            return call_result
        if args.command == "scan":
            return asyncio.run(_cmd_scan(args))
        if args.command == "lock":
            return _cmd_lock(args)
        if args.command == "verify-lock":
            return _cmd_verify_lock(args)
        if args.command == "keygen":
            return _cmd_keygen(args)
        if args.command == "verify-attestation":
            return _cmd_verify_attestation(args)
        if args.command == "verify-policy":
            return _cmd_verify_policy(args)
        if args.command == "sandbox-build":
            return _cmd_sandbox_build(args)
        if args.command == "version":
            return _cmd_version()
        raise UsageError(f"unknown command {args.command!r}")
    except AuditMcpError as exc:
        _print_error(str(exc))
        return exc.exit_code
    except Exception as exc:
        import os

        if os.environ.get("AUDITMCP_DEBUG"):
            raise
        _print_error(f"internal error (fail-closed): {type(exc).__name__}: {exc}")
        return EXIT_FAIL_CLOSED
    except KeyboardInterrupt:
        _print_error("interrupted")
        return EXIT_FAIL_CLOSED


if __name__ == "__main__":
    raise SystemExit(main())
