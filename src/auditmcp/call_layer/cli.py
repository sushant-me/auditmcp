"""CLI commands for signed call policies, tokens, proxies, and audit chains."""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import shlex
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..errors import EXIT_FAIL_CLOSED, EXIT_FINDINGS, EXIT_OK, UsageError
from ..schema_auditor import discover_http_tools, discover_stdio_tools
from ..strict_json import canonical_sha256, dumps_pretty, loads_strict
from .audit_chain import AuditChain, ChainVerification, verify_chain, verify_chain_dir
from .builder import build_call_policy
from .capability import (
    UNSET,
    attenuate_capability,
    load_token,
    mint_capability,
    token_summary,
)
from .common import (
    key_fingerprint,
    load_json_file,
    load_private_key,
    load_public_key,
)
from .enforcer import CallEnforcer
from .guard import AutoMintGuard
from .policy import SignedCallPolicy, verify_policy_envelope, verify_policy_envelope_with_key
from .proxy import StdioCallProxy
from .report import write_html_report

CALL_PREFIX = "call-"


def add_subparsers(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    policy = subparsers.add_parser(
        "call-policy",
        help="build and sign a runtime call policy from a target, stdio command, or HTTP URL",
    )
    policy.add_argument("target", nargs="?")
    policy.add_argument("--stdio-cmd", help="MCP stdio server command (quoted string)")
    policy.add_argument("--http-url", help="streamable-HTTP MCP endpoint")
    policy.add_argument("--lockfile")
    policy.add_argument("--out", required=True)
    policy.add_argument("--signing-key", required=True)
    policy.add_argument("--server-id")
    policy.add_argument("--allow-host", action="append", default=[])
    policy.add_argument("--max-amount", type=float)
    policy.add_argument("--max-bytes", type=int)
    policy.add_argument("--path-prefix", action="append", default=[])
    policy.add_argument("--include-unclassified", action="store_true")
    policy.add_argument(
        "--untrusted-tool",
        action="append",
        default=[],
        help="mark a policy-bounded tool as an untrusted content source (repeatable)",
    )
    policy.add_argument(
        "--secret-tool",
        action="append",
        default=[],
        help="mark a policy-bounded tool as a secret source (repeatable)",
    )
    policy.add_argument("--max-token-ttl-ms", type=int, default=60_000)
    policy.add_argument("--fresh-ttl-ms", type=int, default=15_000)

    mint = subparsers.add_parser("call-mint", help="mint a signed capability token")
    mint.add_argument("--policy", required=True)
    mint.add_argument("--policy-public-key")
    mint.add_argument("--key", required=True)
    mint.add_argument("--subject", required=True)
    mint.add_argument("--tool", required=True)
    mint.add_argument("--arguments", default="{}")
    mint.add_argument("--allowed-tools", help="comma-separated subset; default is --tool")
    mint.add_argument("--trust-level", type=int, default=2)
    mint.add_argument("--taint", default="none")
    mint.add_argument("--fresh", action="store_true")
    mint.add_argument("--ttl-ms", type=int)
    mint.add_argument("--unbound", action="store_true")
    mint.add_argument("--constraints", help="JSON arg-constraints mapping")
    mint.add_argument("--out")

    attenuate = subparsers.add_parser("call-attenuate", help="attenuate a capability token")
    attenuate.add_argument("--token", required=True)
    attenuate.add_argument("--key", required=True)
    attenuate.add_argument("--out", required=True)
    attenuate.add_argument("--allowed-tools", help="comma-separated subset")
    attenuate.add_argument("--trust-level", type=int)
    attenuate.add_argument("--expires-at-ms", type=int)
    attenuate.add_argument("--bound-tool")
    attenuate.add_argument("--arguments", help="JSON args to bind if parent is unbound")
    attenuate.add_argument("--constraints", help="JSON arg-constraints mapping to add/tighten")

    check = subparsers.add_parser(
        "call-check", help="check one call offline against a policy and token"
    )
    check.add_argument("--policy", required=True)
    check.add_argument("--policy-public-key", required=True)
    check.add_argument("--token", required=True)
    check.add_argument("--tool", required=True)
    check.add_argument("--arguments", default="{}")
    check.add_argument("--attenuator-key", action="append", default=[])
    check.add_argument("--workspace", default=".")
    check.add_argument("--now-ms", type=int)
    check.add_argument("--json", action="store_true")

    proxy = subparsers.add_parser("call-proxy", help="run the fail-closed stdio enforcement proxy")
    proxy.add_argument("--policy", required=True)
    proxy.add_argument("--policy-public-key", required=True)
    proxy.add_argument("--audit-dir", required=True)
    proxy.add_argument("--audit-key")
    proxy.add_argument("--attenuator-key", action="append", default=[])
    proxy.add_argument("--workspace", default=".")
    proxy.add_argument("--timeout", type=float, default=60.0)
    proxy.add_argument("--upstream-cmd", required=True)
    proxy.add_argument("--session-id")
    proxy.add_argument("--fsync-audit", action="store_true")

    guard = subparsers.add_parser(
        "call-guard",
        help="wrap an MCP server for real clients: auto-mint tokens and track taint",
    )
    guard.add_argument("--policy", required=True)
    guard.add_argument("--policy-public-key", required=True)
    guard.add_argument("--issuer-key", required=True)
    guard.add_argument("--audit-dir", required=True)
    guard.add_argument("--audit-key")
    guard.add_argument("--workspace", default=".")
    guard.add_argument("--upstream-cmd", required=True)
    guard.add_argument("--session-id")
    guard.add_argument("--subject", default="agent")
    guard.add_argument("--trust-level", type=int, default=3)
    guard.add_argument(
        "--taint-store",
        help="optional signed shared taint state for guards in one session",
    )
    guard.add_argument("--untrusted-tool", action="append", default=[])
    guard.add_argument("--secret-tool", action="append", default=[])
    guard.add_argument("--approval-command")
    guard.add_argument("--approval-timeout", type=float, default=30.0)
    guard.add_argument("--timeout", type=float, default=60.0)
    guard.add_argument("--fsync-audit", action="store_true")

    verify_chain = subparsers.add_parser(
        "call-verify-chain", help="verify the signed call audit chain offline"
    )
    verify_chain.add_argument("--audit-dir", required=True)
    verify_chain.add_argument("--public-key", required=True, help="trusted audit public key PEM")
    verify_chain.add_argument(
        "--checkpoint",
        help="external copy of a signed head.json; detects suffix rollback and stale heads",
    )
    verify_chain.add_argument("--json", action="store_true")
    verify_chain.add_argument("--html", help="write a self-contained HTML evidence report")


def dispatch(args: argparse.Namespace) -> int | None:
    if not str(args.command).startswith(CALL_PREFIX):
        return None
    if args.command == "call-policy":
        return _call_policy(args)
    if args.command == "call-mint":
        return _call_mint(args)
    if args.command == "call-attenuate":
        return _call_attenuate(args)
    if args.command == "call-check":
        return _call_check(args)
    if args.command == "call-proxy":
        return _call_proxy(args)
    if args.command == "call-guard":
        return _call_guard(args)
    if args.command == "call-verify-chain":
        return _call_verify_chain(args)
    raise UsageError(f"unknown call-layer command {args.command!r}")


def _read_arguments(text: str) -> dict[str, Any]:
    try:
        value = loads_strict(text, max_bytes=16 * 1024 * 1024)
    except Exception as exc:
        raise UsageError(f"arguments must be valid strict JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise UsageError("arguments must be a JSON object")
    return value


def _read_constraints(text: str | None) -> dict[str, Any] | None:
    if not text:
        return None
    try:
        value = loads_strict(text, max_bytes=2 * 1024 * 1024)
    except Exception as exc:
        raise UsageError(f"constraints must be valid strict JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise UsageError("constraints must be a JSON object")
    return value


def _load_policy(args: argparse.Namespace) -> SignedCallPolicy:
    envelope = load_json_file(args.policy, max_bytes=2 * 1024 * 1024)
    if getattr(args, "policy_public_key", None):
        return verify_policy_envelope(envelope, args.policy_public_key)
    return verify_policy_envelope_with_key(envelope, load_private_key(args.key).public_key())


def _load_attenuators(paths: list[str]) -> dict[str, Ed25519PublicKey]:
    result: dict[str, Ed25519PublicKey] = {}
    for path in paths:
        key = load_public_key(path)
        result[key_fingerprint(key)] = key
    return result


def _parse_taint(value: str) -> int:
    text = value.strip().lower()
    mapping = {
        "none": 0,
        "0": 0,
        "untrusted": 1,
        "1": 1,
        "secret": 2,
        "2": 2,
        "both": 3,
        "untrusted,secret": 3,
        "secret,untrusted": 3,
        "3": 3,
    }
    if text not in mapping:
        raise UsageError("--taint must be none, untrusted, secret, or both")
    return mapping[text]


def _call_policy(args: argparse.Namespace) -> int:
    target = Path(args.target).expanduser().resolve() if args.target else None
    sources = sum(item is not None for item in (target, args.stdio_cmd, args.http_url))
    if sources != 1:
        raise UsageError("call-policy requires exactly one of TARGET, --stdio-cmd, or --http-url")
    discovery = None
    live = args.stdio_cmd is not None or args.http_url is not None
    if live and not args.lockfile:
        raise UsageError("--lockfile is required with --stdio-cmd or --http-url")
    if args.stdio_cmd is not None:
        try:
            command = tuple(shlex.split(args.stdio_cmd))
        except ValueError as exc:
            raise UsageError(f"--stdio-cmd: invalid shell quoting: {exc}") from exc
        if not command:
            raise UsageError("--stdio-cmd must not be empty")
        discovery = asyncio.run(discover_stdio_tools(command))
        server_id = args.server_id or "mcp-stdio"
    elif args.http_url is not None:
        discovery = asyncio.run(discover_http_tools(args.http_url))
        server_id = args.server_id or "mcp-http"
    else:
        assert target is not None
        server_id = args.server_id or (target.name if target.is_dir() else target.stem)
    summary = build_call_policy(
        target=target,
        lockfile=Path(args.lockfile).expanduser() if args.lockfile else None,
        server_id=server_id,
        signing_key=Path(args.signing_key),
        out=Path(args.out),
        path_prefixes=args.path_prefix,
        allowed_hosts=args.allow_host,
        max_amount=args.max_amount,
        max_bytes=args.max_bytes,
        include_unclassified=args.include_unclassified,
        max_token_ttl_ms=args.max_token_ttl_ms,
        fresh_ttl_ms=args.fresh_ttl_ms,
        discovery=discovery,
        untrusted_tools=args.untrusted_tool,
        secret_tools=args.secret_tool,
    )
    print(f"call policy written: {summary['out']}")
    print(f"server_id: {summary['server_id']}")
    print(f"tools: {summary['tools']} (excluded: {len(summary['excluded'])})")
    print(f"tools_digest: {summary['tools_digest']}")
    print(f"policy_sha256: {summary['policy_sha256']}")
    print(f"issuer: {summary['issuer']}")
    return EXIT_OK


def _call_mint(args: argparse.Namespace) -> int:
    policy = _load_policy(args)
    private = load_private_key(args.key)
    arguments = _read_arguments(args.arguments)
    allowed = (
        sorted({item.strip() for item in args.allowed_tools.split(",") if item.strip()})
        if args.allowed_tools
        else [args.tool]
    )
    if not args.unbound and args.tool not in allowed:
        raise UsageError("--allowed-tools must include --tool unless --unbound is used")
    if args.unbound and not args.allowed_tools:
        raise UsageError("--unbound requires an explicit --allowed-tools list")
    constraints = _read_constraints(args.constraints)
    token = mint_capability(
        policy=policy,
        private_key=private,
        subject=args.subject,
        allowed_tools=allowed,
        trust_level=args.trust_level,
        context_taint=_parse_taint(args.taint),
        fresh_authorization=bool(args.fresh),
        ttl_ms=args.ttl_ms,
        bound_tool=None if args.unbound else args.tool,
        arguments_sha256=None if args.unbound else canonical_sha256(arguments),
        arg_constraints=constraints,
    )
    text = dumps_pretty(token) + "\n"
    if args.out:
        out = Path(args.out).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"token written: {out}")
        print(f"token_id: {token['chain'][-1]['payload']['token_id']}")
        print(f"expires_at_ms: {token['chain'][-1]['payload']['expires_at_ms']}")
        print(f"policy_sha256: {policy.sha256}")
    else:
        sys.stdout.write(text)
    return EXIT_OK


def _call_attenuate(args: argparse.Namespace) -> int:
    envelope = load_token(args.token)
    private = load_private_key(args.key)
    allowed = (
        sorted({item.strip() for item in args.allowed_tools.split(",") if item.strip()})
        if args.allowed_tools
        else None
    )
    arguments_sha = None
    if args.arguments:
        arguments_sha = canonical_sha256(_read_arguments(args.arguments))
    constraints = _read_constraints(args.constraints)
    child = attenuate_capability(
        envelope,
        private,
        allowed_tools=allowed,
        bound_tool=args.bound_tool if args.bound_tool is not None else UNSET,
        arguments_sha256=arguments_sha if arguments_sha is not None else UNSET,
        trust_level=args.trust_level,
        expires_at_ms=args.expires_at_ms,
        arg_constraints=constraints,
    )
    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(dumps_pretty(child) + "\n", encoding="utf-8")
    summary = token_summary(child)
    print(f"attenuated token written: {out}")
    print(f"token_id: {summary['token_id']}")
    print(f"chain_length: {summary['chain_length']}")
    print(f"allowed_tools: {summary['allowed_tools']}")
    print(f"trust_level: {summary['trust_level']}")
    print(f"expires_at_ms: {summary['expires_at_ms']}")
    return EXIT_OK


def _call_check(args: argparse.Namespace) -> int:
    policy = _load_policy(args)
    token = load_token(args.token)
    arguments = _read_arguments(args.arguments)
    enforcer = CallEnforcer(
        policy,
        trusted_attenuators=_load_attenuators(args.attenuator_key),
        workspace_root=args.workspace,
    )
    decision = enforcer.evaluate(
        tool=args.tool,
        arguments=arguments,
        token_envelope=token,
        now_ms=args.now_ms,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "allowed": decision.allowed,
                    "reason": decision.reason,
                    "detail": decision.detail,
                    "tool": decision.tool,
                    "token_id": decision.token_id,
                    "arguments_sha256": decision.arguments_sha256,
                    "context_taint": decision.context_taint,
                    "latency_us": decision.latency_us,
                    "policy_sha256": decision.policy_sha256,
                },
                sort_keys=True,
            )
        )
    else:
        verdict = "ALLOW" if decision.allowed else "DENY"
        print(f"{verdict} {decision.tool}: {decision.reason} (latency {decision.latency_us} us)")
        if not decision.allowed:
            print(f"detail: {decision.detail}")
    return EXIT_OK if decision.allowed else EXIT_FINDINGS


def _call_proxy(args: argparse.Namespace) -> int:
    policy = _load_policy(args)
    enforcer = CallEnforcer(
        policy,
        trusted_attenuators=_load_attenuators(args.attenuator_key),
        workspace_root=args.workspace,
    )
    chain = AuditChain(
        args.audit_dir,
        private_key_path=Path(args.audit_key).expanduser() if args.audit_key else None,
        fsync=bool(args.fsync_audit),
    )
    command = shlex.split(args.upstream_cmd)
    if not command:
        raise UsageError("--upstream-cmd must contain a command")
    proxy = StdioCallProxy(
        enforcer=enforcer,
        audit_chain=chain,
        upstream_command=command,
        timeout_seconds=args.timeout,
        session_id=args.session_id,
    )
    return proxy.run()


def _call_guard(args: argparse.Namespace) -> int:
    policy = _load_policy(args)
    chain = AuditChain(
        args.audit_dir,
        private_key_path=Path(args.audit_key).expanduser() if args.audit_key else None,
        fsync=bool(args.fsync_audit),
    )
    taint_store_path = args.taint_store
    if taint_store_path:
        store_path = Path(taint_store_path).expanduser()
        if not store_path.is_absolute():
            raise UsageError("--taint-store must be an absolute path")
        resolved_store = store_path.resolve()
        for label, other in (
            ("--workspace", Path(args.workspace).expanduser().resolve()),
            ("--audit-dir", Path(args.audit_dir).expanduser().resolve()),
        ):
            if resolved_store == other or other in resolved_store.parents:
                raise UsageError(f"--taint-store must be outside {label}")
    session_id = args.session_id or f"guard-{secrets.token_hex(8)}"
    guard = AutoMintGuard(
        policy=policy,
        issuer_key_path=args.issuer_key,
        audit_chain=chain,
        session_id=session_id,
        subject=args.subject,
        trust_level=args.trust_level,
        untrusted_tools=args.untrusted_tool,
        secret_tools=args.secret_tool,
        approval_command=args.approval_command,
        approval_timeout_seconds=args.approval_timeout,
        taint_store_path=taint_store_path,
    )
    enforcer = CallEnforcer(policy, workspace_root=args.workspace)
    command = shlex.split(args.upstream_cmd)
    if not command:
        raise UsageError("--upstream-cmd must contain a command")
    proxy = StdioCallProxy(
        enforcer=enforcer,
        audit_chain=chain,
        upstream_command=command,
        timeout_seconds=args.timeout,
        session_id=session_id,
        token_minter=guard.mint_token,
        on_tool_result=guard.on_tool_result,
        on_tool_forwarded=guard.on_tool_forwarded,
    )
    return proxy.run()


def _call_verify_chain(args: argparse.Namespace) -> int:
    audit_dir = Path(args.audit_dir).expanduser().resolve()
    public_key = Path(args.public_key).expanduser()
    result = verify_chain_dir(audit_dir, public_key)
    if args.checkpoint:
        checkpoint_path = Path(args.checkpoint).expanduser().resolve()
        checkpoint = verify_chain(audit_dir / "calls.jsonl", checkpoint_path, public_key)
        errors = (*result.errors, *checkpoint.errors)
        if (
            checkpoint.valid
            and result.valid
            and (checkpoint.count != result.count or checkpoint.last_hash != result.last_hash)
        ):
            errors = (
                *errors,
                "external checkpoint does not match the current chain",
            )
        result = ChainVerification(
            valid=not errors,
            errors=tuple(errors),
            count=result.count,
            last_hash=result.last_hash,
            head=result.head,
        )
    if args.html:
        write_html_report(audit_dir, args.html, verification=result)
        print(f"html evidence: {Path(args.html).expanduser().resolve()}")
    if args.json:
        print(
            json.dumps(
                {
                    "valid": result.valid,
                    "errors": list(result.errors),
                    "count": result.count,
                    "last_hash": result.last_hash,
                },
                sort_keys=True,
            )
        )
    elif result.valid:
        print(f"VALID call audit chain ({result.count} entries)")
        print(f"last_hash: {result.last_hash}")
        print(f"public_key: {public_key}")
        if args.checkpoint:
            print(f"checkpoint: matched ({Path(args.checkpoint).expanduser()})")
        else:
            print("checkpoint: none (suffix rollback is not externally anchored)")
    else:
        print("INVALID call audit chain", file=sys.stderr)
        for error in result.errors:
            print(f"> {error}", file=sys.stderr)
    return EXIT_OK if result.valid else EXIT_FAIL_CLOSED
