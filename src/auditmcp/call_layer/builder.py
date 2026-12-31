"""Build a signed call-layer policy from audited tools and an approved lock."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..errors import DiscoveryError, LockfileError
from ..lockfile import load_lockfile, verify_lock
from ..policy_compiler import classify_tool
from ..schema_auditor import ToolDefinition, discover_from_repository
from ..strict_json import canonical_sha256, dumps_pretty
from .common import key_fingerprint, load_private_key, raw_public_hex
from .errors import CallPolicyError
from .policy import build_policy_payload, sign_policy_payload


def default_tool_rule(
    tool: ToolDefinition,
    *,
    include_unclassified: bool = False,
    path_prefixes: Sequence[str] = (),
    allowed_hosts: Sequence[str] = (),
    max_amount: int | float | None = None,
    max_bytes: int | None = None,
) -> dict[str, Any] | None:
    profile = classify_tool(tool)
    if profile.kind == "unclassified" and not include_unclassified:
        return None
    if (
        profile.kind == "shell"
        or profile.write_like
        or profile.outbound
        or profile.kind
        in {
            "sql",
            "outbound",
        }
    ):
        risk = 2
        min_trust = 3
    elif profile.kind in {"path", "untrusted"} or profile.path_fields:
        risk = 1
        min_trust = 2
    elif profile.kind == "unclassified":
        risk = 2
        min_trust = 3
    else:
        risk = 1
        min_trust = 2
    arg_rules: dict[str, Any] = {}
    if path_prefixes and (profile.path_fields or profile.kind == "path"):
        arg_rules["path_prefixes"] = list(path_prefixes)
    if allowed_hosts:
        arg_rules["allowed_hosts"] = list(allowed_hosts)
    if max_amount is not None:
        arg_rules["max_amount"] = max_amount
    if max_bytes is not None:
        arg_rules["max_bytes"] = max_bytes
    rule: dict[str, Any] = {
        "risk": risk,
        "min_trust": min_trust,
        "outbound": bool(profile.outbound),
        "arg_rules": arg_rules,
    }
    if profile.kind == "untrusted":
        rule["untrusted_source"] = True
    return rule


def build_call_policy(
    *,
    target: Path,
    lockfile: Path | None = None,
    server_id: str,
    signing_key: Path,
    out: Path,
    path_prefixes: Sequence[str] = (),
    allowed_hosts: Sequence[str] = (),
    max_amount: int | float | None = None,
    max_bytes: int | None = None,
    include_unclassified: bool = False,
    max_token_ttl_ms: int = 60_000,
    fresh_ttl_ms: int = 15_000,
) -> dict[str, Any]:
    target = target.expanduser().resolve()
    root = target if target.is_dir() else target.parent
    discovery = discover_from_repository(target)
    tools = sorted(discovery.tools, key=lambda tool: tool.name)
    if not tools:
        raise DiscoveryError("no MCP tools were discovered; refusing to sign an empty policy")
    lock_path = lockfile.expanduser().resolve() if lockfile else root / "mcp-lock.json"
    try:
        lock = load_lockfile(lock_path)
    except LockfileError as exc:
        raise CallPolicyError(f"cannot load lockfile {lock_path}: {exc}") from exc
    diff, findings = verify_lock(tools, lock, lock_label=str(lock_path))
    if diff is None or not diff.clean:
        reasons = ", ".join(sorted({finding.rule_id for finding in findings}))
        raise CallPolicyError(
            "lockfile does not match discovered tools "
            f"({reasons or 'drift'}); re-review with `auditmcp lock`"
        )
    key = load_private_key(signing_key)
    issuer = key_fingerprint(key)
    tool_rules: dict[str, Any] = {}
    excluded: list[str] = []
    for tool in tools:
        rule = default_tool_rule(
            tool,
            include_unclassified=include_unclassified,
            path_prefixes=path_prefixes,
            allowed_hosts=allowed_hosts,
            max_amount=max_amount,
            max_bytes=max_bytes,
        )
        if rule is None:
            excluded.append(tool.name)
            continue
        tool_rules[tool.name] = rule
    if not tool_rules:
        raise CallPolicyError("no policy-bounded tools remain; refusing to sign an empty policy")
    payload = build_policy_payload(
        server_id=server_id,
        tools_digest=lock.tools_digest,
        issuer=issuer,
        tools=tool_rules,
        max_token_ttl_ms=max_token_ttl_ms,
        fresh_ttl_ms=fresh_ttl_ms,
    )
    envelope = sign_policy_payload(payload, signing_key)
    out = out.expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(dumps_pretty(envelope) + "\n", encoding="utf-8")
    return {
        "out": str(out),
        "server_id": server_id,
        "tools": len(tool_rules),
        "excluded": excluded,
        "tools_digest": lock.tools_digest,
        "issuer": issuer,
        "public_key": raw_public_hex(key),
        "policy_sha256": canonical_sha256(payload),
    }
