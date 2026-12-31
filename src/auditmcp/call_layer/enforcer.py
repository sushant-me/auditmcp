"""Policy, taint, trust, and argument checks for one capability-bearing call."""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from ..argfields import PATH_ARG_NAMES, URL_ARG_NAMES
from ..strict_json import canonical_sha256
from .capability import VerifiedToken, verify_capability
from .errors import TokenError
from .policy import SignedCallPolicy, ToolRule
from .taint import SECRET

PATH_ARG_KEYS = PATH_ARG_NAMES
URL_ARG_KEYS = URL_ARG_NAMES
AMOUNT_KEYS = ("amount", "price", "cost", "limit", "quantity", "total")


@dataclass(frozen=True)
class CallDecision:
    allowed: bool
    reason: str
    detail: str
    tool: str
    token_id: str | None
    arguments_sha256: str
    context_taint: int | None
    latency_us: int
    policy_sha256: str
    token: VerifiedToken | None = None


def _walk_values(value: Any, key: str | None = None) -> Iterator[tuple[str | None, Any]]:
    if isinstance(value, Mapping):
        for child_key, child in value.items():
            yield from _walk_values(child, str(child_key))
    elif isinstance(value, list):
        for item in value:
            yield from _walk_values(item, key)
    else:
        yield key, value


def _walk_amount_values(value: Any, amount_context: bool = False) -> Iterator[tuple[bool, Any]]:
    if isinstance(value, Mapping):
        for child_key, child in value.items():
            child_context = amount_context or any(
                token in str(child_key).lower() for token in AMOUNT_KEYS
            )
            yield from _walk_amount_values(child, child_context)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_amount_values(item, amount_context)
    else:
        yield amount_context, value


def _under_prefix(path: Path, prefixes: tuple[Path, ...]) -> bool:
    return any(path == prefix or prefix in path.parents for prefix in prefixes)


def check_argument_rules(
    arguments: Mapping[str, Any],
    rules: Mapping[str, Any],
    workspace_root: Path,
) -> str | None:
    """Return the first violated argument rule, or None."""

    if "allowed_hosts" in rules:
        allowed_hosts = set(rules["allowed_hosts"])
        for key, value in _walk_values(arguments):
            if not isinstance(value, str):
                continue
            looks_url = "://" in value
            is_url_key = key is not None and key.lower() in URL_ARG_KEYS
            if not looks_url and not is_url_key:
                continue
            try:
                parsed = urlsplit(value)
                host = (parsed.hostname or "").rstrip(".").lower()
            except ValueError:
                return "allowed_hosts"
            if (
                parsed.scheme.lower() not in {"http", "https"}
                or not host
                or parsed.username
                or parsed.password
            ):
                return "allowed_hosts"
            if host not in allowed_hosts:
                return "allowed_hosts"
    if "path_prefixes" in rules:
        try:
            prefixes = tuple(
                (Path(prefix) if Path(prefix).is_absolute() else workspace_root / prefix).resolve()
                for prefix in rules["path_prefixes"]
            )
        except (OSError, RuntimeError):
            return "path_prefixes"
        for key, value in _walk_values(arguments):
            if key is None or key.lower() not in PATH_ARG_KEYS or not isinstance(value, str):
                continue
            if "\x00" in value or not value:
                return "path_prefixes"
            candidates = {value}
            decoded = value
            for _ in range(8):
                next_decoded = unquote(decoded)
                if next_decoded == decoded:
                    break
                candidates.add(next_decoded)
                decoded = next_decoded
            if re.search(r"%[0-9a-fA-F]{2}", decoded):
                return "path_prefixes"
            for candidate_text in list(candidates):
                if candidate_text.startswith("~"):
                    candidates.add(str(Path(candidate_text).expanduser()))
            for candidate_text in candidates:
                candidate = Path(candidate_text)
                if not candidate.is_absolute():
                    candidate = workspace_root / candidate
                try:
                    resolved = candidate.resolve(strict=False)
                except (OSError, RuntimeError):
                    return "path_prefixes"
                if not _under_prefix(resolved, prefixes):
                    return "path_prefixes"
    if "max_amount" in rules:
        maximum = Decimal(str(rules["max_amount"]))
        for amount_context, value in _walk_amount_values(arguments):
            if not amount_context:
                continue
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                numeric = Decimal(str(value))
            elif isinstance(value, str):
                try:
                    numeric = Decimal(value.strip())
                except InvalidOperation:
                    return "max_amount"
                if not numeric.is_finite():
                    return "max_amount"
            else:
                return "max_amount"
            if numeric > maximum:
                return "max_amount"
    if "max_bytes" in rules:
        total = sum(
            len(value.encode("utf-8", "surrogatepass"))
            for _key, value in _walk_values(arguments)
            if isinstance(value, str)
        )
        if total > int(rules["max_bytes"]):
            return "max_bytes"
    return None


class CallEnforcer:
    """Stateful verifier for one proxy session.

    The enforcer is pure crypto plus in-memory replay state. It never performs
    network I/O and never calls an LLM.
    """

    def __init__(
        self,
        policy: SignedCallPolicy,
        *,
        trusted_attenuators: Mapping[str, Any] | None = None,
        workspace_root: str | Path = ".",
    ) -> None:
        self.policy = policy
        self.trusted_attenuators = dict(trusted_attenuators or {})
        self.workspace_root = Path(workspace_root).expanduser().resolve()
        self._used_nonces: set[str] = set()
        self._lock = threading.Lock()

    def evaluate(
        self,
        *,
        tool: str,
        arguments: Mapping[str, Any],
        token_envelope: Mapping[str, Any] | None,
        now_ms: int | None = None,
    ) -> CallDecision:
        started = time.perf_counter_ns()
        args_sha = canonical_sha256(arguments)
        if not isinstance(tool, str) or not tool:
            return self._decision(
                False,
                "invalid_tool",
                "tool name must be a non-empty string",
                tool,
                None,
                args_sha,
                None,
                started,
            )
        if not isinstance(arguments, Mapping):
            return self._decision(
                False,
                "invalid_arguments",
                "arguments must be an object",
                tool,
                None,
                args_sha,
                None,
                started,
            )
        rule: ToolRule | None = self.policy.tool(tool)
        if rule is None:
            return self._decision(
                False,
                "tool_not_in_policy",
                f"tool {tool!r} is not in the signed policy",
                tool,
                None,
                args_sha,
                None,
                started,
            )
        if token_envelope is None:
            return self._decision(
                False,
                "missing_capability_token",
                "params._meta['auditmcp/capability'] is required",
                tool,
                None,
                args_sha,
                None,
                started,
            )
        try:
            verified = verify_capability(
                token_envelope,
                policy=self.policy,
                trusted_attenuators=self.trusted_attenuators,
                now_ms=now_ms,
            )
        except TokenError as exc:
            return self._decision(
                False, "invalid_token", str(exc), tool, None, args_sha, None, started
            )
        payload = verified.payload
        token_id = verified.token_id
        taint = int(payload["context_taint"])
        token_tools = set(payload["allowed_tools"])
        if tool not in token_tools:
            return self._decision(
                False,
                "tool_not_allowed_by_token",
                f"token does not allow {tool!r}",
                tool,
                token_id,
                args_sha,
                taint,
                started,
            )
        if payload["bound_tool"] is not None and payload["bound_tool"] != tool:
            return self._decision(
                False,
                "token_bound_to_other_tool",
                "token is bound to a different tool",
                tool,
                token_id,
                args_sha,
                taint,
                started,
            )
        if payload["arguments_sha256"] is not None and payload["arguments_sha256"] != args_sha:
            return self._decision(
                False,
                "arguments_digest_mismatch",
                "arguments do not match the signed call digest",
                tool,
                token_id,
                args_sha,
                taint,
                started,
            )
        if int(payload["trust_level"]) < rule.min_trust:
            return self._decision(
                False,
                "insufficient_trust_level",
                f"token trust {payload['trust_level']} < required {rule.min_trust}",
                tool,
                token_id,
                args_sha,
                taint,
                started,
            )
        tainted = taint != 0
        needs_fresh = tainted and (rule.risk >= 1 or rule.outbound)
        now = int(time.time() * 1000) if now_ms is None else now_ms
        if needs_fresh:
            lifetime = int(payload["expires_at_ms"]) - int(payload["issued_at_ms"])
            age = now - int(payload["issued_at_ms"])
            if not (
                payload["fresh_authorization"] is True
                and lifetime <= self.policy.fresh_ttl_ms
                and age <= self.policy.fresh_ttl_ms
            ):
                return self._decision(
                    False,
                    "tainted_call_requires_fresh_token",
                    "tainted context needs a fresh step-up token",
                    tool,
                    token_id,
                    args_sha,
                    taint,
                    started,
                )
        if taint & SECRET and rule.outbound and rule.risk == 0:
            return self._decision(
                False,
                "secret_to_outbound",
                "secret taint cannot reach an outbound tool",
                tool,
                token_id,
                args_sha,
                taint,
                started,
            )
        for rules in (rule.arg_rules, payload["arg_constraints"].get(tool, {})):
            violation = check_argument_rules(arguments, rules, self.workspace_root)
            if violation is not None:
                return self._decision(
                    False,
                    f"argument_rule_violation:{violation}",
                    "argument constraint failed",
                    tool,
                    token_id,
                    args_sha,
                    taint,
                    started,
                )
        with self._lock:
            if verified.nonce in self._used_nonces:
                return self._decision(
                    False,
                    "token_replayed",
                    "token nonce was already used",
                    tool,
                    token_id,
                    args_sha,
                    taint,
                    started,
                )
            self._used_nonces.add(verified.nonce)
        return self._decision(
            True,
            "allowed",
            "signature, policy, trust, taint, and argument rules passed",
            tool,
            token_id,
            args_sha,
            taint,
            started,
            token=verified,
        )

    def _decision(
        self,
        allowed: bool,
        reason: str,
        detail: str,
        tool: str,
        token_id: str | None,
        arguments_sha256: str,
        context_taint: int | None,
        started_ns: int,
        *,
        token: VerifiedToken | None = None,
    ) -> CallDecision:
        return CallDecision(
            allowed=allowed,
            reason=reason,
            detail=detail,
            tool=tool,
            token_id=token_id,
            arguments_sha256=arguments_sha256,
            context_taint=context_taint,
            latency_us=max(0, (time.perf_counter_ns() - started_ns) // 1000),
            policy_sha256=self.policy.sha256,
            token=token,
        )
