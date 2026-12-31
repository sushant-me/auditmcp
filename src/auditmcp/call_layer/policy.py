"""Signed call policy and argument-rule validation for the signed call layer."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..strict_json import canonical_sha256, loads_strict
from .common import (
    DOMAIN_POLICY,
    key_fingerprint,
    load_json_file,
    load_private_key,
    load_public_key,
    policy_digest,
    public_key_from_raw_hex,
    raw_public_hex,
    sign_domain,
    strict_hex,
    verify_domain,
)
from .errors import CallPolicyError

MAX_POLICY_TOOLS = 256
DEFAULT_MAX_TOKEN_TTL_MS = 60_000
DEFAULT_FRESH_TTL_MS = 15_000
RULE_KEYS = frozenset({"allowed_hosts", "path_prefixes", "max_amount", "max_bytes"})
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


@dataclass(frozen=True)
class ToolRule:
    name: str
    risk: int
    min_trust: int
    outbound: bool
    arg_rules: Mapping[str, Any]
    untrusted_source: bool = False
    secret_source: bool = False

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "risk": self.risk,
            "min_trust": self.min_trust,
            "outbound": self.outbound,
            "arg_rules": dict(self.arg_rules),
        }
        if self.untrusted_source:
            result["untrusted_source"] = True
        if self.secret_source:
            result["secret_source"] = True
        return result


@dataclass(frozen=True)
class SignedCallPolicy:
    payload: Mapping[str, Any]
    sha256: str
    issuer_public_key_hex: str
    issuer_fingerprint: str
    tools: Mapping[str, ToolRule]

    @property
    def server_id(self) -> str:
        return str(self.payload["server_id"])

    @property
    def tools_digest(self) -> str:
        return str(self.payload["tools_digest"])

    @property
    def max_token_ttl_ms(self) -> int:
        return int(self.payload["max_token_ttl_ms"])

    @property
    def fresh_ttl_ms(self) -> int:
        return int(self.payload["fresh_ttl_ms"])

    def tool(self, name: str) -> ToolRule | None:
        return self.tools.get(name)


def _valid_hostname(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 253:
        raise CallPolicyError(f"{context}: allowed_hosts entries must be hostnames")
    host = value.rstrip(".").lower()
    if "://" in host or "/" in host or "@" in host or ":" in host:
        raise CallPolicyError(f"{context}: allowed_hosts entries must be bare hostnames")
    if not _HOST_RE.fullmatch(host) or ".." in host:
        raise CallPolicyError(f"{context}: invalid hostname {value!r}")
    return host


def validate_arg_rules(raw: Any, *, context: str) -> dict[str, Any]:
    """Validate and normalize one set of argument rules."""

    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise CallPolicyError(f"{context}: arg rules must be an object")
    unknown = set(raw) - RULE_KEYS
    if unknown:
        raise CallPolicyError(f"{context}: unknown arg rule keys {sorted(unknown)}")
    normalized: dict[str, Any] = {}
    if "allowed_hosts" in raw:
        hosts = raw["allowed_hosts"]
        if not isinstance(hosts, list) or not hosts:
            raise CallPolicyError(f"{context}: allowed_hosts must be a non-empty list")
        normalized["allowed_hosts"] = sorted({_valid_hostname(item, context) for item in hosts})
    if "path_prefixes" in raw:
        prefixes = raw["path_prefixes"]
        if not isinstance(prefixes, list) or not prefixes:
            raise CallPolicyError(f"{context}: path_prefixes must be a non-empty list")
        cleaned: list[str] = []
        for prefix in prefixes:
            if not isinstance(prefix, str) or not prefix or "\x00" in prefix or len(prefix) > 4096:
                raise CallPolicyError(f"{context}: invalid path prefix")
            cleaned.append(prefix)
        normalized["path_prefixes"] = sorted(set(cleaned))
    if "max_amount" in raw:
        amount = raw["max_amount"]
        if isinstance(amount, bool) or not isinstance(amount, (int, float)):
            raise CallPolicyError(f"{context}: max_amount must be a number")
        if not math.isfinite(float(amount)) or amount < 0:
            raise CallPolicyError(f"{context}: max_amount must be finite and non-negative")
        normalized["max_amount"] = amount
    if "max_bytes" in raw:
        max_bytes = raw["max_bytes"]
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
            raise CallPolicyError(f"{context}: max_bytes must be a non-negative integer")
        normalized["max_bytes"] = max_bytes
    return normalized


def validate_policy_payload(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise CallPolicyError("policy payload must be an object")
    expected = {
        "version",
        "server_id",
        "issuer",
        "tools_digest",
        "max_token_ttl_ms",
        "fresh_ttl_ms",
        "tools",
    }
    extra = set(raw) - expected
    missing = expected - set(raw)
    if missing:
        raise CallPolicyError(f"policy payload missing fields: {sorted(missing)}")
    if extra:
        raise CallPolicyError(f"policy payload has unknown fields: {sorted(extra)}")
    if raw["version"] != 1:
        raise CallPolicyError("policy version must be 1")
    server_id = raw["server_id"]
    if not isinstance(server_id, str) or not server_id or len(server_id) > 256:
        raise CallPolicyError("server_id must be a non-empty string up to 256 chars")
    issuer = strict_hex(raw["issuer"], 64, "policy issuer")
    tools_digest = strict_hex(raw["tools_digest"], 64, "policy tools_digest")
    max_ttl = raw["max_token_ttl_ms"]
    fresh_ttl = raw["fresh_ttl_ms"]
    for name, value in (("max_token_ttl_ms", max_ttl), ("fresh_ttl_ms", fresh_ttl)):
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 1_000 <= value <= 86_400_000
        ):
            raise CallPolicyError(f"{name} must be an integer between 1000 and 86400000")
    if fresh_ttl > max_ttl:
        raise CallPolicyError("fresh_ttl_ms must not exceed max_token_ttl_ms")
    tools_raw = raw["tools"]
    if not isinstance(tools_raw, Mapping) or not tools_raw:
        raise CallPolicyError("policy tools must be a non-empty object")
    if len(tools_raw) > MAX_POLICY_TOOLS:
        raise CallPolicyError(f"policy has more than {MAX_POLICY_TOOLS} tools")
    tools: dict[str, Any] = {}
    for name, rule in tools_raw.items():
        if not isinstance(name, str) or not name or len(name) > 256:
            raise CallPolicyError("tool names must be non-empty strings up to 256 chars")
        if not isinstance(rule, Mapping):
            raise CallPolicyError(f"tool {name!r} policy must be an object")
        required = {"risk", "min_trust", "outbound", "arg_rules"}
        optional = {"untrusted_source", "secret_source"}
        if not required <= set(rule) or set(rule) - required - optional:
            raise CallPolicyError(
                f"tool {name!r} policy must contain {sorted(required)} "
                f"and optional {sorted(optional)}"
            )
        risk = rule["risk"]
        min_trust = rule["min_trust"]
        outbound = rule["outbound"]
        if isinstance(risk, bool) or not isinstance(risk, int) or not 0 <= risk <= 2:
            raise CallPolicyError(f"tool {name!r} risk must be 0, 1, or 2")
        if isinstance(min_trust, bool) or not isinstance(min_trust, int) or not 0 <= min_trust <= 3:
            raise CallPolicyError(f"tool {name!r} min_trust must be in 0..3")
        if not isinstance(outbound, bool):
            raise CallPolicyError(f"tool {name!r} outbound must be a boolean")
        untrusted_source = rule.get("untrusted_source", False)
        secret_source = rule.get("secret_source", False)
        if not isinstance(untrusted_source, bool) or not isinstance(secret_source, bool):
            raise CallPolicyError(
                f"tool {name!r} untrusted_source and secret_source must be booleans"
            )
        arg_rules = validate_arg_rules(rule["arg_rules"], context=f"tool {name!r}")
        normalized_rule: dict[str, Any] = {
            "risk": risk,
            "min_trust": min_trust,
            "outbound": outbound,
            "arg_rules": arg_rules,
        }
        if "untrusted_source" in rule:
            normalized_rule["untrusted_source"] = untrusted_source
        if "secret_source" in rule:
            normalized_rule["secret_source"] = secret_source
        tools[name] = normalized_rule
    return {
        "version": 1,
        "server_id": server_id,
        "issuer": issuer,
        "tools_digest": tools_digest,
        "max_token_ttl_ms": max_ttl,
        "fresh_ttl_ms": fresh_ttl,
        "tools": tools,
    }


def sign_policy_payload(payload: Mapping[str, Any], private_key_path: str | Path) -> dict[str, Any]:
    validated = validate_policy_payload(payload)
    key = load_private_key(private_key_path)
    fingerprint = key_fingerprint(key)
    if validated["issuer"] != fingerprint:
        raise CallPolicyError("policy issuer does not match the signing key fingerprint")
    signature = sign_domain(DOMAIN_POLICY, validated, key)
    return {
        "payload": validated,
        "public_key": raw_public_hex(key),
        "signature": signature,
    }


def verify_policy_envelope_with_key(envelope: Any, trusted: Ed25519PublicKey) -> SignedCallPolicy:
    if not isinstance(envelope, Mapping):
        raise CallPolicyError("signed policy envelope must be an object")
    if set(envelope) != {"payload", "public_key", "signature"}:
        raise CallPolicyError("signed policy envelope has unexpected fields")
    payload = validate_policy_payload(envelope["payload"])
    public_hex = strict_hex(envelope["public_key"], 64, "policy public_key")
    if raw_public_hex(trusted) != public_hex:
        raise CallPolicyError("policy public_key does not match the trusted key")
    if not verify_domain(
        DOMAIN_POLICY,
        payload,
        envelope["signature"],
        public_key_from_raw_hex(public_hex),
    ):
        raise CallPolicyError("policy signature is invalid")
    fingerprint = key_fingerprint(trusted)
    if payload["issuer"] != fingerprint:
        raise CallPolicyError("policy issuer does not match the trusted key fingerprint")
    tools = {
        name: ToolRule(
            name=name,
            risk=int(rule["risk"]),
            min_trust=int(rule["min_trust"]),
            outbound=bool(rule["outbound"]),
            arg_rules=dict(rule["arg_rules"]),
            untrusted_source=bool(rule.get("untrusted_source", False)),
            secret_source=bool(rule.get("secret_source", False)),
        )
        for name, rule in payload["tools"].items()
    }
    return SignedCallPolicy(
        payload=payload,
        sha256=policy_digest(payload),
        issuer_public_key_hex=public_hex,
        issuer_fingerprint=fingerprint,
        tools=tools,
    )


def verify_policy_envelope(envelope: Any, public_key_path: str | Path) -> SignedCallPolicy:
    return verify_policy_envelope_with_key(envelope, load_public_key(public_key_path))


def load_signed_policy(path: str | Path, public_key_path: str | Path) -> SignedCallPolicy:
    envelope = load_json_file(path, max_bytes=2 * 1024 * 1024)
    return verify_policy_envelope(envelope, public_key_path)


def build_policy_payload(
    *,
    server_id: str,
    tools_digest: str,
    issuer: str,
    tools: Mapping[str, Mapping[str, Any]],
    max_token_ttl_ms: int = DEFAULT_MAX_TOKEN_TTL_MS,
    fresh_ttl_ms: int = DEFAULT_FRESH_TTL_MS,
) -> dict[str, Any]:
    return validate_policy_payload(
        {
            "version": 1,
            "server_id": server_id,
            "issuer": issuer,
            "tools_digest": tools_digest,
            "max_token_ttl_ms": max_token_ttl_ms,
            "fresh_ttl_ms": fresh_ttl_ms,
            "tools": {name: dict(rule) for name, rule in tools.items()},
        }
    )


def policy_sha256(payload: Mapping[str, Any]) -> str:
    return canonical_sha256(payload)


def parse_policy_payload_from_text(text: str) -> dict[str, Any]:
    try:
        raw = loads_strict(text)
    except Exception as exc:
        raise CallPolicyError(f"invalid policy JSON: {exc}") from exc
    return validate_policy_payload(raw)
