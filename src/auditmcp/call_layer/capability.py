"""Ed25519-signed, attenuable capability tokens for MCP tool calls."""

from __future__ import annotations

import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..strict_json import canonical_bytes, canonical_sha256
from .common import (
    DOMAIN_TOKEN_ATTENUATION,
    DOMAIN_TOKEN_ROOT,
    MAX_TOKEN_BYTES,
    key_fingerprint,
    load_json_file,
    policy_digest,
    public_key_from_raw_hex,
    raw_public_hex,
    sign_domain,
    strict_hex,
    verify_domain,
)
from .common import now_ms as _now_ms
from .errors import TokenError
from .policy import SignedCallPolicy, validate_arg_rules
from .taint import ALL_TAINT

MAX_CHAIN_LINKS = 16
MAX_TOKEN_TOOLS = 256
UNSET = object()

PAYLOAD_KEYS = frozenset(
    {
        "version",
        "token_id",
        "issuer",
        "subject",
        "server_id",
        "policy_sha256",
        "allowed_tools",
        "bound_tool",
        "arguments_sha256",
        "trust_level",
        "context_taint",
        "fresh_authorization",
        "issued_at_ms",
        "expires_at_ms",
        "nonce",
        "arg_constraints",
    }
)


@dataclass(frozen=True)
class VerifiedToken:
    payload: Mapping[str, Any]
    token_id: str
    chain_length: int
    issuer_fingerprint: str
    signer_fingerprints: tuple[str, ...]
    envelope_sha256: str

    @property
    def tool(self) -> str | None:
        value = self.payload.get("bound_tool")
        return str(value) if value is not None else None

    @property
    def nonce(self) -> str:
        return str(self.payload["nonce"])


def _strict_non_negative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise TokenError(f"{label} must be a non-negative integer")
    return value


def _validate_tool_list(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or not value or len(value) > MAX_TOKEN_TOOLS:
        raise TokenError(f"{label} must be a non-empty list of at most {MAX_TOKEN_TOOLS} tools")
    if any(not isinstance(item, str) or not item or len(item) > 256 for item in value):
        raise TokenError(f"{label} entries must be short non-empty strings")
    if len(set(value)) != len(value):
        raise TokenError(f"{label} must not contain duplicates")
    if value != sorted(value):
        raise TokenError(f"{label} must be canonically sorted")
    return list(value)


def validate_payload(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise TokenError("capability payload must be an object")
    missing = PAYLOAD_KEYS - set(raw)
    extra = set(raw) - PAYLOAD_KEYS
    if missing:
        raise TokenError(f"capability payload missing fields: {sorted(missing)}")
    if extra:
        raise TokenError(f"capability payload has unknown fields: {sorted(extra)}")
    if raw["version"] != 1:
        raise TokenError("capability version must be 1")
    token_id = strict_hex(raw["token_id"], 32, "token_id")
    issuer = strict_hex(raw["issuer"], 64, "issuer")
    subject = raw["subject"]
    if not isinstance(subject, str) or not subject or len(subject) > 256:
        raise TokenError("subject must be a non-empty string up to 256 chars")
    server_id = raw["server_id"]
    if not isinstance(server_id, str) or not server_id or len(server_id) > 256:
        raise TokenError("server_id must be a non-empty string up to 256 chars")
    policy_sha = strict_hex(raw["policy_sha256"], 64, "policy_sha256")
    allowed = _validate_tool_list(raw["allowed_tools"], "allowed_tools")
    bound_tool = raw["bound_tool"]
    if bound_tool is not None and (
        not isinstance(bound_tool, str) or not bound_tool or bound_tool not in allowed
    ):
        raise TokenError("bound_tool must be null or one of allowed_tools")
    arguments_sha = raw["arguments_sha256"]
    if arguments_sha is not None:
        arguments_sha = strict_hex(arguments_sha, 64, "arguments_sha256")
    trust_level = raw["trust_level"]
    if (
        isinstance(trust_level, bool)
        or not isinstance(trust_level, int)
        or not 0 <= trust_level <= 3
    ):
        raise TokenError("trust_level must be in 0..3")
    context_taint = raw["context_taint"]
    if (
        isinstance(context_taint, bool)
        or not isinstance(context_taint, int)
        or context_taint < 0
        or context_taint & ~ALL_TAINT
    ):
        raise TokenError("context_taint must be a bitmask in 0..3")
    fresh = raw["fresh_authorization"]
    if not isinstance(fresh, bool):
        raise TokenError("fresh_authorization must be a boolean")
    issued = _strict_non_negative_int(raw["issued_at_ms"], "issued_at_ms")
    expires = _strict_non_negative_int(raw["expires_at_ms"], "expires_at_ms")
    if expires <= issued:
        raise TokenError("expires_at_ms must be greater than issued_at_ms")
    if expires - issued > 86_400_000:
        raise TokenError("token lifetime exceeds 24 hours")
    nonce = strict_hex(raw["nonce"], 32, "nonce")
    constraints_raw = raw["arg_constraints"]
    if not isinstance(constraints_raw, Mapping):
        raise TokenError("arg_constraints must be an object")
    constraints: dict[str, Any] = {}
    for tool, rules in constraints_raw.items():
        if not isinstance(tool, str) or tool not in allowed:
            raise TokenError("arg_constraints may only reference allowed_tools")
        constraints[tool] = validate_arg_rules(rules, context=f"token arg_constraints[{tool!r}]")
    payload = {
        "version": 1,
        "token_id": token_id,
        "issuer": issuer,
        "subject": subject,
        "server_id": server_id,
        "policy_sha256": policy_sha,
        "allowed_tools": allowed,
        "bound_tool": bound_tool,
        "arguments_sha256": arguments_sha,
        "trust_level": trust_level,
        "context_taint": context_taint,
        "fresh_authorization": fresh,
        "issued_at_ms": issued,
        "expires_at_ms": expires,
        "nonce": nonce,
        "arg_constraints": constraints,
    }
    if len(canonical_bytes(payload)) > MAX_TOKEN_BYTES:
        raise TokenError("capability payload exceeds size limit")
    return payload


def _validate_link(link: Any, index: int) -> tuple[dict[str, Any], str, str, str | None]:
    if not isinstance(link, Mapping):
        raise TokenError(f"token chain link {index} must be an object")
    if set(link) != {"payload", "public_key", "signature", "parent_sha256"}:
        raise TokenError(f"token chain link {index} has unexpected fields")
    payload = validate_payload(link["payload"])
    public_hex = strict_hex(link["public_key"], 64, "public_key")
    signature = strict_hex(link["signature"], 128, "signature")
    parent = link["parent_sha256"]
    if index == 0:
        if parent is not None:
            raise TokenError("root token link must have null parent_sha256")
    else:
        parent = strict_hex(parent, 64, "parent_sha256")
    return payload, public_hex, signature, parent


def _validate_immutable(parent: Mapping[str, Any], child: Mapping[str, Any]) -> None:
    for key in (
        "version",
        "token_id",
        "issuer",
        "subject",
        "server_id",
        "policy_sha256",
        "issued_at_ms",
    ):
        if parent[key] != child[key]:
            raise TokenError(f"token field {key!r} cannot change during attenuation")


def _rules_narrower(parent_rules: Mapping[str, Any], child_rules: Mapping[str, Any]) -> bool:
    for key, parent_value in parent_rules.items():
        child_value = child_rules.get(key)
        if child_value is None:
            return False
        if key in {"allowed_hosts", "path_prefixes"}:
            if not set(child_value) <= set(parent_value):
                return False
        elif key in {"max_amount", "max_bytes"}:
            if child_value > parent_value:
                return False
        else:
            return False
    return True


def _check_attenuation(parent: Mapping[str, Any], child: Mapping[str, Any]) -> None:
    _validate_immutable(parent, child)
    parent_tools = set(parent["allowed_tools"])
    child_tools = set(child["allowed_tools"])
    if not child_tools <= parent_tools:
        raise TokenError("attenuation cannot add allowed_tools")
    if parent["bound_tool"] is not None and child["bound_tool"] != parent["bound_tool"]:
        raise TokenError("attenuation cannot clear or change bound_tool")
    if (
        parent["arguments_sha256"] is not None
        and child["arguments_sha256"] != parent["arguments_sha256"]
    ):
        raise TokenError("attenuation cannot clear or change arguments_sha256")
    if child["trust_level"] > parent["trust_level"]:
        raise TokenError("attenuation cannot increase trust_level")
    if child["context_taint"] & parent["context_taint"] != parent["context_taint"]:
        raise TokenError("attenuation cannot clear context_taint bits")
    if child["fresh_authorization"] and not parent["fresh_authorization"]:
        raise TokenError("attenuation cannot add fresh_authorization")
    if child["expires_at_ms"] > parent["expires_at_ms"]:
        raise TokenError("attenuation cannot extend expires_at_ms")
    child_constraints = child["arg_constraints"]
    for tool in parent["arg_constraints"]:
        if tool not in child_tools:
            continue
        if tool not in child_constraints:
            raise TokenError("attenuation cannot remove arg constraints")
        if not _rules_narrower(parent["arg_constraints"][tool], child_constraints[tool]):
            raise TokenError("attenuation cannot broaden argument constraints")


def validate_envelope(envelope: Any) -> tuple[list[dict[str, Any]], tuple[str, ...], str]:
    if not isinstance(envelope, Mapping):
        raise TokenError("capability envelope must be an object")
    if set(envelope) != {"version", "chain"}:
        raise TokenError("capability envelope must contain version and chain")
    if envelope["version"] != 1:
        raise TokenError("capability envelope version must be 1")
    chain_raw = envelope["chain"]
    if not isinstance(chain_raw, list) or not 1 <= len(chain_raw) <= MAX_CHAIN_LINKS:
        raise TokenError(f"capability chain must have 1..{MAX_CHAIN_LINKS} links")
    if len(canonical_bytes(envelope)) > MAX_TOKEN_BYTES:
        raise TokenError("capability token exceeds size limit")
    links = [_validate_link(link, index) for index, link in enumerate(chain_raw)]
    payloads: list[dict[str, Any]] = []
    signers: list[str] = []
    for index, (payload, public_hex, signature, parent_sha) in enumerate(links):
        public_key = public_key_from_raw_hex(public_hex)
        if index == 0:
            if payload["issuer"] != key_fingerprint(public_key):
                raise TokenError("root issuer does not match the root signing key")
            ok = verify_domain(DOMAIN_TOKEN_ROOT, payload, signature, public_key)
        else:
            previous = payloads[-1]
            if parent_sha != canonical_sha256(previous):
                raise TokenError("token chain parent hash mismatch")
            ok = verify_domain(
                DOMAIN_TOKEN_ATTENUATION,
                {"parent_sha256": parent_sha, "payload": payload},
                signature,
                public_key,
            )
        if not ok:
            raise TokenError(f"token chain signature {index} is invalid")
        if index > 0:
            _check_attenuation(payloads[-1], payload)
        payloads.append(payload)
        signers.append(key_fingerprint(public_key))
    return payloads, tuple(signers), canonical_sha256(envelope)


def _validate_constraints_requested(
    constraints: Any, allowed_tools: set[str], *, context: str
) -> dict[str, Any]:
    if constraints is None:
        return {}
    if not isinstance(constraints, Mapping):
        raise TokenError(f"{context} must be an object")
    result: dict[str, Any] = {}
    for tool, rules in constraints.items():
        if tool not in allowed_tools:
            raise TokenError(f"{context} may only reference allowed tools")
        result[tool] = validate_arg_rules(rules, context=f"{context}[{tool!r}]")
    return result


def _mint_payload(
    *,
    token_id: str,
    issuer: str,
    subject: str,
    server_id: str,
    policy_sha: str,
    allowed_tools: Sequence[str],
    bound_tool: str | None,
    arguments_sha256: str | None,
    trust_level: int,
    context_taint: int,
    fresh_authorization: bool,
    issued_at_ms: int,
    expires_at_ms: int,
    nonce: str,
    arg_constraints: Mapping[str, Any] | None,
) -> dict[str, Any]:
    allowed = _validate_tool_list(list(allowed_tools), "allowed_tools")
    if bound_tool is not None and bound_tool not in allowed:
        raise TokenError("bound_tool must be one of allowed_tools")
    if arguments_sha256 is not None:
        arguments_sha256 = strict_hex(arguments_sha256, 64, "arguments_sha256")
    constraints = _validate_constraints_requested(
        arg_constraints, set(allowed), context="arg_constraints"
    )
    return validate_payload(
        {
            "version": 1,
            "token_id": token_id,
            "issuer": issuer,
            "subject": subject,
            "server_id": server_id,
            "policy_sha256": policy_sha,
            "allowed_tools": allowed,
            "bound_tool": bound_tool,
            "arguments_sha256": arguments_sha256,
            "trust_level": trust_level,
            "context_taint": context_taint,
            "fresh_authorization": fresh_authorization,
            "issued_at_ms": issued_at_ms,
            "expires_at_ms": expires_at_ms,
            "nonce": nonce,
            "arg_constraints": constraints,
        }
    )


def mint_capability(
    *,
    policy: SignedCallPolicy,
    private_key: Ed25519PrivateKey,
    subject: str,
    allowed_tools: Sequence[str],
    trust_level: int,
    context_taint: int = 0,
    fresh_authorization: bool = False,
    ttl_ms: int | None = None,
    bound_tool: str | None = None,
    arguments_sha256: str | None = None,
    arg_constraints: Mapping[str, Any] | None = None,
    now_ms: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    if key_fingerprint(private_key) != policy.issuer_fingerprint:
        raise TokenError("minting key does not match the policy issuer fingerprint")
    if (
        not isinstance(trust_level, int)
        or isinstance(trust_level, bool)
        or not 0 <= trust_level <= 3
    ):
        raise TokenError("trust_level must be in 0..3")
    if (
        not isinstance(context_taint, int)
        or isinstance(context_taint, bool)
        or context_taint < 0
        or context_taint & ~ALL_TAINT
    ):
        raise TokenError("context_taint must be a bitmask in 0..3")
    allowed = _validate_tool_list(list(allowed_tools), "allowed_tools")
    unknown = [tool for tool in allowed if tool not in policy.tools]
    if unknown:
        raise TokenError(f"tools not present in policy: {unknown}")
    if bound_tool is not None and bound_tool not in policy.tools:
        raise TokenError("bound_tool is not present in policy")
    if not isinstance(fresh_authorization, bool):
        raise TokenError("fresh_authorization must be a boolean")
    ttl = policy.max_token_ttl_ms if ttl_ms is None else ttl_ms
    if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 1:
        raise TokenError("ttl_ms must be a positive integer")
    if ttl > policy.max_token_ttl_ms:
        raise TokenError("ttl_ms exceeds policy max_token_ttl_ms")
    if fresh_authorization and ttl > policy.fresh_ttl_ms:
        raise TokenError("fresh token ttl_ms exceeds policy fresh_ttl_ms")
    start = _now_ms() if now_ms is None else now_ms
    token_nonce = secrets.token_hex(16) if nonce is None else strict_hex(nonce, 32, "nonce")
    token_id = secrets.token_hex(16)
    payload = _mint_payload(
        token_id=token_id,
        issuer=policy.issuer_fingerprint,
        subject=subject,
        server_id=policy.server_id,
        policy_sha=policy.sha256,
        allowed_tools=allowed,
        bound_tool=bound_tool,
        arguments_sha256=arguments_sha256,
        trust_level=trust_level,
        context_taint=context_taint,
        fresh_authorization=fresh_authorization,
        issued_at_ms=start,
        expires_at_ms=start + ttl,
        nonce=token_nonce,
        arg_constraints=arg_constraints,
    )
    link = {
        "payload": payload,
        "public_key": raw_public_hex(private_key),
        "signature": sign_domain(DOMAIN_TOKEN_ROOT, payload, private_key),
        "parent_sha256": None,
    }
    envelope = {"version": 1, "chain": [link]}
    validate_envelope(envelope)
    return envelope


def _compose_constraints(
    parent: Mapping[str, Any],
    requested: Mapping[str, Any],
    new_tools: set[str],
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for tool in sorted(new_tools):
        base = dict(parent.get(tool, {}))
        extra = requested.get(tool)
        if extra:
            for key, value in extra.items():
                if key in base:
                    old = base[key]
                    if key in {"allowed_hosts", "path_prefixes"}:
                        if not set(value) <= set(old):
                            raise TokenError(f"attenuation broadens {key} for {tool!r}")
                    elif key in {"max_amount", "max_bytes"}:
                        if value > old:
                            raise TokenError(f"attenuation broadens {key} for {tool!r}")
                    else:
                        raise TokenError(f"unknown rule {key!r}")
                base[key] = value
        if base:
            merged[tool] = base
    return merged


def attenuate_capability(
    envelope: Mapping[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    allowed_tools: Sequence[str] | None = None,
    bound_tool: Any = UNSET,
    arguments_sha256: Any = UNSET,
    trust_level: int | None = None,
    context_taint: int | None = None,
    fresh_authorization: bool | None = None,
    expires_at_ms: int | None = None,
    arg_constraints: Mapping[str, Any] | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    payloads, _signers, _digest = validate_envelope(envelope)
    parent = payloads[-1]
    new_allowed = (
        _validate_tool_list(list(allowed_tools), "allowed_tools")
        if allowed_tools is not None
        else list(parent["allowed_tools"])
    )
    if not set(new_allowed) <= set(parent["allowed_tools"]):
        raise TokenError("attenuation cannot add allowed_tools")
    new_bound = parent["bound_tool"]
    if bound_tool is not UNSET:
        if parent["bound_tool"] is not None and bound_tool != parent["bound_tool"]:
            raise TokenError("attenuation cannot clear or change bound_tool")
        if bound_tool is not None and bound_tool not in new_allowed:
            raise TokenError("bound_tool must be in allowed_tools")
        new_bound = bound_tool
    new_args = parent["arguments_sha256"]
    if arguments_sha256 is not UNSET:
        if (
            parent["arguments_sha256"] is not None
            and arguments_sha256 != parent["arguments_sha256"]
        ):
            raise TokenError("attenuation cannot clear or change arguments_sha256")
        new_args = (
            strict_hex(arguments_sha256, 64, "arguments_sha256")
            if arguments_sha256 is not None
            else None
        )
    new_trust = parent["trust_level"] if trust_level is None else trust_level
    if not isinstance(new_trust, int) or isinstance(new_trust, bool) or not 0 <= new_trust <= 3:
        raise TokenError("trust_level must be in 0..3")
    if new_trust > parent["trust_level"]:
        raise TokenError("attenuation cannot increase trust_level")
    new_taint = parent["context_taint"] if context_taint is None else context_taint
    if (
        not isinstance(new_taint, int)
        or isinstance(new_taint, bool)
        or new_taint < 0
        or new_taint & ~ALL_TAINT
    ):
        raise TokenError("context_taint must be a bitmask in 0..3")
    if new_taint & parent["context_taint"] != parent["context_taint"]:
        raise TokenError("attenuation cannot clear context_taint bits")
    new_fresh = (
        parent["fresh_authorization"] if fresh_authorization is None else fresh_authorization
    )
    if not isinstance(new_fresh, bool):
        raise TokenError("fresh_authorization must be a boolean")
    if new_fresh and not parent["fresh_authorization"]:
        raise TokenError("attenuation cannot add fresh_authorization")
    new_expires = parent["expires_at_ms"] if expires_at_ms is None else expires_at_ms
    if isinstance(new_expires, bool) or not isinstance(new_expires, int):
        raise TokenError("expires_at_ms must be an integer")
    if new_expires > parent["expires_at_ms"]:
        raise TokenError("attenuation cannot extend expires_at_ms")
    if new_expires <= parent["issued_at_ms"]:
        raise TokenError("expires_at_ms must remain greater than issued_at_ms")
    requested_constraints = _validate_constraints_requested(
        arg_constraints, set(new_allowed), context="arg_constraints"
    )
    composed_constraints = _compose_constraints(
        parent["arg_constraints"], requested_constraints, set(new_allowed)
    )
    new_nonce = parent["nonce"] if nonce is None else strict_hex(nonce, 32, "nonce")
    child = _mint_payload(
        token_id=parent["token_id"],
        issuer=parent["issuer"],
        subject=parent["subject"],
        server_id=parent["server_id"],
        policy_sha=parent["policy_sha256"],
        allowed_tools=new_allowed,
        bound_tool=new_bound,
        arguments_sha256=new_args,
        trust_level=new_trust,
        context_taint=new_taint,
        fresh_authorization=new_fresh,
        issued_at_ms=parent["issued_at_ms"],
        expires_at_ms=new_expires,
        nonce=new_nonce,
        arg_constraints=composed_constraints,
    )
    parent_sha = canonical_sha256(parent)
    link = {
        "payload": child,
        "public_key": raw_public_hex(private_key),
        "signature": sign_domain(
            DOMAIN_TOKEN_ATTENUATION,
            {"parent_sha256": parent_sha, "payload": child},
            private_key,
        ),
        "parent_sha256": parent_sha,
    }
    new_envelope = {"version": 1, "chain": [*envelope["chain"], link]}
    validate_envelope(new_envelope)
    return new_envelope


def verify_capability(
    envelope: Mapping[str, Any],
    *,
    policy: SignedCallPolicy,
    trusted_attenuators: Mapping[str, Ed25519PublicKey] | None = None,
    now_ms: int | None = None,
) -> VerifiedToken:
    payloads, signers, envelope_sha = validate_envelope(envelope)
    final = payloads[-1]
    issuer_fingerprint = policy.issuer_fingerprint
    if signers[0] != issuer_fingerprint:
        raise TokenError("token root signer is not the trusted policy issuer")
    allowed_attenuators = dict(trusted_attenuators or {})
    for index, signer in enumerate(signers[1:], start=1):
        if signer == issuer_fingerprint:
            continue
        key = allowed_attenuators.get(signer)
        if key is None:
            raise TokenError(f"attenuation signer {index} is not trusted")
    if final["issuer"] != issuer_fingerprint:
        raise TokenError("token issuer does not match policy issuer")
    if final["policy_sha256"] != policy.sha256:
        raise TokenError("token policy_sha256 does not match the signed policy")
    if final["server_id"] != policy.server_id:
        raise TokenError("token server_id does not match policy server_id")
    unknown = [tool for tool in final["allowed_tools"] if tool not in policy.tools]
    if unknown:
        raise TokenError(f"token allows tools not present in policy: {unknown}")
    if final["bound_tool"] is not None and final["bound_tool"] not in policy.tools:
        raise TokenError("bound_tool is not present in policy")
    now = _now_ms() if now_ms is None else now_ms
    if now < final["issued_at_ms"] - 5_000:
        raise TokenError("token issued_at_ms is in the future")
    if now >= final["expires_at_ms"]:
        raise TokenError("token is expired")
    lifetime = final["expires_at_ms"] - final["issued_at_ms"]
    if lifetime > policy.max_token_ttl_ms:
        raise TokenError("token lifetime exceeds policy max_token_ttl_ms")
    if final["fresh_authorization"] and lifetime > policy.fresh_ttl_ms:
        raise TokenError("fresh token lifetime exceeds policy fresh_ttl_ms")
    return VerifiedToken(
        payload=final,
        token_id=final["token_id"],
        chain_length=len(payloads),
        issuer_fingerprint=issuer_fingerprint,
        signer_fingerprints=signers,
        envelope_sha256=envelope_sha,
    )


def load_token(path: str | Path) -> dict[str, Any]:
    raw = load_json_file(path, max_bytes=MAX_TOKEN_BYTES)
    if not isinstance(raw, Mapping):
        raise TokenError("token file must contain an object")
    validate_envelope(raw)
    return dict(raw)


def token_policy_digest(envelope: Mapping[str, Any]) -> str:
    payloads, _signers, _digest = validate_envelope(envelope)
    return policy_digest(payloads[-1])


def token_summary(envelope: Mapping[str, Any]) -> dict[str, Any]:
    payloads, signers, digest = validate_envelope(envelope)
    final = payloads[-1]
    return {
        "token_id": final["token_id"],
        "issuer": final["issuer"],
        "subject": final["subject"],
        "server_id": final["server_id"],
        "allowed_tools": final["allowed_tools"],
        "trust_level": final["trust_level"],
        "context_taint": final["context_taint"],
        "fresh_authorization": final["fresh_authorization"],
        "issued_at_ms": final["issued_at_ms"],
        "expires_at_ms": final["expires_at_ms"],
        "chain_length": len(payloads),
        "signers": list(signers),
        "envelope_sha256": digest,
    }
