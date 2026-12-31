"""Real-client adapter for the signed call layer.

Clients such as OpenCode, Codex, DeepSeek Harness, and Claude Code only speak plain MCP.
This guard wraps their MCP server, mints a short-lived signed capability token
for each call, tracks taint from untrusted tool output, and hands every call to
the same enforcer and audit chain as the standalone proxy.

The signing key stays inside the guard process. A client cannot choose its own
trust level, taint bits, or capability token. A tainted high-privilege call is
denied unless the operator configured an approval command that explicitly
returns success for that exact tool and arguments digest.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
import threading
from collections.abc import Mapping, Sequence
from typing import Any

from ..strict_json import canonical_bytes, canonical_sha256
from .audit_chain import AuditChain
from .capability import mint_capability
from .common import key_fingerprint, load_private_key
from .errors import CallLayerError, TokenError
from .policy import SignedCallPolicy
from .taint import SECRET, UNTRUSTED
from .taint_store import SharedTaintStore


def _token_context_taint(token: Mapping[str, Any]) -> int:
    try:
        payload = token["chain"][-1]["payload"]
        taint = payload["context_taint"]
    except (KeyError, IndexError, TypeError) as exc:
        raise CallLayerError("capability token is malformed for taint revalidation") from exc
    if isinstance(taint, bool) or not isinstance(taint, int) or taint < 0 or taint & ~3:
        raise CallLayerError("capability token taint is invalid")
    return taint


class AutoMintGuard:
    """Mint per-call tokens and maintain the monotonic session taint latch."""

    def __init__(
        self,
        *,
        policy: SignedCallPolicy,
        issuer_key_path: str,
        audit_chain: AuditChain,
        session_id: str,
        subject: str = "agent",
        trust_level: int = 3,
        untrusted_tools: Sequence[str] = (),
        secret_tools: Sequence[str] = (),
        approval_command: str | None = None,
        approval_timeout_seconds: float = 30.0,
        taint_store_path: str | None = None,
    ) -> None:
        if isinstance(trust_level, bool) or not 0 <= trust_level <= 3:
            raise CallLayerError("trust_level must be in 0..3")
        key = load_private_key(issuer_key_path)
        if key_fingerprint(key) != policy.issuer_fingerprint:
            raise TokenError("issuer key does not match the signed policy issuer")
        self.policy = policy
        self.issuer_key = key
        self.audit = audit_chain
        self.session_id = session_id
        self.subject = subject
        self.trust_level = trust_level
        self.untrusted_tools = set(untrusted_tools) | {
            name for name, rule in policy.tools.items() if rule.untrusted_source
        }
        self.secret_tools = set(secret_tools) | {
            name for name, rule in policy.tools.items() if rule.secret_source
        }
        self.approval_command = approval_command
        self.approval_timeout_seconds = approval_timeout_seconds
        self._taint = 0
        self._lock = threading.Lock()
        self.taint_store: SharedTaintStore | None = None
        if taint_store_path:
            self.taint_store = SharedTaintStore(
                taint_store_path,
                session_id=session_id,
                subject=subject,
                issuer_key=key,
                issuer_public_hex=policy.issuer_public_key_hex,
                issuer_fingerprint=policy.issuer_fingerprint,
            )
            self.taint_store.ensure_initialized()

    @property
    def taint(self) -> int:
        self._refresh_taint()
        with self._lock:
            return self._taint

    def _refresh_taint(self) -> None:
        """Import shared-session taint before a decision.

        A tampered or cross-session store raises, which makes the caller fail
        closed. Every newly imported bit is recorded in this guard's chain, so
        a denial shows where its taint came from.
        """

        if self.taint_store is None:
            return
        shared = self.taint_store.read_bits()
        if not shared:
            return
        with self._lock:
            newly_imported = shared & ~self._taint
            if not newly_imported:
                return
            self._taint |= shared
            taint = self._taint
        self.audit.append(
            event="taint_latch",
            decision="imported",
            reason="shared_store",
            session_id=self.session_id,
            subject=self.subject,
            context_taint=taint,
            policy_sha256=self.policy.sha256,
        )

    def _approve(self, tool: str, arguments: Mapping[str, Any], args_sha: str) -> bool:
        if not self.approval_command:
            return False
        try:
            command = shlex.split(self.approval_command)
        except ValueError:
            return False
        if not command:
            return False
        env = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
            if key in os.environ
        }
        env.update(
            {
                "AUDITMCP_TOOL": tool,
                "AUDITMCP_ARGUMENTS_SHA256": args_sha,
                "AUDITMCP_SESSION_ID": self.session_id,
                "AUDITMCP_CONTEXT_TAINT": str(self.taint),
            }
        )
        try:
            completed = subprocess.run(
                command,
                input=canonical_bytes(dict(arguments)),
                text=False,
                stdout=sys.stderr,
                stderr=sys.stderr,
                env=env,
                timeout=self.approval_timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            sys.stderr.write(f"auditmcp call-guard approval command failed: {exc}\n")
            return False
        return completed.returncode == 0

    def mint_token(self, tool: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        self._refresh_taint()
        taint = self.taint
        args_sha = canonical_sha256(arguments)
        rule = self.policy.tool(tool)
        needs_fresh = bool(rule is not None and taint != 0 and (rule.risk >= 1 or rule.outbound))
        fresh = self._approve(tool, arguments, args_sha) if needs_fresh else False
        taint_after = self.taint
        if taint_after != taint:
            # The context changed while the operator was approving. Do not
            # convert an approval for one context into a fresh token for another.
            taint = taint_after
            fresh = False
        ttl = self.policy.fresh_ttl_ms if fresh else self.policy.max_token_ttl_ms
        return mint_capability(
            policy=self.policy,
            private_key=self.issuer_key,
            subject=self.subject,
            allowed_tools=sorted(self.policy.tools),
            trust_level=self.trust_level,
            context_taint=taint,
            fresh_authorization=fresh,
            ttl_ms=ttl,
            bound_tool=tool,
            arguments_sha256=args_sha,
        )

    def _latch(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        token: Mapping[str, Any] | None = None,
    ) -> None:
        self._refresh_taint()
        if token is not None:
            token_taint = _token_context_taint(token)
            rule = self.policy.tool(tool)
            risky = bool(rule is not None and (rule.risk >= 1 or rule.outbound))
            with self._lock:
                current = self._taint
            if risky and current & ~token_taint:
                raise CallLayerError(
                    "shared taint changed before forwarding; refusing a stale capability"
                )
        rule = self.policy.tool(tool)
        bits = 0
        reasons: list[str] = []
        if tool in self.untrusted_tools or (rule is not None and rule.untrusted_source):
            bits |= UNTRUSTED
            reasons.append("untrusted_source")
        if tool in self.secret_tools or (rule is not None and rule.secret_source):
            bits |= SECRET
            reasons.append("secret_source")
        if bits == 0:
            return
        with self._lock:
            before = self._taint
            proposed = before | bits
            if self.taint_store is not None:
                merged = self.taint_store.add_bits(proposed)
            else:
                merged = proposed
            self._taint |= merged
            taint = self._taint
        own_added = bits & ~before
        store_new = taint & ~(before | bits)
        if store_new:
            self.audit.append(
                event="taint_latch",
                decision="imported",
                reason="shared_store",
                session_id=self.session_id,
                subject=self.subject,
                context_taint=taint,
                policy_sha256=self.policy.sha256,
            )
        if not own_added:
            return
        self.audit.append(
            event="taint_latch",
            decision="latched",
            reason="+".join(reasons),
            session_id=self.session_id,
            subject=self.subject,
            tool=tool,
            arguments_sha256=canonical_sha256(arguments),
            context_taint=taint,
            policy_sha256=self.policy.sha256,
        )

    def on_tool_forwarded(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        token: Mapping[str, Any] | None = None,
    ) -> None:
        """Revalidate shared taint, then latch local sources before forwarding."""

        self._latch(tool, arguments, token=token)

    def on_tool_result(
        self, tool: str, arguments: Mapping[str, Any], _payload: Mapping[str, Any]
    ) -> None:
        self._latch(tool, arguments)
