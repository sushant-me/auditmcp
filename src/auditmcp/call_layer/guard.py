"""Real-client adapter for the signed call layer.

Clients such as OpenCode, Codex, and DeepSeek Harness only speak plain MCP.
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

    @property
    def taint(self) -> int:
        with self._lock:
            return self._taint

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

    def _latch(self, tool: str, arguments: Mapping[str, Any]) -> None:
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
            new_bits = bits & ~self._taint
            if new_bits == 0:
                return
            self._taint |= bits
            taint = self._taint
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

    def on_tool_forwarded(self, tool: str, arguments: Mapping[str, Any]) -> None:
        """Latch taint before forwarding, so pipelined calls cannot race it."""

        self._latch(tool, arguments)

    def on_tool_result(
        self, tool: str, arguments: Mapping[str, Any], _payload: Mapping[str, Any]
    ) -> None:
        self._latch(tool, arguments)
