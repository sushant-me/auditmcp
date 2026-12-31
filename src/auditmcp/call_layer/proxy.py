"""Fail-closed stdio enforcement proxy for the signed call layer."""

from __future__ import annotations

import contextlib
import inspect
import math
import os
import queue
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, BinaryIO

from ..lockfile import build_lock_document
from ..schema_auditor import ToolDefinition
from ..strict_json import canonical_bytes, canonical_sha256, loads_strict
from .audit_chain import AuditChain
from .enforcer import CallDecision, CallEnforcer
from .errors import AuditChainError, ProxyError

MAX_MESSAGE_BYTES = 16 * 1024 * 1024
DENIED_CODE = -32001
UPSTREAM_ERROR_CODE = -32002
BEHAVIOR_CODE = -32010
PARSE_ERROR_CODE = -32700
PROTOCOL_CODE = -32600
CAPABILITY_META_KEY = "auditmcp/capability"

ALLOWED_CLIENT_METHODS = frozenset(
    {"initialize", "ping", "server/discover", "tools/list", "tools/call"}
)
ALLOWED_CLIENT_NOTIFICATIONS = frozenset(
    {"notifications/cancelled", "notifications/initialized", "notifications/progress"}
)
ALLOWED_SERVER_REQUESTS: frozenset[str] = frozenset()
ALLOWED_SERVER_NOTIFICATIONS = frozenset(
    {
        "notifications/prompts/list_changed",
        "notifications/resources/list_changed",
        "notifications/tools/list_changed",
    }
)

TokenMinter = Callable[[str, Mapping[str, Any]], Mapping[str, Any]]
ToolResultHook = Callable[[str, Mapping[str, Any], Mapping[str, Any]], None]
ToolForwardHook = Callable[[str, Mapping[str, Any], Mapping[str, Any] | None], None]


def _hook_accepts_token(hook: Callable[..., Any]) -> bool:
    """Return whether a forward hook can receive the minted token as a third argument."""

    try:
        signature = inspect.signature(hook)
    except (TypeError, ValueError):
        return True
    parameters = list(signature.parameters.values())
    if any(parameter.kind == inspect.Parameter.VAR_POSITIONAL for parameter in parameters):
        return True
    positional = [
        parameter
        for parameter in parameters
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    return len(positional) >= 3


def _call_forward_hook(
    hook: Callable[..., None],
    tool: str,
    arguments: Mapping[str, Any],
    token: Mapping[str, Any] | None,
) -> None:
    if _hook_accepts_token(hook):
        hook(tool, arguments, token)
    else:
        hook(tool, arguments)


@dataclass
class _Pending:
    kind: str
    method: str
    request_id: Any
    data: Any = None
    deadline: float = 0.0


def _id_key(value: Any) -> tuple[str, Any] | None:
    """Return a stable JSON-RPC id key, accepting numeric 3 and 3.0 as equal."""

    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return ("num", value)
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return ("num", int(value))
        return None
    if isinstance(value, str):
        return ("str", value)
    return None


def _jsonrpc_error(
    request_id: Any, code: int, message: str, data: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = dict(data)
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _tools_digest_from_list(tools: Any) -> str:
    if not isinstance(tools, list):
        raise ProxyError("tools/list result.tools is not an array")
    definitions: list[ToolDefinition] = []
    for index, raw in enumerate(tools):
        if not isinstance(raw, Mapping):
            raise ProxyError(f"tools[{index}] is not an object")
        name = raw.get("name")
        if not isinstance(name, str) or not name:
            raise ProxyError(f"tools[{index}].name is invalid")
        description = raw.get("description", "")
        if description is None:
            description = ""
        if not isinstance(description, str):
            raise ProxyError(f"tools[{index}].description is invalid")
        schema = raw.get("inputSchema", raw.get("input_schema", {}))
        if not isinstance(schema, Mapping):
            raise ProxyError(f"tools[{index}].inputSchema is invalid")
        definitions.append(
            ToolDefinition(name=name, description=description, input_schema=dict(schema))
        )
    return str(build_lock_document(definitions)["tools_digest"])


class StdioCallProxy:
    """Transparent stdio MCP proxy that verifies signed calls before forwarding."""

    def __init__(
        self,
        *,
        enforcer: CallEnforcer,
        audit_chain: AuditChain,
        upstream_command: Sequence[str],
        timeout_seconds: float = 60.0,
        session_id: str | None = None,
        token_minter: TokenMinter | None = None,
        on_tool_result: ToolResultHook | None = None,
        on_tool_forwarded: ToolForwardHook | None = None,
    ) -> None:
        if not upstream_command:
            raise ProxyError("upstream command is required")
        self.enforcer = enforcer
        self.audit = audit_chain
        self.upstream_command = list(upstream_command)
        self.timeout_seconds = timeout_seconds
        self.session_id = session_id or f"session-{secrets.token_hex(8)}"
        self.token_minter = token_minter
        self.on_tool_result = on_tool_result
        self.on_tool_forwarded = on_tool_forwarded
        self._write_upstream_lock = threading.Lock()
        self._write_client_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[tuple[str, Any], _Pending] = {}
        self._cancelled_ids: set[tuple[str, Any]] = set()
        self._behavior_verified = False
        self._behavior_failed = False
        self._behavior_reason = "server_behavior_unverified"
        self._fatal = False
        self._stop = threading.Event()
        self._upstream: subprocess.Popen[bytes] | None = None
        self._client_in: BinaryIO = sys.stdin.buffer
        self._client_out: BinaryIO = sys.stdout.buffer
        self._trace_path = os.environ.get("AUDITMCP_TRACE")
        self._trace_lock = threading.Lock()

    # ------------------------------------------------------------------ I/O
    def _trace(self, direction: str, raw: bytes) -> None:
        if not self._trace_path:
            return
        try:
            with self._trace_lock, open(self._trace_path, "ab") as handle:
                handle.write(f"{time.time():.3f} {direction} {raw!r}\n".encode())
        except OSError:
            pass

    def _send_client(self, payload: Mapping[str, Any] | bytes) -> None:
        raw = canonical_bytes(payload) if isinstance(payload, Mapping) else payload
        self._trace("OUT", raw)
        with self._write_client_lock:
            try:
                self._client_out.write(raw if raw.endswith(b"\n") else raw + b"\n")
                self._client_out.flush()
            except OSError as exc:
                self._fatal = True
                raise ProxyError(f"cannot write to client: {exc}") from exc

    def _send_client_error(
        self,
        request_id: Any,
        code: int,
        message: str,
        data: Mapping[str, Any] | None = None,
    ) -> None:
        self._send_client(_jsonrpc_error(request_id, code, message, data))

    def _send_upstream(self, raw: bytes) -> None:
        upstream = self._upstream
        if upstream is None or upstream.stdin is None:
            raise ProxyError("upstream process is not running")
        outgoing = raw if raw.endswith(b"\n") else raw + b"\n"
        self._trace("UP", outgoing)
        with self._write_upstream_lock:
            try:
                upstream.stdin.write(outgoing)
                upstream.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                self._fatal = True
                raise ProxyError(f"upstream write failed: {exc}") from exc

    def _audit(
        self,
        *,
        event: str,
        decision: str,
        reason: str,
        subject: str = "",
        token_id: str | None = None,
        tool: str | None = None,
        arguments_sha256: str | None = None,
        context_taint: int | None = None,
        latency_us: int | None = None,
    ) -> int | None:
        try:
            entry = self.audit.append(
                event=event,
                decision=decision,
                reason=reason,
                session_id=self.session_id,
                subject=subject,
                token_id=token_id,
                tool=tool,
                arguments_sha256=arguments_sha256,
                context_taint=context_taint,
                policy_sha256=self.enforcer.policy.sha256,
                latency_us=latency_us,
            )
        except AuditChainError as exc:
            self._fatal = True
            raise ProxyError(f"audit append failed: {exc}") from exc
        return int(entry["seq"])

    # --------------------------------------------------------------- policy
    def _verify_behavior(self, tools: Any) -> tuple[bool, str, str | None, str | None]:
        try:
            actual = _tools_digest_from_list(tools)
        except (ProxyError, Exception) as exc:
            return False, f"invalid tools/list response: {exc}", None, None
        expected = self.enforcer.policy.tools_digest
        if actual != expected:
            return False, "tools_digest_mismatch", expected, actual
        return True, "tools_digest_verified", expected, actual

    def _record_behavior(self, *, decision: str, reason: str, detail: str | None = None) -> None:
        self._audit(
            event="tools_list",
            decision=decision,
            reason=reason,
            subject="",
            tool=None,
            arguments_sha256=None,
            context_taint=None,
            latency_us=None,
        )

    def _store_pending(
        self,
        key: tuple[str, Any],
        *,
        kind: str,
        method: str,
        request_id: Any,
        data: Any = None,
    ) -> bool:
        with self._pending_lock:
            if key in self._pending:
                return False
            self._pending[key] = _Pending(
                kind=kind,
                method=method,
                request_id=request_id,
                data=data,
                deadline=time.monotonic() + max(0.05, float(self.timeout_seconds)),
            )
        return True

    def _drop_pending(self, key: tuple[str, Any]) -> _Pending | None:
        with self._pending_lock:
            return self._pending.pop(key, None)

    def _send_upstream_error(
        self, request_id: Any, code: int, message: str, data: Mapping[str, Any] | None = None
    ) -> None:
        try:
            self._send_upstream(canonical_bytes(_jsonrpc_error(request_id, code, message, data)))
        except ProxyError:
            self._fatal = True

    def _deny_method(self, method: Any, request_id: Any, *, notification: bool) -> None:
        with contextlib.suppress(ProxyError):
            self._audit(
                event="mcp_method",
                decision="deny",
                reason="mcp_method_not_allowed",
                tool=None,
                arguments_sha256=None,
                context_taint=None,
            )
        if not notification:
            self._send_client_error(
                request_id,
                -32601,
                "MCP method is not allowed by auditmcp call guard",
                {"reason": "mcp_method_not_allowed", "method": str(method)},
            )

    def _check_timeouts(self) -> None:
        now = time.monotonic()
        expired: list[_Pending] = []
        with self._pending_lock:
            for key, pending in list(self._pending.items()):
                if pending.deadline and pending.deadline <= now:
                    expired.append(pending)
                    del self._pending[key]
        for pending in expired:
            self._fatal = True
            self._stop.set()
            if pending.kind == "tools/call":
                tool, arguments = pending.data
                self._audit(
                    event="tool_call",
                    decision="deny",
                    reason="upstream_timeout",
                    tool=tool,
                    arguments_sha256=canonical_sha256(arguments),
                    context_taint=None,
                )
                self._send_client_error(
                    pending.request_id,
                    UPSTREAM_ERROR_CODE,
                    "auditmcp call layer timed out waiting for upstream",
                    {"reason": "upstream_timeout", "tool": tool},
                )
            elif pending.kind == "tools/list":
                self._behavior_verified = False
                self._behavior_failed = True
                self._behavior_reason = "tools_list_timeout"
                self._audit(
                    event="tools_list",
                    decision="failed",
                    reason="tools_list_timeout",
                    tool=None,
                    arguments_sha256=None,
                    context_taint=None,
                )
                self._send_client_error(
                    pending.request_id,
                    BEHAVIOR_CODE,
                    "auditmcp server behavior verification timed out",
                    {"reason": "tools_list_timeout"},
                )
            else:
                self._audit(
                    event="mcp_request",
                    decision="deny",
                    reason="upstream_timeout",
                    tool=None,
                    arguments_sha256=None,
                    context_taint=None,
                )
                self._send_client_error(
                    pending.request_id,
                    UPSTREAM_ERROR_CODE,
                    "auditmcp call layer timed out waiting for upstream",
                    {"reason": "upstream_timeout"},
                )
            break

    def _handle_tools_list_request(self, payload: Mapping[str, Any]) -> bool:
        params = payload.get("params")
        cursor = None
        if isinstance(params, Mapping):
            cursor = params.get("cursor")
        request_id = payload.get("id")
        key = _id_key(request_id)
        if key is None:
            self._send_client_error(
                request_id,
                PROTOCOL_CODE,
                "invalid JSON-RPC request id",
                {"reason": "invalid_request_id"},
            )
            return False
        if not self._store_pending(
            key, kind="tools/list", method="tools/list", request_id=request_id, data=cursor
        ):
            self._send_client_error(
                request_id,
                PROTOCOL_CODE,
                "duplicate JSON-RPC request id",
                {"reason": "duplicate_request_id"},
            )
            return False
        return True

    def _handle_tools_list_response(self, payload: Mapping[str, Any], cursor: Any) -> None:
        request_id = payload.get("id")
        if "error" in payload:
            self._behavior_verified = False
            self._behavior_failed = True
            self._behavior_reason = "tools_list_error"
            self._record_behavior(decision="failed", reason="tools_list_error")
            self._send_client_error(
                request_id,
                BEHAVIOR_CODE,
                "auditmcp server behavior verification failed",
                {"reason": "tools_list_error"},
            )
            return
        result = payload.get("result")
        if not isinstance(result, Mapping) or not isinstance(result.get("tools"), list):
            self._behavior_verified = False
            self._behavior_failed = True
            self._behavior_reason = "tools_list_malformed"
            self._record_behavior(decision="failed", reason="tools_list_malformed")
            self._send_client_error(
                request_id,
                BEHAVIOR_CODE,
                "auditmcp server behavior verification failed",
                {"reason": "tools_list_malformed"},
            )
            return
        tools = result["tools"]
        next_cursor = result.get("nextCursor")
        if cursor is not None or next_cursor is not None:
            self._behavior_verified = False
            self._behavior_failed = True
            self._behavior_reason = "tools_list_pagination_unsupported"
            self._record_behavior(decision="failed", reason="tools_list_pagination_unsupported")
            self._send_client_error(
                request_id,
                BEHAVIOR_CODE,
                "auditmcp does not accept paginated tools/list responses",
                {"reason": "tools_list_pagination_unsupported"},
            )
            return
        self._finish_behavior(request_id, tools, payload)

    def _finish_behavior(
        self, request_id: Any, tools: list[Any], payload: Mapping[str, Any]
    ) -> None:
        if self._behavior_failed:
            self._send_client_error(
                request_id,
                BEHAVIOR_CODE,
                "auditmcp server behavior verification failed",
                {"reason": self._behavior_reason},
            )
            return
        ok, reason, expected, actual = self._verify_behavior(tools)
        if not ok:
            self._behavior_verified = False
            self._behavior_failed = True
            self._behavior_reason = reason
            self._record_behavior(decision="failed", reason=reason)
            self._send_client_error(
                request_id,
                BEHAVIOR_CODE,
                "auditmcp server behavior digest mismatch",
                {"reason": reason, "expected": expected, "actual": actual},
            )
            return
        self._behavior_verified = True
        self._behavior_reason = reason
        self._record_behavior(decision="verified", reason=reason)
        self._send_client(payload)

    # ----------------------------------------------------------- tool calls
    def _extract_token(
        self, payload: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
        params = payload.get("params")
        if not isinstance(params, Mapping):
            return None, None, "params must be an object"
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return None, None, "params.name must be a non-empty string"
        arguments = params.get("arguments", {})
        if not isinstance(arguments, Mapping):
            return None, None, "params.arguments must be an object"
        meta = params.get("_meta")
        token: Any = None
        if isinstance(meta, Mapping):
            token = meta.get(CAPABILITY_META_KEY)
        if isinstance(token, str):
            try:
                token = loads_strict(token, max_bytes=256 * 1024)
            except Exception:
                token = None
        if token is not None and not isinstance(token, Mapping):
            token = None
        return (
            dict(params),
            dict(arguments),
            None if isinstance(token, Mapping) else "missing_or_invalid_token",
        )

    def _sanitized_call(
        self, payload: Mapping[str, Any], params: Mapping[str, Any]
    ) -> dict[str, Any]:
        new_params = dict(params)
        meta = new_params.get("_meta")
        if isinstance(meta, Mapping):
            cleaned = dict(meta)
            cleaned.pop(CAPABILITY_META_KEY, None)
            if cleaned:
                new_params["_meta"] = cleaned
            else:
                new_params.pop("_meta", None)
        return {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "method": "tools/call",
            "params": new_params,
        }

    def _deny_call(
        self,
        request_id: Any,
        decision: CallDecision | None,
        *,
        reason: str,
        detail: str,
        tool: str | None = None,
        arguments_sha256: str | None = None,
        context_taint: int | None = None,
        token_id: str | None = None,
    ) -> None:
        try:
            seq = self._audit(
                event="tool_call",
                decision="deny",
                reason=reason,
                token_id=token_id,
                tool=tool,
                arguments_sha256=arguments_sha256,
                context_taint=context_taint,
                latency_us=decision.latency_us if decision else None,
            )
        except ProxyError:
            seq = None
        self._send_client_error(
            request_id,
            DENIED_CODE,
            "auditmcp call layer denied tool call",
            {
                "reason": reason,
                "detail": detail,
                "token_id": token_id,
                "policy_sha256": self.enforcer.policy.sha256,
                "audit_seq": seq,
            },
        )

    def _handle_tool_call(self, payload: Mapping[str, Any]) -> None:
        request_id = payload.get("id")
        is_notification = "id" not in payload
        params, arguments, token_error = self._extract_token(payload)
        if params is None or arguments is None:
            self._deny_call(
                request_id,
                None,
                reason="invalid_call",
                detail=token_error or "invalid call parameters",
            )
            return
        tool = str(params.get("name", ""))
        args_sha = canonical_sha256(arguments)
        if is_notification:
            self._deny_call(
                request_id,
                None,
                reason="tools_call_notification_rejected",
                detail="tools/call must be a request with an id so denial can be returned",
                tool=tool,
                arguments_sha256=args_sha,
            )
            return
        pending_key = _id_key(request_id)
        if pending_key is None:
            self._deny_call(
                request_id,
                None,
                reason="invalid_request_id",
                detail="tools/call requires a string or integer JSON-RPC id",
                tool=tool,
                arguments_sha256=args_sha,
            )
            return
        with self._pending_lock:
            duplicate = pending_key in self._pending
        if duplicate:
            self._deny_call(
                request_id,
                None,
                reason="duplicate_request_id",
                detail="another in-flight request already uses this JSON-RPC id",
                tool=tool,
                arguments_sha256=args_sha,
            )
            return
        if self._behavior_failed:
            self._deny_call(
                request_id,
                None,
                reason=self._behavior_reason or "server_behavior_failed",
                detail="server tools did not match the signed policy digest",
                tool=tool,
                arguments_sha256=args_sha,
            )
            return
        if not self._behavior_verified:
            self._deny_call(
                request_id,
                None,
                reason="server_behavior_unverified",
                detail="tools/call requires a successful tools/list digest check first",
                tool=tool,
                arguments_sha256=args_sha,
            )
            return
        token = (
            params.get("_meta", {}).get(CAPABILITY_META_KEY)
            if isinstance(params.get("_meta"), Mapping)
            else None
        )
        if isinstance(token, str):
            try:
                token = loads_strict(token, max_bytes=256 * 1024)
            except Exception:
                token = None
        if token is not None and not isinstance(token, Mapping):
            token = None
        if self.token_minter is not None:
            try:
                token = self.token_minter(tool, arguments)
            except Exception as exc:
                self._deny_call(
                    request_id,
                    None,
                    reason="token_mint_failed",
                    detail=f"could not mint capability token: {exc}",
                    tool=tool,
                    arguments_sha256=args_sha,
                )
                return
        decision = self.enforcer.evaluate(
            tool=tool,
            arguments=arguments,
            token_envelope=token if isinstance(token, Mapping) else None,
        )
        if not decision.allowed:
            self._deny_call(
                request_id,
                decision,
                reason=decision.reason,
                detail=decision.detail,
                tool=tool,
                arguments_sha256=decision.arguments_sha256,
                context_taint=decision.context_taint,
                token_id=decision.token_id,
            )
            return
        if self.on_tool_forwarded is not None:
            try:
                _call_forward_hook(
                    self.on_tool_forwarded,
                    tool,
                    arguments,
                    token if isinstance(token, Mapping) else None,
                )
            except Exception as exc:
                self._fatal = True
                self._stop.set()
                self._deny_call(
                    request_id,
                    decision,
                    reason="taint_update_failed",
                    detail=str(exc),
                    tool=tool,
                    arguments_sha256=args_sha,
                    context_taint=decision.context_taint,
                    token_id=decision.token_id,
                )
                return
        try:
            seq = self._audit(
                event="tool_call",
                decision="allow",
                reason=decision.reason,
                subject=str(decision.token.payload["subject"]) if decision.token else "",
                token_id=decision.token_id,
                tool=tool,
                arguments_sha256=decision.arguments_sha256,
                context_taint=decision.context_taint,
                latency_us=decision.latency_us,
            )
        except ProxyError:
            self._send_client_error(
                request_id,
                DENIED_CODE,
                "auditmcp call layer denied tool call",
                {"reason": "audit_write_failed", "policy_sha256": self.enforcer.policy.sha256},
            )
            return
        sanitized = self._sanitized_call(payload, params)
        if not self._store_pending(
            pending_key,
            kind="tools/call",
            method="tools/call",
            request_id=request_id,
            data=(tool, dict(arguments)),
        ):
            self._deny_call(
                request_id,
                None,
                reason="duplicate_request_id",
                detail="another in-flight request already uses this JSON-RPC id",
                tool=tool,
                arguments_sha256=args_sha,
            )
            return
        try:
            self._send_upstream(canonical_bytes(sanitized))
        except ProxyError:
            self._drop_pending(pending_key)
            self._send_client_error(
                request_id,
                DENIED_CODE,
                "auditmcp call layer could not reach upstream",
                {"reason": "upstream_write_failed", "audit_seq": seq},
            )
            return

    # --------------------------------------------------------- client loop
    def _process_client_line(self, line: bytes) -> None:
        self._trace("IN", line)
        if len(line) > MAX_MESSAGE_BYTES:
            self._fatal = True
            raise ProxyError("client message exceeds the 16 MiB limit")
        try:
            payload = loads_strict(line, max_bytes=MAX_MESSAGE_BYTES)
        except Exception as exc:
            self._send_client_error(
                None, PARSE_ERROR_CODE, "invalid JSON-RPC message", {"error": str(exc)}
            )
            return
        if not isinstance(payload, Mapping):
            self._send_client_error(None, PARSE_ERROR_CODE, "JSON-RPC message must be an object")
            return
        method = payload.get("method")
        request_id = payload.get("id")
        if method is None:
            # A client response to an allowed server-initiated request.
            if "id" in payload and ("result" in payload or "error" in payload):
                try:
                    self._send_upstream(line)
                except ProxyError:
                    self._fatal = True
                return
            self._send_client_error(
                request_id,
                PROTOCOL_CODE,
                "JSON-RPC message must contain a method",
                {"reason": "invalid_message"},
            )
            return
        if not isinstance(method, str) or not method:
            self._send_client_error(
                request_id,
                PROTOCOL_CODE,
                "JSON-RPC method must be a non-empty string",
                {"reason": "invalid_method"},
            )
            return
        if method == "tools/call":
            self._handle_tool_call(payload)
            return
        if method == "server/discover":
            if "id" not in payload:
                return
            if _id_key(request_id) is None:
                self._send_client_error(
                    request_id,
                    PROTOCOL_CODE,
                    "invalid JSON-RPC request id",
                    {"reason": "invalid_request_id"},
                )
                return
            self._send_client({"jsonrpc": "2.0", "id": request_id, "result": {}})
            return
        if method == "notifications/cancelled":
            params = payload.get("params")
            cancelled_id = params.get("requestId") if isinstance(params, Mapping) else None
            key = _id_key(cancelled_id)
            if key is not None:
                pending = self._drop_pending(key)
                if pending is not None:
                    self._cancelled_ids.add(key)
                    self._audit(
                        event="mcp_cancel",
                        decision="cancelled",
                        reason="client_cancelled",
                        tool=pending.data[0] if pending.kind == "tools/call" else None,
                        arguments_sha256=(
                            canonical_sha256(pending.data[1])
                            if pending.kind == "tools/call"
                            else None
                        ),
                        context_taint=None,
                    )
            try:
                self._send_upstream(line)
            except ProxyError:
                self._fatal = True
            return
        pending_key: tuple[str, Any] | None = None
        if "id" not in payload:
            if method in ALLOWED_CLIENT_NOTIFICATIONS:
                try:
                    self._send_upstream(line)
                except ProxyError:
                    self._fatal = True
                return
            self._deny_method(method, None, notification=True)
            return
        if method not in ALLOWED_CLIENT_METHODS:
            self._deny_method(method, request_id, notification=False)
            return
        pending_key = _id_key(request_id)
        if pending_key is None:
            self._send_client_error(
                request_id,
                PROTOCOL_CODE,
                "invalid JSON-RPC request id",
                {"reason": "invalid_request_id"},
            )
            return
        if method == "tools/list":
            if not self._handle_tools_list_request(payload):
                return
        elif not self._store_pending(
            pending_key,
            kind="request",
            method=method,
            request_id=request_id,
        ):
            self._send_client_error(
                request_id,
                PROTOCOL_CODE,
                "duplicate JSON-RPC request id",
                {"reason": "duplicate_request_id"},
            )
            return
        try:
            self._send_upstream(line)
        except ProxyError:
            if pending_key is not None:
                self._drop_pending(pending_key)
            self._send_client_error(
                request_id,
                DENIED_CODE,
                "auditmcp call layer could not reach upstream",
                {"reason": "upstream_write_failed"},
            )
            return

    # ------------------------------------------------------- upstream loop
    def _process_upstream_line(self, line: bytes) -> None:
        self._trace("FROM_UPSTREAM", line)
        if self._fatal:
            return
        if len(line) > MAX_MESSAGE_BYTES:
            self._fatal = True
            self._stop.set()
            return
        try:
            payload = loads_strict(line, max_bytes=MAX_MESSAGE_BYTES)
        except Exception as exc:
            self._fatal = True
            self._stop.set()
            self._send_client_error(
                None,
                PARSE_ERROR_CODE,
                "invalid JSON-RPC message from upstream",
                {"reason": "invalid_upstream_message", "error": str(exc)},
            )
            return
        if not isinstance(payload, Mapping):
            self._fatal = True
            self._stop.set()
            self._send_client_error(
                None,
                PARSE_ERROR_CODE,
                "upstream message must be a JSON object",
                {"reason": "invalid_upstream_message"},
            )
            return
        if "method" in payload:
            method = payload.get("method")
            server_request_id = payload.get("id")
            if not isinstance(method, str) or not method:
                self._fatal = True
                self._stop.set()
                return
            if server_request_id is not None:
                if method in ALLOWED_SERVER_REQUESTS:
                    self._send_client(line)
                    return
                self._audit(
                    event="server_request",
                    decision="deny",
                    reason="server_request_not_allowed",
                    tool=None,
                    arguments_sha256=None,
                    context_taint=None,
                )
                self._send_upstream_error(
                    server_request_id,
                    -32601,
                    "server-initiated request denied by auditmcp call guard",
                    {"reason": "server_request_not_allowed", "method": method},
                )
                return
            if method in ALLOWED_SERVER_NOTIFICATIONS:
                self._send_client(line)
            else:
                self._audit(
                    event="server_notification",
                    decision="deny",
                    reason="server_notification_not_allowed",
                    tool=None,
                    arguments_sha256=None,
                    context_taint=None,
                )
            return
        if "id" not in payload:
            self._fatal = True
            self._stop.set()
            return
        key = _id_key(payload.get("id"))
        if key is None:
            self._fatal = True
            self._stop.set()
            self._send_client_error(
                payload.get("id"),
                PROTOCOL_CODE,
                "invalid JSON-RPC response id from upstream",
                {"reason": "invalid_upstream_response_id"},
            )
            return
        pending = self._drop_pending(key)
        if pending is None:
            if key in self._cancelled_ids:
                self._cancelled_ids.discard(key)
                return
            self._fatal = True
            self._stop.set()
            self._send_client_error(
                payload.get("id"),
                PROTOCOL_CODE,
                "unexpected upstream response id",
                {"reason": "unexpected_upstream_response"},
            )
            return
        if pending.deadline and time.monotonic() > pending.deadline:
            self._fatal = True
            self._stop.set()
            if pending.kind == "tools/call":
                tool, arguments = pending.data
                self._audit(
                    event="tool_call",
                    decision="deny",
                    reason="upstream_timeout",
                    tool=tool,
                    arguments_sha256=canonical_sha256(arguments),
                    context_taint=None,
                )
                self._send_client_error(
                    payload.get("id"),
                    UPSTREAM_ERROR_CODE,
                    "auditmcp call layer timed out waiting for upstream",
                    {"reason": "upstream_timeout", "tool": tool},
                )
            elif pending.kind == "tools/list":
                self._behavior_verified = False
                self._behavior_failed = True
                self._behavior_reason = "tools_list_timeout"
                self._record_behavior(decision="failed", reason="tools_list_timeout")
                self._send_client_error(
                    payload.get("id"),
                    BEHAVIOR_CODE,
                    "auditmcp server behavior verification timed out",
                    {"reason": "tools_list_timeout"},
                )
            else:
                self._audit(
                    event="mcp_request",
                    decision="deny",
                    reason="upstream_timeout",
                    tool=None,
                    arguments_sha256=None,
                    context_taint=None,
                )
                self._send_client_error(
                    payload.get("id"),
                    UPSTREAM_ERROR_CODE,
                    "auditmcp call layer timed out waiting for upstream",
                    {"reason": "upstream_timeout"},
                )
            return
        if pending.kind == "tools/list":
            self._handle_tools_list_response(payload, pending.data)
            return
        if pending.kind == "tools/call" and self.on_tool_result is not None:
            tool, arguments = pending.data
            try:
                self.on_tool_result(tool, arguments, payload)
            except Exception as exc:
                self._fatal = True
                self._stop.set()
                sys.stderr.write(f"auditmcp call-proxy taint hook failed: {exc}\n")
                self._send_client_error(
                    payload.get("id"),
                    DENIED_CODE,
                    "auditmcp call layer failed closed after tool result",
                    {"reason": "taint_update_failed"},
                )
                return
        self._send_client(line)

    def _upstream_reader(self) -> None:
        upstream = self._upstream
        if upstream is None or upstream.stdout is None:
            self._fatal = True
            self._stop.set()
            return
        try:
            while not self._stop.is_set():
                line = upstream.stdout.readline(MAX_MESSAGE_BYTES + 1)
                if not line:
                    self._stop.set()
                    break
                try:
                    self._process_upstream_line(line)
                except ProxyError:
                    self._fatal = True
                    self._stop.set()
                    break
                except Exception as exc:
                    self._fatal = True
                    self._stop.set()
                    sys.stderr.write(f"auditmcp call-proxy upstream error: {exc}\n")
                    break
        finally:
            self._stop.set()

    # --------------------------------------------------------------- run
    def run(self) -> int:
        try:
            self._audit(event="proxy_start", decision="started", reason="session_started")
        except ProxyError as exc:
            sys.stderr.write(f"auditmcp call-proxy: {exc}\n")
            return 2
        try:
            self._upstream = subprocess.Popen(
                self.upstream_command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                bufsize=0,
            )
        except OSError as exc:
            sys.stderr.write(f"auditmcp call-proxy: cannot start upstream: {exc}\n")
            return 2
        reader = threading.Thread(
            target=self._upstream_reader, name="auditmcp-upstream", daemon=True
        )
        reader.start()
        client_queue: queue.Queue[bytes | None] = queue.Queue()

        def client_reader() -> None:
            try:
                while True:
                    line = self._client_in.readline(MAX_MESSAGE_BYTES + 1)
                    if not line:
                        break
                    client_queue.put(line)
            except (OSError, ValueError):
                pass
            finally:
                client_queue.put(None)

        threading.Thread(target=client_reader, name="auditmcp-client", daemon=True).start()
        try:
            while not self._stop.is_set() and not self._fatal:
                try:
                    self._check_timeouts()
                except ProxyError as exc:
                    sys.stderr.write(f"auditmcp call-proxy timeout handling failed: {exc}\n")
                    self._fatal = True
                    break
                if self._fatal:
                    break
                try:
                    line = client_queue.get(timeout=0.25)
                except queue.Empty:
                    if self._upstream.poll() is not None and not reader.is_alive():
                        self._fatal = True
                        self._stop.set()
                    continue
                if line is None:
                    break
                try:
                    self._process_client_line(line)
                except ProxyError as exc:
                    sys.stderr.write(f"auditmcp call-proxy: {exc}\n")
                    self._fatal = True
                    break
        finally:
            self._stop.set()
            upstream = self._upstream
            if upstream is not None:
                try:
                    if upstream.stdin is not None:
                        upstream.stdin.close()
                except OSError:
                    pass
                try:
                    upstream.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    upstream.terminate()
                    try:
                        upstream.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        upstream.kill()
                if upstream.stdout is not None:
                    with contextlib.suppress(OSError):
                        upstream.stdout.close()
            reader.join(timeout=2.0)
        if self._fatal or self._behavior_failed:
            return 2
        return 0
