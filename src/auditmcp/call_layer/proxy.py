"""Fail-closed stdio enforcement proxy for the signed call layer."""

from __future__ import annotations

import contextlib
import os
import secrets
import select
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, BinaryIO

from ..lockfile import build_lock_document
from ..schema_auditor import ToolDefinition
from ..strict_json import canonical_bytes, canonical_sha256, dumps_canonical, loads_strict
from .audit_chain import AuditChain
from .enforcer import CallDecision, CallEnforcer
from .errors import AuditChainError, ProxyError

MAX_MESSAGE_BYTES = 16 * 1024 * 1024
DENIED_CODE = -32001
BEHAVIOR_CODE = -32010
PARSE_ERROR_CODE = -32700
CAPABILITY_META_KEY = "auditmcp/capability"

TokenMinter = Callable[[str, Mapping[str, Any]], Mapping[str, Any]]
ToolResultHook = Callable[[str, Mapping[str, Any], Mapping[str, Any]], None]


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
        self._write_upstream_lock = threading.Lock()
        self._write_client_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[str, tuple[str, Any, Any]] = {}
        self._behavior_verified = False
        self._behavior_failed = False
        self._behavior_reason = "server_behavior_unverified"
        self._page_tools: list[Any] = []
        self._expected_cursor: Any = None
        self._pagination_active = False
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

    def _handle_tools_list_request(self, payload: Mapping[str, Any]) -> None:
        params = payload.get("params")
        cursor = None
        if isinstance(params, Mapping):
            cursor = params.get("cursor")
        request_id = payload.get("id")
        key = dumps_canonical({"id": request_id})
        with self._pending_lock:
            self._pending[key] = ("tools/list", cursor, None)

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
        if cursor is None:
            self._page_tools = list(tools)
            self._pagination_active = True
            self._expected_cursor = next_cursor
            if next_cursor is None:
                self._finish_behavior(request_id, tools, payload)
            else:
                self._behavior_verified = False
                self._send_client(payload)
            return
        if not self._pagination_active or cursor != self._expected_cursor:
            self._behavior_verified = False
            self._behavior_failed = True
            self._behavior_reason = "tools_list_cursor_mismatch"
            self._record_behavior(decision="failed", reason="tools_list_cursor_mismatch")
            self._send_client_error(
                request_id,
                BEHAVIOR_CODE,
                "auditmcp server behavior verification failed",
                {"reason": "tools_list_cursor_mismatch"},
            )
            return
        self._page_tools.extend(tools)
        self._expected_cursor = next_cursor
        if next_cursor is None:
            self._finish_behavior(request_id, self._page_tools, payload)
        else:
            self._send_client(payload)

    def _finish_behavior(
        self, request_id: Any, tools: list[Any], payload: Mapping[str, Any]
    ) -> None:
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
        self._behavior_failed = False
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
        pending_key = dumps_canonical({"id": request_id})
        with self._pending_lock:
            self._pending[pending_key] = ("tools/call", tool, dict(arguments))
        try:
            self._send_upstream(canonical_bytes(sanitized))
        except ProxyError:
            with self._pending_lock:
                self._pending.pop(pending_key, None)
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
        if method == "tools/call":
            self._handle_tool_call(payload)
            return
        if method == "server/discover" and "id" in payload:
            # Protocol discovery is answered by the proxy; the client then
            # negotiates the standard initialize/tools/list flow with us.
            self._send_client({"jsonrpc": "2.0", "id": request_id, "result": {}})
            return
        if method == "tools/list" and "id" in payload:
            self._handle_tools_list_request(payload)
        try:
            self._send_upstream(line)
        except ProxyError:
            if "id" in payload:
                self._send_client_error(
                    request_id,
                    DENIED_CODE,
                    "auditmcp call layer could not reach upstream",
                    {"reason": "upstream_write_failed"},
                )
            else:
                self._fatal = True
            return

    # ------------------------------------------------------- upstream loop
    def _process_upstream_line(self, line: bytes) -> None:
        self._trace("FROM_UPSTREAM", line)
        if len(line) > MAX_MESSAGE_BYTES:
            self._fatal = True
            self._stop.set()
            return
        try:
            payload = loads_strict(line, max_bytes=MAX_MESSAGE_BYTES)
        except Exception:
            self._send_client(line)
            return
        if not isinstance(payload, Mapping):
            self._send_client(line)
            return
        if "method" not in payload and "id" in payload:
            key = dumps_canonical({"id": payload.get("id")})
            with self._pending_lock:
                pending = self._pending.pop(key, None)
            if pending is not None and pending[0] == "tools/list":
                self._handle_tools_list_response(payload, pending[1])
                return
            if pending is not None and pending[0] == "tools/call" and self.on_tool_result:
                try:
                    self.on_tool_result(pending[1], pending[2], payload)
                except Exception as exc:
                    self._fatal = True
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
        client_fd = self._client_in.fileno() if hasattr(self._client_in, "fileno") else None
        try:
            while not self._stop.is_set() and not self._fatal:
                if client_fd is not None:
                    try:
                        ready, _, _ = select.select([client_fd], [], [], 0.25)
                    except (OSError, ValueError):
                        ready = [client_fd]
                    if not ready:
                        if self._upstream.poll() is not None and not reader.is_alive():
                            self._fatal = True
                            self._stop.set()
                        continue
                line = self._client_in.readline(MAX_MESSAGE_BYTES + 1)
                if not line:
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
