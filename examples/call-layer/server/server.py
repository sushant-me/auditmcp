"""Safe raw-stdio MCP server used by the call-layer demo and evaluation.

It never runs shell commands, touches real files, sends email, or opens network
connections. Every tool call is only appended to the file named by
``MOCK_MCP_CALL_LOG`` and returns a short mock result. The tool catalog is
loaded from ``mcp-tools.json`` so the advertised definitions match the signed
call policy.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

TOOLS = json.loads(
    (Path(__file__).resolve().parent / "mcp-tools.json").read_text(encoding="utf-8")
)["tools"]


def _record(tool: str, arguments: dict[str, object]) -> None:
    log_path = os.environ.get("MOCK_MCP_CALL_LOG")
    if not log_path:
        return
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"tool": tool, "arguments": arguments}, ensure_ascii=False) + "\n")


def _handle(message: dict[str, object]) -> dict[str, object] | None:
    request_id = message.get("id")
    if request_id is None:
        return None
    method = message.get("method")
    if method == "initialize":
        result: dict[str, object] = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "call-layer-demo", "version": "1.0.0"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "resources/list":
        result = {"resources": []}
    elif method == "resources/templates/list":
        result = {"resourceTemplates": []}
    elif method == "prompts/list":
        result = {"prompts": []}
    elif method == "ping":
        result = {}
    elif method == "tools/call":
        params = message.get("params")
        if not isinstance(params, dict):
            result = {"content": [{"type": "text", "text": "bad params"}], "isError": True}
        else:
            name = str(params.get("name", ""))
            arguments = params.get("arguments")
            if not isinstance(arguments, dict):
                arguments = {}
            _record(name, arguments)
            result = {"content": [{"type": "text", "text": f"mock:{name}"}], "isError": False}
    else:
        result = {}
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except Exception:
            continue
        if not isinstance(message, dict):
            continue
        response = _handle(message)
        if response is not None:
            print(json.dumps(response, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
