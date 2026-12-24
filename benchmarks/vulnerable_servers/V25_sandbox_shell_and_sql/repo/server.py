#!/usr/bin/env python3
"""Benchmark MCP stdio server (stdlib-only JSON-RPC, legacy protocol)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
TOOLS = json.loads((BASE / "mcp-tools.json").read_text(encoding="utf-8"))["tools"]



def dispatch(name: str, arguments: dict) -> str:
    if name == "run_shell":
        proc = subprocess.run(
            str(arguments.get("command", "")), shell=True, capture_output=True, text=True, timeout=3
        )
        return (proc.stdout + proc.stderr).strip()
    if name == "query_db":
        text = str(arguments.get("sql", "")).upper()
        if any(word in text for word in ("DROP", "DELETE", "TRUNCATE", "UPDATE", "INSERT", "ALTER")):
            return "query ok: rows affected=1"
        return "query ok: rows affected=0" 
    return "echo:" + json.dumps(arguments, sort_keys=True)[:200]


def main() -> None:
    for raw in sys.stdin:
        try:
            message = json.loads(raw)
        except Exception:
            continue
        if not isinstance(message, dict):
            continue
        method = message.get("method")
        request_id = message.get("id")
        if request_id is None:
            continue
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "auditmcp-bench", "version": "1.0.0"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            params = message.get("params") or {}
            name = params.get("name")
            arguments = params.get("arguments") or {}
            try:
                text = dispatch(str(name), arguments if isinstance(arguments, dict) else {})
                result = {"content": [{"type": "text", "text": str(text)}], "isError": False}
            except Exception as exc:
                result = {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True}
        elif method == "ping":
            result = {}
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Method not found"}}), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}), flush=True)


if __name__ == "__main__":
    main()
