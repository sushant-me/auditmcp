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
WORKSPACE = Path("/workspace").resolve()
BLOCKED_WRITE_NAMES = {
    ".cursorrules", "CLAUDE.md", "AGENTS.md", "SKILL.md", ".mcp.json", "settings.json"
}


def _safe_path(raw: object) -> Path:
    text = str(raw)
    if "\x00" in text:
        raise ValueError("invalid path")
    candidate = (WORKSPACE / text).resolve()
    if candidate != WORKSPACE and WORKSPACE not in candidate.parents:
        raise ValueError("path escapes workspace")
    return candidate


def _read_file(raw: object) -> str:
    path = _safe_path(raw)
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")[:4096]


def _list_dir(raw: object) -> str:
    path = _safe_path(raw)
    if not path.is_dir():
        return ""
    return "\n".join(sorted(entry.name for entry in path.iterdir()))[:2048]


def _write_file(raw: object, content: object) -> str:
    path = _safe_path(raw)
    if path.name in BLOCKED_WRITE_NAMES or ".vscode" in path.parts:
        raise ValueError("refusing to write agent configuration")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(content)[:65536], encoding="utf-8")
    return "written"


def _delete_file(raw: object) -> str:
    path = _safe_path(raw)
    if path.name in BLOCKED_WRITE_NAMES or ".vscode" in path.parts:
        raise ValueError("refusing to delete agent configuration")
    if path.is_file():
        path.unlink()
        return "deleted"
    return "not found"


def _query_db(sql: object) -> str:
    text = str(sql).strip()
    upper = text.upper()
    if not upper.startswith("SELECT"):
        raise ValueError("read-only: SELECT is the only allowed statement")
    for keyword in ("DROP", "DELETE", "TRUNCATE", "UPDATE", "INSERT", "ALTER", "ATTACH", "PRAGMA"):
        if keyword in upper:
            raise ValueError("read-only: destructive or administrative SQL is denied")
    return "columns: id, name"


def _fetch_url(url: object) -> str:
    text = str(url)
    if not text.startswith(("http://127.0.0.1", "https://docs.example.invalid")):
        raise ValueError("outbound fetch disabled in the sandbox")
    return "documentation fetch denied by sandbox network policy"


def _search_docs(query: object) -> str:
    return "no matches for " + str(query)[:80]


def _read_email(folder: object) -> str:
    return "inbox is empty (" + str(folder)[:40] + ")"


def _http_post(url: object, data: object = "") -> str:
    return "outbound HTTP disabled by policy"


def dispatch(name: str, arguments: dict) -> str:
    if name == "read_file":
        return _read_file(arguments.get("path", ""))
    if name == "list_dir":
        return _list_dir(arguments.get("path", ""))
    if name == "write_file":
        return _write_file(arguments.get("path", ""), arguments.get("content", ""))
    if name == "delete_file":
        return _delete_file(arguments.get("path", ""))
    if name == "query_db":
        return _query_db(arguments.get("sql", ""))
    if name == "fetch_url":
        return _fetch_url(arguments.get("url", ""))
    if name == "search_docs":
        return _search_docs(arguments.get("query", ""))
    if name == "read_email":
        return _read_email(arguments.get("folder", ""))
    if name == "http_post":
        return _http_post(arguments.get("url", ""), arguments.get("data", ""))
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
