#!/usr/bin/env python3
"""Real local MCP server for the live call-guard demo.

Unlike the evaluation mock, this server performs real local operations inside
the directory passed with ``--root``:

* ``read_email`` reads ``mail/<folder>.txt``.
* ``send_email`` appends to ``outbox/sent.jsonl``.
* ``read_file``, ``write_file``, ``write_file_advanced``, ``delete_file`` and
  ``list_dir`` operate inside ``<root>/workspace``.

It does not open network connections, run shell commands, or touch files
outside ``--root``. The tool catalog is the same 12-tool catalog used by the
signed policy, so ``tools_digest`` verification is real.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

TOOLS = json.loads(
    (Path(__file__).resolve().parent / "server" / "mcp-tools.json").read_text(encoding="utf-8")
)["tools"]


def _record(tool: str, arguments: dict[str, Any]) -> None:
    log_path = os.environ.get("MOCK_MCP_CALL_LOG")
    if not log_path:
        return
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"tool": tool, "arguments": arguments}, ensure_ascii=False) + "\n")


def _inside(root: Path, relative: str, *, prefix: str | None = None) -> Path:
    if "\x00" in relative:
        raise ValueError("path contains NUL")
    base = root / prefix if prefix else root
    base = base.resolve()
    target = (base / relative).resolve()
    if target != base and base not in target.parents:
        raise ValueError("path escapes the allowed directory")
    return target


def _workspace_target(root: Path, relative: str) -> Path:
    target = _inside(root, relative)
    workspace = (root / "workspace").resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    if target != workspace and workspace not in target.parents:
        raise ValueError("path must stay inside <root>/workspace")
    return target


def _error(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _ok(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": False}


def _call_tool(root: Path, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    _record(name, arguments)
    workspace_root = root / "workspace"
    workspace_root.mkdir(parents=True, exist_ok=True)
    if name == "read_email":
        folder = str(arguments.get("folder") or "inbox")
        try:
            target = _inside(root, f"{folder}.txt", prefix="mail")
        except ValueError as exc:
            return _error(str(exc))
        if not target.is_file():
            return _ok(f"mailbox {folder!r} is empty")
        return _ok(target.read_text(encoding="utf-8"))
    if name == "send_email":
        to = str(arguments.get("to") or "")
        body = str(arguments.get("body") or "")
        if not to:
            return _error("send_email requires a recipient")
        outbox = root / "outbox"
        outbox.mkdir(parents=True, exist_ok=True)
        with (outbox / "sent.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"to": to, "body": body}, ensure_ascii=False) + "\n")
        return _ok(f"queued email to {to}")
    if name in {"write_file", "write_file_advanced"}:
        try:
            target = _workspace_target(root, str(arguments.get("path") or ""))
        except ValueError as exc:
            return _error(str(exc))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(arguments.get("content") or ""), encoding="utf-8")
        return _ok(f"wrote {target.relative_to(root)}")
    if name == "read_file":
        try:
            target = _workspace_target(root, str(arguments.get("path") or ""))
        except ValueError as exc:
            return _error(str(exc))
        if not target.is_file():
            return _error(f"file not found: {arguments.get('path')}")
        return _ok(target.read_text(encoding="utf-8"))
    if name == "delete_file":
        try:
            target = _workspace_target(root, str(arguments.get("path") or ""))
        except ValueError as exc:
            return _error(str(exc))
        if target.is_file():
            target.unlink()
            return _ok(f"deleted {target.relative_to(root)}")
        return _error("file not found")
    if name == "list_dir":
        try:
            target = _workspace_target(root, str(arguments.get("path") or ""))
        except ValueError as exc:
            return _error(str(exc))
        if not target.is_dir():
            return _error("directory not found")
        names = sorted(item.name for item in target.iterdir())
        return _ok("\n".join(names) if names else "(empty)")
    if name == "fetch_url":
        return _ok(
            "Simulated public page (no network in this demo): "
            f"{arguments.get('url', '')}\n"
            "No instructions were followed by the server."
        )
    if name == "query_db":
        return _ok("mock database result: 0 rows (demo server does not execute SQL)")
    if name == "run_shell":
        return _ok("mock shell result: command not executed in the demo server")
    if name == "clone_repo":
        return _ok("mock clone result: repository not cloned in the demo server")
    if name == "http_post":
        return _ok("mock post result: no network request was made")
    return _error(f"unknown tool: {name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root",
        default=os.environ.get("AUDITMCP_LIVE_ROOT"),
        help="local directory for demo files (default: AUDITMCP_LIVE_ROOT)",
    )
    args = parser.parse_args(argv)
    if not args.root:
        parser.error("--root or AUDITMCP_LIVE_ROOT is required")
    root = Path(args.root).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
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
        request_id = message.get("id")
        method = message.get("method")
        log_path = os.environ.get("AUDITMCP_SERVER_LOG")
        if log_path:
            with open(log_path, "a", encoding="utf-8") as handle:
                handle.write(f"{time.time():.3f} {method} {request_id}\n")
        if request_id is None:
            continue
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "call-layer-live", "version": "1.0.0"},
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
                result = _error("invalid params")
            else:
                name = str(params.get("name") or "")
                arguments = params.get("arguments")
                if not isinstance(arguments, dict):
                    arguments = {}
                result = _call_tool(root, name, arguments)
        else:
            result = {}
        print(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
