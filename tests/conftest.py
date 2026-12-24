from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path
from typing import Any

import pytest

from auditmcp.errors import Finding, Severity
from auditmcp.lockfile import write_lockfile
from auditmcp.sandbox import DEFAULT_IMAGE, docker_available, image_present
from auditmcp.schema_auditor import ToolDefinition

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BENCH = PROJECT_ROOT / "benchmarks"
SNAPSHOT = BENCH / "fixtures" / "registry_snapshot.json"


def make_tool(
    name: str,
    description: str = "A safe tool.",
    properties: dict[str, Any] | None = None,
    *,
    required: list[str] | None = None,
    path: str = "mcp-tools.json",
) -> ToolDefinition:
    props = properties if properties is not None else {}
    schema: dict[str, Any] = {
        "type": "object",
        "properties": props,
        "additionalProperties": False,
    }
    if required is not None:
        schema["required"] = required
    return ToolDefinition(
        name=name,
        description=description,
        input_schema=schema,
        path=path,
        line=1,
        origin="descriptor",
    )


def bounded_string(max_length: int = 512, **extra: Any) -> dict[str, Any]:
    return {"type": "string", "maxLength": max_length, **extra}


def write_descriptor_repo(
    root: Path,
    tools: list[dict[str, Any]],
    *,
    write_lock: bool = True,
    server: bool = False,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "mcp-tools.json").write_text(
        json.dumps({"tools": tools}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    if write_lock:
        defs = [
            ToolDefinition(
                name=str(tool["name"]),
                description=str(tool.get("description", "")),
                input_schema=dict(tool.get("inputSchema", {})),
                path="mcp-tools.json",
                line=1,
                origin="descriptor",
            )
            for tool in tools
        ]
        write_lockfile(root / "mcp-lock.json", defs)
    if server:
        (root / "server.py").write_text(
            textwrap.dedent(
                """\
                import json, sys
                from pathlib import Path
                TOOLS = json.loads((Path(__file__).resolve().parent / "mcp-tools.json").read_text())["tools"]
                for line in sys.stdin:
                    try:
                        msg = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(msg, dict) or msg.get("id") is None:
                        continue
                    method, mid = msg.get("method"), msg.get("id")
                    if method == "initialize":
                        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "t", "version": "1"}}
                    elif method == "tools/list":
                        result = {"tools": TOOLS}
                    elif method == "tools/call":
                        result = {"content": [{"type": "text", "text": "echo"}], "isError": False}
                    else:
                        result = {}
                    print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}), flush=True)
                """
            ),
            encoding="utf-8",
        )
    return root


def finding(
    rule_id: str = "AMCP105",
    severity: Severity = Severity.HIGH,
    *,
    path: str | None = "repo/tool.json",
    line: int | None = 3,
    tool: str | None = "read_file",
    message: str = "test finding",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title="Test rule",
        message=message,
        category="tool_poisoning",
        tool=tool,
        path=path,
        line=line,
        column=1 if line else None,
        evidence="evidence",
        remediation="fix it",
    )


def write_raw_server(
    repo: Path,
    tools: list[dict[str, Any]],
    handler: str,
    *,
    helpers: str = "",
    write_lockfile_after: bool = True,
) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "mcp-tools.json").write_text(
        json.dumps({"tools": tools}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    helpers_block = textwrap.dedent(helpers).strip("\n")
    handler_block = textwrap.indent(textwrap.dedent(handler).strip("\n"), "    ")
    template = textwrap.dedent(
        """\
        import json, os, subprocess, sys, time
        from pathlib import Path
        BASE = Path(__file__).resolve().parent
        TOOLS = json.loads((BASE / "mcp-tools.json").read_text())["tools"]
        __HELPERS__

        def dispatch(name, arguments):
        __HANDLER__
            return "echo"

        for raw in sys.stdin:
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if not isinstance(msg, dict) or msg.get("id") is None:
                continue
            method, mid = msg.get("method"), msg.get("id")
            if method == "initialize":
                result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "t", "version": "1"}}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = msg.get("params") or {}
                try:
                    text = dispatch(str(params.get("name")), params.get("arguments") or {})
                    result = {"content": [{"type": "text", "text": str(text)}], "isError": False}
                except Exception as exc:
                    result = {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True}
            elif method == "ping":
                result = {}
            else:
                result = {}
            print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}), flush=True)
        """
    )
    source = template.replace("__HELPERS__", helpers_block).replace("__HANDLER__", handler_block)
    (repo / "server.py").write_text(source, encoding="utf-8")
    if write_lockfile_after:
        defs = [
            ToolDefinition(
                name=str(tool["name"]),
                description=str(tool.get("description", "")),
                input_schema=dict(tool.get("inputSchema", {})),
                path="mcp-tools.json",
                line=1,
                origin="descriptor",
            )
            for tool in tools
        ]
        write_lockfile(repo / "mcp-lock.json", defs)
    return repo


@pytest.fixture
def snapshot_path() -> Path:
    return SNAPSHOT


@pytest.fixture(scope="session")
def verifymcp_src() -> Path | None:
    env = os.environ.get("VERIFYMCP_SRC")
    candidates = [
        Path(env).expanduser() if env else None,
        PROJECT_ROOT.parent / "verifymcp" / "src",
        PROJECT_ROOT / "verifymcp" / "src",
    ]
    for candidate in candidates:
        if candidate is not None and (candidate / "verifymcp" / "policy.py").is_file():
            return candidate
    return None


@pytest.fixture(scope="session")
def docker_ready() -> bool:
    ok, _ = docker_available()
    if not ok:
        return False
    present, _ = image_present(DEFAULT_IMAGE)
    return present


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "docker: requires a local Docker daemon and sandbox image")
