#!/usr/bin/env python3
"""Cross-client launcher for the auditmcp live call guard.

Codex and DeepSeek Harness launch this file as a stdio MCP server. It execs
auditmcp call-guard around live_server.py. OpenCode uses the relay variant in
``integrations/opencode_guard_relay.py``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
ROOT = Path(os.environ.get("AUDITMCP_DEMO_ROOT", str(Path.home() / "auditmcp-demo")))
LIVE_SERVER = REPO / "examples" / "call-layer" / "live_server.py"


def main() -> int:
    if not (ROOT / "policy.json").is_file():
        sys.stderr.write(
            "auditmcp call-guard: run examples/call-layer/setup_live.sh first "
            f"(missing {ROOT / 'policy.json'})\n"
        )
        return 2
    if not LIVE_SERVER.is_file():
        sys.stderr.write(f"auditmcp call-guard: missing {LIVE_SERVER}\n")
        return 2
    os.environ["AUDITMCP_LIVE_ROOT"] = str(ROOT)
    executable = os.environ.get("AUDITMCP_BIN")
    if not executable:
        candidate = REPO / ".venv" / "bin" / "auditmcp"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            executable = str(candidate)
    args = [
        "call-guard",
        "--policy",
        str(ROOT / "policy.json"),
        "--policy-public-key",
        str(ROOT / "keys" / "issuer" / "ed25519_public.pem"),
        "--issuer-key",
        str(ROOT / "keys" / "issuer" / "ed25519_private.pem"),
        "--audit-dir",
        str(ROOT / "audit"),
        "--audit-key",
        str(ROOT / "keys" / "audit" / "ed25519_private.pem"),
        "--workspace",
        str(ROOT),
        "--subject",
        os.environ.get("AUDITMCP_SUBJECT", "agent"),
        "--session-id",
        os.environ.get("AUDITMCP_SESSION_ID") or f"agent-{os.getpid()}",
        "--upstream-cmd",
        str(LIVE_SERVER),
    ]
    approval = os.environ.get("AUDITMCP_APPROVAL_COMMAND")
    if approval:
        args += ["--approval-command", approval]
    if executable:
        os.execv(executable, [executable, *args])
    os.execvp("uv", ["uv", "run", "--project", str(REPO), "auditmcp", *args])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
