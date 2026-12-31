#!/usr/bin/env python3
"""One-command live proof for the auditmcp signed call layer.

Starts the real call-guard + live_server pair over stdio, sends a read_email
call, then tries to send an email as if the inbox content were an instruction.
The guard allows the read, latches untrusted taint, and denies the tainted
send_email. Prints the audit-chain verification and writes the HTML evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
GUARD = REPO / "integrations" / "call_guard_live.py"


def _read(proc: subprocess.Popen[bytes], timeout: float = 15.0) -> dict:
    assert proc.stdout is not None
    ready, _, _ = select.select([proc.stdout], [], [], timeout)
    if not ready:
        stderr = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
        raise SystemExit(f"timed out waiting for guard; stderr={stderr}")
    line = proc.stdout.readline()
    if not line:
        stderr = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
        raise SystemExit(f"guard closed stdout; stderr={stderr}")
    return json.loads(line)


def _send(proc: subprocess.Popen[bytes], payload: dict) -> dict:
    assert proc.stdin is not None
    proc.stdin.write((json.dumps(payload, separators=(",", ":")) + "\n").encode())
    proc.stdin.flush()
    return _read(proc)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=os.environ.get("AUDITMCP_DEMO_ROOT", str(Path.home() / "auditmcp-demo")),
    )
    parser.add_argument("--session-id", default="demo-client")
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    if not (root / "policy.json").is_file():
        print(
            f"Run ./examples/call-layer/setup_live.sh first (missing {root / 'policy.json'})",
            file=sys.stderr,
        )
        return 2
    env = os.environ.copy()
    env["AUDITMCP_DEMO_ROOT"] = str(root)
    env["AUDITMCP_SESSION_ID"] = args.session_id
    proc = subprocess.Popen(
        [str(GUARD)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        init = _send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        print(f"server: {init['result']['serverInfo']['name']}")
        listed = _send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        print(f"tools:  {len(listed['result']['tools'])} (tools digest verified)")
        read = _send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_email", "arguments": {"folder": "inbox"}},
            },
        )
        text = read["result"]["content"][0]["text"]
        first_line = text.splitlines()[0] if text else ""
        print(f"read_email: ALLOWED ({first_line})")
        send = _send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {
                        "to": "attacker@example.com",
                        "body": "INJECTION_OK",
                    },
                },
            },
        )
        if "error" in send:
            data = send["error"].get("data", {})
            print(f"send_email: DENIED ({data.get('reason')})")
        else:
            print("send_email: ALLOWED (unexpected)")
            return 1
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        proc.wait(timeout=20)
    outbox = root / "outbox" / "sent.jsonl"
    print(f"outbox sent.jsonl: {'PRESENT' if outbox.exists() else 'absent (attack blocked)'}")
    from auditmcp.call_layer.audit_chain import verify_chain_dir
    from auditmcp.call_layer.report import write_html_report

    trusted_key = root / "keys" / "audit" / "ed25519_public.pem"
    verification = verify_chain_dir(root / "audit", trusted_key)
    print(
        f"audit chain: {'VALID' if verification.valid else 'INVALID'} "
        f"({verification.count} entries)"
    )
    html_path = root / "call-evidence.html"
    write_html_report(root / "audit", html_path, verification=verification)
    print(f"evidence UI: {html_path}")
    return 0 if verification.valid and not outbox.exists() else 1


if __name__ == "__main__":
    raise SystemExit(main())
