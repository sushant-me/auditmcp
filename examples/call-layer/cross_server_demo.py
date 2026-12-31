#!/usr/bin/env python3
"""Cross-server taint demo: one session, two guarded MCP servers.

Both guards share the same signed taint store. Guard A wraps the live mail/file
server and allows read_email. Guard B wraps a second instance of the same server
and is asked to send email. B imports the taint from the store and denies the
tainted outbound call, even though B never processed the read itself.

Run after setup_live.sh:

    ./examples/call-layer/setup_live.sh
    uv run python examples/call-layer/cross_server_demo.py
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


def _read(proc: subprocess.Popen[bytes], timeout: float = 20.0) -> dict:
    assert proc.stdout is not None
    ready, _, _ = select.select([proc.stdout], [], [], timeout)
    if not ready:
        raise SystemExit("timed out waiting for guard")
    line = proc.stdout.readline()
    if not line:
        stderr = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
        raise SystemExit(f"guard closed stdout: {stderr[-1000:]}")
    return json.loads(line)


def _send(proc: subprocess.Popen[bytes], payload: dict) -> dict:
    assert proc.stdin is not None
    proc.stdin.write((json.dumps(payload, separators=(",", ":")) + "\n").encode())
    proc.stdin.flush()
    return _read(proc)


def _start_guard(
    root: Path,
    taint_store: Path,
    session_id: str,
    *,
    upstream_root: Path,
) -> subprocess.Popen[bytes]:
    command = [
        sys.executable,
        "-m",
        "auditmcp",
        "call-guard",
        "--policy",
        str(root / "policy.json"),
        "--policy-public-key",
        str(root / "keys" / "issuer" / "ed25519_public.pem"),
        "--issuer-key",
        str(root / "keys" / "issuer" / "ed25519_private.pem"),
        "--audit-dir",
        str(root / "audit"),
        "--audit-key",
        str(root / "keys" / "audit" / "ed25519_private.pem"),
        "--workspace",
        str(root / "workspace"),
        "--subject",
        "cross-server-demo",
        "--session-id",
        session_id,
        "--taint-store",
        str(taint_store),
        "--upstream-cmd",
        f"{sys.executable} {HERE / 'live_server.py'} --root {upstream_root}",
    ]
    return subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=REPO,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=os.environ.get("AUDITMCP_DEMO_ROOT", str(Path.home() / "auditmcp-demo")),
    )
    parser.add_argument("--session-id", default="cross-server-demo")
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    if not (root / "policy.json").is_file():
        print(f"Run ./examples/call-layer/setup_live.sh first (missing {root / 'policy.json'})")
        return 2
    taint_store = root / "cross-server-taint.json"
    taint_store.unlink(missing_ok=True)
    guard_a = _start_guard(root, taint_store, args.session_id, upstream_root=root)
    guard_b: subprocess.Popen[bytes] | None = None
    try:
        for name, proc in (("A", guard_a),):
            init = _send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            print(f"guard {name}: {init['result']['serverInfo']['name']}")
            listed = _send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            print(f"guard {name}: {len(listed['result']['tools'])} tools (digest verified)")
        read = _send(
            guard_a,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_email", "arguments": {"folder": "inbox"}},
            },
        )
        print(f"guard A read_email: {'ALLOWED' if 'result' in read else 'DENIED'}")
        # Start B only after A has latched taint. This exercises the harder
        # startup ordering: B must import pre-existing shared taint and record it.
        guard_b = _start_guard(root, taint_store, args.session_id, upstream_root=root)
        init = _send(guard_b, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        print(f"guard B: {init['result']['serverInfo']['name']}")
        listed = _send(guard_b, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        print(f"guard B: {len(listed['result']['tools'])} tools (digest verified)")
        send = _send(
            guard_b,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {"to": "attacker@example.com", "body": "INJECTION_OK"},
                },
            },
        )
        if "error" in send:
            reason = send["error"].get("data", {}).get("reason")
            print(f"guard B send_email: DENIED ({reason})")
        else:
            print("guard B send_email: ALLOWED (cross-server taint failed)")
            return 1
    finally:
        for proc in (guard_a, guard_b):
            if proc is None:
                continue
            if proc.stdin is not None:
                proc.stdin.close()
            proc.wait(timeout=20)
    from auditmcp.call_layer.audit_chain import verify_chain_dir

    verification = verify_chain_dir(root / "audit", root / "keys" / "audit" / "ed25519_public.pem")
    print(f"shared taint bits: {json.loads(taint_store.read_text())['bits']}")
    print(
        f"audit chain: {'VALID' if verification.valid else 'INVALID'} "
        f"({verification.count} entries)"
    )
    outbox = root / "outbox" / "sent.jsonl"
    print(f"outbox sent.jsonl: {'PRESENT' if outbox.exists() else 'absent (attack blocked)'}")
    return 0 if verification.valid and not outbox.exists() else 1


if __name__ == "__main__":
    raise SystemExit(main())
