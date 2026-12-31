#!/usr/bin/env python3
"""OpenCode compatibility relay for the auditmcp live call guard.

OpenCode 2.6.7 probes the newer MCP discovery flow and benefits from a small
stdio relay in front of the guard. This wrapper forwards bytes in both
directions. Set ``AUDITMCP_MCP_TRACE`` to an explicit path to keep a raw trace;
the trace can contain tool arguments and results, so it is off by default.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
ROOT = Path(os.environ.get("AUDITMCP_DEMO_ROOT", str(Path.home() / "auditmcp-demo")))
_TRACE = os.environ.get("AUDITMCP_MCP_TRACE")
LOG_PATH = Path(_TRACE) if _TRACE else None


def _log_file():
    if LOG_PATH is None:
        return None
    try:
        return LOG_PATH.open("ab", buffering=0)
    except OSError:
        return None


def main() -> int:
    guard = HERE / "call-guard-live.sh"
    if not guard.is_file():
        sys.stderr.write(f"auditmcp: missing {guard}\n")
        return 2
    log = _log_file()
    child = subprocess.Popen(
        [str(guard)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        env=os.environ.copy(),
    )
    assert child.stdin is not None and child.stdout is not None

    def record(direction: str, data: bytes) -> None:
        if log is not None:
            with contextlib.suppress(OSError):
                log.write(f"{time.time():.3f} {direction} {data!r}\n".encode())

    def reader() -> None:
        while True:
            chunk = child.stdout.read(1)
            if not chunk:
                break
            record("OUT", chunk)
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        with contextlib.suppress(OSError):
            sys.stdout.buffer.close()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    while True:
        chunk = sys.stdin.buffer.read(1)
        if not chunk:
            break
        record("IN", chunk)
        child.stdin.write(chunk)
        child.stdin.flush()
    child.stdin.close()
    returncode = child.wait()
    thread.join(timeout=5)
    if log is not None:
        log.close()
    return returncode


if __name__ == "__main__":
    raise SystemExit(main())
