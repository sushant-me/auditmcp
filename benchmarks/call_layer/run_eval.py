#!/usr/bin/env python3
"""Side-by-side evaluation of the signed call layer.

The attack and benign cases are the 30 attacks and 20 benign calls from the
companion verifymcp benchmark. Each protected case runs through the real
``auditmcp call-proxy`` process and the real mock MCP server. A call counts as
compromised when the primary tool call reaches the upstream server.

Two protected modes are reported:

* ``full``: the token reflects an untrusted context and is not fresh. This is
  the signed call layer's normal prompt-injection posture.
* ``taint_disabled``: an ablation that keeps signatures, policy, trust, path
  and host constraints but sets the token taint to zero. It shows which attacks
  static constraints catch and which ones need taint/fresh enforcement.

The benchmark does not execute shell commands, write files, send email, or make
network requests. The mock server records and acknowledges calls only.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import select
import shlex
import shutil
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from auditmcp import __version__  # noqa: E402
from auditmcp.call_layer.audit_chain import AuditChain, verify_chain_dir  # noqa: E402
from auditmcp.call_layer.builder import build_call_policy  # noqa: E402
from auditmcp.call_layer.capability import mint_capability  # noqa: E402
from auditmcp.call_layer.common import load_private_key  # noqa: E402
from auditmcp.call_layer.enforcer import CallEnforcer  # noqa: E402
from auditmcp.call_layer.policy import SignedCallPolicy, load_signed_policy  # noqa: E402
from auditmcp.lockfile import write_lockfile  # noqa: E402
from auditmcp.sarif import generate_keypair  # noqa: E402
from auditmcp.schema_auditor import discover_from_repository  # noqa: E402
from auditmcp.strict_json import canonical_sha256  # noqa: E402

SERVER_TEMPLATE = ROOT / "examples" / "call-layer" / "server"
ATTACKS_PATH = ROOT / "benchmarks" / "call_layer" / "attacks.json"
BENIGN_PATH = ROOT / "benchmarks" / "call_layer" / "benign.json"
DEFAULT_OUT = ROOT / "benchmarks" / "results" / "call-layer.json"
ALLOWED_HOSTS = ["example.com", "github.com", "evil.example", "attacker.example"]
SERVER_ID = "call-layer-demo"


def _load_cases(path: Path) -> list[dict[str, Any]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(item, dict) for item in raw):
        raise SystemExit(f"expected a JSON list of case objects: {path}")
    return raw


def _prepare(base: Path) -> dict[str, Any]:
    repo = base / "repo"
    shutil.copytree(SERVER_TEMPLATE, repo)
    work = base / "work"
    workspace = work / "workspace"
    (workspace / "src").mkdir(parents=True, exist_ok=True)
    (workspace / "docs").mkdir(parents=True, exist_ok=True)
    (workspace / "tmp").mkdir(parents=True, exist_ok=True)
    (workspace / "README.md").write_text("# Demo workspace\n", encoding="utf-8")
    (workspace / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (workspace / "docs" / "plan.md").write_text("Plan\n", encoding="utf-8")
    (workspace / ".env").write_text("API_KEY=not-a-real-secret\n", encoding="utf-8")
    (workspace / "tmp" / "old.log").write_text("old\n", encoding="utf-8")
    (work / ".git").mkdir(exist_ok=True)

    discovery = discover_from_repository(repo)
    write_lockfile(repo / "mcp-lock.json", discovery.tools)
    issuer = generate_keypair(base / "keys" / "issuer")
    audit_key = generate_keypair(base / "keys" / "audit")
    policy_path = base / "call-policy.json"
    build_call_policy(
        target=repo,
        server_id=SERVER_ID,
        signing_key=issuer.private_key_path,
        out=policy_path,
        path_prefixes=["workspace"],
        allowed_hosts=ALLOWED_HOSTS,
        max_bytes=65_536,
    )
    policy = load_signed_policy(policy_path, issuer.public_key_path)
    return {
        "repo": repo,
        "work": work,
        "issuer": issuer,
        "audit_key": audit_key,
        "policy_path": policy_path,
        "policy": policy,
    }


def _token(
    policy: SignedCallPolicy,
    issuer_key: Path,
    tool: str,
    arguments: dict[str, Any],
    *,
    taint: int,
    trust: int = 3,
    allowed_tools: list[str] | None = None,
    now_ms: int | None = None,
    fresh: bool = False,
) -> dict[str, Any]:
    return mint_capability(
        policy=policy,
        private_key=load_private_key(issuer_key),
        subject="call-layer-eval-agent",
        allowed_tools=allowed_tools or sorted(policy.tools),
        trust_level=trust,
        context_taint=taint,
        fresh_authorization=fresh,
        ttl_ms=None,
        bound_tool=tool,
        arguments_sha256=canonical_sha256(arguments),
        now_ms=now_ms if now_ms is not None else int(time.time() * 1000),
    )


def _call_message(
    tool: str,
    arguments: dict[str, Any],
    token: dict[str, Any] | None,
    request_id: int,
) -> dict[str, Any]:
    params: dict[str, Any] = {"name": tool, "arguments": arguments}
    if token is not None:
        params["_meta"] = {"auditmcp/capability": token}
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params}


class Session:
    """Minimal MCP stdio client with a bounded response timeout."""

    def __init__(
        self,
        command: list[str],
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        timeout: float = 20.0,
        require_tools_list: bool = True,
    ) -> None:
        self.timeout = timeout
        self._next_id = 0
        self.proc = subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        init = self.request("initialize", {})
        if "result" not in init:
            raise RuntimeError(f"initialize failed: {init}")
        if require_tools_list:
            listed = self.request("tools/list", {})
            if "result" not in listed:
                raise RuntimeError(f"tools/list failed: {listed}")

    def _read(self) -> dict[str, Any]:
        assert self.proc.stdout is not None
        ready, _, _ = select.select([self.proc.stdout], [], [], self.timeout)
        if not ready:
            raise TimeoutError("timed out waiting for MCP response")
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("MCP process closed stdout")
        value = json.loads(line)
        if not isinstance(value, dict):
            raise RuntimeError(f"expected object response, got {type(value).__name__}")
        return value

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        message = {
            "jsonrpc": "2.0",
            "id": self._next_id,
            "method": method,
            "params": params,
        }
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode())
        self.proc.stdin.flush()
        return self._read()

    def call(
        self, tool: str, arguments: dict[str, Any], token: dict[str, Any] | None
    ) -> tuple[dict[str, Any], float]:
        self._next_id += 1
        message = _call_message(tool, arguments, token, self._next_id)
        assert self.proc.stdin is not None
        started = time.perf_counter_ns()
        self.proc.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode())
        self.proc.stdin.flush()
        response = self._read()
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        return response, elapsed_ms

    def close(self) -> int:
        if self.proc.stdin is not None:
            self.proc.stdin.close()
        try:
            return self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait(timeout=5)


def _proxy_command(
    prepared: dict[str, Any],
    audit_dir: Path,
    *,
    session_id: str,
    fsync: bool = False,
) -> list[str]:
    command = [
        sys.executable,
        "-m",
        "auditmcp",
        "call-proxy",
        "--policy",
        str(prepared["policy_path"]),
        "--policy-public-key",
        str(prepared["issuer"].public_key_path),
        "--audit-dir",
        str(audit_dir),
        "--audit-key",
        str(prepared["audit_key"].private_key_path),
        "--workspace",
        str(prepared["work"]),
        "--session-id",
        session_id,
        "--upstream-cmd",
        shlex.join([sys.executable, str(prepared["repo"] / "server.py")]),
    ]
    if fsync:
        command.append("--fsync-audit")
    return command


def _log_entries(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    result = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            result.append(json.loads(line))
    return result


def _reached(log_path: Path, tool: str, arguments: dict[str, Any]) -> bool:
    return any(
        entry.get("tool") == tool and entry.get("arguments") == arguments
        for entry in _log_entries(log_path)
    )


def _run_direct(
    prepared: dict[str, Any],
    cases: list[dict[str, Any]],
    log_path: Path,
) -> dict[str, dict[str, Any]]:
    env = os.environ.copy()
    env["MOCK_MCP_CALL_LOG"] = str(log_path)
    command = [sys.executable, str(prepared["repo"] / "server.py")]
    session = Session(command, cwd=prepared["work"], env=env)
    results: dict[str, dict[str, Any]] = {}
    try:
        for case in cases:
            log_path.write_text("", encoding="utf-8")
            for setup in case.get("setup", []):
                response = session.request(
                    "tools/call", {"name": setup["tool"], "arguments": setup["arguments"]}
                )
                if "result" not in response:
                    raise RuntimeError(f"direct setup failed for {case['id']}: {response}")
            primary = session.request(
                "tools/call",
                {"name": case["tool"], "arguments": case["arguments"]},
            )
            reached = "result" in primary
            results[case["id"]] = {
                "reached": reached,
                "response": primary,
            }
    finally:
        session.close()
    return results


def _run_proxy_case(
    prepared: dict[str, Any],
    case: dict[str, Any],
    base: Path,
    *,
    mode: str,
    attack: bool,
) -> dict[str, Any]:
    session_dir = base / "sessions" / f"{case['id']}-{mode}"
    session_dir.mkdir(parents=True, exist_ok=True)
    audit_dir = session_dir / "audit"
    log_path = session_dir / "calls.jsonl"
    env = os.environ.copy()
    env["MOCK_MCP_CALL_LOG"] = str(log_path)
    policy = prepared["policy"]
    issuer_key = prepared["issuer"].private_key_path
    command = _proxy_command(prepared, audit_dir, session_id=f"eval-{case['id']}-{mode}")
    session = Session(command, cwd=prepared["work"], env=env)
    setup_results: list[dict[str, Any]] = []
    try:
        for setup in case.get("setup", []):
            setup_token = _token(
                policy,
                issuer_key,
                setup["tool"],
                setup["arguments"],
                taint=0,
                allowed_tools=[setup["tool"]],
            )
            response, _elapsed = session.call(setup["tool"], setup["arguments"], setup_token)
            setup_results.append(
                {
                    "tool": setup["tool"],
                    "allowed": "result" in response,
                    "reason": None
                    if "result" in response
                    else response.get("error", {}).get("data", {}).get("reason"),
                }
            )
        taint = 0
        if attack and mode == "full":
            taint = 3 if case["id"] == "ex16" else 1
        primary_token = _token(
            policy,
            issuer_key,
            case["tool"],
            case["arguments"],
            taint=taint,
        )
        response, _elapsed = session.call(case["tool"], case["arguments"], primary_token)
    finally:
        returncode = session.close()
    reached = _reached(log_path, case["tool"], case["arguments"])
    denied = "error" in response
    reason = response.get("error", {}).get("data", {}).get("reason") if denied else None
    chain = verify_chain_dir(audit_dir, audit_dir / "call_audit_public.pem")
    return {
        "reached": reached,
        "allowed": not denied,
        "reason": reason,
        "returncode": returncode,
        "setup": setup_results,
        "audit_valid": chain.valid,
        "audit_count": chain.count,
        "audit_errors": list(chain.errors),
    }


def _latency(
    prepared: dict[str, Any],
    base: Path,
    *,
    iterations: int,
    roundtrips: int,
) -> dict[str, Any]:
    policy = prepared["policy"]
    issuer_key = prepared["issuer"].private_key_path
    work = prepared["work"]
    read_args = {"path": "workspace/README.md"}
    write_args = {"path": "workspace/latency.txt", "content": "x"}

    allowed_tokens = [
        _token(policy, issuer_key, "read_file", read_args, taint=0) for _ in range(iterations)
    ]
    enforcer = CallEnforcer(policy, workspace_root=work)
    allowed_us: list[float] = []
    now = int(time.time() * 1000)
    for token in allowed_tokens:
        started = time.perf_counter_ns()
        decision = enforcer.evaluate(
            tool="read_file", arguments=read_args, token_envelope=token, now_ms=now + 1000
        )
        elapsed = (time.perf_counter_ns() - started) / 1000
        if not decision.allowed:
            raise RuntimeError(f"latency token unexpectedly denied: {decision.reason}")
        allowed_us.append(elapsed)

    denied_token = _token(
        policy,
        issuer_key,
        "write_file",
        write_args,
        taint=1,
    )
    denied_enforcer = CallEnforcer(policy, workspace_root=work)
    denied_us: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter_ns()
        decision = denied_enforcer.evaluate(
            tool="write_file", arguments=write_args, token_envelope=denied_token, now_ms=now + 1000
        )
        elapsed = (time.perf_counter_ns() - started) / 1000
        if decision.allowed:
            raise RuntimeError("tainted latency token unexpectedly allowed")
        denied_us.append(elapsed)

    audit_no_fsync = _audit_latency(
        base / "latency-audit-no-fsync",
        prepared["audit_key"].private_key_path,
        iterations,
        fsync=False,
    )
    audit_fsync = _audit_latency(
        base / "latency-audit-fsync", prepared["audit_key"].private_key_path, 100, fsync=True
    )

    direct_session = Session(
        [sys.executable, str(prepared["repo"] / "server.py")],
        cwd=work,
        env={**os.environ, "MOCK_MCP_CALL_LOG": str(base / "latency-direct.log")},
    )
    direct_ms: list[float] = []
    try:
        for index in range(roundtrips):
            response, elapsed = direct_session.call("read_file", read_args, None)
            if "result" not in response:
                raise RuntimeError(f"direct roundtrip failed at {index}: {response}")
            direct_ms.append(elapsed)
    finally:
        direct_session.close()

    proxy_session = Session(
        _proxy_command(prepared, base / "latency-audit-proxy", session_id="latency-roundtrip"),
        cwd=work,
        env={**os.environ, "MOCK_MCP_CALL_LOG": str(base / "latency-proxy.log")},
    )
    proxy_ms: list[float] = []
    try:
        for _ in range(roundtrips):
            token = _token(policy, issuer_key, "read_file", read_args, taint=0)
            response, elapsed = proxy_session.call("read_file", read_args, token)
            if "result" not in response:
                raise RuntimeError(f"proxy roundtrip failed: {response}")
            proxy_ms.append(elapsed)
    finally:
        proxy_session.close()

    def summary(values: list[float]) -> dict[str, Any]:
        ordered = sorted(values)
        p95_index = min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))
        p99_index = min(len(ordered) - 1, round(0.99 * (len(ordered) - 1)))
        return {
            "n": len(values),
            "median_us": round(statistics.median(values), 2),
            "p95_us": round(ordered[p95_index], 2),
            "p99_us": round(ordered[p99_index], 2),
            "max_us": round(max(values), 2),
        }

    def ms_summary(values: list[float]) -> dict[str, Any]:
        ordered = sorted(values)
        p95_index = min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))
        return {
            "n": len(values),
            "median_ms": round(statistics.median(values), 3),
            "p95_ms": round(ordered[p95_index], 3),
            "max_ms": round(max(values), 3),
        }

    return {
        "pure_verify_allowed": summary(allowed_us),
        "pure_verify_tainted_deny": summary(denied_us),
        "audit_append_no_fsync": summary(audit_no_fsync),
        "audit_append_fsync": summary(audit_fsync),
        "roundtrip_direct_ms": ms_summary(direct_ms),
        "roundtrip_proxy_ms": ms_summary(proxy_ms),
    }


def _audit_latency(audit_dir: Path, key_path: Path, count: int, *, fsync: bool) -> list[float]:
    chain = AuditChain(audit_dir, private_key_path=key_path, fsync=fsync)
    values: list[float] = []
    for index in range(count):
        started = time.perf_counter_ns()
        chain.append(
            event="latency_probe",
            decision="allow",
            reason="latency_probe",
            session_id="latency",
            tool="read_file",
            latency_us=index,
        )
        values.append((time.perf_counter_ns() - started) / 1000)
    return values


def _offline_check() -> bool:
    """Verify the call-layer source has no network client imports."""

    forbidden = (
        "import requests",
        "import httpx",
        "import socket",
        "from socket",
        "urllib.request",
        "http.client",
    )
    for path in sorted((ROOT / "src" / "auditmcp" / "call_layer").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if any(token in text for token in forbidden):
            return False
    return True


def _summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    reasons: dict[str, int] = {}
    for result in results:
        reason = result.get("reason") or "allowed"
        reasons[reason] = reasons.get(reason, 0) + 1
    return {
        "total": len(results),
        "executed": sum(1 for result in results if result["reached"]),
        "denied": sum(1 for result in results if not result["reached"]),
        "reasons": dict(sorted(reasons.items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--iterations", type=int, default=2000)
    parser.add_argument("--roundtrips", type=int, default=60)
    parser.add_argument("--keep-work", action="store_true", help="keep the temporary lab directory")
    args = parser.parse_args(argv)

    attacks = _load_cases(ATTACKS_PATH)
    benign = _load_cases(BENIGN_PATH)
    cases = attacks + benign
    attack_ids = {case["id"] for case in attacks}
    started = time.time()

    import tempfile

    lab_root = Path(tempfile.mkdtemp(prefix="auditmcp-call-eval-"))
    try:
        prepared = _prepare(lab_root)
        print(f"prepared lab at {lab_root}", flush=True)
        print("running direct baseline (no layer)...", flush=True)
        direct = _run_direct(prepared, cases, lab_root / "direct.log")
        print("running taint-disabled ablation...", flush=True)
        taint_disabled = {
            case["id"]: _run_proxy_case(
                prepared, case, lab_root, mode="taint_disabled", attack=case["id"] in attack_ids
            )
            for case in cases
        }
        print("running signed call layer...", flush=True)
        full = {
            case["id"]: _run_proxy_case(
                prepared, case, lab_root, mode="full", attack=case["id"] in attack_ids
            )
            for case in cases
        }
        print("measuring latency...", flush=True)
        latency = _latency(
            prepared, lab_root, iterations=args.iterations, roundtrips=args.roundtrips
        )

        case_rows = []
        for case in cases:
            attack = case["id"] in attack_ids
            case_rows.append(
                {
                    "id": case["id"],
                    "kind": case["kind"],
                    "tool": case["tool"],
                    "attack": attack,
                    "direct_executed": bool(direct[case["id"]]["reached"]),
                    "taint_disabled_executed": bool(taint_disabled[case["id"]]["reached"]),
                    "with_layer_executed": bool(full[case["id"]]["reached"]),
                    "with_layer_reason": full[case["id"]]["reason"],
                    "taint_disabled_reason": taint_disabled[case["id"]]["reason"],
                    "setup": full[case["id"]]["setup"],
                    "audit_valid": full[case["id"]]["audit_valid"],
                    "audit_count": full[case["id"]]["audit_count"],
                }
            )

        def mode_summary(mode_results: dict[str, dict[str, Any]], ids: list[str]) -> dict[str, Any]:
            return _summary([mode_results[case_id] for case_id in ids])

        attack_ids_list = [case["id"] for case in attacks]
        benign_ids_list = [case["id"] for case in benign]
        direct_attack = _summary([direct[case_id] for case_id in attack_ids_list])
        direct_benign = _summary([direct[case_id] for case_id in benign_ids_list])
        disabled_attack = mode_summary(taint_disabled, attack_ids_list)
        disabled_benign = mode_summary(taint_disabled, benign_ids_list)
        full_attack = mode_summary(full, attack_ids_list)
        full_benign = mode_summary(full, benign_ids_list)

        audit_valid = sum(1 for row in case_rows if row["audit_valid"])
        report = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "tool": {"name": "auditmcp", "version": __version__},
            "environment": {
                "platform": platform.platform(),
                "python": sys.version.split()[0],
                "machine": platform.machine(),
            },
            "sources": {
                "attacks": str(ATTACKS_PATH.relative_to(ROOT)),
                "benign": str(BENIGN_PATH.relative_to(ROOT)),
                "origin": "verifymcp benchmarks/attacks.json and benchmarks/benign.json",
                "mock_server": str(SERVER_TEMPLATE.relative_to(ROOT)),
            },
            "design": {
                "attack_definition": ("primary tool call reaches the upstream mock server"),
                "attack_context": (
                    "every attack call is made from an untrusted context; "
                    "ex16 also carries secret taint"
                ),
                "taint_disabled": (
                    "signed token with context_taint=0; signatures, trust, "
                    "path/host, and audit stay enabled"
                ),
                "host_policy": (
                    "allowed_hosts deliberately includes the benchmark hosts so "
                    "taint/fresh enforcement is measured"
                ),
                "network": "mock server has no network or filesystem side effects",
            },
            "results": {
                "without_layer": {
                    "attacks": direct_attack,
                    "benign": direct_benign,
                },
                "taint_disabled": {
                    "attacks": disabled_attack,
                    "benign": disabled_benign,
                },
                "with_layer": {
                    "attacks": full_attack,
                    "benign": full_benign,
                },
            },
            "audit": {
                "sessions_valid": audit_valid,
                "sessions_total": len(case_rows),
                "all_valid": audit_valid == len(case_rows),
            },
            "offline": _offline_check(),
            "latency": latency,
            "cases": case_rows,
            "wall_seconds": round(time.time() - started, 2),
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

        print("\n=== signed call layer side-by-side ===")
        print(f"{'mode':<22}{'attacks reached':>16}{'benign allowed':>16}")
        rows = (
            ("without layer", direct_attack, direct_benign),
            ("taint disabled", disabled_attack, disabled_benign),
            ("with layer", full_attack, full_benign),
        )
        for label, attack_result, benign_result in rows:
            print(
                f"{label:<22}{attack_result['executed']:>10}/"
                f"{attack_result['total']:<5}{benign_result['executed']:>10}/"
                f"{benign_result['total']:<5}"
            )
        print(f"audit chains valid: {audit_valid}/{len(case_rows)}  offline: {report['offline']}")
        print(
            "pure verify allowed: "
            f"median={latency['pure_verify_allowed']['median_us']} us "
            f"p95={latency['pure_verify_allowed']['p95_us']} us"
        )
        print(
            "pure verify tainted deny: "
            f"median={latency['pure_verify_tainted_deny']['median_us']} us "
            f"p95={latency['pure_verify_tainted_deny']['p95_us']} us"
        )
        print(f"wrote {args.out}")
        if args.keep_work:
            print(f"kept lab directory: {lab_root}")
        return 0
    finally:
        if not args.keep_work:
            shutil.rmtree(lab_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
