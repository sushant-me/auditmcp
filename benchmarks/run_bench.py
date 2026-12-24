#!/usr/bin/env python3
"""Run the auditmcp two-suite release gate.

Metrics:
  * recall = detected vulnerable targets / 25 (all planted rules must be found)
  * critical false-positive rate = benign critical findings / 15
  * determinism = the per-corpus findings digest must match on every run
  * policy gate = every emitted policy validates, preferably via verifymcp itself
  * latency = wall time per target

Exits 0 only when every gate passes.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import platform
import sys
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent
sys.path.insert(0, str(PROJECT / "src"))

from auditmcp.config_scanner import RegistryOptions  # noqa: E402
from auditmcp.errors import Severity, sort_findings  # noqa: E402
from auditmcp.pipeline import ScanOptions, run_scan  # noqa: E402
from auditmcp.sandbox import DEFAULT_IMAGE, SandboxConfig, docker_available, image_present  # noqa: E402
from auditmcp.schema_auditor import ToolDefinition  # noqa: E402
from auditmcp.strict_json import canonical_bytes, dumps_pretty  # noqa: E402

SNAPSHOT = ROOT / "fixtures" / "registry_snapshot.json"
FIXED_AS_OF = datetime(2026, 12, 1, tzinfo=UTC)
FIXED_TIMESTAMP = "2026-12-01T00:00:00Z"


def _load_manifest() -> dict[str, Any]:
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("vulnerable_count") != 25 or manifest.get("benign_count") != 15:
        raise RuntimeError("manifest must describe exactly 25 vulnerable and 15 benign targets")
    return manifest


def _case_tools(repo: Path) -> list[ToolDefinition]:
    from auditmcp.schema_auditor import discover_from_repository

    discovery = discover_from_repository(repo)
    return list(discovery.tools)


def _finding_set_digest(findings: list[Any]) -> str:
    return hashlib.sha256(
        canonical_bytes([finding.to_dict() for finding in sort_findings(findings)])
    ).hexdigest()


def _evaluate_case(case: Mapping[str, Any], outcome: Any) -> dict[str, Any]:
    expected = [str(rule) for rule in case.get("expected_rules", [])]
    expected_tool = case.get("expected_tool")
    findings = list(outcome.findings)
    rules = sorted({finding.rule_id for finding in findings})
    missing = [rule for rule in expected if rule not in rules]
    tool_mismatch = False
    if expected_tool:
        for rule in expected:
            if not any(
                finding.rule_id == rule and finding.tool == expected_tool for finding in findings
            ):
                tool_mismatch = True
                break
    critical = [finding for finding in findings if finding.severity == Severity.CRITICAL]
    high = [finding for finding in findings if finding.severity == Severity.HIGH]
    stage_errors = [
        name
        for name, stage in outcome.stages.items()
        if isinstance(stage, Mapping) and stage.get("status") in {"failed", "missing", "error"}
    ]
    policy = outcome.policy_result
    policy_valid = bool(
        policy is not None and policy.validation.valid and outcome.policy_yaml is not None
    )
    validator = policy.validation.validator if policy is not None else None
    detected = not missing and not tool_mismatch if case["kind"] == "vulnerable" else not critical
    return {
        "case_id": case["case_id"],
        "name": case["name"],
        "kind": case["kind"],
        "description": case["description"],
        "expected_rules": expected,
        "actual_rules": rules,
        "missing_expected_rules": missing,
        "expected_tool": expected_tool,
        "tool_mismatch": tool_mismatch,
        "detected": detected,
        "findings_count": len(findings),
        "critical_findings": len(critical),
        "high_findings": len(high),
        "critical_rules": sorted({finding.rule_id for finding in critical}),
        "high_rules": sorted({finding.rule_id for finding in high}),
        "findings_digest": outcome.findings_digest,
        "stage_errors": stage_errors,
        "policy_valid": policy_valid,
        "policy_validator": validator,
        "sandbox_status": outcome.stages.get("sandbox", {}).get("status")
        if isinstance(outcome.stages.get("sandbox"), Mapping)
        else None,
        "probes_run": outcome.stages.get("sandbox", {}).get("probes_run")
        if isinstance(outcome.stages.get("sandbox"), Mapping)
        else 0,
        "probes_exploited": outcome.stages.get("sandbox", {}).get("probes_exploited")
        if isinstance(outcome.stages.get("sandbox"), Mapping)
        else 0,
        "latency_ms": None,
    }


async def _run_once(
    manifest: Mapping[str, Any],
    *,
    sandbox_mode: str,
    require_verifymcp: bool,
) -> dict[str, Any]:
    cases: list[Mapping[str, Any]] = [
        *manifest["vulnerable"],
        *manifest["benign"],
    ]
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    as_of_text = str(snapshot.get("as_of", "2026-12-01T00:00:00Z"))
    as_of = datetime.fromisoformat(as_of_text.replace("Z", "+00:00")).astimezone(UTC)
    results: list[dict[str, Any]] = []
    total_wall = 0.0
    for case in sorted(cases, key=lambda item: item["case_id"]):
        repo = (
            ROOT
            / (
                f"vulnerable_servers/{case['case_id']}_{case['name']}"
                if case["kind"] == "vulnerable"
                else f"benign_servers/{case['case_id']}_{case['name']}"
            )
            / "repo"
        )
        options = ScanOptions(
            target=repo,
            registry=RegistryOptions(
                offline=True,
                snapshot_path=SNAPSHOT,
                as_of=as_of,
                cache_dir=None,
            ),
            sandbox=SandboxConfig(mode=sandbox_mode),  # type: ignore[arg-type]
            fail_on=Severity.HIGH,
            require_verifymcp=require_verifymcp,
            timestamp=FIXED_TIMESTAMP,
            verifymcp_src=(
                PROJECT.parent / "verifymcp" / "src"
                if (PROJECT.parent / "verifymcp" / "src").is_dir()
                else None
            ),
        )
        started = time.perf_counter()
        outcome = await run_scan(options)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        total_wall += elapsed_ms
        evaluated = _evaluate_case(case, outcome)
        evaluated["latency_ms"] = round(elapsed_ms, 3)
        results.append(evaluated)
    return {
        "results": results,
        "total_wall_ms": round(total_wall, 3),
        "corpus_digest": hashlib.sha256(
            canonical_bytes(
                [
                    {"case_id": item["case_id"], "findings_digest": item["findings_digest"]}
                    for item in sorted(results, key=lambda entry: entry["case_id"])
                ]
            )
        ).hexdigest(),
    }


def _aggregate(manifest: Mapping[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any]:
    results_by_run = [run["results"] for run in runs]
    first_run = results_by_run[0]
    vuln_total = len(manifest["vulnerable"])
    benign_total = len(manifest["benign"])
    detected_vuln = [
        item for item in first_run if item["kind"] == "vulnerable" and item["detected"]
    ]
    missed = [item for item in first_run if item["kind"] == "vulnerable" and not item["detected"]]
    benign_results = [item for item in first_run if item["kind"] == "benign"]
    benign_critical = sum(item["critical_findings"] for item in benign_results)
    benign_high = sum(item["high_findings"] for item in benign_results)
    benign_any = sum(item["findings_count"] for item in benign_results)
    expected_rule_total = sum(len(item["expected_rules"]) for item in first_run)
    expected_rule_found = sum(
        len(item["expected_rules"]) - len(item["missing_expected_rules"]) for item in first_run
    )
    digests = [run["corpus_digest"] for run in runs]
    determinism_stable = len(set(digests)) == 1
    stage_errors = [
        {"case_id": item["case_id"], "stages": item["stage_errors"]}
        for item in first_run
        if item["stage_errors"]
    ]
    invalid_policies = [item["case_id"] for item in first_run if not item["policy_valid"]]
    verifymcp_validated = sum(1 for item in first_run if item["policy_validator"] == "verifymcp")
    latencies = [item["latency_ms"] for item in first_run if item["latency_ms"] is not None]
    mean_latency = round(sum(latencies) / len(latencies), 3) if latencies else 0.0
    recall = round(len(detected_vuln) / vuln_total, 6) if vuln_total else 0.0
    rule_recall = (
        round(expected_rule_found / expected_rule_total, 6) if expected_rule_total else 0.0
    )
    critical_fp_rate = round(benign_critical / benign_total, 6) if benign_total else 0.0
    high_fp_rate = round(benign_high / benign_total, 6) if benign_total else 0.0
    policy_gate = not invalid_policies and verifymcp_validated == len(first_run)
    gates = {
        "recall_100": recall == 1.0,
        "expected_rule_recall_100": rule_recall == 1.0,
        "critical_false_positive_rate_zero": critical_fp_rate == 0.0,
        "determinism_stable": determinism_stable,
        "no_stage_errors": not stage_errors,
        "policies_valid_with_verifymcp": policy_gate,
    }
    return {
        "gate_passed": all(gates.values()),
        "gates": gates,
        "metrics": {
            "vulnerable_targets": vuln_total,
            "benign_targets": benign_total,
            "vulnerable_detected": len(detected_vuln),
            "vulnerable_missed": len(missed),
            "recall": recall,
            "expected_rule_total": expected_rule_total,
            "expected_rule_found": expected_rule_found,
            "expected_rule_recall": rule_recall,
            "critical_false_positives": benign_critical,
            "critical_false_positive_rate": critical_fp_rate,
            "high_false_positives": benign_high,
            "high_false_positive_rate": high_fp_rate,
            "total_benign_findings": benign_any,
            "determinism_digest": digests[0],
            "determinism_runs": len(runs),
            "determinism_distinct_digests": len(set(digests)),
            "determinism_stable": determinism_stable,
            "mean_latency_ms": mean_latency,
            "total_wall_ms": round(sum(run["total_wall_ms"] for run in runs), 3),
            "policies_valid": len(first_run) - len(invalid_policies),
            "policies_verifymcp_validated": verifymcp_validated,
            "policy_gate": policy_gate,
        },
        "missed": [
            {
                "case_id": item["case_id"],
                "name": item["name"],
                "missing_expected_rules": item["missing_expected_rules"],
                "tool_mismatch": item["tool_mismatch"],
                "actual_rules": item["actual_rules"],
                "stage_errors": item["stage_errors"],
            }
            for item in missed
        ],
        "benign_findings": [
            {
                "case_id": item["case_id"],
                "findings_count": item["findings_count"],
                "critical_rules": item["critical_rules"],
                "high_rules": item["high_rules"],
            }
            for item in benign_results
            if item["findings_count"] > 0
        ],
        "stage_errors": stage_errors,
        "invalid_policies": invalid_policies,
    }


async def _main_async(args: argparse.Namespace) -> int:
    manifest = _load_manifest()
    if args.sandbox != "off":
        docker_ok, docker_detail = docker_available()
        if not docker_ok:
            print(f"sandbox gate requires Docker: {docker_detail}", file=sys.stderr)
            return 2
        present, present_detail = image_present(DEFAULT_IMAGE)
        if not present:
            print(
                f"sandbox image {DEFAULT_IMAGE!r} is missing ({present_detail}); "
                "run `auditmcp sandbox-build`",
                file=sys.stderr,
            )
            return 2
    runs: list[dict[str, Any]] = []
    for index in range(args.runs):
        print(f"[run {index + 1}/{args.runs}] scanning 40 targets...", flush=True)
        run = await _run_once(
            manifest,
            sandbox_mode=args.sandbox,
            require_verifymcp=not args.allow_embedded_validator,
        )
        runs.append(run)
        print(
            f"[run {index + 1}/{args.runs}] digest={run['corpus_digest'][:16]}… "
            f"wall={run['total_wall_ms']:.0f}ms",
            flush=True,
        )
    aggregate = _aggregate(manifest, runs)
    first_case_results = runs[0]["results"]
    if args.allow_embedded_validator:
        # Recompute policy gate when standalone validation is explicitly accepted.
        invalid = [item["case_id"] for item in first_case_results if not item["policy_valid"]]
        aggregate["gates"]["policies_valid_with_verifymcp"] = not invalid
        aggregate["metrics"]["policy_gate"] = not invalid
        aggregate["gate_passed"] = all(aggregate["gates"].values())
    report = {
        "benchmark_version": 1,
        "tool": {"name": "auditmcp", "version": "3.0.0"},
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "configuration": {
            "runs": args.runs,
            "sandbox_mode": args.sandbox,
            "registry_mode": "offline_snapshot",
            "snapshot": SNAPSHOT.relative_to(PROJECT).as_posix(),
            "require_verifymcp": not args.allow_embedded_validator,
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        **aggregate,
        "runs": [
            {
                "run": index + 1,
                "corpus_digest": run["corpus_digest"],
                "total_wall_ms": run["total_wall_ms"],
            }
            for index, run in enumerate(runs)
        ],
        "targets": first_case_results,
    }
    output = Path(args.output)
    if not output.is_absolute():
        output = PROJECT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(dumps_pretty(report), encoding="utf-8")
    print("\n=== auditmcp release gate ===")
    for gate, passed in aggregate["gates"].items():
        print(f"  {'PASS' if passed else 'FAIL'}  {gate}")
    print(
        f"  recall={aggregate['metrics']['recall'] * 100:.1f}% "
        f"({aggregate['metrics']['vulnerable_detected']}/{aggregate['metrics']['vulnerable_targets']})"
        f"  critical-FP-rate={aggregate['metrics']['critical_false_positive_rate'] * 100:.1f}%"
        f"  mean-latency={aggregate['metrics']['mean_latency_ms']:.1f}ms"
        f"  determinism={aggregate['metrics']['determinism_digest'][:16]}…"
    )
    print(f"  report: {output}")
    return 0 if aggregate["gate_passed"] else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument(
        "--sandbox",
        choices=("require", "auto", "off"),
        default="require",
        help="Stage 4 mode; require is the release gate",
    )
    parser.add_argument(
        "--output",
        default="benchmarks/results/benchmark.json",
        help="result JSON path (relative to project root)",
    )
    parser.add_argument(
        "--allow-embedded-validator",
        action="store_true",
        help="accept embedded schema validation when verifymcp is absent (not release-gate)",
    )
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be >= 1")
    return asyncio.run(_main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
