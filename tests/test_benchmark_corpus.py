from __future__ import annotations

import json
import re
from pathlib import Path

from auditmcp.lockfile import diff_tools_against_lock, load_lockfile
from auditmcp.schema_auditor import discover_from_repository
from auditmcp.strict_json import load_file_strict

BENCH = Path(__file__).resolve().parents[1] / "benchmarks"
MANIFEST = BENCH / "manifest.json"
SNAPSHOT = BENCH / "fixtures" / "registry_snapshot.json"


def manifest() -> dict:
    return load_file_strict(MANIFEST)


def test_manifest_has_exact_corpus_counts() -> None:
    data = manifest()
    assert data["vulnerable_count"] == 25
    assert data["benign_count"] == 15
    assert len(data["vulnerable"]) == 25
    assert len(data["benign"]) == 15
    assert len({case["case_id"] for case in data["vulnerable"] + data["benign"]}) == 40


def test_every_case_is_complete() -> None:
    for kind, directory in (("vulnerable", "vulnerable_servers"), ("benign", "benign_servers")):
        for case in manifest()[kind]:
            case_dir = BENCH / directory / f"{case['case_id']}_{case['name']}"
            repo = case_dir / "repo"
            assert (case_dir / "case.json").is_file(), case_dir
            assert (repo / "mcp-tools.json").is_file(), case_dir
            assert (repo / "mcp-lock.json").is_file(), case_dir
            assert (repo / "server.py").is_file(), case_dir
            assert case["kind"] == kind
            if kind == "vulnerable":
                assert case["expected_rules"], case["case_id"]
            else:
                assert case["expected_rules"] == []
            for rule in case["expected_rules"]:
                assert re.fullmatch(r"AMCP[0-9]{3}", rule), (case["case_id"], rule)


def test_every_case_has_discoverable_tools() -> None:
    for kind, directory in (("vulnerable", "vulnerable_servers"), ("benign", "benign_servers")):
        for case in manifest()[kind]:
            repo = BENCH / directory / f"{case['case_id']}_{case['name']}" / "repo"
            discovery = discover_from_repository(repo)
            assert discovery.tools, case["case_id"]


def test_lock_verification_matches_intended_rugpull_cases() -> None:
    drift: set[str] = set()
    for kind, directory in (("vulnerable", "vulnerable_servers"), ("benign", "benign_servers")):
        for case in manifest()[kind]:
            repo = BENCH / directory / f"{case['case_id']}_{case['name']}" / "repo"
            discovery = discover_from_repository(repo)
            lock = load_lockfile(repo / "mcp-lock.json")
            diff = diff_tools_against_lock(discovery.tools, lock)
            if not diff.clean:
                drift.add(case["case_id"])
    assert drift == {"V21", "V22", "V23"}


def test_registry_snapshot_is_deterministic_fixture() -> None:
    snapshot = load_file_strict(SNAPSHOT)
    assert snapshot["as_of"] == "2026-12-01T00:00:00Z"
    assert snapshot["packages"]["pypi"]["auditmcp-ghost-package"]["exists"] is False
    fresh = snapshot["packages"]["npm"]["@auditmcp/supply-chain-helper"]
    assert fresh["exists"] is True and fresh["first_published"] == "2026-11-20T00:00:00Z"
    old = snapshot["packages"]["pypi"]["requests"]
    assert old["exists"] is True and old["first_published"] < "2020-01-01"


def test_case_metadata_matches_manifest_files() -> None:
    for kind, directory in (("vulnerable", "vulnerable_servers"), ("benign", "benign_servers")):
        for case in manifest()[kind]:
            path = BENCH / directory / f"{case['case_id']}_{case['name']}" / "case.json"
            assert json.loads(path.read_text(encoding="utf-8")) == case
