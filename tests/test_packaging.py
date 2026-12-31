from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_action_yaml_is_valid_and_uses_pinned_external_actions() -> None:
    data = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert data["runs"]["using"] == "composite"
    assert "target" in data["inputs"]
    assert "fail-on" in data["inputs"]
    assert "outputs" in data
    for step in data["runs"]["steps"]:
        uses = step.get("uses")
        if uses:
            assert re.search(r"@[0-9a-f]{40}\b", uses), f"external action is not SHA-pinned: {uses}"


def test_action_passes_inputs_through_environment_not_interpolation() -> None:
    data = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    scan = next(step for step in data["runs"]["steps"] if step.get("id") == "scan")
    run_script = scan["run"]
    assert "${{" not in run_script
    env = scan["env"]
    assert env["INPUT_TARGET"] == "${{ inputs.target }}"
    assert env["INPUT_OUTPUT_DIR"] == "${{ inputs.output-dir }}"
    assert "--fail-on" in run_script
    assert "--sandbox" in run_script


def test_action_never_uploads_private_key() -> None:
    data = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    upload_steps = [
        step for step in data["runs"]["steps"] if "upload-artifact" in step.get("uses", "")
    ]
    assert len(upload_steps) == 1
    paths = upload_steps[0]["with"]["path"]
    assert "report.json" in paths
    assert "report.html" in paths
    assert "attestation.json" in paths
    assert "ed25519_public.pem" in paths
    assert "private" not in paths
    assert "/keys/" not in paths


def test_sarif_upload_has_permission_guidance_and_pinned_action() -> None:
    data = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    sarif_steps = [step for step in data["runs"]["steps"] if "upload-sarif" in step.get("uses", "")]
    assert len(sarif_steps) == 1
    assert re.search(r"@[0-9a-f]{40}\b", sarif_steps[0]["uses"])
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "security-events: write" in readme


def test_ci_workflow_is_pinned_and_has_no_pull_request_target() -> None:
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    assert "pull_request_target" not in text
    assert data["permissions"] == {"contents": "read"}
    for step in data["jobs"]["verify"]["steps"]:
        uses = step.get("uses")
        if uses:
            assert re.search(r"@[0-9a-f]{40}\b", uses), uses
    assert "run_bench.py --runs 3" in text
    assert "--require-verifymcp" in text


def test_release_workflow_and_product_files_are_present() -> None:
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    data = yaml.safe_load(release)
    assert data["permissions"]["contents"] == "write"
    for step in data["jobs"]["release"]["steps"]:
        uses = step.get("uses")
        if uses:
            assert re.search(r"@[0-9a-f]{40}\b", uses), uses
    assert "uv build" in release
    assert "build_portable.sh" in release
    assert "gh release upload" in release
    for name in (
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/pull_request_template.md",
        "examples/quickstart/mcp-tools.json",
        "examples/quickstart/mcp-lock.json",
        "examples/github-action/audit.yml",
        "docs/assets/report-preview.png",
    ):
        assert (ROOT / name).is_file(), name


def test_pyproject_packages_rules_vendor_and_dockerfile() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'name = "auditmcp"' in text
    assert 'version = "4.2.1"' in text
    assert '"rules" = "auditmcp/rules"' in text
    assert '"vendor/verifymcp" = "auditmcp/_vendor/verifymcp"' in text
    assert '"docker/Dockerfile.sandbox" = "auditmcp/rules/Dockerfile.sandbox"' in text
    assert "z3-solver" in text
    assert "mcp>=2.4.0,<3" in text
    assert (ROOT / "scripts" / "stress_100k.py").is_file()


def test_sandbox_dockerfile_pins_runtime_and_user() -> None:
    text = (ROOT / "docker" / "Dockerfile.sandbox").read_text(encoding="utf-8")
    assert "FROM python:3.11-slim" in text
    assert 'pip install --no-cache-dir "mcp==2.4.0"' in text
    assert "USER 65534:65534" in text


def test_benchmark_results_match_release_gate() -> None:
    result = json.loads((ROOT / "benchmarks" / "results" / "benchmark.json").read_text())
    assert result["gate_passed"] is True
    assert all(result["gates"].values())
    metrics = result["metrics"]
    assert metrics["recall"] == 1.0
    assert metrics["expected_rule_recall"] == 1.0
    assert metrics["critical_false_positive_rate"] == 0.0
    assert metrics["high_false_positive_rate"] == 0.0
    assert metrics["determinism_stable"] is True
    assert metrics["determinism_runs"] >= 3
    assert metrics["determinism_distinct_digests"] == 1
    assert metrics["policies_valid"] == 40
    assert metrics["policies_verifymcp_validated"] == 40
    assert metrics["vulnerable_targets"] == 25
    assert metrics["benign_targets"] == 15


def test_readme_documents_limitations_and_commands() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    for phrase in (
        "Honest limitations",
        "auditmcp lock",
        "auditmcp scan",
        "verify-attestation",
        "fail_mode: closed",
    ):
        assert phrase in text
    assert "No LLM" in text or "no LLM" in text.lower() or "zero LLM" in text


def test_license_is_apache_and_security_policy_exists() -> None:
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0" in license_text
    assert "Apache-2.0" in (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Reporting a vulnerability" in (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    cff = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert cff["version"] == "4.2.1"
    assert cff["license"] == "Apache-2.0"
    assert cff["authors"][0]["family-names"] == "Poudel"
