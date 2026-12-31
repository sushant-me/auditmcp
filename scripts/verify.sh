#!/usr/bin/env bash
# Full local verification gate for auditmcp v4.0.0.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "==> syncing locked environment"
uv sync --group dev --locked

echo "==> formatting, linting, strict typing"
uv run ruff format --check .
uv run ruff check .
uv run mypy src/auditmcp

echo "==> building hardened sandbox image"
uv run auditmcp sandbox-build

echo "==> tests (unit, CLI, Docker integration)"
uv run pytest

echo "==> 100,000-case deterministic stress campaign"
uv run python scripts/stress_100k.py

echo "==> 3-run 25-vulnerable / 15-benign release gate"
uv run python benchmarks/run_bench.py --runs 3

echo "==> signed call layer side-by-side evaluation"
uv run python benchmarks/call_layer/run_eval.py --out benchmarks/results/call-layer.json

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "==> end-to-end CLI scan of benign combined fixture"
uv run auditmcp scan \
  benchmarks/benign_servers/B15_safe_combined_repo/repo \
  --out "${tmpdir}/out" \
  --offline \
  --registry-snapshot benchmarks/fixtures/registry_snapshot.json \
  --sandbox require \
  --fail-on high \
  --require-verifymcp \
  --timestamp "2026-12-01T00:00:00Z"

echo "==> verifymcp schema validation of the emitted policy"
uv run auditmcp verify-policy "${tmpdir}/out/verifymcp.yaml" --require-verifymcp

echo "==> HTML report smoke check"
test -s "${tmpdir}/out/report.html"
grep -q "auditmcp report" "${tmpdir}/out/report.html"

echo "==> documentation consistency check"
uv run python scripts/check_docs_consistency.py

echo "==> offline Ed25519 attestation verification"
uv run auditmcp verify-attestation \
  "${tmpdir}/out/attestation.json" \
  --public-key "${tmpdir}/out/ed25519_public.pem" \
  --report "${tmpdir}/out/report.json" \
  --html "${tmpdir}/out/report.html" \
  --sarif "${tmpdir}/out/sarif.json" \
  --policy "${tmpdir}/out/verifymcp.yaml"

echo "==> package build"
uv build --out-dir "${tmpdir}/dist"
ls -lh "${tmpdir}/dist"

echo "ALL VERIFICATION GATES PASSED"
