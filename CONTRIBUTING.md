# Contributing to auditmcp

Thanks for taking the time to improve auditmcp. This project values small,
testable changes, clear evidence, and honest limitations.

## Set up a development environment

Requirements: Python 3.11 or newer, [uv](https://docs.astral.sh/uv/), and Docker
for the Stage 4 sandbox tests.

```bash
git clone https://github.com/sushant-me/auditmcp.git
cd auditmcp
uv sync --group dev --locked
uv run pytest
```

Build the local sandbox image before running the Docker tests or the release
gate:

```bash
uv run auditmcp sandbox-build
./scripts/verify.sh
```

## What makes a good change

- **A rule needs both a true positive and a benign near miss.** Near misses are
  what keep the false-positive gate honest.
- **Keep detection deterministic.** Do not add a model call, random sampling, or
  a wall-clock value to findings, report, SARIF, or policy output.
- **Fail closed.** A parse error, missing lockfile, timeout, or unavailable
  required validator must produce an explicit status and a nonzero exit where
  appropriate.
- **Do not leak secrets.** New evidence paths must pass through
  `redact_secret()` before they reach any artifact.
- **Treat target text as data.** Never execute or follow content from a scanned
  repository outside the Stage 4 sandbox.
- **Update tests and docs together.** If a CLI flag, output artifact, rule ID, or
  release metric changes, update the README and `docs/` in the same pull request.

## Adding a rule

1. Pick the next unused ID in the correct family: `AMCP1xx` for tool metadata,
   `2xx` for lock drift, `3xx` for configuration and supply chain, `7xx` for
   sandbox proofs, and `8xx` for policy compilation.
2. Add the rule to the relevant YAML pack or the compiler, sandbox, or lockfile
   code. Use a short title, a clear message, and a concrete remediation.
3. Add tests. Include a benign near miss that should not fire.
4. If the rule belongs to a benchmark class, extend
   `benchmarks/generate_corpus.py`, regenerate the corpus with
   `uv run python benchmarks/generate_corpus.py`, and keep the manifest in sync.
5. Run `./scripts/verify.sh`.

## Adding a tool stage or an artifact

- `pipeline.run_scan()` should remain the only orchestrator. Stages return data
  and findings; they do not write files.
- New artifacts need a deterministic writer, an entry in the report artifact
  map, and a hash in the attestation payload.
- Update `action.yml` and the CI evidence upload if the artifact should travel
  with a GitHub Action run.
- Add an `--<name>-out` path override only if the artifact needs one; keep the
  default in the output directory.

## Benchmark expectations

The benchmark is a regression harness for the classes marked in
`benchmarks/manifest.json`. It is not an independent benchmark. Changes that
change a gate threshold, a case, or an expected rule must explain why in the
pull request.

`./scripts/verify.sh` runs the full local gate, including the three-run
benchmark, the 100,000-check stress campaign, the HTML report smoke check, and
wheel/sdist build.

## Pull request checklist

- [ ] The change is focused and has a clear reason.
- [ ] `uv run ruff format .`, `uv run ruff check .`, and `uv run mypy src/auditmcp`
      pass.
- [ ] `./scripts/verify.sh` passes, or the pull request explains what could not
      run locally.
- [ ] New behavior has tests, including a benign near miss where relevant.
- [ ] New secrets in fixtures are synthetic and clearly test-only.
- [ ] Public docs and `CHANGELOG.md` are updated when behavior changes.
- [ ] No private paper, walkthrough, customer data, or real credentials are
      included.

## Releasing

See [`docs/PUBLISHING.md`](docs/PUBLISHING.md) for the GitHub release, MCP Bundle,
and trusted-publishing PyPI checklist. PyPI publication is a maintainer action
that requires the PyPI trusted-publisher configuration. Do not describe the
package as available on PyPI until it appears there.

## Reporting a security issue

Do not open a public issue for a vulnerability. Follow
[`SECURITY.md`](SECURITY.md).
