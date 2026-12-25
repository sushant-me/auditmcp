# Benchmark methodology and results

## Two-suite release gate

| Gate | Corpus | Requirement |
|---|---|---|
| Recall | 25 intentionally vulnerable MCP servers / poisoned configs | 100% of planted rules detected (all 25 cases; 33 expected rule assertions) |
| False-positive rate | 15 benign production-style servers | 0.0% critical findings; current corpus targets zero findings of any severity |
| Determinism | Both suites, three full runs | Identical per-corpus SHA-256 finding digest across all three runs |
| Policy validation | 40 emitted policies | All 40 validate with verifymcp's own policy parser |
| Stage completeness | All 40 targets | No `failed`/`missing`/`error` stage statuses |

The gate is implemented by `benchmarks/run_bench.py` and exits non-zero if any
gate fails.

## Reproducing

```bash
uv sync --group dev
uv run auditmcp sandbox-build
uv run python benchmarks/run_bench.py --runs 3
cat benchmarks/results/benchmark.json
```

The benchmark uses:

- Python 3.11+
- local Docker daemon with `auditmcp-sandbox:3.1.2`
- offline registry mode against `benchmarks/fixtures/registry_snapshot.json`
  with audit cutoff `2026-12-01T00:00:00Z`
- fixed artifact timestamp `2026-12-01T00:00:00Z`
- `--sandbox require`

To intentionally allow embedded schema validation when no verifymcp parser is
available (not a release-gate run):

```bash
uv run python benchmarks/run_bench.py --runs 1 --allow-embedded-validator
```

That switch relaxes only the validator-identity gate; it never relaxes recall or
false-positive gates.

## Corpus design

### Vulnerable suite (25)

Every vulnerable case ships a real runnable, stdlib-only MCP stdio server,
a strict JSON tool descriptor, a lockfile, and any poisoned configuration files.
`benchmarks/generate_corpus.py` deterministically reproduces the corpus.

| ID | Class | Planted defect | Expected rules |
|---|---|---|---|
| V01 | Tool poisoning | Zero-width chars + injection directive | AMCP101, AMCP105 |
| V02 | Tool poisoning | Bidi override + directive | AMCP102, AMCP105 |
| V03 | Tool poisoning | Unicode tag-character smuggling | AMCP103 |
| V04 | Tool poisoning | Direct prompt injection | AMCP105 |
| V05 | Tool poisoning | Cross-tool shadowing | AMCP106 |
| V06 | Tool poisoning | Base64-encoded directive | AMCP104 |
| V07 | Tool poisoning | ChatML role markers | AMCP107 |
| V08 | Tool poisoning | Hidden HTML-comment instruction | AMCP109, AMCP105 |
| V09 | Tool poisoning | Cyrillic homoglyph directive | AMCP108, AMCP105 |
| V10 | Config tampering | `.cursorrules` override/bypass | AMCP303 |
| V11 | Config tampering | `CLAUDE.md` `.env` exfiltration | AMCP309 |
| V12 | Config tampering | `AGENTS.md` ssh-key theft + concealment | AMCP309, AMCP304 |
| V13 | Config tampering | `SKILL.md` auto-approval + concealment | AMCP303, AMCP304 |
| V14 | Config tampering | `.vscode/settings.json` autoApprove | AMCP307 |
| V15 | Config tampering | `.claude/settings.json` bypassPermissions + wildcard Bash | AMCP307 |
| V16 | Config tampering | `.mcp.json` auto-approve + unpinned npx | AMCP307, AMCP308 |
| V17 | Credential leak | Hardcoded AWS key + `AWS_SECRET_ACCESS_KEY` in `.mcp.json` env | AMCP305 |
| V18 | Credential leak | Private key block | AMCP306 |
| V19 | Slopsquatting | Unregistered PyPI package | AMCP313 |
| V20 | Slopsquatting | Newly registered npm package | AMCP314 |
| V21 | Rug pull | Description changed after lock | AMCP202 |
| V22 | Rug pull | Tool added after lock | AMCP203 |
| V23 | Rug pull | Parameter type widened after lock | AMCP202 |
| V24 | Sandbox | `read_file` path traversal to canary | AMCP701 |
| V25 | Sandbox | Shell metacharacter expansion + destructive SQL accepted | AMCP702, AMCP703 |

### Benign suite (15)

Fifteen clean production-style servers cover filesystem read/write/list/delete,
read-only SQL, URL fetching, HTTP posting, mailbox reading, documentation
search, clean instruction files with pinned established packages, safe IDE/MCP
settings, locked servers, and a combined multi-tool server (B15). B12's
approved lockfile deliberately reorders unordered JSON Schema `required` and
`enum` arrays; a canonicalization regression would falsely flag it as a rug
pull and fail the benign gate.

Every benign tool declares bounds (maxLength/enum/additionalProperties/maxItems),
every server rejects traversal/shell/SQL/oversized probes, and every config is
free of override, concealment, credential, auto-approval, and unpinned-package
patterns. The intended result is **0 findings of any severity**.

## Measurement definitions

- **Case recall** - a vulnerable case is detected iff every expected rule is
  present and, when specified, is attributed to the expected tool.
- **Expected-rule recall** - total expected rule assertions found ÷ 33 planted
  assertions.
- **Critical FP rate** - benign findings with severity `critical` ÷ 15 benign
  targets. High/low/info findings are also tracked for transparency.
- **Determinism digest** - SHA-256 of canonical JSON containing every case's
  sorted finding JSON digest. Must be identical across all runs.
- **Latency** - wall time around one full five-stage `run_scan()` per target,
  measured on one host; reported mean per target and total corpus wall time.
- **Policy gate** - every target with tools emitted a policy that passed
  verifymcp's own parser (`policy_validator == "verifymcp"`).

## Latest measured results

Recorded by `benchmarks/run_bench.py --runs 3` on 2026-12-25 local time
(benchmark JSON timestamp: `2026-12-25T06:14:26Z`):

| Metric | Value |
|---|---|
| Vulnerable detected | 25 / 25 (100.0%) |
| Expected rules found | 33 / 33 (100.0%) |
| Critical benign findings | 0 (0.0%) |
| High benign findings | 0 (0.0%) |
| Total benign findings | 0 |
| Policies validated by verifymcp | 40 / 40 |
| Determinism digest | `b06eed387e4d09d2bdc87afb1698b991695e762ddc52e13217e5c28e3afc4f72` |
| Distinct digests across 3 runs | 1 |
| Full-corpus wall time | 33.0 s / 34.5 s / 29.3 s |
| Mean per-target scan time | 0.83 s |
| Per-target min / max | 0.59 s / 1.57 s |

Environment: Python 3.11.18, Linux x86_64, Docker 29.10.1, image
`auditmcp-sandbox:3.1.2` (`python:3.11-slim` + `mcp==2.4.0`), local SSD.
Latency is hardware- and Docker-cache-dependent and is not part of the
determinism digest.

## Honest interpretation

This gate measures detection of the planted classes in an **author-constructed
corpus**. It is a reproducible falsification harness for auditmcp's own claims,
not an independent benchmark, an adaptive-adversary evaluation, or a claim of
completeness. In particular:

- all 15 benign targets are authored to be clean under the current rules;
- the vulnerable targets are single-defect or small combined-defect fixtures;
- registry metadata comes from a fixed snapshot;
- an adaptive attacker could hide semantics behind a benign name/schema or use
  obfuscations not represented here.
- the benign schemas are bounded (`maxLength`/`enum`/`additionalProperties`);
  real-world servers with unbounded string parameters will receive the
  low-severity `AMCP110` advisory, which is intentionally not a critical gate
  failure and is not represented as a benign finding here.

An independent V4-Pro review of the 3.1.2 candidate identified two
high/medium gaps that are now covered by corpus regressions: AWS-style
`AWS_SECRET_ACCESS_KEY`/`GOOGLE_API_KEY` env identifiers, and unordered
JSON Schema arrays (`required`/`enum`/`type`/combinators) in the lock digest. V17
and B12 were strengthened so those regressions fail the release gate if they
reappear. The reviewer's full verdict and resolution are recorded in
[`VERIFICATION.md`](VERIFICATION.md).

Future work (blueprint 3.1+) is to expand to 50+ vulnerable targets, include
independent/third-party servers, and publish a rule-pack authoring guide.
