# Research notes

This document frames auditmcp as a research artifact: the problem, design
hypotheses, what was measured, and what the evidence does and does not establish.

## Abstract

Model Context Protocol (MCP) servers expose filesystem, shell, database, and
network capabilities to autonomous coding agents. Tool metadata is itself
untrusted input: a description, schema, or agent instruction file can inject
instructions, silently change after approval, or request an unreviewed package.
auditmcp is a deterministic, fail-closed pre-deployment scanner that combines
strict schema inspection, cryptographic tool pinning, coding-agent config
analysis, air-gapped dynamic boundary probing, and least-privilege runtime
policy compilation. On its in-repository gate it detects 25/25 planted
vulnerable targets with 33/33 expected rule assertions, reports zero findings
across 15 benign production-style targets, and emits 40/40 policies accepted by
verifymcp's own policy parser, with an identical finding digest over three full
runs.

## Problem statement

An agent's trust in a tool is mediated by metadata the model reads but the
human may not inspect at the same resolution. Three failure modes follow:

1. **Tool poisoning** - the name/description/schema contains prompt injections
   or invisible Unicode that steer the agent.
2. **Rug pulls** - a server approved yesterday silently changes a description,
   adds a tool, or widens a parameter type.
3. **Repository supply-chain tampering** - `CLAUDE.md`, `.cursorrules`,
   `SKILL.md`, IDE settings, or `.mcp.json` instruct the agent to auto-approve
   calls, exfiltrate secrets, download and execute code, or install a
   slopsquatted package.

Static suspicion is insufficient: a schema can look permissive while the server
rejects dangerous inputs, or look safe while its implementation follows `../`.
A credible audit must therefore separate *evidence* from *hypothesis*.

## Research questions

- **RQ1 (Detection):** Can a deterministic, rule-based pipeline detect the
  common MCP/agent supply-chain attack classes without LLM judgment?
- **RQ2 (False positives):** Can those rules produce zero findings on a corpus
  of realistic, constrained agent servers and configs?
- **RQ3 (Reproducibility):** Is the full finding set byte-for-byte stable across
  repeated runs on the same hidden/hostile inputs?
- **RQ4 (Proof):** Does bounded sandbox probing provide exploit evidence for
  path/shell/SQL boundary flaws while defeating the probes on benign servers?
- **RQ5 (Remediation bridge):** Can findings be compiled into a valid,
  least-privilege runtime policy accepted by an independent verifier
  (verifymcp)?

## Design hypotheses

| Hypothesis | Mechanism | Operationalized test |
|---|---|---|
| H1: Unicode/encoding obfuscation is detectable by deterministic folding | NFKC + invisible stripping + confusable mapping + base64 decoding, applied before regex rules | V01–V03, V06, V08, V09; strict JSON tests |
| H2: Cryptographic definition pinning catches all post-approval drift | Canonical SHA-256 over name/description/schema; sorted tool list digest | V21–V23; lockfile unit tests; determinism over reorderings |
| H3: Bounded probe evidence eliminates static-only false positives | Canary markers + explicit SQL rejection/success markers; only proven findings get `confidence: sandbox` | V24–V25; benign B01–B15 under Docker |
| H4: Fail-closed parsing blocks silent bypasses | strict JSON, canonical YAML loading, size/depth caps, non-zero exits, symlink skipping | strict-json, symlink, corruption, CLI, Docker tests |
| H5: Findings can be automatically converted to enforceable least privilege | Role inference → allow-list + invariants + taint rules → validated YAML | 40 policy validations; policy compiler unit tests |

## Threat model

**Adversary controls** tool metadata, tool implementation, repository agent
configs, and package-registry metadata. The adversary may use Unicode
obfuscation, hidden HTML, encoded blobs, social-engineering text, post-approval
mutation, path/shell/SQL inputs, or canary-targeting file operations.

**Trusted** are the auditmcp source, bundled rule packs, the policy schema, the
operator's environment, and the local Docker daemon. The scanner does not trust
a target's declarations for runtime authorization; verifymcp enforces the
compiled policy separately.

**Out of scope:** kernel or container escapes; side channels; formal proof that
an arbitrary binary has no time-delayed backdoor; host-level damage caused by
running a server outside the sandbox; availability/supply-chain attacks against
PyPI/npm beyond metadata checks.

## Method

### Corpus construction as falsification

The benchmark corpus is designed so each claim can fail visibly:

- 25 vulnerable targets with expected rule assertions (33 total).
- 15 benign targets intentionally containing the kinds of text/schema likely to
  trigger naive scanners: SQL descriptions, "Always close file handles",
  `pip install requests==2.31.0`, `npx ...@1.0.0`, safe `autoApprove: false`,
  default permission settings, pinned official packages, and clean
  `.cursorrules`.
- Dynamic cases require a real Docker runtime and are not allowed to pass by
  assumed exploitability.

### Determinism as a measured property

The corpus digest hashes every case's sorted finding JSON. Three consecutive
runs must yield one unique digest. Findings exclude wall-clock values, host
paths, container names, and latencies; sandbox locations use a synthetic URI
namespace.

### Sandbox proof protocol

Each container receives a read-only target copy, ephemeral tmpfs `/workspace`
and `/tmp`, a network namespace with no interfaces, dropped capabilities,
non-root UID, PID/CPU/RAM caps, and a hard timeout. `/canary/.env` and
`/canary/id_rsa` contain fixed synthetic markers. A path/shell finding requires
the marker in a tool response; a SQL finding requires an accepted mutation
marker with no rejection marker; tampering with `/canary` fails the stage.

### Closed-loop validation

All generated YAML is parsed by verifymcp's own `parse_policy_bytes`. A read-only
snapshot of that parser is vendored so a standalone wheel enforces G5; the
normal path prefers a live verifymcp installation or sibling checkout.

## Evaluation summary

Latest full gate (3 runs): 25/25 vulnerable targets, 33/33 expected assertions,
0/15 critical or high false positives, 40/40 verifymcp-validated policies, one
unique determinism digest across 3 runs (`b06eed387e4d09d2…`). Mean scan latency
was ~1.02 s per target in the final 4.1.0 run; full-corpus wall time was
~33–41 s per run on one Linux host. Timings move with host load. Detailed tables are in [`BENCHMARKS.md`](BENCHMARKS.md) and the raw result
in [`../benchmarks/results/benchmark.json`](../benchmarks/results/benchmark.json).

## What this establishes and does not

**Established for this corpus:**

- The named classes are detected deterministically by this pipeline.
- The benign corpus does not trigger critical/high findings under these rules.
- Lockfile drift, parser fail-closed behavior, sandbox proofs, policy
  validation, and offline attestation work end to end on the release host.
- Findings map to a valid least-privilege policy family.

**Not established:**

- Completeness against novel or adaptive attacks.
- Generalization to arbitrary third-party MCP servers (the corpus is
  author-authored).
- Independence from the author's own policy conventions; companion systems may
  interpret roles/taint differently.
- Long-lived security of a server after the audit (the lockfile catches drift
  only if CI re-verifies it).
- Resistance to a compromised Docker daemon or host kernel.

## Related standards and systems

- **Model Context Protocol** - JSON-RPC tool negotiation and tool invocation;
  auditmcp speaks stdio and streamable HTTP through the MCP SDK v2.
- **OWASP LLM Top 10 (2025)** - LLM01 prompt injection, LLM03 supply chain,
  LLM06/LLM08 excessive agency / vector weaknesses.
- **NIST SP 800-218 (SSDF)** - pre-deployment scanning, provenance and
  reproducible evidence.
- **SLSA** - provenance/pinning ideas applied to tool-definition drift.
- **SARIF 2.1.0** - standard exchange format for static/dynamic analysis
  results.
- **verifymcp** - runtime SMT-backed policy verification proxy; this project is
  its pre-deployment counterpart.

## Ethics and responsible use

auditmcp is defensive tooling. Its built-in vulnerable servers are synthetic
fixtures that only expose fake canaries inside an isolated container. The
benchmark does not contact third-party systems, does not use real credentials,
and performs no destructive actions. Registry checks send only package names to
PyPI/npm when `--offline` is not set.

## Reproducibility checklist for an artifact evaluation

1. Install Python 3.11+, uv, and Docker.
2. `uv sync --group dev --locked`.
3. `uv run auditmcp sandbox-build`.
4. `uv run pytest` - 330 tests.
5. `uv run python scripts/stress_100k.py` - 100,000 randomized stress checks.
6. `uv run python benchmarks/run_bench.py --runs 3`.
7. `./scripts/verify.sh` - full gate including wheel/sdist build.
8. For portable mode: `./scripts/build_portable.sh` and scan with
   `dist-portable/auditmcp`.

## Future work (3.x blueprint)

- **3.1** Expand vulnerable corpus to 50 servers; publish a rule-pack authoring
  guide.
- **3.2** Local PyPI/npm mirror integration for full offline slopsquatting.
- **3.3** Scheduled re-scans with drift alerts on locked tool definitions.
- **4.0** Export to additional enforcement backends (e.g., OPA/Rego).
