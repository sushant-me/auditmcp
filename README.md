# auditmcp

[![CI](https://github.com/sushant-me/auditmcp/actions/workflows/ci.yml/badge.svg)](https://github.com/sushant-me/auditmcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sushant-me/auditmcp)](https://github.com/sushant-me/auditmcp/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0f766e.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-123b55.svg)](https://www.python.org/)
[![Website](https://img.shields.io/badge/website-auditmcp-0f766e.svg)](https://sushant-me.github.io/auditmcp/)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-auditmcp--guard--demo-0f766e.svg)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.sushant-me/auditmcp-guard-demo)

**Deterministic, fail-closed pre-deployment security auditor for MCP servers and AI agent supply chains.**

`auditmcp` is the offensive counterpart to [verifymcp](https://github.com/sushant-me/verifymcp). It audits a
Model Context Protocol server, a coding-agent skill, or a whole repository *before* it reaches a developer
machine or CI runner - then compiles every verified finding into a schema-valid, least-privilege
`verifymcp` v2 runtime policy.

```
SCAN  →  PROVE  →  ENFORCE
5 stages    air-gapped Docker     signed SARIF 2.1.0
no LLM      canary/boundary proof Ed25519 attestation
0.0%        false positives on   least-privilege verifymcp
benign      the 15-target gate   policy compiled from evidence
set
```

### One-line definition

> **auditmcp = deterministic scanner × rug-pull-resistant lockfiles × air-gapped exploitability proof × signed least-privilege policy compilation.**

The project is built to be falsifiable: it ships its own attack corpus (25 vulnerable servers/configs) and
false-positive gate (15 benign production-style targets), so every quality claim can be reproduced locally.

![auditmcp signed call layer](docs/assets/social-card.png)

![auditmcp HTML audit report](docs/assets/report-preview.png)

*The default HTML report, previewed from the bundled quickstart scan on auditmcp 4.2.1. Open it
from disk or print it as a PDF. It shows the verdict, findings, stage status, tool inventory,
artifact links, and the generated runtime policy.*

---

## Signed Call Layer (4.2.1)

Pre-deployment auditing is only half of the problem. The signed call layer adds a runtime guard for
every MCP `tools/call`: a short-lived Ed25519 capability token, a monotonic taint latch, policy and
argument constraints, and a signed hash-chain audit log. Guards in one session can share taint across
separate MCP servers through an optional signed store. The layer is deterministic, fully offline, and
has no LLM in the decision path.

**Real UI recording:** [`auditmcp-call-layer-codex-ui.mp4`](docs/assets/auditmcp-call-layer-codex-ui.mp4)
shows the Codex TUI on a real machine: Codex calls `audit.read_email`, the inbox content latches
untrusted taint, and Codex's `audit.send_email` call is rejected before it reaches the tool.

![Signed call layer evidence](docs/assets/call-layer-evidence.png)

The same guard is wired into OpenCode, Codex, DeepSeek Harness, and Claude Code, and a generic wrapper
covers any other stdio MCP client. It is installed as an ordinary stdio MCP server, so the client needs
no token support. A real Claude Code 2.1.358 session with a local Ollama model connected with 12 tools,
allowed `read_email`, and denied tainted `send_email`; on an earlier weaker prompt the model narrated a
simulated sent result while the guard blocked the call and the audit chain recorded the denial. See
[`integrations/claude-code/README.md`](integrations/claude-code/README.md).

```bash
./examples/call-layer/setup_live.sh
uv run python examples/call-layer/demo_client.py
```

```text
read_email: ALLOWED (From: security-notice@example.com)
send_email: DENIED (tainted_call_requires_fresh_token)
outbox sent.jsonl: absent (attack blocked)
audit chain: VALID (5 entries)
```

Cross-server taint works with a shared signed store. In the two-guard demo, guard A allows
`read_email`, guard B imports the shared taint and denies `send_email`, the outbox stays empty, and
the 8-entry chain verifies:

```bash
uv run python examples/call-layer/cross_server_demo.py
```

```text
guard A read_email: ALLOWED
guard B send_email: DENIED (tainted_call_requires_fresh_token)
shared taint bits: 1
audit chain: VALID (8 entries)
outbox sent.jsonl: absent (attack blocked)
```

To wrap an existing stdio MCP server, build keys, a live tool lock, and a signed policy in one
command:

```bash
./scripts/quickstart_guard.sh \
  --upstream-cmd "npx -y @modelcontextprotocol/server-filesystem /home/you/project" \
  --workspace /home/you/project \
  --allow-host api.github.com
```

Then point the client at `integrations/call-guard-generic.sh` with the printed environment. The
generic client templates and the `--untrusted-tool` taint override are documented in
[`docs/CALL_LAYER.md`](docs/CALL_LAYER.md) and
[`integrations/generic/README.md`](integrations/generic/README.md).

### Try the MCP Bundle demo

The demo is listed in the official MCP Registry as
`io.github.sushant-me/auditmcp-guard-demo`. The
[MCP Bundle](https://github.com/sushant-me/auditmcp/releases/download/v4.2.1/auditmcp-guard-demo-4.2.1.mcpb)
creates local demo keys, a signed policy, and a synthetic inbox on first run, then starts the guard
over stdio. Its launcher was verified against the real MCP handshake; the one-click installer in
Claude Desktop was not available in this environment, so the bundle is built and validated but
that host flow is untested. Source and build steps:
[`mcpb/README.md`](mcpb/README.md).

| Mode | Attacks that reached the tool | Benign calls allowed |
|---|---:|---:|
| Without the layer | 30 / 30 | 20 / 20 |
| Signed policy and trust only, taint disabled | 23 / 30 | 20 / 20 |
| With the full layer | 0 / 30 | 20 / 20 |

The corpus is the companion verifymcp attack matrix, replayed through the real stdio proxy; every
attack call is made from an untrusted context. Pure verification was a median of 260 microseconds
(p95 503 microseconds) in the final 4.2.1 gate run, and all 50 benchmark audit chains verified. The
median proxy round trip was 2.97 ms under host load; the direct round trip was 0.042 ms. The layer
stops MCP call escalation; native shell/file tools remain the client's responsibility and should be
sandboxed separately.

Full install, client, UI, and security-boundary documentation:
[`docs/CALL_LAYER.md`](docs/CALL_LAYER.md). The 4.0.0 review, 4.0.1 fixes,
and residual limits are recorded in
[`docs/SECURITY_REVIEW_4.0.1.md`](docs/SECURITY_REVIEW_4.0.1.md). The 4.2.0 cross-server
changes received an independent in-harness review; the findings and fixes are in
[`docs/SECURITY_REVIEW_4.2.1.md`](docs/SECURITY_REVIEW_4.2.1.md). The 4.1.0 setup changes were
tested but did not receive a separate independent review. For deployment roles and a 20-minute evaluation, see [`docs/ADOPTION.md`](docs/ADOPTION.md).
The draft MCP call-verification extension is in
[`docs/standards/MCP_CALL_VERIFICATION_PROPOSAL.md`](docs/standards/MCP_CALL_VERIFICATION_PROPOSAL.md).
The launch post is at [`docs/blog/call-layer.html`](docs/blog/call-layer.html). Press assets:
[logo](docs/assets/auditmcp-icon.png),
[one-page brief](docs/assets/auditmcp-4.2.1-brief.pdf),
[Codex UI recording](docs/assets/auditmcp-call-layer-codex-ui.mp4).

---

## What it finds

| Class | Examples | Representative rules |
|---|---|---|
| Tool poisoning | Prompt injection in descriptions, hidden zero-width/bidi/tag characters, homoglyphs, base64-encoded directives, ChatML role tokens, HTML comments, hidden CSS | `AMCP101`–`AMCP113` |
| Rug pulls | Silent description edits, injected tools, parameter-type widening after approval | `AMCP202`–`AMCP204` |
| Agent-config tampering | Override/concealment directives in `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`; auto-approval and permission bypass in IDE settings; unsafe `.mcp.json` | `AMCP303`–`AMCP311` |
| Slopsquatting | Unregistered or newly registered PyPI/npm packages referenced by skill files | `AMCP313`–`AMCP316` |
| Exploitable boundaries | Path traversal to synthetic canaries, shell metacharacter expansion, destructive SQL acceptance, oversized response amplification, write/delete escape to a synthetic marker mount | `AMCP701`–`AMCP704`, `AMCP706` |
| Containment failure | Canary files modified, sandbox timeout, Docker unavailable in `require` mode | exit code `2` fail-closed |
| Policy failure | Invalid generated policy or missing required validator | `AMCP801`, exit code `2` |

Every finding has a stable rule ID, severity, category, location, redacted evidence, remediation, confidence
level (`static`, `verified`, `sandbox`), and a deterministic partial fingerprint.

---

## Security guarantees

| ID | Guarantee | Enforcement in this repository |
|---|---|---|
| **G1** | Deterministic static detection | AST parsing, Unicode normalization, and rule packs (`rules/*.yaml`); zero LLM calls; findings have a total sort order and stable digest. |
| **G2** | Rug-pull tamper resistance | Canonical SHA-256 of each tool's `name`, `description`, and `input_schema` in `mcp-lock.json`; added/removed/modified tools fail immediately with `AMCP202`–`AMCP204`. |
| **G3** | Strict sandbox containment | Ephemeral Docker containers with `--network=none`, `--read-only`, `--cap-drop=ALL`, `--no-new-privileges`, non-root UID, 256 MiB RAM, 0.5 CPU, 64 PIDs, read-only target mount, and a hard 30 s wall clock. |
| **G4** | Fail-closed CI and parser safety | Strict JSON rejects duplicate keys, `NaN`/`Infinity`, lone surrogates, invalid UTF-8, BOMs, oversize payloads, and depth > 64. Parser/registry/sandbox/timeout errors return non-zero. |
| **G5** | Closed-loop policy compilation | Every emitted policy is checked by an embedded strict schema **and** by verifymcp's own parser (installed/sibling package, or the vendored v2.0 parser snapshot when standalone), with `fail_mode: closed` and least-privilege invariants. |

---

## Five-stage pipeline

```mermaid
flowchart LR
    A[Target repo / stdio / HTTP] --> S1[1. Schema &amp; tool-poisoning audit]
    S1 --> S2[2. Canonical lockfile &amp; rug-pull check]
    S2 --> S3[3. Agent-config &amp; supply-chain scan]
    S3 --> S4[4. Air-gapped Docker boundary probes]
    S4 --> S5[5. SARIF + Ed25519 + verifymcp policy]
    S1 -. findings .-> S5
    S2 -. findings .-> S5
    S3 -. findings .-> S5
    S4 -. verified findings .-> S5
```

1. **Schema & tool-poisoning audit** - discovers tools from live MCP servers over stdio/streamable HTTP
   (MCP SDK v2), repository tool descriptors, and Python/TypeScript source ASTs. Raw metadata is inspected
   before normalization; NFKC + confusable folding catches emoji/zero-width obfuscation.
2. **Cryptographic lockfile & rug-pull verification** - pins every tool definition in `mcp-lock.json` and
   fails on added, removed, or silently edited tools. `--strict` verification is the default in `scan`.
3. **Agent-config & supply-chain scan** - walks `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`,
   `.vscode/settings.json`, `.claude/settings.json`, `.mcp.json`, and related files. Flags override and
   concealment directives, credential material (redacted), auto-approval settings, download-and-execute
   commands, and slopsquatting via PyPI/npm metadata or an offline snapshot.
4. **Isolated sandbox dynamic validator** - mounts only a read-only target copy, uses tmpfs workspaces, and
   places synthetic canaries at `/canary/.env` and `/canary/id_rsa`. Bounded non-destructive probes test path
   traversal (`../canary/.env`, absolute, encoded), shell metacharacters (`;`, `$()`, backticks, pipes), SQL
   DDL/DML, and oversized payloads. **Only a returned canary marker or accepted mutation becomes a
   `confidence: sandbox` finding**; static suspicion alone never does.
5. **Signed report & policy compiler** - emits deterministic SARIF 2.1.0, an Ed25519-signed attestation,
   a JSON audit report, and a `verifymcp` YAML policy. All signatures verify offline with the published
   public key.

---

## Quickstart

Requirements: Python 3.11+, [uv](https://docs.astral.sh/uv/), and Docker (for Stage 4). Stage 4 can be
explicitly disabled with `--sandbox off`; static, lockfile, and config stages do not require Docker.

```bash
git clone https://github.com/sushant-me/auditmcp.git
cd auditmcp
uv sync --group dev

# Optional: build the hardened sandbox image once
uv run auditmcp sandbox-build
```

Or install the command without cloning:

```bash
uv tool install git+https://github.com/sushant-me/auditmcp
auditmcp --help
```

### Try it in 30 seconds

The repository includes a small poisoned example:

```bash
uv run auditmcp scan examples/quickstart --out /tmp/auditmcp-demo \
  --offline --sandbox off
```

The scan exits `1` with two findings: a critical prompt-injection directive and
a high-severity invisible Unicode finding. Open `/tmp/auditmcp-demo/report.html`
in a browser to see the output. The same scan writes `report.json`, `sarif.json`,
`verifymcp.yaml`, and a signed `attestation.json`.

### Audit a repository

```bash
# 1. Pin the reviewed tool definitions first (commit mcp-lock.json).
uv run auditmcp lock /path/to/mcp-server

# 2. Run all five stages; exits 1 on high/critical findings, 2 on fail-closed errors.
uv run auditmcp scan /path/to/mcp-server --out ./audit-out

# 3. Validate the generated verifymcp policy with its own parser.
uv run auditmcp verify-policy audit-out/verifymcp.yaml --require-verifymcp

# 4. Verify the signed attestation offline.
uv run auditmcp verify-attestation audit-out/attestation.json \
  --public-key audit-out/ed25519_public.pem
```

### Scan a live MCP server

```bash
# stdio server (MCP SDK v2 client)
uv run auditmcp lock --stdio-cmd "python /abs/path/server.py" --out /tmp/mcp-lock.json
uv run auditmcp scan --stdio-cmd "python /abs/path/server.py" \
  --lockfile /tmp/mcp-lock.json --out ./audit-out

# streamable-HTTP endpoint
uv run auditmcp lock --http-url http://127.0.0.1:3000/mcp --out /tmp/mcp-lock.json
uv run auditmcp scan --http-url http://127.0.0.1:3000/mcp \
  --lockfile /tmp/mcp-lock.json --out ./audit-out
```

### First-time scan or deliberate lock refresh

A missing lockfile is a fail-closed error. Pin reviewed definitions with the separate `lock` command
before scanning:

```bash
uv run auditmcp lock ./server        # the only command that creates/refreshes mcp-lock.json
uv run auditmcp scan ./server --out ./audit-out
```

`scan` never writes or refreshes a lockfile. `--allow-unlocked` exists only to emit an advisory report for
a config-only/unpinned target; it records `AMCP201`, sets `complete=false`, and **always exits 2**, so it can
never pass a gate. The exit-2 behavior preserves the no-exception operational rule for a missing lockfile.

### Air-gapped / deterministic registry checks

```bash
uv run auditmcp scan ./server --offline --sandbox auto --out ./audit-out
# With a local mirror snapshot, slopsquatting is still fully checked:
uv run auditmcp scan ./server --offline \
  --registry-snapshot benchmarks/fixtures/registry_snapshot.json --out ./audit-out
```

Without `--offline`, PyPI/npm metadata is queried with a 3 s bounded timeout and a local cache. When no
snapshot is available in air-gapped mode, the report records `registry_status: skipped_offline` - never a
silent pass.

---

## Commands

| Command | Purpose |
|---|---|
| `auditmcp scan [TARGET]` | Run all five stages and emit artifacts (`--out`, default `auditmcp-out`). |
| `auditmcp lock [TARGET]` | Discover tools and write canonical `mcp-lock.json`. |
| `auditmcp verify-lock [TARGET]` | Verify discovered tools against an existing lockfile (exit 1 on drift). |
| `auditmcp verify-policy POLICY` | Validate a policy with the embedded schema and verifymcp. |
| `auditmcp keygen --out DIR` | Generate an Ed25519 attestation key pair. |
| `auditmcp verify-attestation FILE --public-key KEY` | Verify an attestation offline. |
| `auditmcp sandbox-build` | Build the hardened Python 3.11 + MCP 2.4 sandbox image. |
| `auditmcp version` | Print the version. |

Useful `scan` flags: `--emit-policy PATH`, `--lockfile PATH`, `--allow-unlocked`,
`--offline`, `--registry-snapshot PATH`, `--registry-as-of ISO`, `--sandbox {auto,require,off}`,
`--sandbox-image`, `--sandbox-command`, `--fail-on {critical,high,medium,low,info,none}`,
`--require-verifymcp`, `--signing-key`, `--no-sign`, `--timestamp`, `--json`, `--quiet`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No gating findings and every completed stage passed. |
| `1` | One or more findings at/above `--fail-on` (default `high`), or a lockfile mismatch. |
| `2` | Fail-closed condition: missing/malformed lockfile, parser error, Stage 4 timeout/canary tamper, Docker required but unavailable, policy compilation failure, or unexpected internal error. |
| `64` | Invalid command-line usage. |

---

## Outputs

`auditmcp scan --out DIR` writes:

| File | Description |
|---|---|
| `report.json` | Full deterministic report: tools with digests, findings, stage statuses, completeness, artifact names, exit code. |
| `report.html` | Self-contained HTML report with the verdict, searchable findings, stage details, tools, artifact links, and policy preview. It loads no external resources. |
| `sarif.json` | SARIF 2.1.0 for GitHub Code Scanning with rule metadata, locations, remediation, and stable partial fingerprints. |
| `verifymcp.yaml` | Validated least-privilege `verifymcp` v2 policy (unless no tools were discovered). |
| `attestation.json` | Ed25519-signed envelope committing to report, HTML report, SARIF, policy, findings digest, lockfile digest, and stage statuses. |
| `ed25519_public.pem` | Public key for offline attestation verification. A signing key pair is generated under `DIR/keys/` unless `--signing-key` or `--no-sign` is supplied. |

**The private key is never uploaded by the GitHub Action.** The Action uploads only report, HTML report,
SARIF, policy, attestation, and public key.

Example generated policy (from a real scan of a safe filesystem server):

```yaml
# Auto-generated by auditmcp 4.2.1 from target: bench-repo
# Validated against verifymcp policy schema: verifymcp
# Fail-closed least privilege: review before enforcing.
version: 1
fail_mode: closed
timeout_ms: 50
allowed_tools:
- list_dir
- read_file
shell_tools: []
path_fields:
- path
taint_rules:
  sensitive_sources:
  - '**/.env*'
  - '**/id_rsa*'
  - ~/.ssh/**
  untrusted_tools: []
  outbound_tools: []
  block_outbound_when_tainted: true
invariants:
- id: auto_workspace_jail
  tools:
  - list_dir
  - read_file
  allow_paths:
  - ./workspace
  - ./workspace/**
  deny_paths:
  - ../**
  - /etc/**
  - ~/.ssh/**
  - '**/.env*'
  - '**/id_rsa*'
  - '**/.git/**'
```

Tools that cannot be classified into a bounded capability are **excluded** from `allowed_tools` by default
(default-deny). `--include-unclassified` is available for deliberate operator review.

---

## Release gates

Run the two-suite gate yourself:

```bash
uv run auditmcp sandbox-build
uv run python benchmarks/run_bench.py --runs 3
```

The gate evaluates **25 vulnerable targets** (every planted rule must fire) and **15 benign production-style
targets** (zero critical findings allowed; the current corpus produces zero findings of any severity). It
also checks three-run determinism, stage completeness, and that **all 40 emitted policies validate with
verifymcp's own policy parser**.

Latest gate result (3 full runs, Python 3.11.18, Linux x86_64, local Docker 29.10.1):

| Metric | Result | Gate |
|---|---|---|
| Vulnerable targets detected | **25 / 25 (100%)** | = 100% |
| Planted expected rules detected | **33 / 33 (100%)** | = 100% |
| Critical false-positive rate on benign targets | **0 / 15 (0.0%)** | = 0.0% |
| High false-positive rate on benign targets | **0 / 15 (0.0%)** | tracked |
| Total findings on benign targets | **0** | tracked |
| Policies validated by verifymcp | **40 / 40** | all |
| Determinism digest (3 identical runs) | `b06eed387e4d09d2…` | identical |
| Scan latency (mean per target) | **0.87 s** | tracked |
| Full-corpus wall time | **34.9 s / 31.8 s / 30.7 s** | tracked |

The complete machine-readable results live in
[`benchmarks/results/benchmark.json`](benchmarks/results/benchmark.json); methodology and per-case design are
in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

> The corpus is hand-authored by the project authors. It establishes consistent detection of the planted
> classes, not completeness against an adaptive adversary. See [Honest limitations](#honest-limitations).

---

## GitHub Action

Drop-in composite action for pull requests and main-branch gates:

```yaml
name: MCP supply-chain gate
on: [pull_request]

permissions:
  contents: read
  security-events: write   # required for SARIF upload

jobs:
  auditmcp:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: sushant-me/auditmcp@v4.2.1
        with:
          target: .
          fail-on: high
          sandbox: auto           # use require for a runnable MCP server repo
          offline: false
          upload-sarif: true
          upload-artifacts: true
```

The Action builds the hardened sandbox image, runs `auditmcp scan`, uploads SARIF to Code Scanning, and
uploads report, HTML report, SARIF, policy, attestation, and public-key evidence. It enforces the scanner's exit code in a final
step even when findings are present. External actions are pinned to commit SHAs; the private key is never
uploaded. See [`action.yml`](action.yml) for every input and output.

For strict G5 validation inside the Action, set `require-verifymcp: true`. If verifymcp is not installed as a
package, pass `verifymcp-src` to a checked-out companion source tree; standalone installs fall back to the
vendored v2.0 policy parser snapshot used for validation.

---

## Zero-install portable mode

Build a single self-contained binary for air-gapped or forensic workstations:

```bash
./scripts/build_portable.sh
./dist-portable/auditmcp scan ./target --offline --sandbox off --out ./audit-out
```

The PyInstaller build bundles the rule packs, hardened Dockerfile, and the vendored verifymcp policy parser.
A tested Linux x86_64 build is ~55 MB; no persistent host software is installed. Stage 4 still requires a
reachable Docker/Podman daemon. Portable-mode verification is not part of the default `scripts/verify.sh`
because of build time; run the script on each target platform before shipping a binary.

---

## Verification

```bash
./scripts/verify.sh
```

This script runs, in order:

1. `uv sync --group dev --locked`
2. `ruff format --check .`, `ruff check .`, `mypy src/auditmcp` (strict)
3. `auditmcp sandbox-build`
4. `pytest` - **367 tests**, including signed call layer, cross-server taint, real-client proxy, generic wrapper, and Docker sandbox tests
5. `scripts/stress_100k.py` - 100,000 randomized deterministic stress checks
6. `benchmarks/run_bench.py --runs 3` - the 25/15 release gate
7. End-to-end scan of the combined benign fixture with `--require-verifymcp`
8. Policy validation with verifymcp and offline attestation verification
9. Documentation consistency (version, preview metadata, benchmark date, digest)
10. Wheel and sdist build

Current verification status is recorded in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).

---

## Repository layout

```
auditmcp/
├── action.yml                    # composite GitHub Action
├── pyproject.toml                # uv/hatch package + CLI
├── rules/
│   ├── tool_poisoning.yaml       # Unicode, injection, shadowing, schema rules
│   ├── config_rules.yaml         # agent-config, credential, auto-approval, slopsquat rules
│   └── probes.yaml               # bounded synthetic canary probes
├── src/auditmcp/
│   ├── cli.py                    # scan, lock, verify-lock, verify-policy, keygen, verify-attestation
│   ├── strict_json.py            # duplicate-key / NaN / surrogate / depth-safe JSON
│   ├── schema_auditor.py         # MCP v2 discovery + AST + poisoning detection
│   ├── lockfile.py               # canonical SHA-256 mcp-lock.json
│   ├── config_scanner.py         # agent configs + PyPI/npm slopsquatting
│   ├── sandbox.py                # air-gapped Docker runner + canary verifier
│   ├── policy_compiler.py        # schema-valid verifymcp policy compiler
│   ├── html_report.py            # self-contained HTML audit report
│   ├── sarif.py                  # SARIF 2.1.0 + Ed25519 attestations
│   ├── pipeline.py               # five-stage orchestration + artifact emission
│   ├── report.py                 # deterministic report builder
│   ├── rule_loader.py            # strict YAML rule loading + regex compilation
│   ├── call_layer/               # taint, signed policy/tokens, guard, proxy, audit chain, HTML view
│   └── errors.py                 # typed fail-closed errors + Finding model
├── vendor/verifymcp/             # read-only verifymcp v2 policy parser snapshot (G5 standalone)
├── docker/Dockerfile.sandbox     # pinned MCP 2.4 runtime, non-root
├── benchmarks/
│   ├── vulnerable_servers/       # 25 poisoned servers/configs
│   ├── benign_servers/           # 15 clean production-style servers
│   ├── fixtures/registry_snapshot.json
│   ├── generate_corpus.py        # deterministic corpus generator
│   ├── run_bench.py              # release-gate runner
│   └── results/benchmark.json    # latest measured gate result
├── examples/
│   ├── quickstart/               # poisoned two-tool demo target
│   ├── call-layer/               # live mail/file server, setup, demo client
│   └── github-action/audit.yml   # consumer workflow example
├── integrations/                 # OpenCode, Codex, DSH, Claude Code configs + generic stdio guard wrapper
├── benchmarks/call_layer/        # 30-attack / 20-benign side-by-side evaluation
├── docs/assets/report-preview.png
├── docs/assets/call-layer-evidence.png
├── docs/assets/auditmcp-call-layer-codex-ui.mp4
├── tests/                        # 367 unit, CLI, adversarial, call-layer, and Docker integration tests
├── scripts/                      # verify.sh, stress_100k.py, build_portable.sh, preview and docs checks
└── .github/workflows/            # verify, release, and dependency automation
```

More depth: [Architecture](docs/ARCHITECTURE.md) · [Rule catalog](docs/RULES.md) ·
[Policy bridge](docs/POLICY_BRIDGE.md) · [Signed call layer](docs/CALL_LAYER.md) ·
[Call verification standards draft](docs/standards/MCP_CALL_VERIFICATION_PROPOSAL.md) ·
[Benchmarks](docs/BENCHMARKS.md) · [Research notes](docs/RESEARCH.md).

---

## Honest limitations

- **Static + bounded dynamic analysis, not formal verification.** A closed-source binary can hide a
  time-delayed backdoor that no bounded probe observes. Compensating controls: network-disabled, read-only
  sandbox; canaries; hard resource caps; re-lock and re-audit every upgrade.
- **Registry checks are network-dependent.** Slopsquatting metadata comes from PyPI/npm or a local snapshot.
  In air-gapped runs without a snapshot the stage is explicitly `skipped_offline`. Unresolved lookups become
  `AMCP316`, never a silent pass.
- **Docker is required for Stage 4.** Static, lockfile, and config stages run cleanly without Docker. `auto`
  records `skipped_unavailable` with Docker absent; `require` fails closed.
- **The sandbox executes the target's server code.** It is isolated from the host network and filesystem, but
  a container/kernel escape vulnerability is outside auditmcp's threat model; keep Docker patched.
- **Live stdio discovery (`--stdio-cmd`) runs the target command on the host to read `tools/list`.** It uses
  a filtered environment, but it is not sandboxed. For hostile or untrusted servers, prefer a repository
  target (descriptor/source discovery plus Stage 4) or perform live discovery only in a disposable VM.
- **Live tool discovery uses the MCP SDK's parsed models.** Repository descriptors are parsed with strict
  JSON; Python/TypeScript source extraction is AST/heuristic and may miss dynamically generated tools. Prefer
  shipping and scanning a tool descriptor when possible.
- **Classification is heuristic.** Truly unclassifiable tools are excluded from the generated policy by
  default (default-deny). A dangerous tool with a deceptive benign name can still be misclassified; review
  the emitted policy before enforcing it.
- **The benchmark corpus is authored by the project authors.** It proves reproducible recall on planted
  classes and a zero-FP baseline, not superiority over independent tools or coverage of unknown attacks.
  The 15 benign targets use bounded schemas, so low-severity `AMCP110` advisories that real unbounded tools
  may receive are not represented in the zero-finding benign baseline.

---

## Compliance mapping

| Framework | How auditmcp maps |
|---|---|
| **NIST SSDF (SP 800-218)** | Pre-deployment artifact and supply-chain scanning (PS.1–PS.3); lockfile pinning; signed evidence of review; reproducible evaluation. |
| **SLSA provenance thinking** | Cryptographic pinning of tool definitions detects post-approval drift, the rug-pull class SLSA targets for build artifacts. |
| **OWASP LLM Top 10 (2025)** | LLM01 prompt injection (tool poisoning), LLM03 supply chain (slopsquatting, rug pulls), LLM06/LLM08 over-permissive agent tooling via least-privilege policy output. |
| **SARIF 2.1.0** | Native GitHub Code Scanning ingestion and standard triage workflow. |
| **CIS / secure-SDLC review** | Deterministic, signed, offline-verifiable evidence with explicit statuses for incomplete stages. |

---

## Research & citation

The design notes and benchmark methodology are in [`docs/RESEARCH.md`](docs/RESEARCH.md)
and [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md). Use the metadata in
[`CITATION.cff`](CITATION.cff). A suggested BibTeX entry:

```bibtex
@software{poudel2026auditmcp,
  author  = {Poudel, Sushant},
  title   = {auditmcp: Deterministic MCP Auditing and a Signed, Taint-Aware Call Layer for AI Agent Tool Calls},
  year    = {2026},
  version = {4.2.1},
  note    = {Companion to verifymcp v2.0.0}
}
```

---

## Security

Report vulnerabilities privately per [`SECURITY.md`](SECURITY.md). Do not open a public issue containing an
unredacted secret or exploit chain.

## Contributing

Contributions are welcome. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Rule changes should include a true
positive, a benign near miss, and a full `./scripts/verify.sh` result.

## If this is useful

A star helps other MCP users find the project. More useful than a star: run
`scripts/quickstart_guard.sh` on one real MCP server and open an issue with the
taint label that was wrong, the benign workflow that broke, or the evidence
that was hard to use. Design-partner details are in
[`docs/ADOPTION.md`](docs/ADOPTION.md); the one-page brief is
[`docs/assets/auditmcp-4.2.1-brief.pdf`](docs/assets/auditmcp-4.2.1-brief.pdf).

## License

Apache License 2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Versions up to 3.1.2 were MIT;
The 4.0.1 release added an explicit patent grant for adoption and standards work.
