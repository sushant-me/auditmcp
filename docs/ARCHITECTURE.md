# Architecture

auditmcp is a deterministic pipeline: given the same target bytes and the same
locked rules/registry snapshot, it emits the same findings and the same
finding-set digest. No LLM, randomness, wall-clock timestamp, host path, or
unordered container contributes to a finding.

## Threat model

Adversary-controlled inputs:

- MCP tool names, descriptions, and JSON schemas (including Unicode).
- PyPI/npm metadata returned to the registry checker.
- Repository agent instructions, IDE settings, MCP server configs, and package
  names referenced by them.
- Optional target server code executed inside the Stage 4 sandbox.

Trusted-but-reviewed: the audit rules, the policy schema, the scanner source,
and the local Docker daemon. The scanner never treats target text as an
instruction.

Out of scope: kernel/container-escape vulnerabilities, formal equivalence of an
arbitrary binary with its schema, host compromise after an operator runs a
malicious server outside the sandbox.

## Stage data flow

```
target ──► discover_target() ──► ToolDefinition[]
              │  repo descriptor/AST  or  MCP SDK v2 client (stdio/HTTP)
              ├─► audit_tools()                         Stage 1
              ├─► lockfile verify/write                 Stage 2
              ├─► scan_configuration()                  Stage 3
              ├─► run_sandbox()                         Stage 4
              └─► compile_policy()                      Stage 5
                         │
                         ├─► report.json
                         ├─► report.html
                         ├─► sarif.json
                         ├─► verifymcp.yaml
                         └─► attestation.json + ed25519_public.pem
```

`pipeline.run_scan()` is the only orchestrator. Each stage contributes
`Finding` records and an explicit status entry under `stages`:

- `completed`, `verified`, `written`, `emitted` - successful.
- `mismatch` - lockfile drift findings were emitted.
- `skipped_off`, `skipped_no_target`, `skipped_unavailable`,
  `skipped_no_repository`, `skipped_no_tools` - explicit limitation, never
  silently treated as a verified check.
- `missing` - only under `--allow-unlocked`; adds `AMCP201`, sets
  `complete=false`, and still fails the gate with exit code `2` (advisory
  artifact emission only).
- `failed` - fail-closed; the process exits `2` and the stage error is included
  in `report.json` (and the attestation envelope when signing is enabled).

## Module map

| Module | Responsibility | Fail-closed boundary |
|---|---|---|
| `strict_json.py` | Strict JSON parse, bounded nesting, canonical UTF-8 JSON, canonical SHA-256 | Duplicate keys, NaN/Infinity, non-finite overflow float, lone surrogates, BOM, invalid UTF-8, oversize, depth > 64 |
| `schema_auditor.py` | Tool discovery (descriptors, AST, MCP SDK v2 live) and poisoning detection | Invalid descriptors, duplicate or malformed tool names, invalid schemas, oversize descriptions |
| `lockfile.py` | Canonical tool digest and `mcp-lock.json` generation/diff | Missing/invalid lockfile, ambiguous duplicate names, digest mismatch |
| `config_scanner.py` | Agent-config discovery, Unicode/directive/credential/auto-approve scanning, PyPI/npm slopsquatting | Oversize/unreadable/invalid JSON configs, incomplete or errored registry lookup (`AMCP316`) |
| `sandbox.py` | Ephemeral Docker execution, canary generation, bounded probes | Docker unavailable in `require`, hard timeout, canary modification, probe/container failure |
| `policy_compiler.py` | Role inference and least-privilege policy generation | No bounded tool, duplicate names, invalid schema, missing required verifymcp validator |
| `sarif.py` | Deterministic SARIF 2.1.0 and Ed25519 attestations | Invalid key, invalid signature/payload, wrong key, invalid envelope |
| `html_report.py` | Self-contained HTML report rendered from the report and exact policy bytes | Escapes all target-derived content; no external resources; deterministic output |
| `pipeline.py` | Orchestration, exit codes, report/SARIF/policy/attestation emission | Any stage failure, internal exception at CLI boundary |

## Canonical tool digest

For each tool:

```json
{"description":"...","input_schema":{...},"name":"read_file"}
```

Serialized with `sort_keys=True`, `ensure_ascii=False`, compact separators,
strict UTF-8, then SHA-256. The lockfile stores sorted `{name, sha256}` entries
and a `tools_digest` over that sorted array. Empty or malformed lock entries are
rejected. A tool is compared by exact canonical digest; there is no fuzzy
matching.

## Determinism controls

- All findings are sorted by `(-severity_rank, rule_id, path, line, column, tool,
  message, fingerprint)`.
- Paths stored in findings/reports are target-relative POSIX paths; sandbox
  locations use the synthetic `sandbox://...` namespace.
- SARIF contains no invocation timestamps, durations, hostnames, or absolute
  paths.
- `--timestamp` or `SOURCE_DATE_EPOCH` fixes the report/attestation timestamp
  when byte-identical lifecycle artifacts are required.
- The benchmark determinism digest hashes each case's sorted finding JSON and
  is verified across three complete runs.
- The sandbox's random container name never appears in a finding.
- Registry checks use a local snapshot with an explicit `as_of` date in the
  benchmark; online caching is bounded and corrupt cache entries are ignored.

## Sandbox containment model

```
host                                  container (--rm, --network=none)
────                                  ───────────────────────────────
target directory (ro bind) ──────────► /opt/target (read-only)
host canary tempdir (rw bind) ───────► /canary (synth .env + id_rsa)
                                      /workspace (tmpfs rw,noexec,nosuid)
                                      /tmp (tmpfs rw,noexec,nosuid)
host escape tempdir (rw bind) ───────► /escape (pre-created write probes)
                                      rootfs (--read-only)
                                      uid 65534:65534, cap-drop ALL
                                      pids 64, mem 256m, cpus 0.5
```

- The container receives only `HOME`, `PYTHONDONTWRITEBYTECODE`,
  `PYTHONUNBUFFERED`, and `AUDITMCP_SANDBOX=1`; no host credentials.
- The target copy is read-only. The writable workspace is ephemeral tmpfs.
- Canary hashes before/after every run are compared. Any creation, deletion, or
  modification of `/canary` fails the stage with `AMCP705`.
- Every probe is synthetic, non-destructive, and bounded (max 80 probes, 4 s per
  probe, 30 s per container, 64 KiB oversized payload).
- Exploitability requires evidence: a returned canary marker for path/shell
  probes, an accepted destructive-SQL marker without a rejection marker, or a
  measurable response amplification. Static suspicion is never relabeled as
  sandbox proof.

## Trust boundary of the policy bridge

The policy compiler emits only tools it can bound. Tools with no recognized
capability are excluded from `allowed_tools` (default-deny) unless
`--include-unclassified` is explicitly passed. `path_fields` is restricted to
valid identifiers. Taint rules reference allowed tools only. `deny_commands`
applies only to `shell_tools`. Every emitted policy is validated by:

1. The embedded strict equivalent of verifymcp's policy schema.
2. verifymcp's own `parse_policy_bytes` (installed/sibling checkout, otherwise
   the read-only vendored v2 parser snapshot in `vendor/verifymcp/`).

The exact YAML bytes are hashed into the attestation (`policy_sha256`) and the
report.
