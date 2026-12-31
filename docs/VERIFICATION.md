# Verification record - auditmcp 4.2.1

**Date:** 2026-12-31
**Host:** Linux x86_64, Python 3.11.18, Docker 29.10.1, local SSD
**Sandbox image:** `auditmcp-sandbox:4.2.1` (`python:3.11-slim` + `mcp==2.4.0`)
**Scope:** final auditmcp 4.2.1 source tree, including the HTML report, the generic client wrapper, live policy discovery, the hardened optional shared taint store for cross-server sessions, and product release checks.

## Full gate (`./scripts/verify.sh`)

| Check | Command | Result |
|---|---|---|
| Locked sync | `uv sync --group dev --locked` | PASS (57 packages resolved, 47 checked) |
| Format | `uv run ruff format --check .` | PASS - 90 files already formatted |
| Lint | `uv run ruff check .` | PASS - all checks passed |
| Strict typing | `uv run mypy src/auditmcp` | PASS - no issues in 30 source files |
| Sandbox build | `uv run auditmcp sandbox-build` | PASS - image built |
| Unit / CLI / adversarial / Docker tests | `uv run pytest` | **367 passed** (32.26 s) |
| Deterministic stress campaign | `uv run python scripts/stress_100k.py` | **100,000 checks, `ok: true`** |
| Release gate | `uv run python benchmarks/run_bench.py --runs 3` | **ALL 6 GATES PASS** |
| Signed call layer evaluation | `uv run python benchmarks/call_layer/run_eval.py` | 30/30 without layer, 23/30 taint-disabled, 0/30 with layer, 20/20 benign; 50/50 valid chains; pure verification median 260 us, p95 503 us; proxy round trip median 2.97 ms, direct 0.042 ms; offline |
| Independent call-layer review | Separate model context, read-only | 4 blocking findings fixed in 4.0.1; recheck SHIP; see `docs/SECURITY_REVIEW_4.0.1.md` |
| Independent 4.2.0 cross-server review | Two separate in-harness model contexts, read-only, plus a third recheck | Store lifecycle, stale-token forwarding, import-audit, false-allow, and local-latch findings fixed in 4.2.1; recheck SHIP after documentation fixes; see `docs/SECURITY_REVIEW_4.2.1.md` |
| CLI end-to-end benign scan | `auditmcp scan B15 --out ... --offline --registry-snapshot ... --sandbox require --require-verifymcp` | PASS - 7 tools, 0 findings, all five stages completed, exit 0, HTML report emitted |
| Policy validation | `auditmcp verify-policy ... --require-verifymcp` | `VALID policy (verifymcp)` |
| Attestation verification | `auditmcp verify-attestation ... --report ... --html ... --sarif ... --policy ...` | `VALID Ed25519 attestation`; report, HTML, SARIF, and policy hashes all `OK` |
| Documentation consistency | `uv run python scripts/check_docs_consistency.py` | PASS - version, preview metadata, benchmark date, digest, call-layer result and video assets agree |
| Package build | `uv build` | PASS - wheel 153 KB, sdist 261 KB |

### Release-gate metrics

| Metric | Value | Gate |
|---|---|---|
| Vulnerable targets detected | **25 / 25 (100%)** | PASS |
| Expected rule assertions detected | **33 / 33 (100%)** | PASS |
| Critical benign findings | **0 / 15 (0.0%)** | PASS |
| High benign findings | **0 / 15 (0.0%)** | tracked |
| Total benign findings | **0** | tracked |
| Policies validated by verifymcp's parser | **40 / 40** | PASS |
| Stage errors (`failed`/`missing`/`error`) | **0** | PASS |
| Distinct determinism digests over 3 runs | **1** (`b06eed387e4d09d2…`) | PASS |
| Full-corpus wall time | 34.9 s / 31.8 s / 30.7 s | tracked |
| Mean per-target scan time | 0.87 s | tracked |
| Per-target min / max | 0.55 s / 1.83 s | tracked |

Recorded on 2026-12-31 local time; the machine-readable benchmark timestamp is
`2026-12-31T11:27:44Z`.

Determinism digest (full):
`b06eed387e4d09d2bdc87afb1698b991695e762ddc52e13217e5c28e3afc4f72`

Stress campaign (40,000 tool-definition audits, 30,000 strict-JSON mutations,
30,000 canonical lock orderings) digests:
- tool findings: `b308412820e9b16d33d2966a04e7e0ee2c5708718da74b3aa76c3cd43ef4b8ac`
- strict JSON/canonical: `0effbcbc2d20456b5e6064cf9c3bfae80f47326d8477c6d4266ebd319b9c3d13`
- canonical lock: `9c0844b67d2bde8e9173673da420f66c982e776dc153871c07a98bcaabcfa978`

## Additional verification

| Check | Result |
|---|---|
| Standalone wheel in a clean Python 3.11 venv with **no verifymcp installed** | PASS - scan exit 0, policy validated via vendored verifymcp parser (`validator=verifymcp`), `verify-policy --require-verifymcp` returns `VALID policy (verifymcp)` |
| PyInstaller zero-install binary | PASS - local Linux x86_64 binary 55 MB; `version` returns 4.2.1; `scan B15 --sandbox require --require-verifymcp` exits 0 with all stages completed and vendored verifymcp validation |
| Docker sandbox integration tests | PASS (`tests/test_sandbox.py`: 18 tests) - V24 path traversal (`AMCP701`), V25 shell+SQL (`AMCP702`/`AMCP703`), benign B01/B02/B03 resistance, canary tamper (`AMCP705`), hard timeout, per-probe timeout fail-closed, oversized amplification (`AMCP704`), write escape (`AMCP706`) |
| Action YAML and shell syntax | PASS - `action.yml` and `.github/workflows/ci.yml` parse as YAML; all embedded `run:` scripts pass `bash -n` |
| Action scan step simulation | PASS - run with env-provided inputs against B01; exit code 0, `GITHUB_OUTPUT` contains exit code, report/SARIF/policy/attestation paths, and findings digest |
| External Action pinning | PASS - all `uses:` references are pinned to 40-char commit SHAs; no `pull_request_target` |
| Private-key artifact safety | PASS - upload-artifact path excludes `/keys/` and private key; only report, SARIF, policy, attestation, public key |
| Reviewer finding reproductions | PASS - V17 `.mcp.json` `AWS_SECRET_ACCESS_KEY` now yields `AMCP305`; B12 approved lock with reordered `required` arrays yields 0 findings |
| HTML report | PASS - `report.html` emitted for the benign combined scan, content checked in the smoke step, `html_sha256` committed in the signed attestation, and tamper-tested in `tests/test_html_report.py` |
| Generic wrapper and live quickstart | PASS - official `@modelcontextprotocol/server-filesystem` 2.6.0 with 18 tools: `read_text_file` allowed, `write_file` denied as `tainted_call_requires_fresh_token`, output absent, 5-entry audit chain valid; local functional check, not a production benchmark |
| MCP Registry demo | PASS - `io.github.sushant-me/auditmcp-guard-demo` version 4.2.1 active in the official registry (API checked); MCPB manifest validated and packed (`8e3befc9768e27b69f8ecd816221d0cacffcaf70630e9a02a53a704cd320229f`), bundled launcher passed a real stdio initialize/list/call sequence (12 tools, `read_email` allowed, tainted `send_email` denied, outbox empty, 5-entry chain valid), and the release asset SHA-256 matches. The Claude Desktop one-click installer was not tested in this environment |
| Claude Code integration | PASS - Claude Code CLI 2.1.358 with a local Ollama model connected to the guard over stdio with 12 tools; `read_email` allowed, tainted `send_email` denied, error reported, outbox empty, 5-entry chain valid. Local 7B model test, not a hosted Claude model benchmark; on an earlier weaker prompt the model narrated a simulated result while the guard still blocked the call |
| Cross-server taint | PASS - two guards in one session shared a signed taint store: guard A allowed `read_email`, guard B started afterward, imported the taint, recorded an `imported` `taint_latch`, and denied `send_email` as `tainted_call_requires_fresh_token`; shared taint bits `1`, outbox absent, 8-entry chain valid. Local functional check; not a benchmark. Deletion after startup and non-regular store replacement fail closed; rollback/deletion before a guard observes the store still needs external custody |

## Independent review and resolution

An independent reviewer (`deepseek-official/deepseek-v4-pro`, separate context,
read-only instructions) reviewed the candidate against the v2.0/v3.0 blueprints
and returned **DO NOT SHIP** pending two findings. All high/medium/low findings
were then addressed or explicitly documented:

| ID | Reviewer finding | Resolution | Evidence |
|---|---|---|---|
| **H1 (high)** | `AWS_SECRET_ACCESS_KEY` / `GOOGLE_API_KEY` in env mappings were missed because leading `\b` failed before underscore-embedded identifiers | Added underscore-aware credential assignment patterns in `rules/config_rules.yaml` and aligned redaction in `errors.py`; V17 now includes `.mcp.json` `AWS_SECRET_ACCESS_KEY`; raw value asserted absent from evidence | `tests/test_config_scanner.py::test_mcp_json_aws_secret_access_key_env_is_flagged_and_redacted`, `test_plaintext_google_api_key_assignment_is_flagged`; CLI scan of V17 yields 2× AMCP305 |
| **M1 (medium)** | Lock digest changed when unordered JSON Schema arrays were reordered (`required`, `enum`, list `type`) | Added recursive schema canonicalization (`required`/`type` sorted+deduped, `enum` sorted+deduped, `allOf`/`anyOf`/`oneOf` sorted) before hashing; B12 lock now deliberately reorders `required` arrays | `tests/test_lockfile.py::test_canonical_digest_ignores_unordered_schema_arrays`, `test_reordered_required_list_does_not_trigger_rug_pull`; B12 0 findings |
| **M2 (medium)** | `scan --write-lock` could re-pin a stale lock and exit 0; `--allow-unlocked` exited 0 with only a medium finding | Removed `--write-lock` from `scan` entirely (only explicit `auditmcp lock` establishes/refreshes trust); `--allow-unlocked` now emits advisory artifacts, marks stage missing, sets `complete=false`, and exits `2` via `stage_failed` | `tests/test_pipeline_cli.py::test_scan_allow_unlocked_is_advisory_and_still_exits_two`; README/RULES/ARCHITECTURE updated |
| **M3 (medium)** | Benchmark corpus/rules co-authored; benign suite structurally clean; 0% FP not independent evidence | Accepted as a real limitation and documented plainly; added regression fixtures that fail the gate if H1/M1-style defects recur (V17 AWS env; B12 reordered schema); added explicit note that real unbounded schemas may receive low-severity `AMCP110` advisories not present in the benign baseline; independent-review results are in this record | `docs/BENCHMARKS.md` "Honest interpretation"; V17/B12 updates; README limitation bullet |
| **L1 (low)** | Tool names become raw fnmatch globs in taint rules | Policy compiler now rejects tool names containing `* ? [ ]` or control characters, failing closed | `tests/test_adversarial.py::test_policy_compilation_rejects_glob_or_control_tool_names` |
| **L2 (low)** | Write/delete tools skipped path-traversal probes | Added synthetic `/escape` writable bind mount with pre-created marker files; write-capable tools get write-escape probes; overwrite/deletion produces `AMCP706` (critical, `confidence: sandbox`); read canaries remain untouched | `tests/test_sandbox.py::test_build_probes_skips_path_payloads_for_write_tools`, `test_sandbox_detects_write_escape_outside_workspace` (Docker) |
| **L3 (low)** | Registry body fully read before 16 MiB cap | Registry fetch now uses `httpx` streaming and aborts once cumulative bytes exceed the cap; non-200 responses are not read | `src/auditmcp/config_scanner.py::_fetch_registry_json` (failure maps to `AMCP316` unresolved) |

Reviewer-confirmed good items: strict JSON G4 controls; exact G3 sandbox flags;
per-probe timeout fail-closed; vendored verifymcp parser genuinely used
(`validator=verifymcp`); attestation artifact cross-check; exit codes 0/1/2/64;
symlink skipping; action bash array construction / no command injection /
private key not uploaded; B15 benign scan clean; V01 poisoned scan detection.

### Focused recheck

A second independent `deepseek-v4-pro` context reviewed only the fixes and the
release candidate. Verdict: **SHIP**. Each claimed fix (H1, M1, M2, L1, L2, L3)
was marked VERIFIED with file:line evidence and inline reproductions; M3 was
confirmed as honestly documented and not overstated. The rechecker reported
three non-blocking informational notes: (1) the registry cap error string
hardcoded "16 MiB" - now interpolated from `MAX_REGISTRY_BYTES`; (2)
`type:"string"` and `type:["string"]` remain textually distinct canonical
digests (JSON-Schema-equivalent but not currently collapsed; pre-existing and
non-blocking); (3) rejecting `[`/`]` in tool names is an intentional
fail-closed behavior change. No blocking regressions or docs/tests mismatches
were found; full pytest run at recheck was 323 passed.

### Cross-server review (4.2.0, fixed in 4.2.1)

Two independent in-harness reviews of the 4.2.0 cross-server taint store
returned **DO NOT SHIP**. They found store lifecycle and file-type gaps,
stale-token forwarding across guards, missing import entries on late start and
approval, a false allow on taint-hook failure, and a local latch lost-update
race. Version 4.2.1 fixes them and adds regression tests for late start,
stale-token ordering, deletion, symlink/FIFO/oversize rejection, write-failure
audit ordering, and concurrent latches. A third context rechecked the fixes
and confirmed the five code findings closed. The genuine pipelined ordering
race, rollback and deletion-before-observation limits, blocking `flock` wait,
and direct-API caveats remain documented in
[`SECURITY_REVIEW_4.2.1.md`](SECURITY_REVIEW_4.2.1.md). This was an LLM review,
not a third-party human audit.

### Scope of the 4.1.0, 4.2.0, and 4.2.1 changes

Version 4.1.0 added `call-policy --stdio-cmd/--http-url`, explicit taint label
overrides in the policy builder, the generic client wrapper, the quickstart
script, and the Claude Code integration. Version 4.2.0 added the optional
shared taint store, the `--taint-store` guard option and wrapper environment
variable, and the two-guard cross-server demo. Version 4.2.1 hardens the store
and forwarding path after an independent in-harness review: store lifecycle and
file-type checks, audit of every import, stale-token revalidation before
forwarding, deny-on-hook-failure without a false allow, and a single-lock local
latch. The 4.0.1 core review and its SHIP recheck remain the independent review
for the unchanged token, policy, and audit-chain core. The 4.2.0 cross-server
review and 4.2.1 fixes are in `docs/SECURITY_REVIEW_4.2.1.md`; the 4.1.0 setup
changes were tested but did not receive a separate independent review.

### Residual risks after review

- The benchmark remains author-constructed and single-host. Its 100% recall /
  0.0% critical-FP result is evidence of consistent detection of planted classes
  and regression sensitivity, not independent superiority or adaptive-attack
  completeness.
- Live `--stdio-cmd` discovery executes the target command on the host with a
  filtered environment; it is not sandboxed. Use repository targets + Stage 4
  for untrusted code, or live discovery only in a disposable VM.
- The sandbox assumes a trusted, patched Docker daemon and host kernel.
- Static/TypeScript source extraction is a bounded regex fallback; descriptor
  extraction is authoritative when present.
- Lock canonicalization normalizes unordered arrays but does not collapse every
  textually distinct JSON-Schema-equivalent form (for example
  `type: "string"` versus `type: ["string"]`).
- Docker image build pins `mcp==2.4.0` but not transitive wheels or the base
  image digest; rebuild and re-lock after security updates.
- Cross-server taint uses a shared signed store. All guards must use the same
  session, subject, issuer key, and absolute store path; use the same audit
  directory and audit key for one combined chain. The store only ORs bits,
  fails closed on tamper, and fails closed if it disappears or becomes a
  symlink or non-regular file after startup. Rollback to an older valid record,
  or deletion before a guard observes the store, is not detectable by the store
  itself; there is no built-in taint-store checkpoint. A new guard started
  after deletion initializes a zero-bit record. A token remains bound to one
  server; the store is not cross-agent delegation.
- A pipelined high-risk call that reaches its guard before a concurrent read
  records taint can be authorized and forwarded; revalidation closes the
  stale-token case but does not retroactively deny a call that arrived first.
  Serialize calls when strict read-before-call ordering is required.
- The 4.2.0 cross-server changes received two independent in-harness reviews;
  the 4.2.1 fixes are recorded in `SECURITY_REVIEW_4.2.1.md`. The 4.1.0 setup
  changes were tested but did not receive a separate independent review. The
  4.0.1 core review remains the independent evidence for the unchanged core.

## Commands to reproduce

```bash
cd /home/logic/sushant/auditmcp
./scripts/verify.sh
./scripts/build_portable.sh
# Isolated wheel (no verifymcp installed):
uv venv /tmp/amcp-venv --python 3.11
uv pip install --python /tmp/amcp-venv/bin/python dist/auditmcp-4.2.1-py3-none-any.whl
/tmp/amcp-venv/bin/auditmcp scan benchmarks/benign_servers/B15_safe_combined_repo/repo \
  --out /tmp/amcp-out --offline --sandbox off --require-verifymcp --no-sign
```

Raw release-gate evidence: [`benchmarks/results/benchmark.json`](../benchmarks/results/benchmark.json).
