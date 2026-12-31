# Changelog

## 4.2.1 - 2026-12-31 (Cross-server taint hardening)

Security and evidence fixes after an independent in-harness review of the 4.2.0
shared taint store. See `docs/SECURITY_REVIEW_4.2.1.md`.

- Store lifecycle: the guard creates a signed zero-bit record at startup and
  then requires it. A store deleted after initialization fails closed. Symlinks,
  FIFOs, devices, oversized records, relative paths, and non-regular lock files
  are rejected. Store and lock files are mode 0600, reads are bounded and
  non-blocking, and writes sync the parent directory. The `call-guard` CLI
  rejects a store inside `--workspace` or `--audit-dir`.
- Import audit: every newly imported shared bit is recorded as an `imported`
  `taint_latch` entry, including when a guard starts after taint already exists
  and when taint arrives during an approval.
- Forward revalidation: before forwarding a high-risk or outbound call, the
  guard compares the capability's `context_taint` with current shared taint.
  A capability that predates new shared taint is denied with
  `taint_update_failed` before an allow entry is written or the call is
  forwarded.
- Evidence ordering: the taint hook runs before the allow entry. A store write
  failure now records a deny with `taint_update_failed` and never leaves an
  allow entry for a call that was not forwarded.
- Local latch race: concurrent latches in one guard now OR under a single lock,
  so a fast thread cannot overwrite another thread's taint bit.
- Cross-server demo: guard B now starts after guard A has latched taint, so the
  demo exercises late-start import and records an `imported` entry before the
  denial.
- Limits remain explicit: rollback to an older valid record or deletion before
  a guard observes the store is not detectable by the store itself; there is no
  built-in taint-store checkpoint; and a pipelined high-risk call that reaches
  its guard before a concurrent read records taint can still be forwarded.
  Serialize calls when strict read-before-call ordering is required.
- Tests: 367 passed, including late-start/stale-token imports, deletion,
  symlink/FIFO/oversize rejection, write-failure audit ordering, and concurrent
  local latches.

## 4.2.0 - 2026-12-31 (Cross-server taint)

Adds opt-in cross-server taint sharing for guards in one session, plus the
Claude Code integration and launch materials from the 4.1.0 cycle.

- Shared taint store: `auditmcp call-guard --taint-store PATH` and
  `AUDITMCP_TAINT_STORE` let guards that front different MCP servers share a
  signed, monotonic taint summary. Guards must use the same `--session-id`,
  `--subject`, issuer key, and store path; use the same audit directory and
  audit key for one combined chain. The store is updated under a POSIX file
  lock, only ORs taint bits, and fails closed on tamper, cross-session state,
  or an unwritable file. Imported bits are recorded as an `imported`
  taint-latch audit entry (late-start and approval-window import auditing was
  completed in 4.2.1).
- Cross-server demo: `examples/call-layer/cross_server_demo.py` runs two
  guarded servers in one session. Guard A allows `read_email`; guard B imports
  the shared taint and denies `send_email` with
  `tainted_call_requires_fresh_token`; the outbox stays empty and the 8-entry
  chain verifies.
- Cross-server limits: a token remains bound to one server, so this is
  session-level lineage, not cross-agent delegation. Rollback to an older
  valid store has the same external-checkpoint limit as audit-head rollback.
  See `SPEC.md` section 14.
- Claude Code 2.1.358 integration template and a recorded local-model run:
  `read_email` allowed, tainted `send_email` denied, outbox empty, audit chain
  valid. A first run showed the local model narrating a simulated result after
  the denial; the guard still blocked the call. The capture is in
  `integrations/captures/claude-code-excerpt.txt`.
- Launch post, media kit, AI Catalog, `llms.txt`, sitemap, and design-partner
  issue template for distribution and adoption.

### Verification

- New tests cover the shared taint store's monotonic OR, tamper rejection, and
  guard import/denial behavior. Full test count is 358.
- The two-guard demo was run locally; see `docs/VERIFICATION.md` for the
  observed output and the release gate record.

## 4.1.0 - 2026-12-31 (Any-client setup)

Adoption features for the signed call layer. Token, taint, proxy, and audit
verification semantics are unchanged from 4.0.1.

- Generic client wrapper: `integrations/call-guard-generic.sh` runs the guard
  for any stdio MCP server. Templates for the common `mcpServers` JSON shape
  (Claude Code, Cursor, Cline, Windsurf) and Codex TOML are in
  `integrations/generic/`.
- Live policy discovery: `call-policy` now accepts `--stdio-cmd` or
  `--http-url` with `--lockfile`, so a policy can be signed from a real
  server's `tools/list` without a repository checkout. The signed
  `tools_digest` still has to match the pinned lockfile.
- One-command setup: `scripts/quickstart_guard.sh` creates issuer and audit
  keys, pins the live catalog, signs the policy, and prints the client
  environment. It keeps existing keys and audit logs on `--force`.
- Explicit taint labels: `call-policy --untrusted-tool NAME` and
  `--secret-tool NAME` (also on the quickstart) mark tools the classifier does
  not recognize as content or secret sources. Unknown or excluded names fail
  closed.
- Docs: generic client integration, an existing-server quickstart, and an
  updated adoption guide. `docs/CALL_LAYER.md` documents the new flags.
- MCP Registry demo: `io.github.sushant-me/auditmcp-guard-demo` is listed in
  the official MCP Registry as an MCP Bundle. The bundle runs the local
  read_email/send_email demo over stdio; its launcher was tested with the real
  MCP handshake and the release asset is checksummed. The Claude Desktop
  one-click installer was not tested in this environment.

### Verification

- Local check on 2026-12-31 with `@modelcontextprotocol/server-filesystem`
  2.6.0 (18 tools): `read_text_file` allowed, `write_file` denied after the
  taint latch, output absent, 5-entry audit chain valid. This is one local
  server, not a production benchmark.
- New tests cover live stdio policy creation and explicit taint overrides.

## 4.0.1 - 2026-12-31 (Security hardening)

Security fixes from an independent review of the 4.0.0 call layer:

- Audit evidence trust anchor: `call-verify-chain` now requires an explicit trusted
  `--public-key`; the HTML evidence page uses the trusted verification result
  instead of the public key stored inside the writable audit directory.
- Taint: JSON-RPC ids are normalized so an upstream response with id `3.0` for a
  request id `3` still latches taint; taint latches on forwarding; duplicate and
  unknown response ids fail closed; client input is read by a queue so pipelined
  calls cannot race the taint latch.
- MCP scope: client methods are allowlisted to initialize, ping, discover,
  tools/list, and tools/call; resources, prompts, sampling, elicitation, and
  unknown methods are denied and audited. Server-initiated requests and
  content-bearing server notifications are denied. Paginated tools/list is
  rejected fail closed, and behavior failure is sticky.
- Arguments: path field names are shared with the classifier and include plural
  forms; paths are decoded up to eight rounds, home-expanded after each decode,
  and remaining percent escapes fail closed. Amount limits parse numeric strings
  with Decimal and fail closed on non-numeric or nested amount values.
- Audit chain: cross-process file locking and state refresh prevent concurrent
  writers from corrupting the chain; head-only recovery works; responses that
  arrive after their deadline fail closed; `notifications/cancelled` drops the
  pending request without killing the session. `--checkpoint` detects suffix
  rollback against an externally retained signed head.
- Approval command: minimal environment, canonical UTF-8 stdin matching the
  advertised digest, and taint is re-read after approval.
- OpenCode relay tracing is opt-in; adapters default to unique session ids.

### Verification

- 354 tests pass on Python 3.11.18; call-layer tests cover the new timeouts,
  cancellation, pagination, ID normalization, pipelining, nested encoding,
  nested amounts, cross-process writers, and rollback checkpoints.
- Independent recheck closed the four blocking findings from the first review.
- Regression: 30/30 attacks without the layer, 23/30 with taint disabled, 0/30
  with the full layer, 20/20 benign allowed; the release gate and CI pass.

## 4.0.0 - 2026-12-31 (Signed Call Layer)

### Added

- **Signed call layer** for MCP `tools/call`: Ed25519 capability tokens with
  monotonic attenuation, a taint latch for untrusted and secret context, a
  fail-closed stdio enforcement proxy, and a signed SHA-256 audit chain.
- `auditmcp call-policy`, `call-mint`, `call-attenuate`, `call-check`,
  `call-proxy`, `call-guard`, and `call-verify-chain` commands.
- **`call-guard`**: real-client adapter that mints per-call tokens, tracks taint
  from untrusted tool output, and works as an ordinary stdio MCP server for
  OpenCode, Codex, and DeepSeek Harness.
- Offline HTML evidence view via `auditmcp call-verify-chain --html`.
- Real local live demo (`examples/call-layer/`) with a 12-tool mail/file server,
  setup script, and one-command demo client.
- Side-by-side evaluation (`benchmarks/call_layer/`) over the companion
  verifymcp 30-attack and 20-benign corpus: 30/30 attacks reach the tool without
  the layer, 23/30 with taint disabled, 0/30 with the full layer, and 20/20
  benign calls allowed.
- OpenCode, Codex, and DeepSeek Harness integration configs, capture excerpts,
  and a screen recording of the Codex TUI showing the guard deny a tainted
  `send_email` call.
- Standards proposal draft for an MCP Call Verification extension in
  `docs/standards/MCP_CALL_VERIFICATION_PROPOSAL.md`.

### Changed

- Licensed under Apache-2.0 from 4.0.0, with an explicit patent grant for
  adoption and standards work. Versions up to 3.1.2 remain MIT.
- Project description and citation metadata now cover both the pre-deployment
  auditor and the runtime call layer.
- Call policy tool rules can mark `untrusted_source` and `secret_source`;
  policies signed before 4.0.0 remain valid with the same digest.

### Security

- Tainted high-risk calls require a fresh short-lived token. The default is fail
  closed; a fresh token requires an operator-configured approval command for the
  exact tool and arguments digest.
- Server tool definitions are bound to the signed policy digest; a changed tool
  description or tool set fails closed.
- Tokens are single-use; argument digests, tool binding, trust ceilings, and
  attenuation monotonicity are enforced on every call.
- Audit tampering, deletion, and reordering are detected by hash-chain and
  signed-head verification.
- Native agent shell/file/network tools remain outside the MCP call layer and
  must be restricted separately; this boundary is documented in `docs/CALL_LAYER.md`.

### Verification

- 344 tests pass on Python 3.11.18.
- 50/50 protected benchmark sessions produced valid audit chains.
- Pure verification median 263 microseconds, p95 386 microseconds on the
  release host.
- Real OpenCode, Codex, and DeepSeek Harness runs each allowed `read_email`,
  latched taint, and denied `send_email`; the outbox stayed empty.

## 3.1.2 - 2026-12-25

### Fixed

- Regenerated `docs/assets/report-preview.png` from a 3.1.2 scan so the README preview badge matches the release.
- Synchronized the benchmark date in `docs/BENCHMARKS.md` with `docs/VERIFICATION.md`.
- Added `scripts/render_report_preview.py` and `scripts/check_docs_consistency.py`; the full gate now fails if the preview version, benchmark date, or determinism digest drifts from the release.

### Verification

- 330 tests pass on Python 3.11.18; the documentation consistency check is part of `./scripts/verify.sh`.

## 3.1.1 - 2026-12-25

### Fixed

- Docker daemon availability checks now allow up to 20 seconds and image
  inspection up to 15 seconds, so a cold GitHub Actions runner does not turn a
  slow `docker info` into a false sandbox failure.
- Updated pinned GitHub Actions to current releases.

### Verification

- 330 tests pass on Python 3.11.18.

## 3.1.0 - 2026-12-25 (Product Release)

### Added

- Self-contained `report.html` artifact for every scan: verdict, searchable
  findings with severity and confidence, evidence and remediation, stage
  details, tool inventory, artifact links, and runtime policy preview. It loads
  no external scripts, fonts, or styles and prints cleanly to PDF.
- `attestation.json` now commits to `html_sha256`, and
  `verify-attestation --html PATH` cross-checks the report against the signed
  payload. The GitHub Action exposes `html-path` and uploads the HTML report.
- `examples/quickstart` demo target and `examples/github-action/audit.yml`
  consumer workflow.
- Product documentation and community files: release workflow, Dependabot,
  issue and pull-request templates, contribution guide, code of conduct, and
  a README landing page with a real report preview.
- CI now runs the 100,000-check stress campaign and checks the HTML report in
  the end-to-end smoke step.

### Verification

- 329 tests pass on Python 3.11.18.
- Release gate remains 25/25 vulnerable targets, 33/33 planted rules, 0/15
  benign findings, 40/40 verifymcp-validated policies, and the same
  determinism digest across three full runs (`b06eed387e4d09d2...`).
- The HTML report hash is checked through the signed attestation and through
  the release smoke step.

## 3.0.0 - 2026-12-23 (Initial Release)

### Added

- Five-stage deterministic audit pipeline: schema/tool-poisoning, canonical
  lockfile verification, agent-config/supply-chain scanning, air-gapped Docker
  sandbox probing, SARIF + Ed25519 attestation + verifymcp policy compilation.
- CLI commands: `scan`, `lock`, `verify-lock`, `verify-policy`, `keygen`,
  `verify-attestation`, `sandbox-build`, `version`.
- Strict JSON parser rejecting duplicate keys, NaN/Infinity, lone surrogates,
  BOM, oversize payloads, and depth > 64.
- Unicode/bidi/tag-character detection, NFKC/confusable folding, base64
  directive detection, cross-tool shadowing, role markers, hidden markup.
- Canonical SHA-256 `mcp-lock.json` with added/removed/modified detections.
- Canonical JSON Schema hashing that normalizes unordered `required`, `enum`,
  list-valued `type`, and combinator branch arrays while preserving order for
  semantically ordered lists.
- Underscore-aware credential patterns covering `AWS_SECRET_ACCESS_KEY`,
  `GOOGLE_API_KEY`, and similar environment-variable assignments, with
  redaction preserved across report, SARIF, and attestation evidence.
- Agent-config scanner covering `.cursorrules`, `CLAUDE.md`, `AGENTS.md`,
  `SKILL.md`, `.vscode/settings.json`, `.claude/settings.json`, `.mcp.json`,
  and related files; credential redaction; auto-approval detection.
- Deterministic PyPI/npm slopsquatting checks with online/cache, local snapshot,
  explicit `skipped_offline` status, and unresolved = failure semantics.
- Hardened Docker sandbox with `network_mode=none`, read-only rootfs,
  `cap_drop=ALL`, non-root UID, PID/CPU/RAM caps, 30 s hard timeout, synthetic
  canaries, and path/shell/SQL/oversized/write-escape probes (`AMCP706` via a
  separate `/escape` marker mount).
- Least-privilege `verifymcp` v2 policy compiler with workspace jail, config
  tamper denial, SQL mutation denial, shell network denial, taint rules, and
  exclusion of unclassifiable tools by default; tool names containing fnmatch
  metacharacters or control characters are rejected fail-closed.
- Vendored read-only verifymcp v2 policy parser snapshot for standalone G5
  validation.
- SARIF 2.1.0 writer with stable partial fingerprints and deterministic output.
- Ed25519 detached attestations committing to report/SARIF/policy/findings/lock
  digests, with offline verifier CLI.
- 25-vulnerable / 15-benign benchmark corpus, corpus generator, three-run
  release gate, and machine-readable results.
- 323 tests covering unit, CLI, adversarial, Docker integration, strict parser,
  policy schema, and determinism properties.
- Composite GitHub Action with SHA-pinned external actions, SARIF upload,
  evidence artifact upload (never the private key), and final exit-code gate.
- PyInstaller zero-install portable build script and verified Linux binary.
- `scan` never writes or refreshes `mcp-lock.json`; only the explicit
  `auditmcp lock` command pins tools. `--allow-unlocked` emits an advisory
  report but always exits `2` and marks the scan incomplete.
- Streaming registry reads enforce the 16 MiB body cap while downloading.
- Documentation: README, architecture, rule catalog, policy bridge, benchmark
  methodology, research notes, security policy, citation metadata.

### Verification

- 323 tests passed on Python 3.11.18; a separate deterministic stress campaign
  passed 100,000 randomized checks (`scripts/stress_100k.py`).
- Independent `deepseek-v4-pro` review findings H1/M1/M2/M3/L1/L2/L3 resolved
  or explicitly documented; see `docs/VERIFICATION.md`.
- Release gate: 25/25 vulnerable detected, 33/33 planted rules, 0/15 critical or
  high false positives, zero findings across all 15 benign targets, 40/40
  policies validated by verifymcp's own parser, one determinism digest across
  three full runs (`b06eed387e4d09d2…`).
- Ruff format/lint, strict mypy, wheel/sdist build, isolated-wheel validation,
  and PyInstaller portable scan verified locally.
