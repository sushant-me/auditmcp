# Changelog

## 3.0.0 - 2026-12-23 (Global Release)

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
