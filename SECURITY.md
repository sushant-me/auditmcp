# Security policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability in auditmcp or an unredacted
secret. Report it privately to the maintainer (Sushant Poudel) through the
repository's private security advisory channel, with:

- affected version/commit,
- reproduction steps or a minimal target fixture,
- impact and whether the issue is in the scanner, rules, sandbox, policy
  compiler, signed call layer, audit evidence, client adapter, or CI action,
- any suggested remediation.

Please allow reasonable time for triage and a fix before public disclosure.
Synthetic canary values in `benchmarks/` and `tests/` are not real secrets.

## Scope

In scope:

- false negatives/positives in the deterministic rules,
- fail-open paths in parsing, locking, policy compilation, or exit codes,
- sandbox containment weaknesses relative to the documented threat model,
- signature/attestation verification flaws,
- capability-token or attenuation bypasses, taint-latch bypasses, policy or
  tools-digest binding bypasses, argument-rule bypasses, audit-chain rollback
  or forgery, and fail-open behavior in the call guard/proxy,
- SARIF or report content leaks (secrets, host paths),
- CI/CD action command injection, secret exposure, or artifact leakage.

Out of scope:

- vulnerabilities in third-party dependencies that have no auditmcp-specific
  exploit path (report upstream, then notify us if it affects us),
- host kernel or Docker daemon compromise,
- attacks requiring an already-compromised issuer/audit signing key or operator
  machine; the signed call layer assumes trusted issuer and audit keys,
- native agent tools outside the MCP transport; the call layer protects
  `tools/call` and does not sandbox bash, direct file, or direct network tools,
- intentionally vulnerable benchmark fixtures themselves.

## Security design summary

- Untrusted inputs are parsed with strict UTF-8/JSON and bounded depth/size.
- Outside explicit live discovery, the scanner never executes target code outside the Stage 4 container.
  Explicit live `--stdio-cmd` discovery starts the operator-supplied command on the host with a filtered
  environment to obtain `tools/list`; use repository/descriptor targets plus Stage 4 for untrusted code, or
  run live discovery only inside a disposable environment.
- Stage 4 runs with no network, read-only rootfs, all capabilities dropped,
  non-root user, PID/CPU/RAM caps, and a hard wall-clock timeout.
- Symlinks in scanned repositories are skipped rather than followed.
- Secrets in findings are redacted before report, SARIF, or attestation output.
- Policy output is validated by verifymcp's own parser before emission.
- The GitHub Action never uploads the generated private key.
- Attestations use Ed25519 over canonical JSON and verify offline with the
  published public key.

## Supported versions

| Version | Status |
|---|---|
| 4.2.1+ | Supported |
| 4.2.0 | Superseded by 4.2.1; upgrade recommended |
| 4.1.x | Supported |
| 4.0.x | Supported |
| 3.1.x | Supported |
| 3.0.x | Supported until 3.2.0 |
| < 3.0 | Not released / unsupported |

The 4.0.1 call layer was hardened after an independent review; the findings,
fixes, and residual limits are in `docs/SECURITY_REVIEW_4.0.1.md`. Version 4.1.0
added live policy discovery, explicit taint-label overrides, and a generic
client wrapper. Version 4.2.0 added an optional shared taint store for guards in
one session that front different servers, plus the Claude Code integration.
Version 4.2.1 hardens the shared taint store after an independent in-harness
review; the findings and fixes are in `docs/SECURITY_REVIEW_4.2.1.md`. The 4.1.0
setup additions were tested but did not receive a separate independent review
like the 4.0.1 core. The shared taint store, generic wrapper, and quickstart are
in scope for the same fail-closed and taint-bypass reports.
