# Independent security review of the signed call layer

**Version reviewed:** 4.0.0, rechecked after fixes for 4.0.1  
**Date:** 31 December 2026  
**Review type:** independent in-harness review in a separate model context, read-only against the repository. This is not a third-party audit or certification.  
**Scope:** `src/auditmcp/call_layer/`, `SPEC.md`, `tests/test_call_layer.py`, the live demo server and client adapters, and the audit evidence report.

The first review returned **DO NOT SHIP**. The blocking findings, the fixes, and the
residual issues are recorded here so the security claims remain falsifiable.

## First review: blocking findings and fixes

| # | Finding | Severity | Fix in 4.0.1 |
|---|---|---|---|
| 1 | The audit directory held both the chain and its public key, and `--html` re-verified with the in-directory key, so a forged chain could produce a false `VERIFIED` report. | Critical | `call-verify-chain` now requires an explicit trusted `--public-key`. The report accepts the trusted verification result or an explicit key and never defaults to the in-directory key. CLI passes the trusted result into the HTML. Forged-in-directory-key regression test added. |
| 2 | A JSON-RPC id type change (`3` request, `3.0` response) bypassed the taint latch and allowed a later high-risk call. | High | Numeric ids are normalized; pending tracking covers forwarded requests; taint latches on forwarding as well as on result; duplicate and unknown response ids fail closed; client input uses a reader queue so pipelined calls cannot race the latch. Regression tests for float ids and pipelining. |
| 3 | Non-`tools/call` MCP methods such as `resources/read` and `prompts/get` were forwarded without a token, audit, or taint. | High | Client methods are allowlisted; resources, prompts, sampling, elicitation, and unknown methods are denied and audited. Server-initiated requests and content-bearing server notifications are denied. Paginated `tools/list` is rejected fail closed. |
| 4 | The classifier recognized plural path fields such as `paths` and `files`, but the enforcer did not check them, so generated path rules were silently unenforced. | High | A shared `argfields.py` path/URL set is used by both classifier and enforcer and includes plural and common alias forms. Path rules decode up to eight rounds, expand `~` on every decoded variant, and reject remaining percent escapes. Regression test for `delete_files` and `paths`. |

Medium and low findings fixed in the same pass:

- `max_amount` now parses numeric strings with `Decimal` and fails closed on non-numeric or nested amount values.
- Audit writers use a cross-process `flock`, refresh state under the lock, recover an empty head-only directory, and detect late/expired responses.
- Pending requests have real deadlines; late responses fail closed. `notifications/cancelled` drops the pending request without terminating the session.
- Approval commands get a minimal environment and canonical UTF-8 stdin, and taint is re-read after approval.
- `--checkpoint` verifies the chain against an externally retained signed head to detect suffix rollback.
- OpenCode relay tracing is opt-in; adapters default to unique session ids.

## Recheck: residual findings and resolution

The recheck found no remaining token, taint, or policy bypass. It reported one
medium timeout race, two medium/low scope issues, and several low residuals.
Those were addressed before release:

- R1 timeout race: `_process_upstream_line` now rejects responses that arrive
  after the pending request deadline; the timeout test passed five repeated runs.
- R2 cancellation: pending entries are dropped on `notifications/cancelled` and
  late responses for cancelled ids are ignored; a regression test passes.
- R3 server content methods: server `progress`, `roots/list`, sampling, and
  elicitation are denied; only list-changed notifications pass.
- R4 pagination and sticky failure: paginated tool lists are rejected before any
  page reaches the client, and a behavior failure cannot be cleared by a later
  listing.
- R5 encoded tilde: every decoded candidate is home-expanded and deep percent
  escapes are rejected.
- R6 amount nesting and report drift: amount context propagates through nested
  objects and lists; the report marks itself tampered if the entry count changes
  after verification.

**Final recheck verdict: SHIP.** The reviewer re-ran the targeted exploits and
the full call-layer test file read-only. No repository files were modified by
the reviewer.

## Residual limits

These are documented rather than hidden:

- The audit rollback limit is real unless an external signed head checkpoint is
  retained; the verifier prints `checkpoint: none` when none is supplied.
- The cross-process lock falls back to no file lock on non-POSIX platforms.
- `allowed_hosts` uses a `://` or URL-key heuristic for scheme-relative strings
  under non-URL keys.
- The report checks entry count between verification and rendering; a same-count
  swap in that narrow window is not covered.
- Cancelled-id and client-queue memory are not bounded for a hostile raw client.
- The server tool digest is verified at session start and on every client
  `tools/list`, not by a hidden probe before every single call.
- The layer covers MCP `tools/call`, not native shell, file, or network tools.
  Key custody, taint labelling, and approval-command quality remain operator
  responsibilities.

## Reproduce

```bash
uv run pytest -q tests/test_call_layer.py
uv run python benchmarks/call_layer/run_eval.py
uv run auditmcp call-verify-chain --audit-dir AUDIT --public-key KEY --html report.html
```

The full build, test, stress, benchmark, call-layer, docs, attestation, and
package gates are in `scripts/verify.sh`; the verification record is
[`VERIFICATION.md`](VERIFICATION.md).
