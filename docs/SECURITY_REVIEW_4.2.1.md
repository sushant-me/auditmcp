# Independent security review of the cross-server taint changes

**Version reviewed:** 4.2.0 cross-server shared taint store; fixes for 4.2.1  
**Date:** 31 December 2026  
**Review type:** two independent in-harness reviews in separate model contexts,
read-only against the repository, plus a third context that rechecked the
fixes. This is not a third-party human audit or certification.  
**Scope:** `src/auditmcp/call_layer/taint_store.py`, the 4.2.0 changes in
`guard.py`, `proxy.py`, and `cli.py`, the cross-server demo, `tests/test_call_layer.py`,
`SPEC.md` section 14, and the cross-server documentation.

The 4.2.0 cross-server store shipped after tests and a local two-guard demo.
Two independent reviewers then examined it. Both returned **DO NOT SHIP** and
agreed on the main defects. The 4.2.1 release fixes them and adds regression
tests. This record keeps the findings, fixes, and residual limits falsifiable.

## Findings and fixes

| # | Finding | Severity | Fix in 4.2.1 |
|---|---|---|---|
| 1 | Deleting or replacing the store after startup could reset cross-server taint to zero or block a guard. A dangling or loop symlink was treated as absent; a FIFO could block the read; an oversized file was read before the size check. | High | The guard now initializes a signed zero-bit record at startup and treats a later missing store as an error. Reads require a regular file, reject symlinks, FIFOs, devices, and records over 64 KiB, and use a bounded non-blocking `O_NOFOLLOW` open. Lock files are checked for regular-file type and mode 0600. Writes sync the parent directory. The `call-guard` CLI rejects relative paths and stores inside `--workspace` or `--audit-dir`. |
| 2 | A high-risk call on guard B could be forwarded with a stale `context_taint` after guard A latched shared taint. | High | The proxy passes the minted token to the forward hook before writing the allow entry. The guard refreshes shared taint and, for risk >= 1 or outbound tools, denies with `taint_update_failed` if current taint has bits not present in the token. The imported entry is written before the deny. |
| 3 | Imported shared taint was not recorded in the audit chain when guard B started after guard A had already latched taint, or when taint arrived during an approval. | Medium | The constructor no longer imports silently. Every refresh records newly imported bits as `taint_latch`, decision `imported`, reason `shared_store`; the `taint` property and the post-approval refresh also record. The two-guard demo now starts guard B after guard A's read. |
| 4 | A taint-store write failure wrote a `tool_call allow` entry, then denied the client and never forwarded the call. The chain had a false allow and no denial. | Medium | The forward hook runs before the allow entry. On failure the proxy writes a deny with `taint_update_failed`, sets fatal, and returns without writing allow. For a content-returning tool, the taint latch is written and audited before the allow entry. |
| 5 | Two concurrent local latches in one guard could overwrite each other and drop a taint bit. | Medium | The local taint update and the store OR happen under one lock, and the local value is combined with `|=`. A two-thread barrier test runs 100 rounds. |
| 6 | Documentation claimed every guard must use the same audit directory, although the code did not require it; the generic wrapper env table omitted the taint store; no built-in taint-store checkpoint was described accurately. | Low | The audit directory is now documented as required only for one combined chain. The generic env table includes `AUDITMCP_TAINT_STORE` and the shared-session requirement. The store-custody, rollback, deletion, and concurrency limits are explicit. |

## Recheck

A third in-harness context rechecked the fixes with read-only instructions and
its own reproductions. It confirmed findings 1-5 fixed and found no new
taint-monotonicity or stale-store bypass. It confirmed the genuine ordering
limit below, and required this record plus the corrected blog wording. Those
documentation fixes were then applied.

The recheck reproduced:

- Store replacement with a dangling symlink, loop symlink, FIFO, directory,
  malformed file, or oversized file failing promptly; deletion after startup
  failing closed; and the CLI rejecting relative, workspace, audit-directory,
  and parent-symlink paths.
- A real proxy path where a zero-taint token was minted, guard A then latched
  taint, and guard B denied with `taint_update_failed`, wrote no allow entry,
  and did not create the target file.
- Late-start and approval-window imports producing `imported` entries.
- A store write failure producing a deny with no allow entry and exit code 2.
- Concurrent local latches, store stress, and full-suite tests.

**Final recheck verdict for the 4.2.1 hardening: SHIP.** The recheck was an
independent in-harness model context, not a third-party human audit.

## Residual limits

These are documented and not fixed:

- **Pipelined cross-server ordering.** If a client sends an untrusted read and
  a high-risk call to different guards concurrently, the high-risk call can
  reach its guard first and be authorized before the read's taint exists.
  Revalidation blocks a stale token when taint is already in the store; it does
  not retroactively deny a call that arrived first. Serialize calls when strict
  read-before-call ordering is required. A real two-process reproduction
  in the recheck allowed the high-risk call before the read's latch in 6 of 8
  trials.
- **Rollback and deletion before observation.** Replacing the store with an
  older valid record is not detectable without external custody. Deleting the
  store before a guard observes it is also not detectable; a new guard starts
  from a signed zero-bit record. There is no built-in taint-store checkpoint.
- **Store custody.** The store and lock directory must be outside the agent's
  write reach. Only the final path component is checked for symlinks;
  intermediate path components rely on custody. API users must enforce the
  workspace and audit-directory boundary themselves.
- **Blocking lock wait.** `flock` has no timeout. A process that can open the
  lock file can hold the lock and block a guard. The FIFO/oversized read hang is
  fixed; lock-holder denial of service is not bounded.
- **Direct API token check.** `AutoMintGuard.on_tool_forwarded` accepts the
  minted token as an optional third argument. The shipped CLI and proxy always
  pass it. Direct callers that omit it retain the old two-argument behavior and
  do not get the stale-token recheck.
- **Custom forward hooks.** `StdioCallProxy` accepts both two-argument and
  three-argument forward hooks for compatibility. A custom two-argument hook
  does not receive the token and therefore does not perform the stale-token
  recheck. The built-in `AutoMintGuard` is three-argument.
- **Pre-existing audit edges.** An upstream delivery failure after the allow
  audit, or a post-result hook failure, can leave an allow entry without a
  matching failure entry. A stale-token deny records the decision-time token
  taint; the preceding imported entry records the newly observed taint. These
  are pre-existing limits, not the forward-hook false allow fixed here.
- **Scope.** A token remains bound to one server and one policy; the store is
  session-level lineage, not cross-agent delegation. The store is not bound to
  a specific policy or server. POSIX file locking is required. The layer covers
  MCP `tools/call`, not native shell, file, or network tools.

## Reproduce

```bash
uv run pytest -q -o addopts='' tests/test_call_layer.py
./examples/call-layer/setup_live.sh
uv run python examples/call-layer/cross_server_demo.py
uv run python scripts/check_docs_consistency.py
```

The full build, test, stress, benchmark, call-layer, docs, attestation, and
package gates are in `scripts/verify.sh`; the current record is
[`VERIFICATION.md`](VERIFICATION.md). The 4.0.1 core review remains in
[`SECURITY_REVIEW_4.0.1.md`](SECURITY_REVIEW_4.0.1.md).
