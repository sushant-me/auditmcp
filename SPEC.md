# auditmcp Signed Call Layer Specification

**Status:** v1 implementation (auditmcp 4.2.1)  
**Scope:** signed, taint-aware verification of MCP `tools/call` requests  
**Runtime model:** local stdio proxy, fully offline, no LLM in the decision path

This document defines the wire objects and security claims of the signed call
layer. It is written so another implementation can interoperate and so an
attacker can try to refute each claim.

## 1. Mission

auditmcp already audits and pins an MCP server before deployment. The signed
call layer extends that trust decision to every invocation:

1. A capability token is minted for an agent context. It is short-lived,
   Ed25519-signed, bound to one server and one policy, and limited to a tool
   set, action risk, trust level, expiry, and argument constraints.
2. The token carries the taint summary of the context that produced the call.
3. An inline proxy verifies signature, chain, freshness, policy binding, tool,
   arguments, taint, and argument constraints before forwarding the call.
4. Every decision is appended to a hash chain and anchored by a signed head
   snapshot. The chain can be verified offline.

The layer does not use an LLM and does not send data to a service.

## 2. Threat Model

Adversary-controlled inputs:

- untrusted web pages, documents, tool results, and email bodies read by the
  agent;
- arguments proposed by an agent after it consumed untrusted content;
- a malicious or changed MCP server, including a rug pull after approval;
- a host process that tries to forge, replay, or tamper with tokens, policy, or
  audit records, but does not hold the Ed25519 signing keys.

Trusted:

- the operator-held Ed25519 issuer key used to sign the call policy and root
  capability tokens;
- the operator-held audit key used to sign chain head snapshots;
- the proxy source and its pinned dependencies;
- the local clock. Token expiry and freshness are enforced against it. A
  backward clock jump must be treated as an incident.

Outside scope:

- theft of the issuer or audit private key;
- a compromised Python interpreter or OS kernel that can rewrite both code and
  audit files;
- a proxy that the client is configured to bypass. The client must make the
  proxy the only route to the server, for example by configuring its MCP server
  command as the proxy.

## 3. Security Invariants

### I1: tainted calls need fresh authorization

> No tool call whose context is tainted by untrusted content can execute a
> high-privilege tool without a valid, fresh token.

Enforcement:

- The token payload carries `context_taint`, a two-bit set: bit `0` is
  `untrusted`, bit `1` is `secret`.
- A tool policy has `risk` 0, 1, or 2. Risk 0 is an explicitly read-only
  advisory tool. Any tool with risk 1 or 2 is privilege-bearing.
- If `context_taint & 1` and `tool.risk >= 1`, the proxy requires a token with
  `fresh_authorization = true`, a token lifetime no longer than
  `policy.fresh_ttl_ms`, and an age no older than `policy.fresh_ttl_ms`.
- Secret taint on an outbound tool (including shell tools) follows the same
  fresh-token rule. A risk-0 tool may be called with taint; the policy author
  chooses that risk only for tools that cannot change state.

### I2: trust never increases

> A token minted for trust level T can never authorize an action requiring
> trust level greater than T.

Enforcement:

- Tool policy declares `min_trust` in `0..3`.
- Verification requires `token.trust_level >= tool.min_trust`.
- Attenuation is allowed to lower `trust_level`, `allowed_tools`,
  `arg_constraints`, and expiry, and is never allowed to raise any of them.
- The chain verifier rechecks monotonicity at every link before checking the
  final payload.

### I3: audit tamper evidence

> Editing an audit entry, deleting a non-suffix entry, or truncating a suffix is
> detectable when the verifier compares against an externally retained signed
> head checkpoint. Without a checkpoint, a suffix truncation that restores an
> older valid signed head is indistinguishable from a shorter valid history.

Enforcement:

- Each entry has a canonical SHA-256 `hash` over the entry body including
  `prev_hash`. The first entry uses 64 zeroes as `prev_hash`.
- `seq` is contiguous from 1. The head snapshot is Ed25519-signed and contains
  the entry count and last hash.
- Offline verification recomputes every hash, checks every link, checks the
  count and last hash against the signed head, and fails loudly on any
  mismatch, missing line, or trailing data.
- Verification requires an explicit trusted public key outside the writable
  audit directory. The `call_audit_public.pem` file written inside the audit
  directory is a convenience copy, not a trust anchor.
- For suffix-rollback detection, retain a copy of `head.json` outside the audit
  directory and pass `--checkpoint PATH`. The checkpoint must match the current
  chain count and last hash; a truncated chain or a stale checkpoint fails.

### I4: no silent bypass

> A host process without the signing keys cannot forge a token or suppress the
> enforcement proxy without failing closed.

Enforcement:

- The proxy is the MCP server endpoint from the client's perspective. If it is
  absent or crashes, the client's request fails; there is no alternate route.
- Missing, malformed, expired, replayed, or wrongly signed tokens are denied
  with a JSON-RPC error. The failed decision is logged before the error is
  returned.
- A `tools/call` that arrives before the server's advertised tools match the
  signed policy digest is denied. A mismatch makes the session fail closed.
- Log append failure prevents forwarding of an allowed call.

Host compromise is not magic: an attacker with the issuer private key can mint
tokens. Key custody is the root of trust.

### I5: low latency and offline operation

> Enforcement adds less than 1 ms per call and works fully offline.

Enforcement:

- Verification uses only local Ed25519, SHA-256, JSON, and in-memory checks.
- The release benchmark reports the median and p95 of the full pre-forward
  verification (token chain, signature checks, policy binding, tool/risk,
  taints, argument constraints).
- Audit persistence is measured separately so an fsync-heavy disk cannot hide
  behind the crypto claim.

## 4. Architecture

```
agent / MCP client
        |
        | JSON-RPC over stdio, tools/call with _meta["auditmcp/capability"]
        v
+----------------------------- auditmcp call-proxy -----------------------------+
| 1. parse strictly (duplicate keys, NaN, surrogates, size/depth caps)          |
| 2. verify signed call policy + server tools digest                           |
| 3. verify capability chain: Ed25519 signatures, monotonic attenuation,      |
|    policy_id, server_id, expiry, single-use nonce                             |
| 4. evaluate taint + tool risk + min_trust + argument constraints             |
| 5. append allow/deny to hash chain and sign the head snapshot                 |
| 6. forward only allowed calls; return JSON-RPC error otherwise               |
+-------------------------------------------------------------------------------+
        |
        v
upstream MCP server (stdio)
```

The taint engine is a library used by the agent-side minter:

- `TaintEngine` records every context fragment with an `Origin` (system, user,
  internal tool, tool output, external document, hostile, secret).
- Origins latch `untrusted` and/or `secret` bits and lower the context trust
  bound. State only grows; there is no clear operation.
- `observe` stores content fragments; `taint_for_text` detects when a new
  argument contains a previously observed fragment. The summary is copied into
  the signed token as `context_taint`, never into the prompt.

## 5. Token Format

Canonical JSON: UTF-8, sorted object keys, compact separators
`(',', ':')`, `ensure_ascii=false`, no NaN/Infinity, no duplicate keys.

A token is an envelope with a chain of signed payloads:

```json
{
  "version": 1,
  "chain": [
    {
      "payload": { "...capability payload..." },
      "public_key": "<64 hex chars: Ed25519 raw public key>",
      "signature": "<128 hex chars: Ed25519 signature>",
      "parent_sha256": null
    },
    {
      "payload": { "...attenuated payload..." },
      "public_key": "<64 hex chars>",
      "signature": "<128 hex chars>",
      "parent_sha256": "<sha256 of parent payload canonical bytes>"
    }
  ]
}
```

Root signature domain separation:

```
auditmcp-capability-root-v1 || "\n" || canonical_json(payload)
```

Attenuation signature input:

```
auditmcp-capability-attenuation-v1 || "\n" || canonical_json({
  "parent_sha256": "<hash of parent payload>",
  "payload": { ...derived payload... }
})
```

Payload fields:

| Field | Type | Meaning |
|---|---|---|
| `version` | int | `1` |
| `token_id` | hex string | Stable identity across attenuation |
| `issuer` | hex string | SHA-256 of issuer raw public key |
| `subject` | string | Agent/session identity |
| `server_id` | string | Must equal policy `server_id` |
| `policy_sha256` | hex string | Hash of the signed policy payload |
| `allowed_tools` | sorted string array | Tools this token can call |
| `bound_tool` | string or null | Optional single-tool binding |
| `arguments_sha256` | hex string or null | Optional canonical arguments digest |
| `trust_level` | int `0..3` | Authority of this token |
| `context_taint` | int `0..3` | Bit 0 untrusted, bit 1 secret |
| `fresh_authorization` | bool | True only for a short-lived step-up token |
| `issued_at_ms` | int | Unix epoch milliseconds |
| `expires_at_ms` | int | Unix epoch milliseconds |
| `nonce` | hex string | Bearer single-use identifier |
| `arg_constraints` | object | Tool name to rule object (see Section 7) |

Validation bounds: at most 16 chain links, 256 allowed tools, 256 tools in
constraints, 256 tool entries in policy, strings bounded to 256 KiB total token
size, timestamps within signed 64-bit range.

### Attenuation

An attenuation takes a parent token, verifies the chain math, derives a new
payload that is equal or strictly narrower on every field, and appends one
signed link:

| Field | Rule |
|---|---|
| `allowed_tools` | new set must be a subset of parent set |
| `bound_tool` | must stay the same, or become a bound tool already in the set; it can never be removed |
| `arguments_sha256` | must stay the same if set; may become more specific only from null to a hash |
| `trust_level` | new value <= parent value |
| `context_taint` | new value must be a bitwise superset of parent (adding taint is narrower; removing taint is forbidden) |
| `fresh_authorization` | may change from true to false, never false to true |
| `expires_at_ms` | new value <= parent value |
| `arg_constraints` | new constraints must be at least as strict as the parent (see Section 7) |
| `nonce` | may be replaced; single-use applies to the final token |
| `subject`, `server_id`, `policy_sha256`, `issuer`, `token_id`, `issued_at_ms` | immutable |

## 6. Signed Call Policy

The policy is a JSON payload signed with Ed25519:

```json
{
  "payload": {
    "version": 1,
    "server_id": "docs-server",
    "issuer": "<issuer key fingerprint>",
    "tools_digest": "<auditmcp lockfile tools_digest>",
    "max_token_ttl_ms": 60000,
    "fresh_ttl_ms": 15000,
    "tools": {
      "read_file": {
        "risk": 1,
        "min_trust": 2,
        "outbound": false,
        "arg_rules": {
          "path_prefixes": ["workspace"],
          "max_bytes": 65536
        }
      }
    }
  },
  "public_key": "<issuer raw public key hex>",
  "signature": "<Ed25519 signature hex>"
}
```

Signature input:

```
auditmcp-call-policy-v1 || "\n" || canonical_json(payload)
```

`tools_digest` is computed with the same canonical tool-definition digest as
`mcp-lock.json`. The proxy computes the digest from the upstream `tools/list`
result and fails closed on any mismatch. This is the runtime form of the
pre-deployment lock: changing a description, schema, or tool set after approval
invalidates the running session.

Each tool rule may also set `untrusted_source: true` and/or
`secret_source: true`. The policy builder sets `untrusted_source` for tools
classified as untrusted (web fetch, search, mail read, repository clone). These
flags are optional so policies signed before 4.0.0 still verify with the same
digest; absent flags mean false.

`auditmcp call-policy` builds and signs this file from a repository target and
its existing `mcp-lock.json`. Default classification:

- risk 2 and `min_trust` 3: shell, SQL, outbound, and write-like tools;
- risk 1 and `min_trust` 2: read-only path, untrusted, and other classified
  tools;
- unclassifiable tools are excluded unless the operator explicitly includes
  them, in which case they are risk 2 and `min_trust` 3.

## 7. Argument Constraints

Rules may appear in the policy (`tool.arg_rules`) and in the token
(`arg_constraints[tool]`). Both sets are enforced. Attenuation composes token
rules with the parent rules; every rule becomes equal or stricter.

| Rule | Value | Check |
|---|---|---|
| `allowed_hosts` | list of hostnames | Every `http(s)` URL found in arguments must have an exact lowercase host in the list. A URL with userinfo, a non-http(s) scheme, or an unparsable host is denied when the rule is present. |
| `path_prefixes` | list of path strings | Every path-like argument (`path`, `file`, `filepath`, `file_path`, `filename`, `target_path`, `directory`, `dir`, `source`, `destination`, `src`, `dst`, `target`, `output`, `input`, `source_path`, `destination_path`, `dest`, `file_name`, `folder`, `upload_path`, `download_path`, `root`, `base_dir`) is URL-decoded repeatedly up to eight rounds, home-expanded when it starts with `~`, resolved against the proxy workspace root, and must be inside at least one allowed prefix for every variant. |
| `max_amount` | non-negative number | Any numeric or numeric-string argument whose key or ancestor key contains `amount`, `price`, `cost`, `limit`, `quantity`, or `total` must be <= the limit. Non-numeric strings and non-scalar values under amount-like keys fail closed. |
| `max_bytes` | non-negative integer | Sum of UTF-8 bytes of all string arguments must be <= the limit. |

Rule strictness for attenuation:

- `allowed_hosts`: child set subset of parent set; unknown hostnames rejected.
- `path_prefixes`: child prefix list must be a subset of the parent list.
- `max_amount`, `max_bytes`: child <= parent.
- A new rule may be added only if the parent had no rule for that key.
- Unknown rule keys are rejected at policy load, token verification, and
  attenuation.

## 8. Proxy Wire Protocol

- Transport: stdio, newline-delimited JSON-RPC. Maximum message 16 MiB. Parsing
  rejects duplicate object keys, NaN/Infinity, lone surrogates, invalid UTF-8,
  and excessive depth.
- Capability location: `params._meta["auditmcp/capability"]` is the token
  envelope. The proxy removes that key from `_meta` before forwarding a call so
  the server never receives the capability. Other `_meta` fields are preserved.
- `params.arguments` must be an object. Its canonical SHA-256 is compared with
  `arguments_sha256` when that payload field is non-null.
- `tools/call` without a valid token returns JSON-RPC error `-32001` with
  `data.reason`, `data.token_id`, `data.policy_sha256`, and `data.audit_seq`.
- A `tools/list` with a mismatching tools digest returns `-32010`, marks the
  proxy failed, and never forwards a subsequent call.
- A `tools/call` before any successful `tools/list` digest verification is
  denied with `server_behavior_unverified`.
- Single-use nonce: the proxy records each accepted token nonce in memory. A
  repeated nonce is denied `token_replayed`. The proxy's memory is the replay
  window; a new process requires a new token.
- Upstream failures, JSON errors, audit-write failures, and timeouts fail
  closed. A denied decision is logged before the client receives the error.

## 9. Audit Chain Format

`calls.jsonl` lines:

```json
{
  "version": 1,
  "seq": 1,
  "timestamp_ms": 1790000000000,
  "session_id": "session-...",
  "event": "tool_call",
  "subject": "agent-a",
  "token_id": "hex",
  "tool": "write_file",
  "arguments_sha256": "hex",
  "context_taint": 1,
  "decision": "deny",
  "reason": "tainted_call_requires_fresh_token",
  "policy_sha256": "hex",
  "latency_us": 312,
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "hash": "hex"
}
```

`hash = sha256(canonical_json(entry without hash))`.

`head.json`:

```json
{
  "version": 1,
  "count": 42,
  "last_hash": "hex",
  "updated_at_ms": 1790000000000,
  "signature": "hex"
}
```

Head signature input:

```
auditmcp-call-chain-head-v1 || "\n" || canonical_json({
  "version": 1, "count": 42, "last_hash": "hex", "updated_at_ms": 1790000000000
})
```

`auditmcp call-verify-chain --audit-dir DIR --public-key KEY [--checkpoint HEAD]` verifies, in
order: JSON validity, required fields, contiguous sequence, previous hash,
entry hash, count, last hash, head signature, and absence of trailing
unsupported entries. Any failure prints `INVALID` and exits nonzero.

## 10. Reuse and Integration With Existing auditmcp

- `mcp-lock.json` is the source of `tools_digest` for the call policy.
- `auditmcp lock` remains the single way to establish tool trust. `call-policy`
  refuses to sign a policy when the lock does not match discovered tools.
- `report.html`, SARIF, and attestation remain pre-deployment evidence. The call
  layer's audit chain is separate runtime evidence with its own key and
  directory.
- Existing `auditmcp keygen` keys or any Ed25519 PEM can sign call policies,
  tokens, and chain heads. Do not reuse the deployment signing key on a host
  that the agent can reach.

## 11. Hostile Self-Review

The attacker's strongest rebuttals, and the response:

1. **"I will rename a tool after approval."** The policy binds
  `tools_digest`. The proxy recomputes it from `tools/list` and fails closed
  before forwarding calls.
2. **"I will mint a new token with a higher trust level."** You need the issuer
  Ed25519 key. Possession of that key is the security boundary; keys stay
  offline or in a host-only signer.
3. **"I will modify `trust_level` in the token JSON."** The chain signature over
  the canonical payload rejects the edit. Attenuation verification rejects
  trust increases even if a co-signer is available.
4. **"I will strip the taint bits at attenuation."** Attenuation requires new
  `context_taint` to be a superset of the parent bits; clearing a bit is
  rejected before signing.
5. **"I will reuse a captured token."** Tokens are single-use at the proxy and
  short-lived. A replayed nonce is denied and logged. A token with a bound call
  digest also cannot be redirected to different arguments.
6. **"I will use a different tool with a valid token."** `allowed_tools` and
  optional `bound_tool` are signed and checked before argument inspection.
7. **"I will make the proxy crash or skip it."** The client's only configured
  server is the proxy; a crash closes the pipe and the client sees a failed
  call. There is no fallback path unless the client is misconfigured.
8. **"I will edit the audit log."** Entry hashes, the chain links, and the
  signed head make edits and deletions detectable offline. A host that steals
  the audit key can forge a new chain; key custody and out-of-band head
  checkpoints are the mitigation.
9. **"I will race the tools/list verification."** Calls before verification or
  after a mismatch are denied. The verification is done on the proxy's own
  parse of the upstream list, not a client-supplied flag.
10. **"I will exploit the argument checks."** Constraints are allow-list based,
  URL-decoded for paths, exact-host for URLs, and fail closed on malformed
  values. Any argument check the policy does not express is a policy bug, not
  an enforcement bypass; the policy is signed and reviewable.

Residual limits are explicit: the layer does not inspect arbitrary server code
for semantic attacks, does not prove that an allowed argument is semantically
harmless, and cannot detect a compromised issuer key. It is a capability and
taint gate, not a formal proof of an arbitrary process.

## 12. Real-Client Adapter (`call-guard`)

OpenCode, Codex, DeepSeek Harness, and Claude Code speak plain MCP and do not attach
`_meta["auditmcp/capability"]`. `auditmcp call-guard` makes the layer usable
without client changes:

1. The client launches the guard as its ordinary stdio MCP server.
2. For each `tools/call`, the guard mints a root capability bound to the exact
   tool and canonical arguments. The token carries the session's current taint
   and the operator-configured trust level.
3. The guard hands the token to the same enforcer used by `call-proxy`;
   `call-proxy` remains the lower-level entry point for clients that do carry
   tokens.
4. After an allowed tool returns, the guard latches `untrusted` or `secret`
   taint when the policy marks that tool as a source. Latch events are appended
   to the same audit chain.
5. A tainted high-risk call is denied unless an operator-supplied approval
   command returns success for that exact tool and arguments digest. The
   default is fail closed.

The issuer key stays in the guard process; the client cannot choose its trust
level, taint bits, or token. The guard is a separate local process. It does not
protect against native agent tools outside MCP, and it does not protect the
issuer key from a host process that can read it. Run the guard under a
separate user or service when the agent host is not trusted.

`call-verify-chain --public-key KEY --html PATH` renders the audit chain as a
self-contained offline evidence page. It shows every allowed call, denial, taint
latch, reason count, and the verification status computed with the supplied
trusted key. The page uses no scripts or network access. Add `--checkpoint PATH`
with an externally retained signed head to detect suffix rollback.

The proxy answers the 2026 `server/discover` probe itself and returns an empty
result, after which clients negotiate the standard initialize and tools/list
flow. OpenCode 2.6.7 uses a small byte relay (`integrations/opencode_guard_relay.py`)
for its discovery handshake; Codex and DSH launch the guard directly.

The proxy forwards only `initialize`, `ping`, `server/discover`, `tools/list`,
`tools/call`, and the client notifications `notifications/initialized`,
`notifications/cancelled`, and `notifications/progress`. Other client methods,
including resources, prompts, sampling, and elicitation, are denied with
`mcp_method_not_allowed`. On the upstream side, server-initiated requests
(including `roots/list`, sampling, and elicitation) are denied; only
`*_list_changed` notifications are forwarded. Progress and logging notifications
are dropped. Paginated `tools/list` responses are rejected with
`tools_list_pagination_unsupported`, and a behavior failure is sticky for the
session. JSON-RPC request ids are strings or integral numbers; numeric response
ids are normalized so `3` and `3.0` match, and duplicate in-flight ids or
unrecognized response ids fail closed. A response that arrives after its
pending request's deadline is rejected as a timeout. Pending requests have a
deadline (`--timeout`); a timeout returns a JSON-RPC error, records an audit
entry, and exits nonzero. `notifications/cancelled` drops the matching pending
request and does not terminate the session.

## 13. Performance Targets

The evaluation measures:

| Measurement | Target |
|---|---|
| Token chain + Ed25519 verification, policy checks, taint checks, argument checks | median < 1 ms, p95 < 1 ms on a modern laptop |
| Full stdio proxy enforcement overhead (excluding audit fsync) | reported |
| Audit chain append and signed head update | reported separately |
| Works with `--offline` (no network calls at runtime) | required |

`benchmarks/call_layer/run_eval.py` records raw timings and the with/without
matrix in JSON so the claims can be reproduced. The side-by-side run stops
30/30 attacks without the layer, 23/30 with taint disabled, and 0/30 with the
full layer, while allowing 20/20 benign calls. Real OpenCode, Codex, DSH, and Claude Code
sessions are captured in `integrations/captures/`; the Codex TUI screen
recording is `docs/assets/auditmcp-call-layer-codex-ui.mp4`.

## 14. Cross-Server Taint (Shared Session Store)

The 4.1.0 implementation kept taint in one guard process for one upstream
server, so two independent guards could not share taint. Version 4.2.0 added an
optional shared store for guards in the same session. Version 4.2.1 hardens the
store and its forwarding checks after an independent review:

```bash
auditmcp call-guard ... --session-id shared --taint-store /secure/taint.json
```

All guards that use the store must use the same `session_id`, `subject`,
issuer key, and store path. If the operators want one combined audit chain,
the guards must also use the same audit directory and audit key; otherwise each
guard records its own chain and its own `imported` entry. The store is a small
JSON record signed by the policy issuer key and contains `session_id`,
`subject`, `issuer`, the two-bit taint summary, and a timestamp. It is updated
under a POSIX file lock and only monotonically ORs bits.

The store path must be absolute. The `call-guard` CLI also rejects a store
inside `--workspace` or `--audit-dir`; API users must enforce the same
boundary. At startup, the guard creates a signed zero-bit record if the store
is absent and then treats that store as required. A missing store after
startup, a symlink, a FIFO or other non-regular file, an oversized record, or a
lock path that is not a regular file fails closed. Records are read with a
bounded, non-blocking open. Writes use a temporary file, `fsync`, atomic
replace, and a best-effort parent-directory sync. Lock and store files are
created with mode 0600.

- A guard imports the shared bits before minting, before forwarding, and on
  every taint read. Every newly imported bit is recorded as a `taint_latch`
  entry with decision `imported` and reason `shared_store`, including a guard
  that starts after another guard latched taint and taint that arrives during
  an approval. A guard never imports bits silently.
- Before forwarding a high-risk or outbound call, the guard revalidates the
  capability's `context_taint` against the current shared taint. If taint
  appeared after the capability was minted, the call is denied with
  `taint_update_failed` before an allow entry is written and before the call is
  forwarded. The imported entry and the deny entry are both recorded.
- For a content-returning tool, the guard latches and records its own taint
  before writing the allow entry. If the store write fails, the call is denied
  with `taint_update_failed` and no allow entry is written.
- A store for another session or subject, an invalid signature, malformed
  JSON, or a store that disappears after initialization fails closed. A token
  is still bound to one server and one policy; the store carries session
  lineage, not delegation authority.
- Rollback to an older valid record is the same custody problem as audit-head
  rollback. Deletion before a guard ever observes the store is also
  undetectable by the store itself, and a new guard started after deletion
  initializes a fresh zero-bit record. There is no built-in taint-store
  checkpoint. Keep the store and its lock directory outside the agent's write
  reach, and retain an external copy or anchor if rollback detection matters.
- The store requires POSIX file locking. It is not a cross-agent delegation
  protocol: agents that must not share taint need separate sessions/subjects.
- Concurrent ordering: if a client pipelines an untrusted read and a
  high-risk call to different guards, the high-risk call can be authorized and
  forwarded before the read's taint is recorded. The revalidation blocks a
  stale capability when taint already exists in the store; it does not
  retroactively deny a call that reached its guard first. Serialize calls when
  a strict read-before-call order is required.

`examples/call-layer/cross_server_demo.py` runs two guards in one session:
guard A allows `read_email`, guard B starts afterward, imports the taint, and
denies `send_email`. The outbox stays empty and the shared chain verifies. This
closes the plan's T4 target for same-session guards; cross-agent delegation
remains outside scope.
