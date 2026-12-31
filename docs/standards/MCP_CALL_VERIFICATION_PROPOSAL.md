# MCP Call Verification Extension Proposal

**Status:** draft for discussion
**Version:** 0.1 (31 December 2026)
**Reference implementation:** auditmcp 4.2.1 (`auditmcp/call_layer/`)
**Companion documents:** `SPEC.md`, `docs/CALL_LAYER.md`

**Community threads (Dec 2026):**
[work-contract layer](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/3215#discussioncomment-20937952),
[tool-result taint model](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/3093#discussioncomment-20937969),
[host-authority decisions and receipts](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions/3202#discussioncomment-20940326),
[registry agent-safety thread](https://github.com/modelcontextprotocol/registry/discussions/1603#discussioncomment-20939669),
[Codex approval-arguments issue](https://github.com/openai/codex/issues/24823#issuecomment-8247808983).
A new discussion could not be opened from this account because MCP limits new
GitHub Discussions to repository write access; new ideas start in the MCP
Contributor Discord. A Security IG or working-group sponsor is the next step
for a SEP draft. A demo MCP Bundle is listed in the official registry as
`io.github.sushant-me/auditmcp-guard-demo`; that is a demo listing, not a
standards endorsement.

## 1. Problem

MCP standardizes discovery and invocation of tools. It does not standardize a
portable way to prove, at call time, that a particular agent is authorized to
invoke a particular tool with particular arguments in a particular context.

Current defenses tend to sit in one of two places:

1. An LLM classifier reading a tool description, which is nondeterministic and
   can be bypassed with novel phrasing.
2. A local permission list or proxy on the same host, which does not bind the
   call to a signed policy, a trust level, a taint lineage, or a replay-resistant
   nonce.

This proposal adds a small, optional verification profile for `tools/call`.
It is independent of any vendor and can be implemented by a client, a gateway,
or a server.

## 2. Design Goals

- **Portable:** canonical JSON and Ed25519 are the only required primitives.
- **Offline:** verification requires no network service and no LLM.
- **Non-invasive:** servers that do not implement the profile continue to work.
- **Monotonic:** authority can only shrink as a call crosses a boundary.
- **Fail closed:** an absent, malformed, expired, replayed, or over-broad
  capability is denied.
- **Auditable:** allow and deny decisions can be chained and verified offline.
- **Taint aware:** untrusted tool output can restrict later high-risk calls.

## 3. Non-Goals

- Proving that an argument is semantically harmless.
- Protecting native shell, filesystem, or network tools outside MCP.
- Protecting a host that can read the issuer private key.
- Replacing transport authentication or server authorization.
- Standardizing a particular taint classifier.

## 4. Wire Extension

A client that participates in this profile attaches a capability envelope to
`tools/call`:

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "send_email",
    "arguments": {"to": "user@example.com", "body": "..."},
    "_meta": {
      "auditmcp/capability": {
        "version": 1,
        "chain": [{"payload": {}, "public_key": "", "signature": "", "parent_sha256": null}]
      }
    }
  }
}
```

The `_meta` namespace is a proposal only. A client or gateway may also mint the
capability locally and attach it before forwarding. The server or inline
verifier must remove capability metadata before the upstream server sees it,
unless the upstream server itself implements verification.

### 4.1 Capability payload

The payload is canonical JSON. Required fields:

| Field | Type | Meaning |
|---|---|---|
| `version` | integer | `1` |
| `token_id` | hex string | Stable identity across attenuation |
| `issuer` | hex string | SHA-256 of the issuer raw Ed25519 public key |
| `subject` | string | Agent or session identity |
| `server_id` | string | Must equal the signed policy's server id |
| `policy_sha256` | hex string | Digest of the signed policy payload |
| `allowed_tools` | string array | Tools this token may call |
| `bound_tool` | string or null | Optional single-tool binding |
| `arguments_sha256` | hex string or null | Optional canonical arguments digest |
| `trust_level` | integer `0..3` | Authority of this token |
| `context_taint` | integer bitmask | Bit 0 untrusted, bit 1 secret |
| `fresh_authorization` | boolean | True only for a short-lived step-up token |
| `issued_at_ms` | integer | Unix epoch milliseconds |
| `expires_at_ms` | integer | Unix epoch milliseconds |
| `nonce` | hex string | Single-use identifier |
| `arg_constraints` | object | Tool name to rule object |

A root signature covers:

```text
"auditmcp-capability-root-v1" || "\n" || canonical_json(payload)
```

An attenuation link covers the parent payload digest and the new payload. The
chain verifier checks every link signature and every monotonicity rule before
using the final payload.

### 4.2 Signed call policy

The policy binds the server's advertised tools, trust thresholds, taint
sources, and argument rules:

```json
{
  "payload": {
    "version": 1,
    "server_id": "mail-server",
    "issuer": "<issuer key fingerprint>",
    "tools_digest": "<tools/list digest>",
    "max_token_ttl_ms": 60000,
    "fresh_ttl_ms": 15000,
    "tools": {
      "read_email": {"risk": 1, "min_trust": 2, "outbound": false, "untrusted_source": true, "arg_rules": {}},
      "send_email": {"risk": 2, "min_trust": 3, "outbound": true, "arg_rules": {"allowed_hosts": ["example.com"]}}
    }
  },
  "public_key": "<issuer raw public key hex>",
  "signature": "<Ed25519 signature hex>"
}
```

The policy signature domain is `auditmcp-call-policy-v1`. The verifier must
compare `tools_digest` with the server's `tools/list` result before forwarding
calls and fail closed on any mismatch.

## 5. Enforcement Rules

A verifier MUST deny a call when any of these checks fails:

1. The method is `tools/call` and the tool is not in the signed policy.
2. The capability is missing, malformed, expired, or has an invalid signature.
3. The chain is not monotonic: a later link widens tools, trust, arguments,
   expiry, or taint bits.
4. `server_id` or `policy_sha256` does not match.
5. The tool is not in `allowed_tools`, or `bound_tool` names another tool.
6. `arguments_sha256` does not match the canonical arguments.
7. The tool's `min_trust` exceeds the token's `trust_level`.
8. The context has untrusted taint and the tool is privilege-bearing
   (`risk >= 1` or `outbound`) without a valid fresh token.
9. Secret taint reaches an outbound tool without a fresh token.
10. A policy or token argument rule fails.
11. The nonce was already used in the session.
12. The server's advertised tools do not match the signed `tools_digest`.

A verifier MUST return a JSON-RPC error with a stable machine-readable reason
and MUST record the decision before returning an error or forwarding the call.

### 5.1 Taint

A taint bit is monotonic for the session. A verifier or adapter that sees an
untrusted source (web fetch, search, mail read, repository clone) MUST latch
`untrusted`. A secret source latches `secret`. Attenuation may add taint bits
but never clear them.

Implementations may define additional source classes, but the two bits above
should remain standard.

### 5.2 Fresh authorization

A fresh token has `fresh_authorization: true`, a lifetime no longer than
`policy.fresh_ttl_ms`, and an age no greater than `policy.fresh_ttl_ms`.
Implementations should gate fresh authorization behind an explicit human or
policy decision. An unconditional local approval hook is equivalent to
disabling the taint rule.

### 5.3 Single-use

Each nonce is valid once per verifier session. The verifier records a denial
with reason `token_replayed` for repeats. Implementations that cannot keep
session state must at least enforce expiry and should prefer short TTLs.

## 6. Audit Chain

Each decision, behavior check, and taint latch is appended as a JSON record:

```json
{
  "version": 1,
  "seq": 1,
  "timestamp_ms": 0,
  "session_id": "session-id",
  "event": "tool_call",
  "subject": "agent",
  "token_id": "hex",
  "tool": "send_email",
  "arguments_sha256": "hex",
  "context_taint": 1,
  "decision": "deny",
  "reason": "tainted_call_requires_fresh_token",
  "policy_sha256": "hex",
  "latency_us": 240,
  "prev_hash": "0000...0000",
  "hash": "hex"
}
```

`hash` is SHA-256 over the canonical entry excluding `hash`. The first entry
uses 64 zeroes for `prev_hash`. A separate `head.json` contains the count,
last hash, update timestamp, and an Ed25519 signature over the head payload.

Offline verification recomputes every hash, checks contiguous sequence numbers,
checks the count and last hash against the signed head, and fails loudly on a
missing line, trailing data, or a signature mismatch.

## 7. Backward Compatibility

- Servers that do not implement this profile are unchanged from a client's
  perspective. A participating gateway can still mint and verify capabilities
  on the client's behalf, as auditmcp's `call-guard` does.
- `_meta` is already a permitted MCP request field. A server that ignores it
  sees no behavior change; the gateway strips the capability before forwarding.
- Unsupported optional policy fields default to false. Existing signed policies
  remain verifiable with their original digest.
- Discovery should not depend on a specific protocol revision. The verifier can
  answer the newer `server/discover` probe with an empty result and still serve
  the standard initialize and `tools/list` flow.

## 8. Security Considerations

- **Key custody is the root of trust.** An issuer key on the agent host can mint
  arbitrary tokens. Run the signer in a separate process, user, or service.
- **Native tools are out of scope.** An agent with an unguarded shell or network
  tool can bypass an MCP-only guard. Pair this profile with least-privilege
  native tools and egress controls.
- **Taint classification is policy input.** The profile is only as good as its
  source labels.
- **Replay state is per session.** Cross-session replay protection depends on
  short TTLs and nonce tracking at the verifier.
- **The verifier is part of the trusted computing base.** Pin its source and
  dependencies. A host that can rewrite the verifier and the audit chain can
  suppress evidence; out-of-band head checkpoints mitigate this.
- **The profile is not a formal proof.** It bounds authority and records
  evidence. It does not prove that an allowed argument is harmless.

## 9. Reference Implementation

auditmcp 4.2.1 implements this draft in `src/auditmcp/call_layer/` and ships:

- a signed policy builder from a locked MCP catalog;
- root capability minting and attenuation;
- a fail-closed stdio proxy;
- a `call-guard` adapter for OpenCode, Codex, DeepSeek Harness, and Claude Code;
- an optional shared signed taint store for guards in one session that front
  different servers;
- a signed hash chain and offline verifier;
- a self-contained HTML evidence view;
- a 30-attack, 20-benign side-by-side evaluation.

Reproduction:

```bash
uv run python benchmarks/call_layer/run_eval.py
uv run pytest -q tests/test_call_layer.py
```

## 10. Open Questions

1. Should the capability envelope live in `params._meta`, a request header, or
   both?
2. Should `tools_digest` be defined over the raw `tools/list` response or over a
   normalized tool definition? This draft uses the same normalized digest as
   `mcp-lock.json`.
3. Should taint bits be standardized only for sources, or should the client
   attach an opaque provenance vector?
4. Should the spec define a standard denial-reason registry?
5. How should a remote signer expose the capability-minting interface without
   making the guard dependent on a network service?
6. How should taint lineage cross server boundaries when a client uses several
   MCP servers? The 4.2.1 implementation uses a shared signed taint store keyed
   by session/subject; whether the interoperable format should also carry a
   taint summary inside the capability chain remains open.
