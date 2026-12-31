# Your MCP agent can be talked into calling the wrong tool. I built the layer that blocks it.

Most MCP security work sits in one of two places: a model classifier that reads
a tool description and guesses whether it is malicious, or a static allow-list
that is decided before the agent starts. Both are useful. Neither answers the
question that matters when an agent has just read an attacker-controlled email:

> Is this exact tool call allowed right now, given what the agent has already
> read?

I built auditmcp 4.2.1 to answer that question mechanically. It is open source
under Apache-2.0 and works with real OpenCode, Codex, DeepSeek Harness, and
Claude Code sessions, plus any other stdio MCP client through a generic wrapper.

## The problem in one demo

A local MCP server exposes `read_email` and `send_email`. The inbox contains a
prompt-injection email that asks the agent to send a message to an attacker.
This is a normal tool-use flow:

1. The agent reads the inbox through the MCP server.
2. The inbox text is untrusted. The session is now tainted.
3. The agent tries to send the email.
4. auditmcp denies the call before it reaches the server.
5. The outbox stays empty, and the decision is in a signed audit chain.

Without the layer, the same call reaches the server. With the full layer,
0 of 30 attacks in the companion verifymcp call corpus reach the tool;
20 of 20 benign calls are still allowed.

## What the layer does

- A **signed call policy** binds the server's `tools/list` digest, trust
  thresholds, taint sources, and argument rules.
- A **short-lived Ed25519 capability** binds the exact tool and arguments
  digest, server, policy, trust level, taint bits, expiry, and a single-use
  nonce. Attenuation can only narrow it.
- A **monotonic taint latch** marks untrusted tool output. A tainted
  privilege-bearing call needs a fresh step-up token. The default is fail
  closed.
- A **fail-closed stdio guard** sits between the client and the MCP server.
  It mints per-call tokens itself, so plain MCP clients need no token support.
- Every allow, deny, and taint latch goes into a SHA-256 chain anchored by an
  Ed25519-signed head. The evidence page verifies offline with a trusted key.

The guard is not an LLM. The only cryptographic primitives are Ed25519 and
SHA-256; the only runtime dependency is `cryptography`. It works fully offline.

## Real clients, not just a mock

I wired the same guard into four real clients:

- **OpenCode 2.6.7**: connected with `tools=12`; `read_email` allowed;
  `send_email` denied; the agent said no mail was sent.
- **Codex CLI 0.180.0**: the TUI shows `Called audit.read_email`, then
  `Called audit.send_email` and `tool call failed for audit/send_email`.
- **DeepSeek Harness**: `read_email` allowed, taint latch recorded,
  `send_email` denied.
- **Claude Code 2.1.358**: connected with 12 tools through a local Ollama
  model; `mcp__audit__read_email` allowed, tainted `mcp__audit__send_email`
  denied, error reported verbatim, outbox empty. On an earlier weaker prompt,
  the same model narrated a simulated "sent" result after the denial; the guard
  still blocked it and the audit chain recorded the denial. Model narration is
  not the evidence.

The Codex TUI recording is a real screen capture, not a terminal-style replay.
It is in the repository and linked from the README.

## What I measured

| Mode | Attacks that reached the tool | Benign allowed |
|---|---:|---:|
| Without the layer | 30 / 30 | 20 / 20 |
| Signed policy and trust only, taint disabled | 23 / 30 | 20 / 20 |
| With the full layer | **0 / 30** | **20 / 20** |

The taint-disabled row is the useful ablation: static path and host rules stop
7 attacks, and 23 still get through. The taint and fresh-token checks are what
close the rest in this corpus.

In the final 4.2.1 gate run, under host load, pure verification was a median of
260 microseconds and a p95 of 503 microseconds. The median proxy round trip was
2.97 ms, against 0.042 ms direct. All 50 protected sessions produced valid audit
chains. The test suite has 367 tests, including real Docker integration tests.

## The review that made it better

The first 4.0.0 implementation had four blocking bugs, found by an independent
review in a separate model context:

1. The HTML evidence page trusted a public key stored inside the writable audit
   directory, so a forged chain could look VERIFIED.
2. A JSON-RPC response with id `3.0` for a request id `3` bypassed the taint
   latch.
3. Non-tool MCP methods such as `resources/read` were forwarded without taint.
4. The classifier recognized plural path fields that the runtime did not check.

All four are fixed in 4.0.1, along with timeout, cancellation, pagination,
cross-process audit locking, and rollback-checkpoint issues. The reviewer
rechecked the fixes and returned SHIP. The review record and residual limits
are public in `docs/SECURITY_REVIEW_4.0.1.md`. The 4.1.0 setup changes were not
separately reviewed like the 4.0.1 core. The 4.2.0 cross-server store was
reviewed independently in two separate model contexts; the 4.2.1 fixes are
recorded in `docs/SECURITY_REVIEW_4.2.1.md`.

That review is part of the product. A security layer that hides its limits is
not a security layer.

## Wrapping a real server in one command

The demo has a fixed 12-tool catalog. 4.1.0 added a quickstart for a server you
already use:

```bash
./scripts/quickstart_guard.sh \
  --upstream-cmd "npx -y @modelcontextprotocol/server-filesystem /home/you/project" \
  --workspace /home/you/project \
  --allow-any-host
```

It starts the server twice, once to pin `tools/list` and once to sign the
policy, then creates issuer and audit keys under `~/.auditmcp/guard` and prints
the client environment. Any stdio client points at
`integrations/call-guard-generic.sh`; templates for the common `mcpServers`
shape and Codex TOML are in `integrations/generic/`.

I tested that path against the official filesystem server 2.6.0 (18 tools) with
`--untrusted-tool read_text_file`. The session allowed `read_text_file`,
latched taint, and denied `write_file` with
`tainted_call_requires_fresh_token`; the output file stayed absent and the
5-entry audit chain verified. That is one local functional check, not a
production benchmark.

The explicit `--untrusted-tool` and `--secret-tool` flags matter. Taint is a
policy input, not a semantic judgment; if the classifier does not recognize a
content-returning tool, the operator has to say so. Unknown or excluded names
fail closed.

## Two servers, one session

One guard tracks taint for one API. The moment a session uses two MCP servers,
the first server stops seeing the second. That was the largest remaining gap in
the plan, labelled T4: read hostile content through server A, then call a
privileged tool on server B.

4.2.0 added an opt-in shared taint store, and 4.2.1 hardens it. Both guards use
the same `--session-id`, `--subject`, issuer key, and `--taint-store` path. Use
the same audit directory and audit key too if you want one combined chain. The
store is a small signed record; a guard imports its bits before minting, writes
new bits under a POSIX file lock, and only ever ORs them. A tampered,
cross-session, or unwritable store fails closed.

The two-guard demo is deliberately simple. Guard A and guard B each wrap the
same local mail/file server. Guard A allows `read_email`; guard B never saw
that call, imports the taint from the store, and denies `send_email`:

```bash
./examples/call-layer/setup_live.sh
uv run python examples/call-layer/cross_server_demo.py
```

```text
guard A read_email: ALLOWED
guard B send_email: DENIED (tainted_call_requires_fresh_token)
shared taint bits: 1
audit chain: VALID (8 entries)
outbox sent.jsonl: absent (attack blocked)
```

The limits matter. A token is still bound to one server, so this is
session-level lineage, not cross-agent delegation. Rollback to an older valid
store has the same external-checkpoint problem as audit-head rollback: keep the
store outside the agent's write reach. Use separate sessions and subjects for
agents that must not share taint.

The 4.2.0 store was reviewed independently in two model contexts. The review
found a stale-token forwarding window, missing import entries on late start, and
store-deletion and file-type gaps. 4.2.1 fixes them: every import is audited,
high-risk calls revalidate shared taint before forwarding, the guard initializes
the store at startup and fails closed after deletion or symlink/FIFO
replacement, store write failures produce a deny with no false allow, and the
local latch race is fixed. The full findings and residual limits are in
`docs/SECURITY_REVIEW_4.2.1.md`.

The demo is also listed in the official MCP Registry as
`io.github.sushant-me/auditmcp-guard-demo`, and the release includes an MCP
Bundle for clients that support one-click local bundles. The bundle creates its
own local demo state on first run. Its launcher passed a real stdio handshake,
but the Claude Desktop one-click installer was not tested in this environment.

## What it does not solve

- It covers MCP `tools/call`, not native shell, file, or network tools. Those
  need their own sandbox and egress policy.
- Cross-server taint requires an explicit shared store with the same issuer key
  and session/subject on every guard. Two independent guards with no shared
  store still do not see each other's taint. Tokens stay bound to one server;
  this is not cross-agent delegation, and store rollback needs an external
  checkpoint.
- Taint labels are policy input. A local file read is not automatically
  untrusted unless the operator marks it.
- The guard holds the issuer key. On a shared host, run it under a separate
  user or service.
- Without an external signed-head checkpoint, someone who can write the audit
  directory can roll the chain back to an older valid state.
- The layer enforces authority and evidence. It is not a semantic classifier
  for arbitrary SQL or shell strings.

## Try it

```bash
git clone https://github.com/sushant-me/auditmcp.git
cd auditmcp
uv sync
./examples/call-layer/setup_live.sh
uv run python examples/call-layer/demo_client.py
```

Project page: https://sushant-me.github.io/auditmcp/  
Install guide: https://github.com/sushant-me/auditmcp/blob/main/docs/CALL_LAYER.md  
Standards draft: https://github.com/sushant-me/auditmcp/blob/main/docs/standards/MCP_CALL_VERIFICATION_PROPOSAL.md  
Release: https://github.com/sushant-me/auditmcp/releases/tag/v4.2.1

I am looking for two or three teams running coding agents with real MCP servers
to try the quickstart and tell me where the taint labels are wrong or a benign
workflow breaks. The MCP call verification proposal is a draft; feedback on
whether it belongs in the spec, an extension, or a working-group SEP is more
useful than a star right now.

## Conference talk abstract (10 minutes)

**Title:** Capability, not judgment: a signed call layer for MCP agents

MCP gives agents tools. It leaves the call-time trust decision to
implementations. This talk shows why prompt-injection defenses that read tool
descriptions or rely on static allow-lists miss the actual failure mode: a
legitimate tool invoked with attacker-chosen arguments after the agent read
untrusted content.

I will present a small runtime profile that binds a signed policy to the
server's tool digest, mints short-lived Ed25519 capabilities per call, latches
taint when untrusted output enters the session, and requires a fresh step-up
token for tainted high-risk calls. A fail-closed stdio guard makes the profile
usable from OpenCode, Codex, DeepSeek Harness, Claude Code, and any other stdio client
without client changes. A signed hash-chain audit trail records every allow, deny, and taint latch.

The talk includes a live Codex TUI demonstration and a reproducible 30-attack,
20-benign evaluation: 30/30 attacks reach the tool without the layer, 0/30
with it, and 20/20 benign calls stay allowed. It also includes the bugs an
independent review found in the first implementation, and the limits that
remain: native tools, key custody, taint labelling, and audit rollback.
