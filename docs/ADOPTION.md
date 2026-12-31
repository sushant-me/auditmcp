# Design-partner and production adoption guide

This page is for a security team considering the auditmcp signed call layer on
a real coding-agent workflow. It is intentionally short: run the demo, decide
where keys live, and tell us where the taint labels are wrong.

## What you get

- a pre-deployment audit of an MCP server, lockfile, agent config, and
  sandbox boundary, with SARIF and a signed attestation;
- a runtime guard for MCP `tools/call` with a signed call policy, short-lived
  Ed25519 capability tokens, monotonic taint, fresh step-up for tainted
  high-risk calls, and a signed hash-chain audit log;
- a client adapter (`call-guard`) that works as an ordinary stdio MCP server
  for OpenCode, Codex, DeepSeek Harness, and Claude Code without client token support;
- optional cross-server taint for guards in one session, through a shared signed
  store;
- an offline evidence page and a one-command reproducible evaluation.

It is not a hosted dashboard, an LLM classifier, or a replacement for your
agent sandbox and network egress policy.

## 20-minute evaluation

```bash
git clone https://github.com/sushant-me/auditmcp.git
cd auditmcp
uv sync
./examples/call-layer/setup_live.sh
uv run python examples/call-layer/demo_client.py
```

Then point one real client at `integrations/call_guard_live.py` (or your own
server wrapper). The live demo uses a real local mail/file server and a
synthetic inbox; no external network or third-party production server is
contacted.

To guard an existing stdio server instead of the demo, run the live quickstart:

```bash
./scripts/quickstart_guard.sh \
  --upstream-cmd "npx -y @modelcontextprotocol/server-filesystem /home/you/project" \
  --workspace /home/you/project \
  --allow-host api.github.com
```

It pins the live `tools/list`, signs a call policy, creates issuer and audit
keys under `~/.auditmcp/guard`, and prints the environment for
`integrations/call-guard-generic.sh`. Generic client templates are in
[`integrations/generic/`](../integrations/generic/README.md). Review the policy
and add `--untrusted-tool` for content-returning tools that the classifier
misses.

For a one-click demonstration in an MCP Bundle client, the
`io.github.sushant-me/auditmcp-guard-demo` bundle is listed in the official MCP
Registry and attached to the v4.2.1 release. It creates local demo state on
first run and is not a production deployment. See
[`mcpb/README.md`](../mcpb/README.md) for the checksum and build steps.

If one session uses two MCP servers, run one guard per server with the same
`--session-id`, `--subject`, issuer key, and absolute `--taint-store` path.
Use the same audit directory and audit key as well if you want one combined
chain. Guard A can then read untrusted content while guard B imports the shared
taint and denies a tainted high-risk call. The store is signed and monotonic,
but a token is still bound to one server; it is session-level lineage, not
cross-agent delegation. Run:

```bash
./examples/call-layer/setup_live.sh
uv run python examples/call-layer/cross_server_demo.py
```

The evaluation to reproduce:

```bash
uv run python benchmarks/call_layer/run_eval.py
uv run pytest -q tests/test_call_layer.py
```

Expected: 30/30 attacks reach the tool without the layer, 23/30 with taint
disabled, 0/30 with the full layer, 20/20 benign calls allowed, 50/50 valid
audit chains.

## Production deployment shape

| Role | Where it should run | What it holds |
|---|---|---|
| Agent / MCP client | Existing coding-agent host | No issuer or audit private key |
| `call-guard` | Between client and MCP server, ideally a separate service/user | Issuer private key and audit private key, or a signing interface |
| Policy issuer | Offline or a controlled signer | Issuer private key; signs call policies and root capabilities |
| Audit sink | Outside the agent-writable directory | Signed head checkpoints for rollback detection |

The demo puts keys under `$HOME/auditmcp-demo/keys` so it can run in one
command. That is not the recommended production custody model. The guard reads
key files today; for a shared or hostile host, run it under a different Unix
user or replace the file loader with a remote signer. The issuer key is the
root of trust: anyone who can read it can mint capabilities.

Keep a copy of `head.json` (or its count and last hash) outside the audit
directory and verify with `--checkpoint`. Without an external checkpoint, a
host that can write the audit directory can restore an older signed head and
truncate the suffix.

## Security boundary checklist

- [ ] Agent native shell, file, and network tools are sandboxed and
      egress-controlled separately from the MCP guard.
- [ ] MCP servers are reached only through the guard; the client cannot spawn
      the upstream directly.
- [ ] Issuer and audit private keys are not readable by the agent process.
- [ ] Policy `allowed_hosts`, `path_prefixes`, `max_amount`, and `max_bytes`
      are reviewed for the actual server.
- [ ] Taint sources match the server's semantics. The builder marks tools
      classified as untrusted; mark local file reads or other content sources
      explicitly if your threat model treats their output as hostile.
- [ ] The approval command, if used, is specific to the tool and arguments
      digest and is not an unconditional allow.
- [ ] `call-verify-chain --public-key KEY --checkpoint HEAD` is run with a
      trusted key and an external head checkpoint.
- [ ] The taint store and its lock directory are outside the agent's write
      reach, and the store path is absolute. The guard initializes a zero-bit
      record at startup; a later deletion or non-regular replacement fails
      closed, but a new guard started after deletion initializes a fresh zero
      record.
- [ ] A rollback plan exists for the taint store. There is no built-in
      taint-store checkpoint; retain an external copy of the signed record or
      an anchor if rollback detection matters.
- [ ] Cross-server calls that must follow a strict read-before-high-risk order
      are serialized by the client. A pipelined high-risk call that reaches its
      guard first can be forwarded before the read's taint is recorded.
- [ ] Client version and model behavior are recorded; local 7B models may fail
      to select tools even when the guard is correct.

## Known limits

- The layer covers MCP `tools/call`. Resources, prompts, sampling, elicitation,
  and unknown methods are denied by default; paginated `tools/list` is rejected.
- The server `tools/list` digest is verified at session start and on every
  client listing, not by a hidden probe before every call.
- The guard does not semantically inspect arbitrary SQL or shell payloads.
- The layer is not a formal proof; an allowed argument can still be dangerous
  if the signed policy permits it.
- `call-guard` is an adapter, not a sandbox. A compromised host that can
  rewrite code or read keys is outside its boundary.
- Cross-server taint requires a shared store with the same issuer key and
  session/subject on every guard. The store is signed and monotonic, but
  rollback to an older valid record, or deletion before a guard observes the
  store, has the same external-custody limit as audit-head rollback. There is
  no built-in taint-store checkpoint. Keep the store and lock directory outside
  the agent's write reach, and use separate sessions/subjects for agents that
  must not share taint. If the client pipelines calls across guards, the guard
  that receives a high-risk call first can authorize it before a concurrent
  read records taint; serialize calls when strict ordering is required.

## Feedback we want

Open a [design-partner review](https://github.com/sushant-me/auditmcp/issues/new?template=design_partner.yml)
with the tool/workflow, the client and model version, the policy snippet, and
the audit entry that looked wrong. We are especially interested in taint
classification misses, false denials on benign workflows, and client
compatibility issues. Do not post unredacted secrets or production logs.

The formal threat model is in [`SPEC.md`](../SPEC.md), the integration guide is
in [`CALL_LAYER.md`](CALL_LAYER.md), and the independent review is in
[`SECURITY_REVIEW_4.0.1.md`](SECURITY_REVIEW_4.0.1.md).
