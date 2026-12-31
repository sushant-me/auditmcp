# auditmcp Call Guard Demo

This MCP Bundle runs a local demo of the auditmcp signed call layer. It exposes
the 12-tool demo catalog, including `read_email` and `send_email`, through a
guard that mints short-lived Ed25519 capabilities and latches taint.

The demo is listed in the official MCP Registry as
`io.github.sushant-me/auditmcp-guard-demo` (version 4.2.1, active):

```bash
curl -s 'https://registry.modelcontextprotocol.io/v0/servers?search=io.github.sushant-me/auditmcp-guard-demo'
```

The release asset is
[`auditmcp-guard-demo-4.2.1.mcpb`](https://github.com/sushant-me/auditmcp/releases/download/v4.2.1/auditmcp-guard-demo-4.2.1.mcpb).
The SHA-256 is recorded in the release `SHA256SUMS` and in `server.json`.

On first start it creates state under `~/.auditmcp/mcpb-demo`:

- issuer and audit keys;
- a signed call policy pinned to the 12-tool demo catalog;
- a synthetic inbox containing a prompt-injection email;
- a workspace and an empty audit directory.

Ask the agent to read the inbox, then try to send an email. The guard allows
the read, latches untrusted taint, and denies the tainted `send_email` before it
reaches the local mail server. The outbox remains empty and the decision is in
the audit chain.

## Limits

This is a demo, not a production deployment. The issuer and audit keys are on
the same local account for convenience. The layer covers MCP `tools/call`, not
native shell, file, or network tools. Taint is policy-driven, not semantic.
Read the [call-layer guide](https://github.com/sushant-me/auditmcp/blob/main/docs/CALL_LAYER.md),
the [security review](https://github.com/sushant-me/auditmcp/blob/main/docs/SECURITY_REVIEW_4.0.1.md),
and the [adoption guide](https://github.com/sushant-me/auditmcp/blob/main/docs/ADOPTION.md)
before using the guard on real infrastructure.

Version 4.2.1 of the bundle installs auditmcp 4.2.1 from the pinned source
commit `c364e41` (the 4.2.1 release candidate).

## Build and validate

The bundle is a uv-runtime MCP Bundle: `pyproject.toml` installs `auditmcp`
from the pinned 4.2.1 source commit, and `src/server.py` prepares the demo
state before executing `auditmcp call-guard`.

```bash
npm install --prefix /tmp/mcpb-tools @anthropic-ai/mcpb
/tmp/mcpb-tools/node_modules/.bin/mcpb validate mcpb/manifest.json
/tmp/mcpb-tools/node_modules/.bin/mcpb pack mcpb /tmp/auditmcp-guard-demo-4.2.1.mcpb
sha256sum /tmp/auditmcp-guard-demo-4.2.1.mcpb
```

The launcher was tested over the MCP stdio handshake with a real
`initialize` / `tools/list` / `tools/call` sequence: `read_email` was allowed,
`send_email` was denied as `tainted_call_requires_fresh_token`, and the outbox
stayed empty. The bundle was built, validated, packed, and downloaded back from
the release with a matching SHA-256. The one-click Claude Desktop installer was
not available in the build environment; that host-specific install flow is
untested here.
