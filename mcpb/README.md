# auditmcp Call Guard Demo

This MCP Bundle runs a local demo of the auditmcp signed call layer. It exposes
the 12-tool demo catalog, including `read_email` and `send_email`, through a
guard that mints short-lived Ed25519 capabilities and latches taint.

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

Version 4.1.0 of the bundle installs auditmcp 4.1.0 from its GitHub tag.
