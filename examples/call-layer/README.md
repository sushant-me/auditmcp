# Signed call layer examples

Real local material for the runtime guard. Nothing here executes shell
commands, uses the network, or touches files outside the selected root.

| Path | Purpose |
|---|---|
| `setup_live.sh` | Create keys, signed policy, inbox, workspace, and empty outbox/audit under `$AUDITMCP_DEMO_ROOT` (default `$HOME/auditmcp-demo`) |
| `demo_client.py` | One-command live proof: starts the guard, allows `read_email`, denies tainted `send_email`, verifies the chain, writes the HTML evidence |
| `cross_server_demo.py` | Two guards in one session: guard A allows `read_email`, guard B imports shared taint and denies `send_email` |
| `live_server.py` | Real local mail/file MCP server used by the demo; reads `mail/inbox.txt`, appends to `outbox/sent.jsonl`, and operates inside `workspace/` |
| `server/` | 12-tool catalog and mock server used by the side-by-side benchmark |
| `../../integrations/` | OpenCode, Codex, and DeepSeek Harness launchers and configs |

```bash
./examples/call-layer/setup_live.sh
uv run python examples/call-layer/demo_client.py
```

The first call is the `read_email` setup read. Its output latches untrusted
taint. The second call is the injected `send_email`; it is denied as
`tainted_call_requires_fresh_token`. The outbox remains empty and the audit
chain verifies.

For the full guide see [`docs/CALL_LAYER.md`](../../docs/CALL_LAYER.md).
