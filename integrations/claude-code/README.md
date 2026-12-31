# Claude Code

Claude Code can launch the guard as an ordinary stdio MCP server. No token
support is needed in Claude Code.

## Configure

Use the config in [`mcp.json`](mcp.json) as a project `.mcp.json` or pass it
with `--mcp-config`. Replace the checkout, guard root, upstream command, and
workspace. The upstream command should be the real server you want to wrap.

```bash
# Recorded run used a strict, explicit config so no other MCP servers loaded.
claude --strict-mcp-config --mcp-config /path/to/mcp.json
```

For a new install, first create keys and a signed policy for your server:

```bash
./scripts/quickstart_guard.sh \
  --upstream-cmd "npx -y @modelcontextprotocol/server-filesystem /home/you/project" \
  --workspace /home/you/project \
  --allow-any-host
```

## Recorded run

On 2026-12-31, Claude Code CLI 2.1.358 connected to the guard with a local
Ollama model (`qwen25-16k:latest`) through an Anthropic-compatible endpoint.
The session was a real `--print` conversation, not a replayed transcript.

- Claude Code connected to `audit` over stdio (`tools=12`).
- `mcp__audit__read_email` completed successfully and latched untrusted taint.
- `mcp__audit__send_email` failed with `auditmcp call layer denied tool call`.
- The final Claude Code result reported that error verbatim.
- The local outbox stayed empty.
- The 5-entry audit chain verified with the audit public key.

The raw JSON result is in [`../captures/claude-code-result.json`](../captures/claude-code-result.json). The model narration is not the security evidence. On an earlier run with a
different prompt, the same local model narrated a simulated "sent" result after
the guard denied the call. The guard still blocked the call, the outbox stayed
empty, and the audit chain recorded the denial. Read the chain, not the model's
summary.

Limits: this run used a local 7B model and a local demo server. It is evidence
that the Claude Code adapter path works, not a benchmark of Claude Code or a
hosted Claude model. The guard covers MCP `tools/call`, not Claude Code's
native shell, file, or network tools.
