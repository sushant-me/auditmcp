# Any stdio MCP client

`integrations/call-guard-generic.sh` is an ordinary stdio MCP server wrapper.
It starts `auditmcp call-guard` with a policy and keys created by
`scripts/quickstart_guard.sh`, then launches your real MCP server.

## 1. Build a policy for your server

```bash
./scripts/quickstart_guard.sh \
  --upstream-cmd "npx -y @modelcontextprotocol/server-filesystem /home/you/project" \
  --workspace /home/you/project \
  --allow-host api.github.com
```

This runs `tools/list` twice against the real server, pins the catalog in
`~/.auditmcp/guard/mcp-lock.json`, signs `policy.json`, and creates issuer and
audit keys under `~/.auditmcp/guard/keys`. It does not modify an existing audit
log. Re-run with `--force` to replace the policy and lock while keeping keys.

Choose `--allow-host` for every host your URL tools may contact. Passing
`--allow-any-host` omits host rules, which is a deliberate reduction in
protection. Path tools default to the workspace you pass and can be widened
with repeated `--path-prefix` flags.

Review `policy.json` and the tool list before using it. Tools the classifier
cannot bound are excluded unless you pass `--include-unclassified`.

Add `--untrusted-tool NAME` for content-returning tools the classifier does not
recognize, and `--secret-tool NAME` for secret-returning tools. For example,
`--untrusted-tool read_file` makes a file read latch untrusted taint. Marking
every read can be noisy for a coding loop that edits its own workspace, so
choose the tools that match your threat model.

## 2. Point the client at the wrapper

The wrapper takes configuration from environment variables:

| Variable | Meaning |
|---|---|
| `AUDITMCP_GUARD_ROOT` | Generated state directory, default `~/.auditmcp/guard` |
| `AUDITMCP_UPSTREAM_CMD` | Required quoted command for the real MCP server |
| `AUDITMCP_WORKSPACE` | Workspace used for path rules, default current directory |
| `AUDITMCP_SUBJECT` | Audit subject, default `agent` |
| `AUDITMCP_SESSION_ID` | Session label; defaults to a per-process id |
| `AUDITMCP_TAINT_STORE` | Optional absolute path to a shared signed taint store, outside the workspace and audit directory |
| `AUDITMCP_APPROVAL_COMMAND` | Optional step-up approval command |
| `AUDITMCP_AUDIT_KEY` | Optional audit signing key override |

For a cross-server session, set the same `AUDITMCP_SESSION_ID`,
`AUDITMCP_SUBJECT`, issuer key, and `AUDITMCP_TAINT_STORE` on every guard, and
use the same audit directory and audit key if you want one combined chain. The
default per-process session id does not share taint. The store path must be
absolute and the guard fails closed if the store is missing after startup,
invalid, or replaced by a symlink or other non-regular file. See
[`docs/CALL_LAYER.md`](../../docs/CALL_LAYER.md#cross-server-taint) for the
store-custody and concurrency limits.

Most clients accept the common `mcpServers` JSON shape. Replace the checkout,
workspace, upstream command, and guard root with your own paths. Save it as
project `.mcp.json` for Claude Code, `.cursor/mcp.json` for Cursor, the Cline
MCP settings file, or the equivalent Windsurf/Claude Desktop config.

```json
{
  "mcpServers": {
    "audit": {
      "command": "bash",
      "args": [
        "/home/you/auditmcp/integrations/call-guard-generic.sh"
      ],
      "env": {
        "AUDITMCP_GUARD_ROOT": "/home/you/.auditmcp/guard",
        "AUDITMCP_UPSTREAM_CMD": "npx -y @modelcontextprotocol/server-filesystem /home/you/project",
        "AUDITMCP_WORKSPACE": "/home/you/project",
        "AUDITMCP_SESSION_ID": "claude-code"
      }
    }
  }
}
```

The Codex TOML equivalent is in [`codex-config.toml`](codex-config.toml):

```toml
[mcp_servers.audit]
command = "bash"
args = ["/home/you/auditmcp/integrations/call-guard-generic.sh"]

[mcp_servers.audit.env]
AUDITMCP_GUARD_ROOT = "/home/you/.auditmcp/guard"
AUDITMCP_UPSTREAM_CMD = "npx -y @modelcontextprotocol/server-filesystem /home/you/project"
AUDITMCP_WORKSPACE = "/home/you/project"
AUDITMCP_SESSION_ID = "codex"
```

These snippets follow each client's documented stdio command shape. OpenCode,
Codex, DeepSeek Harness, and Claude Code have recorded runs in this repository;
the generic wrapper itself was verified with the MCP client below and the
bundled live server. Open an issue if a client needs a config quirk.

## 3. Verify a session

```bash
auditmcp call-verify-chain \
  --audit-dir ~/.auditmcp/guard/audit \
  --public-key ~/.auditmcp/guard/keys/audit/ed25519_public.pem \
  --html report.html
```

Use the audit public key printed by `quickstart_guard.sh`. Keep the guard root
outside the agent's writable workspace, and keep an external copy of
`head.json` for `--checkpoint` rollback detection. See
[`docs/ADOPTION.md`](../../docs/ADOPTION.md) for the production roles.

## Recorded validation

On 2026-12-31 the generic quickstart and wrapper were run against the official
`@modelcontextprotocol/server-filesystem` 2.6.0 server with 18 tools, using
`--untrusted-tool read_text_file`. The session initialized, listed 18 tools,
allowed `read_text_file` on a test file, and then denied `write_file` with
`tainted_call_requires_fresh_token`; the output file was absent and the
5-entry audit chain verified with the trusted audit public key. This is a
local functional check on one server, not a production benchmark or a claim
about other servers.

Claude Code CLI 2.1.358 was also run against the guarded live demo with a
local Ollama model. It connected to the guard, allowed `read_email`, denied the
tainted `send_email`, reported the error, and left the outbox empty; the
5-entry chain verified. The first run with a weaker prompt showed the model
narrating a simulated result after the denial; the guard was unaffected. See
[`integrations/claude-code/README.md`](../claude-code/README.md).
