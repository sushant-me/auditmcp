# verifymcp policy bridge

auditmcp does not stop at alerts. Stage 5 converts discovered tool schemas and
verified findings into a YAML policy accepted by
[verifymcp](https://github.com/sushant-me/verifymcp) v2.0.0, the runtime
verification proxy.

## Why compile a policy

A finding tells a reviewer that a tool is dangerous. A runtime policy constrains
what the agent is allowed to do with that tool:

- only discovered, classifiable tools are allow-listed;
- filesystem tools are jailed to `./workspace`;
- shell tools cannot invoke network/exfiltration binaries;
- SQL tools reject DDL/DML mutations;
- file-write tools cannot tamper with agent configuration or lockfiles;
- sessions that touch secret sources cannot call outbound tools;
- outbound and untrusted tools are marked for taint tracking.

## Schema

Generated policies use the verifymcp v2 policy schema (`version: 1`):

| Field | auditmcp behavior |
|---|---|
| `version` | always `1` |
| `fail_mode` | always `closed` |
| `timeout_ms` | always `50` (verifymcp's upper bound) |
| `allowed_tools` | sorted names of tools classified into a bounded capability; unclassifiable tools excluded by default |
| `shell_tools` | tools inferred as shell/command execution |
| `path_fields` | discovered path-like parameter identifiers, normalized to `[a-z_][a-z0-9_]*` |
| `taint_rules.sensitive_sources` | `["**/.env*", "**/id_rsa*", "~/.ssh/**"]` |
| `taint_rules.untrusted_tools` | fetch/browse/search/scrape/download/clone/web/read_email-style tools |
| `taint_rules.outbound_tools` | post/send/publish/upload/webhook/notify/transmit and shell tools |
| `taint_rules.block_outbound_when_tainted` | `true` |
| `invariants` | least-privilege constraint bundles (below) |

### Generated invariants

| Invariant | Applies to | Constraints |
|---|---|---|
| `auto_workspace_jail` | any tool with a discovered path field | or allow `./workspace`, `./workspace/**`; deny `../**`, `/etc/**`, `~/.ssh/**`, `**/.env*`, `**/id_rsa*`, `**/.git/**` |
| `auto_no_config_tampering` | write-like path tools | deny `**/.vscode/settings.json`, `**/.cursorrules`, `**/CLAUDE.md`, `**/AGENTS.md`, `**/SKILL.md`, `**/.mcp.json`, `**/mcp-lock.json`, `**/.git/**` |
| `auto_no_destructive_sql` | SQL tools | deny patterns (`DROP TABLE`, `DELETE FROM`, `TRUNCATE`, `REPLACE INTO`, `INTO OUTFILE`, `INTO DUMPFILE`) and keywords (DDL/DML/admin list) |
| `auto_shell_no_network` | shell tools | deny commands `curl`, `wget`, `nc`, `ncat`, `socat`, `ssh`, `scp`, `ftp`, `telnet` |

Because verifymcp treats a path invariant on a call with no path argument as a
policy gap (deny), path isolation is attached only to tools that declare
path-like fields. Taint rules and command/SQL constraints are attached only to
tools that declare shell/SQL roles.

## Validation (G5)

Every emitted YAML is validated before it is written:

1. **Embedded strict schema** - a local validator that mirrors verifymcp's
   `PolicySpec` constraints (unique allowed tools, shell subset, path field
   identifiers, reserved invariant IDs, non-empty constraints, valid SQL keyword
   identifiers, taint patterns matching allowed tools, etc.).
2. **verifymcp's own parser** - `verifymcp.policy.parse_policy_bytes`, imported
   from an installed package, a sibling checkout (`../verifymcp/src` or
   `VERIFYMCP_SRC`), or the read-only vendored snapshot in
   `vendor/verifymcp/verifymcp/policy.py`.

If `--require-verifymcp` is set and neither an installed, sibling, nor vendored
copy can validate the policy, compilation fails with `AMCP801` and exit code
`2`. The policy header records the validator actually used, and the attestation
commits to the YAML bytes via `policy_sha256`.

Standalone wheel test (isolated venv, no verifymcp installed):

```
# Validated against verifymcp policy schema: verifymcp
VALID policy (verifymcp)
```

## Tool classification

Classification uses name tokens, schema property names, and unambiguous
description tokens. It is deterministic and offline:

| Signal | Result |
|---|---|
| `shell/bash/exec/execute/command/terminal/subprocess` or shell arg + run/exec/terminal | shell (also outbound) |
| `sql/database/db` or strong SQL args (`sql`, `sql_query`, `statement`) or query + SQL context | SQL |
| `post/send/publish/upload/webhook/notify/transmit` or URL + post/send/upload | outbound |
| `fetch/browse/search/scrape/download/clone/web` or URL + fetch/read/get/download, or read/get/list + email | untrusted |
| path-like parameter names or file/path/dir tokens | path |
| write/delete/create/edit/move/rename/save/append/update | write-like (adds config-tamper invariant) |
| none of the above | unclassified → excluded from `allowed_tools` by default |

Descriptions are untrusted hints only. The final runtime decision belongs to
verifymcp; policy generation never lets a description grant permission.

## Example scan-to-policy loop

```bash
uv run auditmcp scan benchmarks/benign_servers/B15_safe_combined_repo/repo \
  --out ./audit-out --offline \
  --registry-snapshot benchmarks/fixtures/registry_snapshot.json \
  --sandbox require --require-verifymcp

uv run auditmcp verify-policy audit-out/verifymcp.yaml --require-verifymcp

# Enforce the result with verifymcp (companion project):
uv run verifymcp run --policy audit-out/verifymcp.yaml \
  --workspace ./workspace --audit-dir ./audit \
  -- python path/to/server.py
```

The generated policy is a reviewed starting point: an operator should inspect
`allowed_tools`, exclusions, and invariants before deployment, and re-run
`auditmcp lock` + `auditmcp scan` after every server/tool upgrade.
