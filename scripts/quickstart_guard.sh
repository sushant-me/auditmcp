#!/usr/bin/env bash
# Build keys, a live tool lock, and a signed call policy for any stdio MCP server.
#
# This does not touch an existing audit directory. Re-running with --force keeps
# existing keys and replaces only policy.json and mcp-lock.json.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
ROOT="${AUDITMCP_GUARD_ROOT:-$HOME/.auditmcp/guard}"
WORKSPACE="${PWD}"
UPSTREAM=""
SERVER_ID="guard"
MAX_BYTES="65536"
MAX_AMOUNT=""
ALLOW_ANY_HOST=0
INCLUDE_UNCLASSIFIED=0
FORCE=0
HOSTS=()
PREFIXES=()
UNTRUSTED=()
SECRETS=()
EXTRA_POLICY_ARGS=()

usage() {
  cat <<'EOF'
Usage: scripts/quickstart_guard.sh --upstream-cmd "COMMAND" [options]

Required:
  --upstream-cmd "COMMAND"   quoted command that starts the real stdio MCP server
  --allow-host HOST          hostname an outbound URL tool may contact (repeatable);
                             pass --allow-any-host to explicitly omit host rules

Options:
  --root DIR                 generated state directory (default: ~/.auditmcp/guard)
  --workspace DIR            workspace root used for path rules (default: current dir)
  --path-prefix P            allowed path prefix, relative to workspace or absolute
                             (repeatable; default: the workspace itself)
  --max-bytes N              total UTF-8 argument bytes per call (default: 65536)
  --max-amount N             maximum numeric amount argument
  --untrusted-tool NAME      mark a tool as an untrusted content source (repeatable)
  --secret-tool NAME         mark a tool as a secret source (repeatable)
  --allow-any-host           do not emit allowed_hosts rules (review this choice)
  --include-unclassified     include tools the classifier cannot bound (off by default)
  --server-id ID             policy server id (default: guard)
  --force                    replace an existing policy and lock, keeping keys/audit
  -h, --help                 show this help

The script starts the upstream server twice: once to pin tools/list and once to
sign the policy. Review the generated policy before giving it to an agent.
EOF
}

die() {
  echo "quickstart_guard: $*" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --upstream-cmd) [ "$#" -ge 2 ] || die "--upstream-cmd needs a value"; UPSTREAM="$2"; shift 2 ;;
    --root) [ "$#" -ge 2 ] || die "--root needs a value"; ROOT="$2"; shift 2 ;;
    --workspace) [ "$#" -ge 2 ] || die "--workspace needs a value"; WORKSPACE="$2"; shift 2 ;;
    --path-prefix) [ "$#" -ge 2 ] || die "--path-prefix needs a value"; PREFIXES+=("$2"); shift 2 ;;
    --allow-host) [ "$#" -ge 2 ] || die "--allow-host needs a value"; HOSTS+=("$2"); shift 2 ;;
    --untrusted-tool) [ "$#" -ge 2 ] || die "--untrusted-tool needs a value"; UNTRUSTED+=("$2"); shift 2 ;;
    --secret-tool) [ "$#" -ge 2 ] || die "--secret-tool needs a value"; SECRETS+=("$2"); shift 2 ;;
    --max-bytes) [ "$#" -ge 2 ] || die "--max-bytes needs a value"; MAX_BYTES="$2"; shift 2 ;;
    --max-amount) [ "$#" -ge 2 ] || die "--max-amount needs a value"; MAX_AMOUNT="$2"; shift 2 ;;
    --allow-any-host) ALLOW_ANY_HOST=1; shift ;;
    --include-unclassified) INCLUDE_UNCLASSIFIED=1; shift ;;
    --server-id) [ "$#" -ge 2 ] || die "--server-id needs a value"; SERVER_ID="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument $1 (try --help)" ;;
  esac
done

[ -n "$UPSTREAM" ] || die "--upstream-cmd is required"
[ "${#HOSTS[@]}" -gt 0 ] || [ "$ALLOW_ANY_HOST" -eq 1 ] || die \
  "pass at least one --allow-host, or --allow-any-host to acknowledge that outbound URL tools have no host rule"
[ -d "$WORKSPACE" ] || die "workspace does not exist: $WORKSPACE"

if [ -n "${AUDITMCP_BIN:-}" ]; then
  AUDITMCP_CMD=("$AUDITMCP_BIN")
elif [ -x "$REPO/.venv/bin/auditmcp" ]; then
  AUDITMCP_CMD=("$REPO/.venv/bin/auditmcp")
elif command -v auditmcp >/dev/null 2>&1; then
  AUDITMCP_CMD=("auditmcp")
else
  AUDITMCP_CMD=(uv run --project "$REPO" auditmcp)
fi

WORKSPACE="$(cd "$WORKSPACE" && pwd)"
ROOT="${ROOT/#\~/$HOME}"
mkdir -p "$ROOT/keys/issuer" "$ROOT/keys/audit" "$ROOT/audit"
chmod 700 "$ROOT" "$ROOT/keys" "$ROOT/keys/issuer" "$ROOT/keys/audit" "$ROOT/audit" 2>/dev/null || true

if [ -f "$ROOT/policy.json" ] && [ "$FORCE" -ne 1 ]; then
  die "$ROOT/policy.json already exists; pass --force to replace the policy and lock (keys and audit are kept)"
fi

if [ ! -f "$ROOT/keys/issuer/ed25519_private.pem" ]; then
  "${AUDITMCP_CMD[@]}" keygen --out "$ROOT/keys/issuer" >/dev/null
fi
if [ ! -f "$ROOT/keys/audit/ed25519_private.pem" ]; then
  "${AUDITMCP_CMD[@]}" keygen --out "$ROOT/keys/audit" >/dev/null
fi

echo "==> pinning live tools/list"
"${AUDITMCP_CMD[@]}" lock --stdio-cmd "$UPSTREAM" --out "$ROOT/mcp-lock.json"

if [ "${#PREFIXES[@]}" -eq 0 ]; then
  PREFIXES=("$WORKSPACE")
fi
for prefix in "${PREFIXES[@]}"; do
  EXTRA_POLICY_ARGS+=(--path-prefix "$prefix")
done
for host in "${HOSTS[@]}"; do
  EXTRA_POLICY_ARGS+=(--allow-host "$host")
done
for tool in "${UNTRUSTED[@]}"; do
  EXTRA_POLICY_ARGS+=(--untrusted-tool "$tool")
done
for tool in "${SECRETS[@]}"; do
  EXTRA_POLICY_ARGS+=(--secret-tool "$tool")
done
EXTRA_POLICY_ARGS+=(--max-bytes "$MAX_BYTES")
if [ -n "$MAX_AMOUNT" ]; then
  EXTRA_POLICY_ARGS+=(--max-amount "$MAX_AMOUNT")
fi
if [ "$INCLUDE_UNCLASSIFIED" -eq 1 ]; then
  EXTRA_POLICY_ARGS+=(--include-unclassified)
fi

echo "==> signing the call policy"
"${AUDITMCP_CMD[@]}" call-policy --stdio-cmd "$UPSTREAM" \
  --lockfile "$ROOT/mcp-lock.json" \
  --out "$ROOT/policy.json" \
  --signing-key "$ROOT/keys/issuer/ed25519_private.pem" \
  --server-id "$SERVER_ID" \
  "${EXTRA_POLICY_ARGS[@]}"

cat <<EOF

Guard root:  $ROOT
Workspace:   $WORKSPACE
Wrapper:     $REPO/integrations/call-guard-generic.sh

Client environment:
  AUDITMCP_GUARD_ROOT=$ROOT
  AUDITMCP_UPSTREAM_CMD=$UPSTREAM
  AUDITMCP_WORKSPACE=$WORKSPACE

Add the wrapper as an ordinary stdio MCP server. The policy, issuer key, and
audit key stay under the guard root; do not make that root writable by the agent.
Verify evidence offline with:
  auditmcp call-verify-chain --audit-dir $ROOT/audit --public-key $ROOT/keys/audit/ed25519_public.pem --html report.html
EOF
