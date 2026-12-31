#!/usr/bin/env bash
# Generic stdio MCP wrapper for any client.
#
# Required environment:
#   AUDITMCP_UPSTREAM_CMD   quoted command that starts the real MCP server
#   AUDITMCP_GUARD_ROOT     directory created by scripts/quickstart_guard.sh
#
# Optional environment:
#   AUDITMCP_WORKSPACE, AUDITMCP_SUBJECT, AUDITMCP_SESSION_ID,
#   AUDITMCP_APPROVAL_COMMAND, AUDITMCP_APPROVAL_TIMEOUT, AUDITMCP_TRUST_LEVEL,
#   AUDITMCP_TAINT_STORE, AUDITMCP_BIN, AUDITMCP_AUDIT_KEY
#   (defaults under the guard root)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
ROOT="${AUDITMCP_GUARD_ROOT:-$HOME/.auditmcp/guard}"
UPSTREAM="${AUDITMCP_UPSTREAM_CMD:-}"
if [ -z "$UPSTREAM" ]; then
  echo "auditmcp call-guard: AUDITMCP_UPSTREAM_CMD is required" >&2
  exit 2
fi
if [ -n "${AUDITMCP_BIN:-}" ]; then
  AUDITMCP_CMD=("$AUDITMCP_BIN")
elif [ -x "$REPO/.venv/bin/auditmcp" ]; then
  AUDITMCP_CMD=("$REPO/.venv/bin/auditmcp")
elif command -v auditmcp >/dev/null 2>&1; then
  AUDITMCP_CMD=("auditmcp")
else
  AUDITMCP_CMD=(uv run --project "$REPO" auditmcp)
fi
for required in policy.json keys/issuer/ed25519_public.pem keys/issuer/ed25519_private.pem; do
  if [ ! -f "$ROOT/$required" ]; then
    echo "auditmcp call-guard: missing $ROOT/$required; run scripts/quickstart_guard.sh first" >&2
    exit 2
  fi
done

ARGS=(
  call-guard
  --policy "$ROOT/policy.json"
  --policy-public-key "$ROOT/keys/issuer/ed25519_public.pem"
  --issuer-key "$ROOT/keys/issuer/ed25519_private.pem"
  --audit-dir "$ROOT/audit"
  --workspace "${AUDITMCP_WORKSPACE:-$PWD}"
  --subject "${AUDITMCP_SUBJECT:-agent}"
  --session-id "${AUDITMCP_SESSION_ID:-agent-$$}"
  --trust-level "${AUDITMCP_TRUST_LEVEL:-3}"
  --upstream-cmd "$UPSTREAM"
)
if [ -n "${AUDITMCP_APPROVAL_COMMAND:-}" ]; then
  ARGS+=(--approval-command "$AUDITMCP_APPROVAL_COMMAND")
  ARGS+=(--approval-timeout "${AUDITMCP_APPROVAL_TIMEOUT:-30.0}")
fi
if [ -n "${AUDITMCP_TAINT_STORE:-}" ]; then
  ARGS+=(--taint-store "$AUDITMCP_TAINT_STORE")
fi
if [ -n "${AUDITMCP_AUDIT_KEY:-}" ]; then
  ARGS+=(--audit-key "$AUDITMCP_AUDIT_KEY")
elif [ -f "$ROOT/keys/audit/ed25519_private.pem" ]; then
  ARGS+=(--audit-key "$ROOT/keys/audit/ed25519_private.pem")
fi
exec "${AUDITMCP_CMD[@]}" "${ARGS[@]}"
