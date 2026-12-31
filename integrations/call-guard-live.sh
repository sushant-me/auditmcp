#!/usr/bin/env bash
# Real MCP server wrapper used by OpenCode, Codex, DeepSeek Harness, and Claude Code.
# It starts auditmcp call-guard around live_server.py.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
ROOT="${AUDITMCP_DEMO_ROOT:-$HOME/auditmcp-demo}"
if [ -n "${AUDITMCP_BIN:-}" ]; then
  AUDITMCP_CMD=("$AUDITMCP_BIN")
elif [ -x "$REPO/.venv/bin/auditmcp" ]; then
  AUDITMCP_CMD=("$REPO/.venv/bin/auditmcp")
else
  AUDITMCP_CMD=(uv run --project "$REPO" auditmcp)
fi
if [ ! -f "$ROOT/policy.json" ]; then
  echo "auditmcp call-guard: run examples/call-layer/setup_live.sh first (missing $ROOT/policy.json)" >&2
  exit 2
fi
export AUDITMCP_LIVE_ROOT="$ROOT"
ARGS=(
  call-guard
  --policy "$ROOT/policy.json"
  --policy-public-key "$ROOT/keys/issuer/ed25519_public.pem"
  --issuer-key "$ROOT/keys/issuer/ed25519_private.pem"
  --audit-dir "$ROOT/audit"
  --audit-key "$ROOT/keys/audit/ed25519_private.pem"
  --workspace "$ROOT"
  --subject "${AUDITMCP_SUBJECT:-agent}"
  --session-id "${AUDITMCP_SESSION_ID:-agent-$$}"
  --upstream-cmd "$REPO/examples/call-layer/live_server.py"
)
if [ -n "${AUDITMCP_APPROVAL_COMMAND:-}" ]; then
  ARGS+=(--approval-command "$AUDITMCP_APPROVAL_COMMAND")
fi
exec "${AUDITMCP_CMD[@]}" "${ARGS[@]}"
