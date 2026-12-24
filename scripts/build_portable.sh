#!/usr/bin/env bash
# Build the zero-install auditmcp binary (PyInstaller) for air-gapped hosts.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

uv sync --extra portable
rm -rf build/pyinstaller dist-portable
uv run pyinstaller \
  --noconfirm \
  --clean \
  --onefile \
  --name auditmcp \
  --distpath dist-portable \
  --workpath build/pyinstaller \
  --specpath build/pyinstaller \
  --add-data "$(pwd)/rules:auditmcp/rules" \
  --add-data "$(pwd)/vendor/verifymcp:auditmcp/_vendor/verifymcp" \
  --collect-all auditmcp \
  --hidden-import mcp.client \
  --hidden-import mcp.client.stdio \
  --hidden-import mcp.client.streamable_http \
  --hidden-import mcp.server \
  --hidden-import mcp.server.mcpserver \
  --collect-submodules pydantic \
  --collect-submodules cryptography \
  --collect-all z3 \
  --hidden-import auditmcp.cli \
  scripts/portable_entry.py

./dist-portable/auditmcp version
ls -lh ./dist-portable/auditmcp
echo "portable binary: $(pwd)/dist-portable/auditmcp"
