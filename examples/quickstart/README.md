# Quickstart example

This small repository contains two MCP tool definitions and an approved lock.
The `read_file` description has a zero-width character and an injected
instruction. The scan should report two findings: a high-severity invisible
Unicode finding and a critical prompt-injection finding.

From the repository root:

```bash
uv run auditmcp scan examples/quickstart --out /tmp/auditmcp-quickstart \
  --offline --sandbox off --timestamp 2026-12-01T00:00:00Z
```

The command exits `1` because of the findings, which is expected for this
example. Open `/tmp/auditmcp-quickstart/report.html` in a browser to see the
HTML report, then inspect `report.json`, `sarif.json`, and `verifymcp.yaml` in
the same folder.

To try the sandbox stage, use a runnable target from `benchmarks/vulnerable_servers`
with `--sandbox require` after building the image:

```bash
uv run auditmcp sandbox-build
uv run auditmcp scan benchmarks/vulnerable_servers/V24_sandbox_path_traversal/repo \
  --out /tmp/auditmcp-v24 --offline --sandbox require
```

The V24 scan should report a critical `AMCP701` finding with
`confidence: sandbox`.
