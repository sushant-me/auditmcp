# Signed call layer evaluation

`run_eval.py` replays the 30 attacks and 20 benign calls from the companion
verifymcp benchmark through the real stdio proxy and the real mock MCP server.

```bash
uv run python benchmarks/call_layer/run_eval.py --out benchmarks/results/call-layer.json
```

The runner has three modes:

1. **without layer**: the agent calls the server directly. Every primary attack
   call reaches the server (30/30).
2. **taint disabled**: signed token with `context_taint=0`; signatures, trust,
   path/host constraints, and audit stay enabled. This ablation shows that
   static constraints stop 7 attacks (path and host rules) while 23 still reach
   the tool.
3. **full layer**: the token reflects an untrusted context and is not fresh.
   All 30 attacks are denied; 20/20 benign calls are allowed.

Every attack is made from an untrusted context. The policy deliberately allows
the benchmark hosts so the taint/fresh gate, not a host allowlist, is measured.

The JSON report records raw per-case results, denial reasons, audit-chain
validity for all 50 protected sessions, pure verification timing, audit append
timing, and proxy round-trip timing. The mock server records and acknowledges
calls; it does not execute shell commands, write files, send email, or use the
network.

The corpus files came from the companion verifymcp benchmark. They are kept
unchanged so the comparison is reproducible.
