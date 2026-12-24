# Vendored verifymcp policy-schema validator

This directory is a read-only snapshot of the `verifymcp.policy` parser and its
`errors.py` from the companion verifymcp project (commit `4b044ca`, version
2.1.0, schema version 1). It is used only to validate generated policies when a
live verifymcp installation or sibling checkout is not importable, so G5 holds
for standalone wheels and air-gapped portable builds.

Upstream: https://github.com/sushant-me/verifymcp

Do not edit these files here. Update them from verifymcp and rerun
`scripts/verify.sh`.
