# Publishing auditmcp

Two distribution channels have separate setup. Both are maintainer actions.

## PyPI trusted publishing

The `auditmcp` project name is currently unclaimed on PyPI. PyPI publication
uses GitHub Actions OIDC trusted publishing, so no long-lived token is stored in
the repository.

One-time setup:

1. Create or sign in to the PyPI account that owns the project.
2. Add a pending publisher for project `auditmcp` with:
   - owner: `sushant-me`
   - repository: `auditmcp`
   - workflow: `publish-pypi.yml`
   - environment: `pypi`
3. In the GitHub repository, confirm the `pypi` environment exists (it is
   created when the workflow first runs, or can be added under Settings,
   Environments).

Publish a tagged release:

```bash
gh workflow run publish-pypi.yml --repo sushant-me/auditmcp -f tag=v4.2.1
```

The workflow checks out the tag, builds the wheel and sdist, and publishes with
`uv publish --trusted-publishing always`. Do not run it before the PyPI trusted
publisher is configured; it will fail authentication. PyPI rejects versions
that already exist, so a new release needs a new version.

After the first successful publish, update the README install section and badge
to point at PyPI, and note the version on PyPI in `docs/VERIFICATION.md`.

## GitHub release

The `release.yml` workflow runs on any `v*` tag. It builds the wheel, sdist,
portable binary, and `SHA256SUMS`, then uploads them to the GitHub release.

For a call-layer release that also ships the MCP Bundle demo:

1. Bump the version in code, packaging, tests, registry metadata, and docs.
2. Run the full local gate (`./scripts/verify.sh`) and update the metrics.
3. Pin `mcpb/pyproject.toml` to the release source commit and regenerate
   `mcpb/uv.lock`.
4. Validate and pack the bundle with `mcpb`; test the launcher with a real
   stdio handshake.
5. Record the MCPB SHA-256 in `server.json` and
   `docs/.well-known/ai-catalog.json`, then commit.
6. Tag the commit, then upload the MCPB asset and append its checksum to
   `SHA256SUMS`.
7. Publish the registry entry with
   `gh workflow run publish-mcp-registry.yml -f release_tag=vX.Y.Z`.
8. Verify the release assets, registry version, and live Pages URLs.

The MCP Registry demo is a demonstration listing. It is not a standards
endorsement or an independent security audit.
