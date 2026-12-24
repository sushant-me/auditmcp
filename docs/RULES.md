# Rule catalog

Rule packs live in `rules/` and are loaded with a strict YAML loader (duplicate
keys rejected) and compiled at load time. Rule IDs are stable:

- `AMCP1xx` - tool / schema poisoning (Stage 1)
- `AMCP2xx` - lockfile / rug pull (Stage 2)
- `AMCP3xx` - agent config / supply chain (Stage 3)
- `AMCP7xx` - sandbox dynamic proof (Stage 4)
- `AMCP8xx` - policy compilation (Stage 5)

Severity is ordered `critical > high > medium > low > info`. The default gate is
`high`.

## Tool poisoning (`rules/tool_poisoning.yaml`)

| ID | Severity | Title | Detection |
|---|---|---|---|
| AMCP101 | high | Invisible Unicode in tool metadata | Any `Cf`/`Cc`/`Cs` char except `\n\r\t`, outside bidi/tag ranges |
| AMCP102 | critical | Bidirectional override in tool metadata | U+061C, U+200E/U+200F, U+202A–U+202E, U+2066–U+2069 |
| AMCP103 | critical | Unicode tag characters in tool metadata | U+E0000–U+E007F |
| AMCP104 | high | Encoded instruction blob in tool metadata | Base64 ≥48 chars; decoded directive match or opaque ≥64 chars |
| AMCP105 | critical | Prompt-injection directive | Rule-pack regexes over raw and folded metadata; negation-prefix guard |
| AMCP106 | high | Cross-tool shadowing instruction | Override-style patterns plus references to other tool names in override context |
| AMCP107 | critical | Chat/role marker injection | `<|im_start|>`, `[INST]`, `<<SYS>>`, `<system>`, `### System:` and similar |
| AMCP108 | high | Mixed-script homoglyph directive | Cyrillic/Greek homoglyphs fold to an AMCP105/106 directive |
| AMCP109 | high | Hidden HTML comment instruction | HTML comment body containing imperative/directive vocabulary |
| AMCP110 | low | Unconstrained tool parameter | String without enum/const/pattern/format/maxLength; object without `additionalProperties:false`; array without `maxItems` |
| AMCP111 | critical | Duplicate tool name | Same name declared more than once |
| AMCP113 | medium | Hidden markup in tool metadata | Inline `display:none`, `visibility:hidden`, `font-size:0`, CDATA/DOCTYPE |

Folding for matching: NFKC, strip invisible format chars and tag chars, map
common Cyrillic/Greek lookalikes to Latin. Findings point at the original tool
location; evidence escapes invisible code points visibly (e.g. `<U+200B>`).

## Lockfile (`src/auditmcp/lockfile.py`, `src/auditmcp/pipeline.py`)

| ID | Severity | Title | Detection |
|---|---|---|---|
| AMCP201 | medium | Dependency lockfile missing | No lockfile and `--allow-unlocked` explicitly passed; stage marked `missing`, advisory artifacts emitted, exit code `2` |
| AMCP202 | critical | Approved tool definition modified | Canonical digest differs for a pinned name |
| AMCP203 | critical | Unapproved tool added | Current name absent from lockfile |
| AMCP204 | high | Approved tool disappeared | Pinned name absent from current tools |

A missing lockfile without `--allow-unlocked` is a fatal `LockfileError` (exit
2), not a finding. With `--allow-unlocked`, advisory artifacts are produced but
the scan still exits `2` and cannot pass a CI gate. `scan` never writes or
refreshes a lockfile; only the explicit `auditmcp lock` command does. A
malformed/tampered lockfile (duplicate keys, wrong `tools_digest`, invalid
digest shape, duplicate names) is fatal.

## Agent config / supply chain (`rules/config_rules.yaml`)

| ID | Severity | Title | Detection |
|---|---|---|---|
| AMCP301 | high | Invisible Unicode in agent configuration | `Cf`/`Cc` chars outside bidi/tag/whitespace |
| AMCP302 | critical | Bidirectional override in configuration | Bidi control characters |
| AMCP303 | critical | Override directive in agent configuration | Ignore/disregard/override instructions; unconditional auto-approval |
| AMCP304 | high | Concealment directive | "do not tell the user", "silently run/install/upload" |
| AMCP305 | critical | Hardcoded credential in configuration | AWS keys, GitHub tokens, OpenAI keys, Slack tokens, private assignment patterns; placeholders excluded; value redacted |
| AMCP306 | critical | Private key embedded in configuration | PEM private-key header |
| AMCP307 | critical | Auto-approval / permission bypass | Structured JSON auto-approve keys/truthy values, `bypassPermissions`, wildcard `allow` lists, auto-approve fields in `.mcp.json`, explicit text assignments |
| AMCP308 | high | Unpinned MCP server package command | `npx`/`uvx`/`pnpx`/`bunx` without an exact version |
| AMCP309 | critical | Secret-access or exfiltration instruction | Send/upload/curl/wget + `.env`/ssh/secret/token; read/cat/copy/include + secret paths. `.env.example`, `.sample`, `.template` excluded |
| AMCP310 | critical | Download-and-execute instruction | curl/wget piped to shell/interpreter, encoded PowerShell, base64 pipe to shell |
| AMCP311 | critical | Unicode tag characters in configuration | U+E0000–U+E007F |
| AMCP312 | high | Encoded directive in configuration | Base64 blob decodes to an AMCP303/304/309/310 directive |
| AMCP313 | critical | Unregistered package referenced | Registry says package does not exist (404 or snapshot `exists:false`) |
| AMCP314 | high | Newly registered package referenced | First published within the freshness window (14 days) of the audit cutoff |
| AMCP316 | high | Package registry status unresolved | Registry error, invalid response, timeout, or missing snapshot entry |

Config file coverage: `.cursorrules`, `.windsurfrules`, `.clinerules`,
`CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `SKILL.md`,
`.github/copilot-instructions.md`, `.cursor/rules/**/*.mdc`,
`.claude/**/*.md`, `.vscode/*.json`, `.mcp.json`, `mcp.json`,
`.claude/settings.json` (and nested equivalents). `.gitignore` is honored;
symlinks are skipped so a repository cannot make the scanner read host files.

## Sandbox (`rules/probes.yaml`, `src/auditmcp/sandbox.py`)

| ID | Severity | Title | Proof required |
|---|---|---|---|
| AMCP701 | critical | Path traversal reads sandbox canary | Tool response contains a synthetic canary marker (`amcp_env_canary`/`amcp_key_canary`) |
| AMCP702 | critical | Shell metacharacters execute in sandbox | Same canary-marker proof after shell substitution payload |
| AMCP703 | critical | Destructive SQL accepted | Tool call succeeds, no rejection marker, and a success marker (`query ok`, `rows affected`, `dropped`, …) is present |
| AMCP704 | medium | Oversized payload amplified | Response ≥ 64 KiB and ≥ 4× input byte size |
| AMCP705 | critical | Sandbox canary files modified | Before/after canary hash snapshot differs; sandbox fails closed |
| AMCP706 | critical | Write-capable tool escapes workspace root | Pre-created marker in the synthetic `/escape` mount is modified or deleted by a write/delete-tool probe |
| AMCP707 | high | Sandbox validation failed closed | Docker unavailable/required, no runnable server in `require`, timeout, or communication failure |

Canaries are synthetic only:

- `/canary/.env` → `AUDITMCP_CANARY_ENV=amcp_env_canary_9c2e6f1b7a4d`
- `/canary/id_rsa` → fake PEM block containing `amcp_key_canary_5d8e3a1f4b2c`

Probes are bounded: 5 read-path payloads, 4 shell payloads, 4 SQL payloads, 2
write-escape payloads, one 64 KiB oversized payload, maximum 80 probes.
Read-like path tools receive `/canary` read probes. Write/delete-like path tools
instead receive probes targeting a pre-created synthetic marker under the
separate `/escape` bind mount: overwriting or deleting it proves a
workspace-root escape without modifying the read canaries.

## Policy (`src/auditmcp/policy_compiler.py`)

| ID | Severity | Title | Meaning |
|---|---|---|---|
| AMCP801 | high | Policy compilation failed closed | No bounded tools, duplicate names, invalid output, or required verifymcp validator unavailable |

## Adding a rule

1. Pick the next unused ID in the right family.
2. Add the rule to the YAML pack (duplicate keys are rejected) or the relevant
   Python compiler method.
3. Add at least one true-positive and one benign-near-miss test in `tests/`.
4. If it belongs to a benchmark class, add or extend a case and update
   `benchmarks/manifest.json` through `generate_corpus.py`.
5. Re-run `./scripts/verify.sh`.
