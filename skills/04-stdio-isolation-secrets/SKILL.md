---
name: mcp-stdio-isolation-and-secrets
description: Isolate local stdio MCP servers with argv-array spawning, minimal environment allowlists, symlink-safe path containment, and secret-free public packs.
---

# Stdio MCP Process Isolation & Secret Containment

## Safe Process Spawning

1. **Never Interpolate Shell Strings**: Launch stdio MCP servers using `spawn(executable, argsArray, { shell: false })`. Passing user-controlled or workspace-supplied arguments through `sh -c` or `cmd.exe /c` enables command injection.
2. **Keep `stdout` Strictly JSON-RPC**: Stdio MCP servers must write all diagnostics, startup banners, and error traces exclusively to `stderr`. Any non-JSON-RPC line written to `stdout` corrupts framing and can desynchronize host parsers.
3. **Minimal Environment Allowlist**: Do not inherit the full parent environment (`process.env`) containing cloud tokens (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_API_KEY`) into untrusted stdio servers. Pass an explicit minimal allowlist (`PATH`, `HOME`/`USERPROFILE`, and the server's scoped config path).

## Filesystem & Knowledge Pack Boundaries

- **Canonicalize and Contain Paths**: Resolve paths with `fs.realpathSync` before checking root containment and deny-lists. Normalize Windows drive-letter casing and POSIX separators (`/`) so symlink escapes, `..` traversal, and cross-platform path drift fail closed.
- **Zero Secrets in Redistributable Packs**: Never enable `--allow-private` when exporting a public Knowledge Image with `knolo-box export`. Keep private memory, conversation transcripts, API keys, cookies, and personal email addresses out of both source markdown and pack metadata.
- **Verify Preflight Scans**: Always run `knolo-box export --license Apache-2.0` (which runs `verifyKnowledgeImageV5`, enforces relative chunk paths, and scans text and CBOR metadata for credential patterns) before sharing a `.v5` image.
