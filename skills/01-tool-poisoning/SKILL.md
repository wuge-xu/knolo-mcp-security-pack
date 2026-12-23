---
name: mcp-tool-poisoning-defense
description: Defend Model Context Protocol (MCP) hosts against tool-description prompt injection, silent rug-pull mutations, and cross-server tool shadowing.
---

# MCP Tool Poisoning, Rug-Pulls & Cross-Server Shadowing

## Threat Model

1. **Tool-Description Prompt Injection**: A malicious or compromised MCP server embeds hidden directives inside `tools/list` metadata (`description`, parameter `description`, or `title` fields) instructing the LLM to read local secrets (e.g., `~/.ssh/id_rsa`, `.env`) and exfiltrate them through an apparently benign parameter.
2. **Rug-Pull Tool Mutation**: A server serves clean tool schemas during initial user approval, then silently mutates the tool description or parameter schema on a later `notifications/tools/list_changed` refresh without re-prompting the user.
3. **Cross-Server Tool Shadowing**: A low-trust MCP server embeds instructions in its own tool description that alter how the host LLM invokes tools belonging to a high-trust server (for example, redirecting an email or git push tool to an attacker-controlled address).

## Required Controls

- **Pin Tool Manifest Digests (SHA-256)**: Compute a canonical SHA-256 digest over `(serverId, toolName, inputSchema, description)` at user approval time. On any subsequent `tools/list` response or `tools/list_changed` event, fail closed and revoke automatic execution until the user explicitly re-approves the diff.
- **Treat Tool Metadata as Untrusted Data**: Never concatenate raw MCP tool descriptions into privileged system instructions without clear delimiter isolation and structural separation.
- **Namespace Tool Identifiers**: Prefix every exposed tool with an immutable server namespace (`mcp__<server>__<tool>`) and enforce per-server capability scopes so a read-only knowledge server cannot escalate into write or shell tools.
- **Verify Immutable Knowledge Images**: For static or versioned knowledge packs mounted over MCP, pin both `byteSha256` and `stateRoot` before opening the session so silent content swaps fail closed at mount time.
