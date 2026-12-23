---
name: mcp-streamable-http-ssrf-dns-rebinding
description: Harden Streamable HTTP MCP servers and clients against DNS rebinding, localhost CSRF, SSRF redirects, and non-global IP resolution.
---

# Streamable HTTP MCP: DNS Rebinding & SSRF Defense

## Local Server Transport Hardening

1. **Bind Loopback Explicitly**: Local MCP HTTP servers must bind strictly to `127.0.0.1` or `::1`, never `0.0.0.0`, unless mutual TLS and explicit network ACLs are configured.
2. **Validate the `Origin` Header (DNS Rebinding Protection)**: Every incoming Streamable HTTP request must check the `Origin` header against an explicit allowlist of trusted origins. Reject missing-or-mismatched browser `Origin` headers with `403 Forbidden` to prevent drive-by websites from invoking localhost MCP tools via DNS rebinding.
3. **Validate the `Host` Header**: Reject requests whose `Host` header does not match `localhost:<port>`, `127.0.0.1:<port>`, or `[::1]:<port>` so attacker domains rebinding to `127.0.0.1` fail before reaching MCP JSON-RPC handlers.
4. **Authenticate Every Session**: Do not rely on localhost binding alone; require a cryptographically random per-session bearer token or OAuth 2.1 access token on every HTTP call.

## Client & Remote Fetch SSRF Controls

- **Resolve and Validate All A/AAAA Records**: String-only hostname checks are bypassed by DNS rebinding. Resolve DNS before connecting, reject loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), and carrier-grade NAT (`100.64.0.0/10`).
- **Pin the Validated IP**: Connect directly to the validated IP while preserving TLS SNI and certificate hostname verification, eliminating time-of-check to time-of-use (TOCTOU) DNS flips.
- **Disable Automatic Redirects**: Handle HTTP `3xx` redirects manually and re-run scheme, hostname, DNS resolution, and non-global IP checks on every hop with a strict hop ceiling (e.g., max 3 hops).
