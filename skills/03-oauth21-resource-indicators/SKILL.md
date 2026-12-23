---
name: mcp-oauth21-pkce-resource-indicators
description: Implement MCP OAuth 2.1 authorization with mandatory PKCE S256, RFC 8707 Resource Indicators audience binding, and confused-deputy prevention.
---

# MCP Authorization: OAuth 2.1, PKCE & RFC 8707 Resource Indicators

## Mandatory OAuth 2.1 Requirements for HTTP MCP

1. **Protected Resource Metadata (RFC 9728)**: The MCP server must expose `/.well-known/oauth-protected-resource` pointing to its authorization server(s) and declare its canonical resource URI.
2. **Mandatory PKCE (`S256`)**: Public and confidential MCP clients must use OAuth 2.1 Authorization Code flow with PKCE `code_challenge_method=S256`. Plaintext PKCE and implicit flows are prohibited.
3. **Strict Audience Binding via RFC 8707 Resource Indicators**:
   - The MCP client must include the exact canonical MCP server URI in the `resource` parameter on both authorization and token requests.
   - The MCP server must validate that every incoming access token's `aud` claim matches its own canonical resource URI. Tokens minted for another API or another MCP server must be rejected with `401 Unauthorized` (fail closed) — never forward or accept broad multi-audience tokens.
4. **Preventing the Confused-Deputy Attack**:
   - When an MCP server acts as an OAuth proxy to an upstream third-party API using a static client ID, it must obtain explicit per-client user consent for each dynamically registered MCP client before issuing authorization codes.
   - Never reuse a prior consent cookie across distinct `client_id` or `redirect_uri` pairs; bind consent decisions to `(user_id, client_id, redirect_uri, scopes)`.
5. **No Token Passthrough**: An MCP server must never blindly forward a client's incoming access token to an unrelated downstream API unless explicitly authorized via OAuth Token Exchange (RFC 8693) with narrowed audience and scope.
