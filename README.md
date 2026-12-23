# MCP Security Hardening Knowledge Pack (`knolo-mcp-security-pack`)

> **Knolo Open-Source Challenge — Lane 3 (Reusable Open-Source Knowledge Pack & Verified Receipt Demo)**  
> **License:** Apache-2.0 (`LICENSE`)  
> **Reference:** `wuge-xu/mcp-security-hardening@1.0.0`  
> **Disclaimer:** A receipt is an integrity check. It proves that a recorded `knolo_search` query plan and authorization decision replay deterministically against the exact pinned V5 Knowledge Image; it does not mean a real-world claim is proven.

A portable, local-first V5 Knowledge Image (`pack/skills.v5`) giving AI coding agents and MCP reviewers deterministic, offline-queryable security controls for **Model Context Protocol (MCP)** deployments — with zero vector database, zero `--allow-private` data, and **two independently verifiable portable receipt bundles** (unredacted + `--redact`) plus a 6-check offline verification & fail-closed tamper test suite.

---

## Pinned Knowledge Image (`pack/pins.json`)

| Field | Value |
|---|---|
| Image path | `pack/skills.v5` (`26,517` bytes, `19` chunks, `5` skills, `0` preflight findings) |
| `sha256` | `00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca` |
| `stateRoot` | `sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5` |
| `commitDigest` | `sha256-302d622d46e11bdc3f16895ada2516143ad32f24ee86a24e30e1b240c3c4f94a` |
| `sourceDigest` | `06f1c5528a44e01e2445d3a03cb2a18e06e01d0f9a5cf1b0079e1062df367634` |
| Export flags | `knolo-box export --license Apache-2.0` (`overrides: []`, `findings: []`, no `--allow-private`) |
| Built with | `@knolo/box@0.1.4`, `@knolo/cli@6.2.13`, `@knolo/core@6.2.7`, `@knolo/mcp@0.2.6` |

## What's Inside (5 Apache-2.0 Skills)

1. `skills/01-tool-poisoning/SKILL.md` — Tool-description prompt injection, silent rug-pull mutations (`notifications/tools/list_changed`), cross-server tool shadowing, and SHA-256 tool-manifest pinning.
2. `skills/02-http-ssrf-dns-rebinding/SKILL.md` — Streamable HTTP MCP transport hardening: loopback binding (`127.0.0.1`), `Origin` / `Host` header validation, A/AAAA DNS resolution & IP pinning, non-global IP rejection, and manual redirect validation.
3. `skills/03-oauth21-resource-indicators/SKILL.md` — OAuth 2.1 with mandatory PKCE `S256`, Protected Resource Metadata (RFC 9728), RFC 8707 Resource Indicators audience binding (`aud`), confused-deputy per-client consent, and no token passthrough.
4. `skills/04-stdio-isolation-secrets/SKILL.md` — Stdio process isolation (`shell: false` argv arrays), strict JSON-RPC stdout hygiene, minimal environment allowlists, symlink/path canonicalization, and secret-free Knowledge Image exports.
5. `skills/05-fail-closed-audit-and-receipts/SKILL.md` — Fail-closed `auditDir` startup, atomic bundle publication, `knolo-receipt-bundle-v1` unredacted vs. `--redact` replay semantics, and `knolo-verified-answer-v1` citations.

---

## Verify Offline (No Registry, No Network)

### Option 1 — Direct CLI (`@knolo/cli@6.2.13` or `6.2.11+`)

```bash
# 1. Verify the V5 Knowledge Image structure and stateRoot
npx -y @knolo/cli@6.2.13 verify pack/skills.v5

# 2. Verify & cite the unredacted OAuth 2.1 / RFC 8707 query receipt
npx -y @knolo/cli@6.2.13 receipt verify receipts/oauth-audience.receipt.json --pack pack/skills.v5
npx -y @knolo/cli@6.2.13 receipt cite   receipts/oauth-audience.receipt.json --pack pack/skills.v5

# 3. Verify & cite the caller-redacted (--redact) DNS rebinding / SSRF query receipt
npx -y @knolo/cli@6.2.13 receipt verify receipts/ssrf-origin.redacted.receipt.json --pack pack/skills.v5
npx -y @knolo/cli@6.2.13 receipt cite   receipts/ssrf-origin.redacted.receipt.json --pack pack/skills.v5
```

### Option 2 — Full 6-Check Positive + Fail-Closed Tamper Test Suite

```bash
# Uses local ../knolo-core CLI if present, otherwise `knolo` on PATH (or pass KNOLO_CLI=/path/to/knolo.mjs)
node scripts/verify-pack.mjs
```

Verified output on this commit:

```text
[PASS] 1. Pin parity: 00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca (26517 bytes)
[PASS] 2. knolo verify pack/skills.v5
[PASS] 3. unredacted OAuth receipt: verify + cite exact match (sha256-bdc0fbfc999f8f5...)
[PASS] 3. redacted SSRF receipt: verify + cite exact match (sha256-acd057be8ba7336...)
[PASS] 4. Negative Tamper A: 1-byte image bitflip rejected (exit 1)
[PASS] 5. Negative Tamper B: mutated receipt queryResult rejected (exit 1)
[PASS] 6. Negative Tamper C: unauthorized principal rejected (exit 1)

ALL 6 CHECKS PASSED (3 positive + 3 fail-closed negative tamper tests).
```

---

## Verified Receipt & Citation Outputs

Full transcript: [`receipts/verification-transcript.md`](receipts/verification-transcript.md)

### Receipt 1 — Unredacted (`receipts/oauth-audience.receipt.json`)
- `knolo receipt verify`: `ok: true`, `receiptId: "qr_82a2005b2d98403bac4265e0"`, `redactedCaller: false`, `integrity: "record-and-replay"`, `decision: "allow"`
- `knolo receipt cite` (`knolo-verified-answer-v1`):
```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-bdc0fbfc999f8f5b69855d21efe56bb814e1866a70f09aa9371de3dbe6ad9ce8",
  "pack": {
    "byteSha256": "00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca",
    "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
    "reference": "wuge-xu/mcp-security-hardening@1.0.0"
  }
}
```

### Receipt 2 — Caller-Redacted via `--redact` (`receipts/ssrf-origin.redacted.receipt.json`)
- `knolo receipt verify`: `ok: true`, `receiptId: "qr_014689e7d014498eba81968f"`, `redactedCaller: true`, `integrity: "record-and-replay"`, `decision: "allow"`
- `knolo receipt cite` (`knolo-verified-answer-v1`):
```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-acd057be8ba73366646f9427517742d2e27d6aed4ebb09997e26b6ae6565b389",
  "pack": {
    "byteSha256": "00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca",
    "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
    "reference": "wuge-xu/mcp-security-hardening@1.0.0"
  }
}
```

## Mount Locally with `@knolo/mcp`

```bash
knolo mount add sha256:00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca \
  --path ./pack/skills.v5 \
  --policy ./pack/policy.json \
  --config ./knolo-mcp.json \
  --id mcp-security-hardening \
  --agent security-reviewer \
  --audit-dir ./audit

npx -y @knolo/mcp@0.2.6 --config ./knolo-mcp.json
```
