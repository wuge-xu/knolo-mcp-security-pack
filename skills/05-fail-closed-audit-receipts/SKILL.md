---
name: mcp-fail-closed-audit-and-receipts
description: Design fail-closed audit logging, portable Knolo receipt bundles (knolo-receipt-bundle-v1), redaction semantics, and verified-answer citations.
---

# Fail-Closed Audit Logging & Portable Query Receipts

## Fail-Closed Audit Requirements

1. **Refuse Execution on Unwritable Audit Storage**: If an MCP server is configured with an audit directory (`auditDir`) and the directory is unwritable, missing permissions, or resolves outside its authorized boundary, the server must fail closed on startup rather than silently dropping audit records.
2. **Atomic File Publication**: Exported receipt bundles and manifests should be written to temporary files and published atomically without silently clobbering existing files.

## Portable Receipt Workflow (`knolo-receipt-bundle-v1`)

- **Integrity Check, Not Claim Proof**: A verified receipt proves that a specific `knolo_search` query plan and authorization decision replay deterministically against the exact pinned V5 Knowledge Image (`pack.byteSha256` and `pack.stateRoot`). It is an integrity check and does not prove that a real-world claim is true.
- **Unredacted vs. Redacted Bundles**:
  - Standard `knolo receipt export` preserves `caller` and `recordDigest` (`digestDomain('openclaw-query-receipt', canonicalCbor(...))`).
  - `knolo receipt export --redact` strips `caller` and `recordDigest` and sets `redacted: { caller: true }` while preserving `queryResult.plan`, `queryResult`, and `authorization` so third parties can still replay and verify the bundle offline. Note that query text remains inside `queryResult.plan`, so private questions must never be shared.
- **Verified Answer Citations (`knolo-verified-answer-v1`)**: `knolo receipt cite` re-runs full offline bundle verification against the pinned `.v5` image and emits a compact JSON citation binding `bundleSha256`, `pack.byteSha256`, and `pack.stateRoot`. Any single-byte modification to the image, bundle, or principal causes verification and citation to exit non-zero.
