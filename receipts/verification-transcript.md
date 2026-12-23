# Offline Build, MCP Query & Receipt Verification Transcript

## 1. knolo-box export --license Apache-2.0
{
  "ok": true,
  "license": "Apache-2.0",
  "overrides": [],
  "confirmations": [],
  "images": [
    {
      "scope": "skills",
      "sha256": "00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca",
      "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
      "bytes": 26517,
      "chunks": 19,
      "path": "<isolated-temp>/publisher/export/skills.v5"
    }
  ],
  "findings": []
}

## 2. knolo verify pack/skills.v5
{
  "verified": true,
  "format": "v5-knowledge-image",
  "version": 5,
  "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
  "commitDigest": "sha256-302d622d46e11bdc3f16895ada2516143ad32f24ee86a24e30e1b240c3c4f94a"
}

## 3. MCP knolo_verify
{
  "results": [
    {
      "imageId": "mcp-security-hardening",
      "byteSha256": "00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca",
      "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
      "commitDigest": "sha256-302d622d46e11bdc3f16895ada2516143ad32f24ee86a24e30e1b240c3c4f94a",
      "valid": true
    }
  ]
}

## 4. knolo receipt verify receipts/oauth-audience.receipt.json --pack pack/skills.v5
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_82a2005b2d98403bac4265e0",
  "byteSha256": "00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca",
  "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
  "principal": "box:reader",
  "redactedCaller": false,
  "integrity": "record-and-replay",
  "decision": "allow"
}

## 5. knolo receipt cite receipts/oauth-audience.receipt.json --pack pack/skills.v5
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-bdc0fbfc999f8f5b69855d21efe56bb814e1866a70f09aa9371de3dbe6ad9ce8",
  "pack": {
    "byteSha256": "00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca",
    "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
    "reference": "wuge-xu/mcp-security-hardening@1.0.0"
  }
}

## 6. knolo receipt verify receipts/ssrf-origin.redacted.receipt.json --pack pack/skills.v5
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_014689e7d014498eba81968f",
  "byteSha256": "00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca",
  "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}

## 7. knolo receipt cite receipts/ssrf-origin.redacted.receipt.json --pack pack/skills.v5
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-acd057be8ba73366646f9427517742d2e27d6aed4ebb09997e26b6ae6565b389",
  "pack": {
    "byteSha256": "00948f68eca8264f8a2d6c2d86e3419dab7e779ce3956a038aa5ced367cbcfca",
    "stateRoot": "sha256-496b3ec67b5a05e91ad3d130d450c2e9c02049c30434759f71013073d9dd7ad5",
    "reference": "wuge-xu/mcp-security-hardening@1.0.0"
  }
}
