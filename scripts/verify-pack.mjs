#!/usr/bin/env node
/**
 * Standalone offline verification & negative fail-closed tamper test suite
 * for mcp-security-hardening-pack.
 *
 * Usage:
 *   node scripts/verify-pack.mjs                  # auto-detects local knolo-core or `knolo` on PATH
 *   KNOLO_CLI=/path/to/knolo.mjs node scripts/verify-pack.mjs
 *
 * Checks:
 *   1. Pin parity: pack/skills.v5 SHA-256 matches pack/pins.json
 *   2. knolo verify pack/skills.v5 passes
 *   3. knolo receipt verify + knolo receipt cite pass for both unredacted and --redact bundles
 *   4. Negative tamper test A: 1-byte flip in skills.v5 fails closed (non-zero exit)
 *   5. Negative tamper test B: tampered queryResult hit in receipt bundle fails closed
 *   6. Negative tamper test C: tampered authorization principal in receipt bundle fails closed
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PACK_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WORKSPACE_CLI = path.resolve(PACK_ROOT, '..', 'knolo-core', 'packages/cli/bin/knolo.mjs');

function runKnolo(args) {
  const explicit = process.env.KNOLO_CLI;
  if (explicit && existsSync(explicit)) {
    return spawnSync(process.execPath, [explicit, ...args], { cwd: PACK_ROOT, encoding: 'utf8' });
  }
  if (existsSync(WORKSPACE_CLI)) {
    return spawnSync(process.execPath, [WORKSPACE_CLI, ...args], { cwd: PACK_ROOT, encoding: 'utf8' });
  }
  const cmd = process.platform === 'win32' ? 'knolo.cmd' : 'knolo';
  return spawnSync(cmd, args, { cwd: PACK_ROOT, encoding: 'utf8' });
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

async function main() {
  const imagePath = path.join(PACK_ROOT, 'pack/skills.v5');
  const pins = JSON.parse(await readFile(path.join(PACK_ROOT, 'pack/pins.json'), 'utf8'));
  const imageBytes = await readFile(imagePath);

  // Check 1: SHA-256 pin parity
  const actualSha = sha256Hex(imageBytes);
  assert.equal(actualSha, pins.sha256, `Image SHA-256 mismatch: ${actualSha} !== ${pins.sha256}`);
  assert.equal(imageBytes.length, pins.bytes, 'Image byte length mismatch');
  console.log('[PASS] 1. Pin parity:', actualSha, `(${imageBytes.length} bytes)`);

  // Check 2: V5 image structural verify
  const vImg = runKnolo(['verify', imagePath]);
  assert.equal(vImg.status, 0, `knolo verify failed:\n${vImg.stderr || vImg.stdout}`);
  console.log('[PASS] 2. knolo verify pack/skills.v5');

  // Check 3: Positive verify + cite on both committed receipt bundles
  for (const [label, receiptRel, citeRel] of [
    ['unredacted OAuth receipt', 'receipts/oauth-audience.receipt.json', 'receipts/oauth-audience.cite.json'],
    ['redacted SSRF receipt', 'receipts/ssrf-origin.redacted.receipt.json', 'receipts/ssrf-origin.redacted.cite.json'],
  ]) {
    const rPath = path.join(PACK_ROOT, receiptRel);
    const vr = runKnolo(['receipt', 'verify', rPath, '--pack', imagePath]);
    assert.equal(vr.status, 0, `${label} verify failed:\n${vr.stderr || vr.stdout}`);

    const cr = runKnolo(['receipt', 'cite', rPath, '--pack', imagePath]);
    assert.equal(cr.status, 0, `${label} cite failed:\n${cr.stderr || cr.stdout}`);
    const cited = JSON.parse(cr.stdout);
    const committed = JSON.parse(await readFile(path.join(PACK_ROOT, citeRel), 'utf8'));
    assert.deepEqual(cited, committed, `${label} cite output drifted from committed ${citeRel}`);
    assert.equal(cited.version, 'knolo-verified-answer-v1');
    assert.equal(cited.pack.byteSha256, pins.sha256);
    assert.equal(cited.pack.stateRoot, pins.stateRoot);
    console.log(`[PASS] 3. ${label}: verify + cite exact match (${cited.bundleSha256.slice(0, 22)}...)`);
  }

  // Negative fail-closed tamper tests in isolated temp directory
  const tmp = await mkdtemp(path.join(tmpdir(), 'knolo-tamper-check-'));
  try {
    const r1Path = path.join(PACK_ROOT, 'receipts/oauth-audience.receipt.json');
    const r1 = JSON.parse(await readFile(r1Path, 'utf8'));

    // Tamper A: 1-byte flip in skills.v5
    const badImage = Buffer.from(imageBytes);
    badImage[badImage.length - 1] ^= 0xff;
    const badImagePath = path.join(tmp, 'tampered.v5');
    await writeFile(badImagePath, badImage);
    const tA = runKnolo(['receipt', 'verify', r1Path, '--pack', badImagePath]);
    assert.notEqual(tA.status, 0, 'Tamper A (1-byte image flip) MUST fail closed');
    console.log('[PASS] 4. Negative Tamper A: 1-byte image bitflip rejected (exit', tA.status + ')');

    // Tamper B: mutate queryResult in receipt bundle
    const badResult = structuredClone(r1);
    if (badResult.record?.queryResult?.hits?.[0]) {
      badResult.record.queryResult.hits[0].score = 999.99;
    } else if (badResult.receipt?.queryResult?.hits?.[0]) {
      badResult.receipt.queryResult.hits[0].score = 999.99;
    } else {
      badResult.pack.stateRoot = 'sha256-' + '0'.repeat(64);
    }
    const badResultPath = path.join(tmp, 'tampered-result.receipt.json');
    await writeFile(badResultPath, JSON.stringify(badResult, null, 2), 'utf8');
    const tB = runKnolo(['receipt', 'verify', badResultPath, '--pack', imagePath]);
    assert.notEqual(tB.status, 0, 'Tamper B (mutated receipt queryResult) MUST fail closed');
    console.log('[PASS] 5. Negative Tamper B: mutated receipt queryResult rejected (exit', tB.status + ')');

    // Tamper C: unauthorized principal in receipt bundle
    const badPrincipal = structuredClone(r1);
    badPrincipal.principal = 'box:untrusted-attacker';
    const badPrincipalPath = path.join(tmp, 'tampered-principal.receipt.json');
    await writeFile(badPrincipalPath, JSON.stringify(badPrincipal, null, 2), 'utf8');
    const tC = runKnolo(['receipt', 'verify', badPrincipalPath, '--pack', imagePath]);
    assert.notEqual(tC.status, 0, 'Tamper C (unauthorized principal) MUST fail closed');
    console.log('[PASS] 6. Negative Tamper C: unauthorized principal rejected (exit', tC.status + ')');
  } finally {
    await rm(tmp, { recursive: true, force: true }).catch(() => {});
  }

  console.log('\nALL 6 CHECKS PASSED (3 positive + 3 fail-closed negative tamper tests).');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
