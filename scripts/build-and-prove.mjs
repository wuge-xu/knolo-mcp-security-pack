#!/usr/bin/env node
/**
 * Build the Apache-2.0 MCP Security Hardening V5 Knowledge Image via knolo-box,
 * export without --allow-private, mount it offline over @knolo/mcp (stdio),
 * execute two real knolo_search queries, export both unredacted and --redact
 * portable receipt bundles, and record verified knolo receipt verify / cite outputs.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFile,
  cp,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PACK_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const KNOLO_ROOT = path.resolve(PACK_ROOT, '..', 'knolo-core');

const NODE = process.execPath;
const boxBin = path.join(KNOLO_ROOT, 'packages/box/bin/knolo-box.mjs');
const cliBin = path.join(KNOLO_ROOT, 'packages/cli/bin/knolo.mjs');
const mcpBin = path.join(KNOLO_ROOT, 'packages/mcp/bin/knolo-mcp.mjs');

function isolatedEnv(home) {
  const env = { ...process.env, HOME: home, USERPROFILE: home };
  for (const key of Object.keys(env)) {
    if (key.startsWith('KNOLO_') || key === 'GROK_HOME') delete env[key];
  }
  return env;
}

function runNode(script, args, env, cwd = PACK_ROOT) {
  return new Promise((resolve, reject) => {
    const child = spawn(NODE, [script, ...args], {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', reject);
    child.on('exit', (code) => resolve({ code, stdout, stderr }));
  });
}

async function mustRun(label, script, args, env, cwd = PACK_ROOT) {
  const res = await runNode(script, args, env, cwd);
  if (res.code !== 0) {
    throw new Error(`${label} failed (exit ${res.code}):\n${res.stderr || res.stdout}`);
  }
  return res;
}

function startMcp(configPath, env) {
  const child = spawn(NODE, [mcpBin, '--config', configPath], {
    cwd: PACK_ROOT,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const messages = [];
  let buf = '';
  let stderr = '';
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line.startsWith('{')) messages.push(JSON.parse(line));
    }
  });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  return {
    child,
    messages,
    getStderr: () => stderr,
    send: (msg) => child.stdin.write(`${JSON.stringify(msg)}\n`),
  };
}

async function waitForId(session, id, timeoutMs = 60_000) {
  const t0 = Date.now();
  for (;;) {
    const hit = session.messages.find((m) => m.id === id);
    if (hit) return hit;
    if (session.child.exitCode !== null) {
      throw new Error(`MCP exited early (${session.child.exitCode}): ${session.getStderr()}`);
    }
    if (Date.now() - t0 > timeoutMs) {
      throw new Error(`Timed out waiting for MCP id=${id}: ${session.getStderr()}`);
    }
    await new Promise((r) => setTimeout(r, 25));
  }
}

async function callTool(session, id, name, args) {
  session.send({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });
  const resp = await waitForId(session, id);
  if (resp.error) throw new Error(`MCP ${name} error: ${JSON.stringify(resp.error)}`);
  if (resp.result?.isError) throw new Error(`MCP ${name} isError: ${JSON.stringify(resp.result)}`);
  return resp.result?.structuredContent ?? resp.result;
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

async function main() {
  const tempRoot = await mkdtemp(path.join(tmpdir(), 'knolo-mcp-sec-pack-'));
  const pubHome = path.join(tempRoot, 'publisher');
  const readerHome = path.join(tempRoot, 'reader');
  const managedSkills = path.join(pubHome, 'managed-skills');
  const exportDir = path.join(pubHome, 'export');
  const auditDir = path.join(readerHome, 'audit');

  await mkdir(managedSkills, { recursive: true });
  await mkdir(exportDir, { recursive: true });
  await mkdir(auditDir, { recursive: true });

  const pubEnv = isolatedEnv(pubHome);
  const readerEnv = isolatedEnv(readerHome);
  const boxConfig = path.join(pubHome, 'box.config.json');
  const skillsSrc = path.join(pubHome, 'skills');
  await cp(path.join(PACK_ROOT, 'skills'), skillsSrc, { recursive: true });

  try {
    // 1. Initialize & build V5 Knowledge Image (skills scope only; no memory/transcripts)
    await mustRun('knolo-box init', boxBin, [
      'init',
      '--config', boxConfig,
      '--skills', skillsSrc,
      '--managed-skills', managedSkills,
      '--agent', 'mcp-security-publisher',
    ], pubEnv);

    await mustRun('knolo-box build', boxBin, ['build', '--config', boxConfig], pubEnv);

    // 2. Export shareable Apache-2.0 image (NEVER --allow-private)
    const expRes = await mustRun('knolo-box export', boxBin, [
      'export',
      '--config', boxConfig,
      '--out', exportDir,
      '--license', 'Apache-2.0',
    ], pubEnv);

    const exportedImage = path.join(exportDir, 'skills.v5');
    const builtPins = JSON.parse(await readFile(path.join(pubHome, '.knolo/box/pins.json'), 'utf8'));
    const builtPolicy = path.join(pubHome, '.knolo/box/policy.json');
    const imgBytes = await readFile(exportedImage);
    const actualSha = sha256Hex(imgBytes);
    assert.equal(actualSha, builtPins.scopes.skills.sha256, 'Exported image SHA-256 must match pins.json');

    // Verify image directly with knolo verify
    const verifyImgRes = await mustRun('knolo verify', cliBin, ['verify', exportedImage], pubEnv);

    // 3. Copy pinned image + policy into repo pack/
    const packDir = path.join(PACK_ROOT, 'pack');
    const receiptsDir = path.join(PACK_ROOT, 'receipts');
    await mkdir(packDir, { recursive: true });
    await mkdir(receiptsDir, { recursive: true });

    const repoImage = path.join(packDir, 'skills.v5');
    const repoPolicy = path.join(packDir, 'policy.json');
    await copyFile(exportedImage, repoImage);
    await copyFile(builtPolicy, repoPolicy);

    const cleanPins = {
      pack: 'mcp-security-hardening-pack',
      license: 'Apache-2.0',
      knoloBoxVersion: '0.1.4',
      knoloCliVersion: '6.2.13',
      knoloCoreVersion: '6.2.7',
      knoloMcpVersion: '0.2.6',
      packReference: 'wuge-xu/mcp-security-hardening@1.0.0',
      image: 'pack/skills.v5',
      bytes: imgBytes.length,
      sha256: builtPins.scopes.skills.sha256,
      stateRoot: builtPins.scopes.skills.stateRoot,
      sourceDigest: builtPins.scopes.skills.sourceDigest,
      builtAt: builtPins.scopes.skills.builtAt,
      skillsCount: 5,
    };
    await writeFile(path.join(packDir, 'pins.json'), JSON.stringify(cleanPins, null, 2) + '\n', 'utf8');

    // 4. Mount image on Machine B (isolated readerHome) via `knolo mount add` + @knolo/mcp stdio
    const mcpConfigPath = path.join(readerHome, 'knolo-mcp.json');
    await mustRun('knolo mount add', cliBin, [
      'mount', 'add',
      `sha256:${cleanPins.sha256}`,
      '--path', repoImage,
      '--policy', repoPolicy,
      '--config', mcpConfigPath,
      '--id', 'mcp-security-hardening',
      '--agent', 'security-reviewer',
      '--audit-dir', auditDir,
    ], readerEnv);

    const session = startMcp(mcpConfigPath, readerEnv);
    let q1, q2, verifyResMcp;
    try {
      session.send({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'mcp-security-pack-builder', version: '1.0.0' },
        },
      });
      await waitForId(session, 1);
      session.send({ jsonrpc: '2.0', method: 'notifications/initialized' });

      verifyResMcp = await callTool(session, 2, 'knolo_verify', {});
      q1 = await callTool(session, 3, 'knolo_search', {
        query: 'RFC 8707 Resource Indicators audience binding confused deputy',
      });
      const hits1 = q1.hits ?? q1.results ?? [];
      assert.ok(hits1.length > 0, `Query 1 must return hits: ${JSON.stringify(q1)}`);
      const q1AuditFiles = (await readdir(auditDir)).filter((f) => f.endsWith('.json')).sort();

      q2 = await callTool(session, 4, 'knolo_search', {
        query: 'DNS rebinding Origin header validation 127.0.0.1 redirect SSRF',
      });
      const hits2 = q2.hits ?? q2.results ?? [];
      assert.ok(hits2.length > 0, `Query 2 must return hits: ${JSON.stringify(q2)}`);
      const q2AuditFiles = (await readdir(auditDir)).filter((f) => f.endsWith('.json')).sort();

      const r1File = q1AuditFiles[0];
      const r2File = q2AuditFiles.find((f) => f !== r1File);
      assert.ok(r1File && r2File, `Expected two audit receipt files, got ${JSON.stringify(q2AuditFiles)}`);
      q1._receiptId = r1File.replace(/\.json$/, '');
      q2._receiptId = r2File.replace(/\.json$/, '');
    } finally {
      session.child.stdin.end();
      session.child.kill();
    }

    const r1Id = q1.receiptId ?? q1._receiptId;
    const r2Id = q2.receiptId ?? q2._receiptId;
    assert.ok(r1Id && r2Id, 'Both MCP searches must emit audit receiptIds');

    // Clean any old receipt outputs so knolo receipt export never collides
    const r1Path = path.join(receiptsDir, 'oauth-audience.receipt.json');
    const r2Path = path.join(receiptsDir, 'ssrf-origin.redacted.receipt.json');
    const c1Path = path.join(receiptsDir, 'oauth-audience.cite.json');
    const c2Path = path.join(receiptsDir, 'ssrf-origin.redacted.cite.json');
    for (const p of [r1Path, r2Path, c1Path, c2Path]) {
      await rm(p, { force: true });
    }

    // 5. Export portable receipt bundles (1 unredacted + 1 --redact)
    await mustRun('knolo receipt export #1', cliBin, [
      'receipt', 'export', r1Id,
      '--config', mcpConfigPath,
      '--pack-ref', cleanPins.packReference,
      '--out', r1Path,
    ], readerEnv);

    await mustRun('knolo receipt export #2 (--redact)', cliBin, [
      'receipt', 'export', r2Id,
      '--config', mcpConfigPath,
      '--pack-ref', cleanPins.packReference,
      '--redact',
      '--out', r2Path,
    ], readerEnv);

    // 6. Verify both bundles offline against pack/skills.v5 and generate knolo-verified-answer-v1 citations
    const v1 = await mustRun('knolo receipt verify #1', cliBin, [
      'receipt', 'verify', r1Path, '--pack', repoImage,
    ], readerEnv);
    const v2 = await mustRun('knolo receipt verify #2', cliBin, [
      'receipt', 'verify', r2Path, '--pack', repoImage,
    ], readerEnv);
    const cite1 = await mustRun('knolo receipt cite #1', cliBin, [
      'receipt', 'cite', r1Path, '--pack', repoImage, '--out', c1Path,
    ], readerEnv);
    const cite2 = await mustRun('knolo receipt cite #2', cliBin, [
      'receipt', 'cite', r2Path, '--pack', repoImage, '--out', c2Path,
    ], readerEnv);

    const transcript = [
      '# Offline Build, MCP Query & Receipt Verification Transcript',
      '',
      '## 1. knolo-box export --license Apache-2.0',
      expRes.stdout.trim(),
      '',
      '## 2. knolo verify pack/skills.v5',
      verifyImgRes.stdout.trim(),
      '',
      '## 3. MCP knolo_verify',
      JSON.stringify(verifyResMcp, null, 2),
      '',
      '## 4. knolo receipt verify receipts/oauth-audience.receipt.json --pack pack/skills.v5',
      v1.stdout.trim(),
      '',
      '## 5. knolo receipt cite receipts/oauth-audience.receipt.json --pack pack/skills.v5',
      cite1.stdout.trim(),
      '',
      '## 6. knolo receipt verify receipts/ssrf-origin.redacted.receipt.json --pack pack/skills.v5',
      v2.stdout.trim(),
      '',
      '## 7. knolo receipt cite receipts/ssrf-origin.redacted.receipt.json --pack pack/skills.v5',
      cite2.stdout.trim(),
      '',
    ].join('\n');
    await writeFile(path.join(receiptsDir, 'verification-transcript.md'), transcript, 'utf8');

    console.log('SUCCESS: Built pack/skills.v5 + verified 2 portable receipt bundles (unredacted + redacted)');
    console.log('  sha256:   ', cleanPins.sha256);
    console.log('  stateRoot:', cleanPins.stateRoot);
    console.log('  bytes:    ', cleanPins.bytes);
    console.log('  receipt 1:', r1Id, '-> receipts/oauth-audience.receipt.json');
    console.log('  receipt 2:', r2Id, '-> receipts/ssrf-origin.redacted.receipt.json (--redact)');
  } finally {
    await rm(tempRoot, { recursive: true, force: true }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
