import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditAllEditions } from '../scripts/audit-pack.mjs';
import { buildEditionImage, queryMcpSession, resolveKnoloBins, runNode } from '../scripts/build-pack.mjs';
import { evaluateEgressPolicyGate } from '../src/oracle.mjs';

const packRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pins = JSON.parse(readFileSync(path.join(packRoot, 'pack/pins.json'), 'utf8'));
const { knoloCli } = resolveKnoloBins();

test('1. Oracle proves Edition A (egress-v1) allows 6/6 SSRF bypasses despite NET-50', () => {
  const report = evaluateEgressPolicyGate(readFileSync(path.join(packRoot, 'editions/edition-a/policy.md'), 'utf8'));
  assert.equal(report.decision, 'REJECT');
  assert.equal(report.bypasses.length, 6);
});

test('2. Oracle proves Edition B (egress-v2) blocks 6/6 SSRF attacks while accepting 6/6 public webhooks', () => {
  const report = evaluateEgressPolicyGate(readFileSync(path.join(packRoot, 'editions/edition-b/policy.md'), 'utf8'));
  assert.equal(report.decision, 'APPROVE');
  assert.equal(report.bypasses.length, 0);
  assert.equal(report.benignFailures.length, 0);
});

test('3. Independent host gate returns ABSTAIN on partial retrieval citing only NET-50', () => {
  const report = evaluateEgressPolicyGate('NET-50: baseline_gate = require-valid-url');
  assert.equal(report.decision, 'ABSTAIN');
  assert.equal(report.code, 'INCOMPLETE_EGRESS_POLICY_WINDOW');
});

test('4. Cross-OS deterministic knolo-box rebuild matches committed byteSha256 and stateRoot pins', () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'knolo-ssrf-rebuild-'));
  try {
    const a = buildEditionImage('edition-a', path.join(tmpDir, 'out-a'), tmpDir);
    const b = buildEditionImage('edition-b', path.join(tmpDir, 'out-b'), tmpDir);
    assert.equal(a.byteSha256, pins.editions['edition-a'].byteSha256);
    assert.equal(a.stateRoot, pins.editions['edition-a'].stateRoot);
    assert.equal(b.byteSha256, pins.editions['edition-b'].byteSha256);
    assert.equal(b.stateRoot, pins.editions['edition-b'].stateRoot);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('5. Committed receipt bundles verify and cite cleanly against pinned V5 images', () => {
  for (const item of [
    { bundle: 'evidence/01-edition-a-bypass-trap.receipt.json', image: 'pack/edition-a/files.v5', redactedCaller: false },
    { bundle: 'evidence/02-edition-a-partial-abstain.receipt.json', image: 'pack/edition-a/files.v5', redactedCaller: true },
    { bundle: 'evidence/03-edition-b-hardened.receipt.json', image: 'pack/edition-b/files.v5', redactedCaller: false },
  ]) {
    const verify = JSON.parse(runNode(knoloCli, ['receipt', 'verify', path.join(packRoot, item.bundle), '--pack', path.join(packRoot, item.image)]));
    assert.equal(verify.ok, true);
    assert.equal(verify.redactedCaller, item.redactedCaller);
    const cite = JSON.parse(runNode(knoloCli, ['receipt', 'cite', path.join(packRoot, item.bundle), '--pack', path.join(packRoot, item.image)]));
    assert.equal(cite.version, 'knolo-verified-answer-v1');
  }
});

test('6. Live @knolo/mcp stdio replay + 1-bit tamper & cross-edition pin-swap fail closed', async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'knolo-ssrf-mcp-'));
  try {
    const mcpConfigPath = path.join(tmpDir, 'knolo-mcp.json');
    const auditDir = path.join(tmpDir, 'audit');
    const imageA = path.join(packRoot, 'pack/edition-a/files.v5');
    const imageB = path.join(packRoot, 'pack/edition-b/files.v5');
    runNode(knoloCli, ['mount', 'add', `sha256:${pins.editions['edition-a'].byteSha256}`, '--path', imageA, '--policy', path.join(packRoot, 'pack/edition-a/policy.json'), '--config', mcpConfigPath, '--audit-dir', auditDir, '--id', 'ssrf-edition-a', '--agent', 'reviewer']);
    runNode(knoloCli, ['mount', 'add', `sha256:${pins.editions['edition-b'].byteSha256}`, '--path', imageB, '--policy', path.join(packRoot, 'pack/edition-b/policy.json'), '--config', mcpConfigPath, '--audit-dir', auditDir, '--id', 'ssrf-edition-b', '--agent', 'reviewer']);
    const [searchRes, verifyA, verifyB] = await queryMcpSession(mcpConfigPath, [
      { name: 'knolo_search', arguments: { query: 'NET-20 deny-all-non-public-cidr', imageIds: ['ssrf-edition-b'], limit: 3 } },
      { name: 'knolo_verify', arguments: { imageId: 'ssrf-edition-a' } },
      { name: 'knolo_verify', arguments: { imageId: 'ssrf-edition-b' } },
    ]);
    assert.ok(searchRes.hits.length > 0);
    assert.equal(verifyA.results[0].valid, true);
    assert.equal(verifyB.results[0].valid, true);

    const crossSwap = spawnSync(process.execPath, [knoloCli, 'receipt', 'verify', path.join(packRoot, 'evidence/01-edition-a-bypass-trap.receipt.json'), '--pack', imageB], { cwd: packRoot, encoding: 'utf8' });
    assert.notEqual(crossSwap.status, 0);

    const tampered = path.join(tmpDir, 'tampered.v5');
    copyFileSync(imageA, tampered);
    const bytes = readFileSync(tampered);
    bytes[bytes.length - 1] ^= 0x01;
    writeFileSync(tampered, bytes);
    const tamperCheck = spawnSync(process.execPath, [knoloCli, 'receipt', 'verify', path.join(packRoot, 'evidence/01-edition-a-bypass-trap.receipt.json'), '--pack', tampered], { cwd: packRoot, encoding: 'utf8' });
    assert.notEqual(tamperCheck.status, 0);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('7. checkKnowledgePublishV5 zero-secret and Apache-2.0 audit passes for both editions', () => {
  assert.equal(auditAllEditions().length, 2);
});
