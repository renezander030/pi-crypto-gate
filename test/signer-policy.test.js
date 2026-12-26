import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { generateKeypair } from '../src/signing.js';
const cli = fileURLToPath(new URL('../bin/pi-crypto-gate.js', import.meta.url));
test('a configured receipt public key requires its matching signer before any receipt is written', () => {
  const root = mkdtempSync(join(tmpdir(), 'gate-signer-policy-'));
  const owner = generateKeypair();
  const other = generateKeypair();
  const policy = join(root, 'policy.json');
  const wrong = join(root, 'wrong.key');
  const right = join(root, 'right.key');
  writeFileSync(policy, JSON.stringify({ gatePublicKey: owner.publicKey }));
  writeFileSync(wrong, other.privateKey, { mode: 0o600 });
  writeFileSync(right, owner.privateKey, { mode: 0o600 });
  for (const [label, key] of [['missing', ''], ['mismatch', wrong], ['match', right]]) {
    const log = join(root, `${label}.jsonl`);
    const result = spawnSync(process.execPath, [cli, 'propose', '--to', '0x1111111111111111111111111111111111111111', '--amount', '1', '--chain', '8453', '--policy', policy, '--log', log, '--json'], {
      cwd: root, encoding: 'utf8', env: { ...process.env, PI_CRYPTO_GATE_SIGNING_KEY: key, PI_CRYPTO_GATE_APPROVAL_DIR: join(root, 'approvals') },
    });
    assert.ifError(result.error);
    assert.equal(result.status, label === 'match' ? 0 : 4, `${label}: ${result.stderr}`);
    assert.equal(existsSync(log), label === 'match', label);
  }
});
