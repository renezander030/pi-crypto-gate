import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
const cli = fileURLToPath(new URL('../bin/pi-crypto-gate.js', import.meta.url));
test('keygen refuses conflicting gate and approver roles without writing a key', () => {
  const root = mkdtempSync(join(tmpdir(), 'gate-key-role-'));
  const path = join(root, 'key');
  const run = spawnSync(process.execPath, [cli, 'keygen', '--gate', '--approver', '--out', path], { cwd: root, encoding: 'utf8' });
  assert.ifError(run.error);
  assert.equal(run.status, 2, run.stderr);
  assert.match(run.stderr, /gate.*approver|approver.*gate/);
  assert.equal(existsSync(path), false);
});
