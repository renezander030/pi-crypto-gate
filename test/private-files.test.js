import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createParams } from '../zk/src/params.js';
import { writeKeys, writeVerdict, keysPath } from '../fhe/src/bundle.js';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
test('replacing private parameter, key and verdict files restores owner-only permissions', () => {
  const root = mkdtempSync(join(tmpdir(), 'gate-private-files-'));
  const params = join(root, 'params.json');
  const keysDir = join(root, 'keys');
  mkdirSync(keysDir);
  const verdict = join(root, 'verdict.json');
  for (const path of [params, keysPath(keysDir), verdict]) writeFileSync(path, 'old', { mode: 0o644 });
  createParams({ path: params, token: '0x1111111111111111111111111111111111111111', force: true, salt: 1n });
  writeKeys(keysDir, { params: 'dummy', publicKey: 'dummy', secretKey: 'dummy' });
  writeVerdict(verdict, { version: 1, proposal: {}, sealed: {} });
  for (const path of [params, keysPath(keysDir), verdict]) assert.equal(statSync(path).mode & 0o777, 0o600, path);
});

test('a failed private-file replacement preserves the previous document and removes its temporary file', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-private-failure-'));
  writeKeys(dir, { params: 'old', publicKey: 'old', secretKey: 'old' });
  const original = fs.readFileSync(keysPath(dir), 'utf8');
  const write = fs.writeFileSync;
  t.mock.method(fs, 'writeFileSync', (path, data, options) => {
    write(path, String(data).slice(0, 8), options);
    throw Object.assign(new Error('simulated full device'), { code: 'ENOSPC' });
  });
  syncBuiltinESMExports();
  try {
    assert.throws(() => writeKeys(dir, { params: 'new', publicKey: 'new', secretKey: 'new' }), /simulated full device/);
    assert.equal(fs.readFileSync(keysPath(dir), 'utf8'), original);
    assert.deepEqual(fs.readdirSync(dir), ['keys.json']);
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
});
