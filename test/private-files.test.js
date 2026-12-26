import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createParams } from '../zk/src/params.js';
import { writeKeys, writeVerdict, keysPath } from '../fhe/src/bundle.js';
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
