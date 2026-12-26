import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeBundle, readBundle } from '../fhe/src/bundle.js';
test('sealed bundles reject unsupported policy and ledger format versions', () => {
  const root = mkdtempSync(join(tmpdir(), 'gate-bundle-version-'));
  const data = { params: 'dummy', policy: { cap: 'a', daily: 'b', threshold: 'c', zero: 'd' }, ledger: { spent: 'e', day: '2026-01-01', updates: 0 } };
  writeBundle(root, data);
  assert.equal(readBundle(root).policy.version, 1);
  for (const name of ['policy.sealed.json', 'ledger.sealed.json']) {
    for (const version of [2, 0, '1', null]) {
      writeBundle(root, data);
      const path = join(root, name);
      const record = JSON.parse(readFileSync(path, 'utf8'));
      record.version = version;
      writeFileSync(path, JSON.stringify(record));
      assert.throws(() => readBundle(root), /version/i, `${name}: ${version}`);
    }
  }
});
