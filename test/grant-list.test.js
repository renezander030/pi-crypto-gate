import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { issueGrant, listGrants } from '../src/grants.js';
test('listing approvals ignores malformed filenames and mismatched grant documents', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-list-'));
  const actionHash = 'a'.repeat(64);
  issueGrant({ actionHash }, { dir });
  writeFileSync(join(dir, 'unrelated.grant.json'), '{}');
  writeFileSync(join(dir, `${'b'.repeat(64)}.grant.json`), '{');
  writeFileSync(join(dir, `${'c'.repeat(64)}.grant.json`), JSON.stringify({ actionHash, issuedAt: '2999-01-01' }));
  assert.deepEqual(listGrants({ dir }).map(g => g.actionHash), [actionHash]);
});
