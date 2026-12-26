import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizePolicy } from '../src/policy.js';
test('explicit policy version labels must be nonblank strings', () => {
  for (const version of ['', '  ', 1, true, [], {}]) assert.throws(() => normalizePolicy({ version }), /version/i);
  assert.equal(normalizePolicy({ version: 'reviewed-v1' }).version, 'reviewed-v1');
  assert.match(normalizePolicy({}).version, /^v[a-f0-9]{12}$/);
});
