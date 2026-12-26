import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizePolicy } from '../src/policy.js';
const address = '0xabcdefabcdefabcdefabcdefabcdefabcdefabcd';
const rule = { decimals: 6, maxPerTx: '10', maxPerDay: '20' };
test('case aliases of one token cannot silently replace its policy caps', () => {
  const alias = '0x' + address.slice(2).toUpperCase();
  for (const entries of [[[address, rule], [alias, { ...rule, maxPerTx: '99' }]], [[alias, rule], [address, rule]]]) {
    assert.throws(() => normalizePolicy({ tokens: Object.fromEntries(entries) }), /duplicate.*token|token.*duplicate/i);
  }
  assert.equal(Object.keys(normalizePolicy({ tokens: { [alias]: rule } }).tokens)[0], address);
});
