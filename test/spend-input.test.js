import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate } from '../src/gate.js';
const proposal = { to: '0x1111111111111111111111111111111111111111', amount: '1', chainId: 8453 };
test('spend totals must be nonnegative exact base-unit integers in every supported container', () => {
  for (const value of [-1n, -1, '-1', true, '', '  ', Number.MAX_SAFE_INTEGER + 1]) {
    for (const spent of [value, { native: value }, new Map([['native', value]])]) {
      assert.throws(() => evaluate(proposal, {}, spent), /spent|spend/i, `${String(value)}`);
    }
  }
  for (const value of [0n, 0, '0', 2n, 2, '2']) {
    for (const spent of [value, { native: value }, new Map([['native', value]])]) {
      assert.equal(evaluate(proposal, {}, spent).spentToday, String(value));
    }
  }
});
