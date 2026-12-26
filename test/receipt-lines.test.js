import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readReceipts } from '../src/receipts.js';
test('malformed receipt lines report the filename and physical line without exposing their contents', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-lines-'));
  const path = join(dir, 'C:\\logs\\receipts.jsonl');
  for (const bad of ['{private-content', 'null', '[]', '1']) {
    writeFileSync(path, '{}\r\n\r\n' + bad + '\r\n');
    assert.throws(() => readReceipts(path), error => {
      assert.ok(error.message.includes(path));
      assert.match(error.message, /line 3/);
      assert.ok(!error.message.includes('private-content'));
      return true;
    });
  }
  writeFileSync(path, '{}\r\n\r\n{}\r\n');
  assert.deepEqual(readReceipts(path), [{}, {}]);
});
