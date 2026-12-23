import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir, hostname } from "node:os";
import { join } from "node:path";
import { evaluate, issueGrant, readGrant } from "../src/index.js";
import { withReceiptLogLock } from "../src/receipts.js";

const fresh = () => fs.mkdtempSync(join(tmpdir(), "gate-storage-"));
const actionHash = "a".repeat(64);

test("proposal chain IDs must be positive safe integers even without an allowlist", () => {
  for (const chainId of [0, -1, Number.MAX_SAFE_INTEGER + 1, 1.5, NaN, Infinity, "8453", null]) {
    const result = evaluate({ to: "0x1111111111111111111111111111111111111111", amount: "1", chainId },
      { chainAllowlist: [] });
    assert.equal(result.decision, "block", String(chainId));
    assert.ok(result.reasons.includes("invalid-chain"), String(chainId));
  }
  const result = evaluate({ to: "0x1111111111111111111111111111111111111111", amount: "1", chainId: 8453 },
    { chainAllowlist: [] });
  assert.equal(result.decision, "allow");
});

test("a failed grant refresh preserves the last complete grant and cleans its temporary file", (t) => {
  const dir = fresh();
  const original = issueGrant({ actionHash, approver: "first" }, { dir });
  const write = fs.writeFileSync;
  t.mock.method(fs, "writeFileSync", (path, data, options) => {
    write(path, String(data).slice(0, 12), options);
    throw Object.assign(new Error("simulated full device"), { code: "ENOSPC" });
  });
  syncBuiltinESMExports();
  try {
    assert.throws(() => issueGrant({ actionHash, approver: "second" }, { dir }), /simulated full device/);
    assert.deepEqual(readGrant(actionHash, { dir }), original);
    assert.deepEqual(fs.readdirSync(dir), [`${actionHash}.grant.json`]);
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
});

test("receipt locks identify their writer and keep nested transactions serialized", () => {
  const log = join(fresh(), "receipts.jsonl");
  withReceiptLogLock(log, () => {
    const owner = JSON.parse(fs.readFileSync(`${log}.lock`, "utf8"));
    assert.equal(owner.pid, process.pid);
    assert.equal(owner.host, hostname());
    assert.ok(Number.isFinite(Date.parse(owner.acquiredAt)));
    withReceiptLogLock(log, () => assert.equal(fs.existsSync(`${log}.lock`), true));
  });
  assert.equal(fs.existsSync(`${log}.lock`), false);
});
