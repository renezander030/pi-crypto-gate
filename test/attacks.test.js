import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { evaluate } from "../src/gate.js";
import { normalizePolicy } from "../src/policy.js";
import { generateKeypair } from "../src/signing.js";
import { issueGrant, verifyGrant } from "../src/grants.js";
import { appendReceipt, appendEvent, readReceipts } from "../src/receipts.js";
import { checkReceipt, claimReceiptApproval } from "../src/authorization.js";

const TO = "0x1111111111111111111111111111111111111111";
const OTHER = "0x2222222222222222222222222222222222222222";
function fixture(overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), "pcg-attacks-"));
  const key = generateKeypair();
  const policy = normalizePolicy({ approverPublicKey: key.publicKey, ...overrides });
  const logPath = join(dir, "receipts.jsonl");
  const add = (amount = "0.04eth", to = TO, nonce = "one") => appendReceipt(
    evaluate({ to, amount, chainId: 8453, nonce }, policy), { logPath },
  );
  return { dir, key, policy, logPath, add };
}

test("forged unsigned grant cannot release a held payment without a trusted key", () => {
  const f = fixture({ approverPublicKey: null });
  const rec = f.add();
  issueGrant({ actionHash: rec.actionHash }, { dir: f.dir });
  assert.throws(() => claimReceiptApproval(checkReceipt(readReceipts(f.logPath), rec.id, f.policy), f.policy, { dir: f.dir }), /grant_approver_key_required/);
});

test("address swap with a freshly rehashed receipt still cannot use the original approval", () => {
  const f = fixture();
  const original = f.add();
  issueGrant({ actionHash: original.actionHash, decisionId: original.decisionId, policyVersion: original.policyVersion, privateKey: f.key.privateKey }, { dir: f.dir });
  const swapped = f.add("0.04eth", OTHER, "two");
  const checked = checkReceipt(readReceipts(f.logPath), swapped.id, f.policy);
  assert.throws(() => claimReceiptApproval(checked, f.policy, { dir: f.dir }), /grant_missing/);
});

test("an edited recipient with the old action hash is refused even with a recomputed chain", () => {
  const f = fixture();
  const rec = f.add();
  const forged = evaluate({ ...rec.proposal, to: OTHER }, f.policy);
  forged.actionHash = rec.actionHash;
  const otherLog = join(f.dir, "forged.jsonl");
  appendReceipt(forged, { logPath: otherLog, id: rec.id });
  assert.throws(() => checkReceipt(readReceipts(otherLog), rec.id, f.policy), /action hash mismatch/);
});

test("signed exact-action grant releases once and blocks a replay", () => {
  const f = fixture();
  const rec = f.add();
  issueGrant({ actionHash: rec.actionHash, decisionId: rec.decisionId, policyVersion: rec.policyVersion, privateKey: f.key.privateKey }, { dir: f.dir });
  const checked = checkReceipt(readReceipts(f.logPath), rec.id, f.policy);
  claimReceiptApproval(checked, f.policy, { dir: f.dir });
  assert.throws(() => claimReceiptApproval(checked, f.policy, { dir: f.dir }), /grant_already_consumed/);
});

test("current policy can require approval for a formerly allowed proposal", () => {
  const f = fixture();
  const rec = f.add("0.005eth");
  const stricter = normalizePolicy({ approverPublicKey: f.key.publicKey, requireApprovalOverWei: "0.001eth" });
  const checked = checkReceipt(readReceipts(f.logPath), rec.id, stricter);
  assert.equal(checked.needsApproval, true);
  assert.throws(() => claimReceiptApproval(checked, stricter, { dir: f.dir }), /grant_missing/);
});

test("an approved log event is not authority to release a held payment", () => {
  const f = fixture();
  const rec = f.add();
  appendEvent(rec.id, "approved", { logPath: f.logPath });
  assert.throws(() => claimReceiptApproval(checkReceipt(readReceipts(f.logPath), rec.id, f.policy), f.policy, { dir: f.dir }), /grant_missing/);
});

test("split payments exhaust the daily cap at execution even when proposed together", () => {
  const f = fixture({ maxPerDayWei: "0.01eth" });
  const records = Array.from({ length: 3 }, (_, i) => f.add("0.004eth", TO, String(i)));
  for (const rec of records.slice(0, 2)) {
    checkReceipt(readReceipts(f.logPath), rec.id, f.policy);
    appendEvent(rec.id, "executed", { logPath: f.logPath, proposal: rec.proposal });
  }
  assert.throws(() => checkReceipt(readReceipts(f.logPath), records[2].id, f.policy), /daily-cap-exceeded/);
});

test("a malformed or future grant validity window fails closed", () => {
  const f = fixture();
  const rec = f.add();
  const grant = issueGrant({ actionHash: rec.actionHash, decisionId: rec.decisionId, policyVersion: rec.policyVersion, privateKey: f.key.privateKey }, { dir: f.dir });
  for (const patch of [{ expiresAt: "garbage" }, { issuedAt: "garbage" }, { issuedAt: "2999-01-01" }]) {
    assert.equal(verifyGrant({ ...grant, ...patch }, { actionHash: rec.actionHash, approverPublicKey: f.key.publicKey }).reason, "grant_invalid_window");
  }
});

test("a configured gate key refuses a chain rebuilt without receipt signatures", () => {
  const f = fixture({ gatePublicKey: generateKeypair().publicKey });
  const rec = f.add("0.005eth");
  assert.throws(() => checkReceipt(readReceipts(f.logPath), rec.id, f.policy), /bad_signature/);
});
