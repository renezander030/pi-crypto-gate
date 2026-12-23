import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { writeKeyFile } from "../src/signing.js";
import { evaluate, normalizePolicy, parseAmount, parseUnits, issueGrant, verifyGrant, claimGrant,
  readGrant, consumeGrant, readReceipts, verifyLog, generateKeypair } from "../src/index.js";

const CLI = fileURLToPath(new URL("../bin/pi-crypto-gate.js", import.meta.url));
const TO = "0x1111111111111111111111111111111111111111";
const HASH = "a".repeat(64);
const proposal = { to: TO, amount: "1", chainId: 8453 };
const fresh = () => mkdtempSync(join(tmpdir(), "pcg-hardening-"));
// Approvals need a configured approver key: every CLI run here uses a policy naming the key kept in the test's approval store.
const approverKeys = new Map();
function signedArgs(args, dir) {
  if (!approverKeys.has(dir)) {
    const key = generateKeypair();
    writeKeyFile(join(dir, "approvals", "approver.key"), key.privateKey);
    approverKeys.set(dir, key.publicKey);
  }
  const approverPublicKey = approverKeys.get(dir);
  const at = args.indexOf("--policy");
  if (at < 0) {
    const file = join(dir, "policy-signed.json");
    if (!existsSync(file)) writeFileSync(file, JSON.stringify({ approverPublicKey }));
    return [...args, "--policy", file];
  }
  const policy = JSON.parse(readFileSync(args[at + 1], "utf8"));
  if (!policy.approverPublicKey) writeFileSync(args[at + 1], JSON.stringify({ ...policy, approverPublicKey }));
  return args;
}
function cli(args, dir) {
  return spawnSync(process.execPath, [CLI, ...signedArgs(args, dir)], { encoding: "utf8", env: { ...process.env,
    PI_CRYPTO_GATE_RECEIPT_LOG: join(dir, "receipts.jsonl"), PI_CRYPTO_GATE_APPROVAL_DIR: join(dir, "approvals"),
    PI_CRYPTO_GATE_APPROVER_KEY: join(dir, "approvals", "approver.key"), PI_CRYPTO_GATE_SIGNING_KEY: "" } });
}
function propose(dir, extra = [], amount = "1") {
  assert.equal(cli(["propose", "--to", TO, "--amount", amount, "--chain", "8453", ...extra], dir).status, 0);
  return readReceipts(join(dir, "receipts.jsonl")).at(-1);
}

test("release-01: approve and execute refuse an altered receipt chain", () => {
  for (const command of ["approve", "execute"]) {
    const dir = fresh();
    const receipt = propose(dir);
    const log = join(dir, "receipts.jsonl");
    writeFileSync(log, readFileSync(log, "utf8").replace('"amount":"1"', '"amount":"2"'));
    const result = cli([command, receipt.id], dir);
    assert.equal(result.status, 4, result.stdout + result.stderr);
    assert.match(result.stderr, /content_altered/);
    assert.equal(readReceipts(log).length, 1);
  }
});

test("release-02: current approval threshold applies to previously allowed actions", () => {
  const dir = fresh();
  const receipt = propose(dir);
  const policy = join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ requireApprovalOverWei: "1" }));
  const result = cli(["execute", receipt.id, "--policy", policy], dir);
  assert.equal(result.status, 4, result.stdout + result.stderr);
  assert.match(result.stderr, /grant_missing/);
  assert.equal(readReceipts(join(dir, "receipts.jsonl")).length, 1);
});

test("release-03: malformed and future grant windows fail closed", () => {
  const dir = fresh();
  const now = new Date("2026-01-01T00:00:00Z");
  const { privateKey, publicKey } = generateKeypair();
  const grant = issueGrant({ actionHash: HASH, ttlSeconds: 60, privateKey }, { dir, now });
  for (const change of [{ expiresAt: "invalid" }, { issuedAt: "invalid" },
    { issuedAt: "2026-01-01T00:00:30Z" }, { expiresAt: grant.issuedAt }]) {
    assert.equal(verifyGrant({ ...grant, ...change }, { actionHash: HASH, approverPublicKey: publicKey, now }).valid, false);
  }
  assert.equal(verifyGrant(grant, { actionHash: HASH, approverPublicKey: publicKey, now }).valid, true);
  for (const ttlSeconds of [0, -1, Infinity, NaN, 0.1]) {
    assert.throws(() => issueGrant({ actionHash: HASH, ttlSeconds }, { dir, now }), /ttlSeconds/);
  }
});

test("release-04: grant filenames accept only action digests", () => {
  const dir = join(fresh(), "store");
  for (const actionHash of ["../escape", "", "x".repeat(64), "a/b", null]) {
    assert.throws(() => issueGrant({ actionHash }, { dir }), /actionHash/);
    assert.throws(() => readGrant(actionHash, { dir }), /actionHash/);
    assert.throws(() => consumeGrant(actionHash, { dir }), /actionHash/);
  }
  assert.equal(existsSync(dir), false, "invalid names must not create the store");
});

test("release-05: amount parsing rejects rounded numbers and malformed decimals", () => {
  assert.throws(() => parseAmount(Number.MAX_SAFE_INTEGER + 1), /safe integer/);
  assert.equal(parseAmount("9007199254740993"), 9007199254740993n);
  for (const value of ["1.2.3", "-1.2", "1e3", "", ".5"]) {
    assert.throws(() => parseUnits(value, 6), /decimal/);
  }
  for (const decimals of [-1, 0.5, 37, NaN]) assert.throws(() => parseUnits("1", decimals), /decimals/);
  assert.equal(parseUnits("1.25", 6), 1250000n);
});

test("release-06: explicit unknown action classes cannot become transfers", () => {
  for (const action of ["approvve", "", null, false, 1]) {
    const result = evaluate({ ...proposal, action });
    assert.equal(result.decision, "block", String(action));
    assert.ok(result.reasons.includes("invalid-action"));
  }
  assert.equal(evaluate(proposal).decision, "allow");
  const allowance = evaluate({ ...proposal, action: "allowance" });
  assert.equal(allowance.decision, "block");
  assert.ok(allowance.reasons.includes("invalid-spender"));
});

test("release-07: policy labels cannot bypass normalization and invalid rules are refused", () => {
  assert.equal(evaluate(proposal, { version: "custom" }).decision, "allow");
  for (const policy of [{ approvalTtlSeconds: 0 }, { approvalTtlSeconds: Infinity },
    { allowUnlimitedAllowance: "false" }, { maxPerDayWei: -1n }, { chainAllowlist: [NaN] },
    { recipientDenylist: ["typo"] }, { tokens: { bad: {} } }]) {
    assert.throws(() => normalizePolicy(policy), /policy\./);
  }
  const normalized = normalizePolicy({ maxPerTxWei: "2", version: "custom" });
  assert.equal(evaluate({ ...proposal, amount: "3" }, normalized).decision, "block");
});

test("release-08: concurrent receipt writers preserve one complete audit chain", { timeout: 30000 }, async () => {
  const dir = fresh();
  const logPath = join(dir, "receipts.jsonl");
  const moduleUrl = new URL("../src/index.js", import.meta.url).href;
  const program = `import { appendReceipt } from ${JSON.stringify(moduleUrl)};
    process.send('ready'); process.once('message', async () => {
      for (let i = 0; i < 30; i++) {
        const deadline = Date.now() + 10000;
        for (;;) { try { appendReceipt({decision:'allow', evaluatedAt:new Date().toISOString(), proposal:null, reasons:[]},
          {logPath:${JSON.stringify(logPath)}}); break; }
          catch (e) { if (e.code !== 'EBUSY' || Date.now() > deadline) throw e;
            await new Promise(r => setTimeout(r, 2)); }
        }
      } process.disconnect();
    });`;
  const writers = Array.from({ length: 4 }, () => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", program], { stdio: ["ignore", "ignore", "pipe", "ipc"] });
    let stderr = "";
    child.stderr.on("data", (value) => { stderr += value; });
    return { child, ready: new Promise((resolve) => child.once("message", resolve)),
      done: new Promise((resolve, reject) => child.once("exit", (code) => code === 0 ? resolve() : reject(new Error(stderr)))) };
  });
  await Promise.all(writers.map((w) => w.ready));
  writers.forEach((w) => w.child.send("go"));
  await Promise.all(writers.map((w) => w.done));
  const records = readReceipts(logPath);
  assert.equal(records.length, 120);
  assert.equal(verifyLog(records).ok, true, "concurrent append must not fork the chain");
  assert.deepEqual(records.map((r) => r.seq), Array.from({ length: 120 }, (_, i) => i));
});

test("release-09: signed grants bind to the expected decision and policy", () => {
  const dir = fresh();
  const { privateKey, publicKey } = generateKeypair();
  issueGrant({ actionHash: HASH, decisionId: "decision-a", policyVersion: "v1", privateKey }, { dir });
  const options = { actionHash: HASH, decisionId: "decision-a", policyVersion: "v1", approverPublicKey: publicKey, dir };
  assert.equal(claimGrant({ ...options, decisionId: "decision-b" }).reason, "grant_decision_mismatch");
  assert.equal(claimGrant({ ...options, policyVersion: "v2" }).reason, "grant_policy_mismatch");
  assert.equal(claimGrant(options).ok, true, "a mismatch must not consume the matching grant");
});

test("release-01: a configured gate public key refuses unsigned execution history", () => {
  const dir = fresh();
  const receipt = propose(dir);
  const policy = join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ gatePublicKey: generateKeypair().publicKey }));
  const result = cli(["execute", receipt.id, "--policy", policy], dir);
  assert.equal(result.status, 4, result.stdout + result.stderr);
  assert.match(result.stderr, /bad_signature/);
});

test("release-02: fresh approval under a tightened policy can execute", () => {
  const dir = fresh();
  const policy = join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ requireApprovalOverWei: "1" }));
  const receipt = propose(dir, ["--policy", policy]);
  assert.equal(cli(["approve", receipt.id, "--policy", policy], dir).status, 0);
  assert.equal(cli(["execute", receipt.id, "--policy", policy], dir).status, 0);
  assert.equal(verifyLog(readReceipts(join(dir, "receipts.jsonl"))).ok, true);
});

test("release-08: concurrent CLI executions record exactly one dry run", async () => {
  const dir = fresh();
  const receipt = propose(dir);
  const env = { ...process.env, PI_CRYPTO_GATE_RECEIPT_LOG: join(dir, "receipts.jsonl"),
    PI_CRYPTO_GATE_APPROVAL_DIR: join(dir, "approvals"), PI_CRYPTO_GATE_SIGNING_KEY: "" };
  const codes = await Promise.all(Array.from({ length: 4 }, () => new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, "execute", receipt.id, "--json"], { env, stdio: "ignore" });
    child.once("exit", resolve);
  })));
  assert.equal(codes.filter((code) => code === 0).length, 1);
  assert.ok(codes.every((code) => code === 0 || code === 4));
  const records = readReceipts(join(dir, "receipts.jsonl"));
  assert.equal(records.filter((r) => r.event === "executed").length, 1);
  assert.equal(verifyLog(records).ok, true);
});

test("release-09: a changed CLI policy refuses the old grant without consuming it", () => {
  const dir = fresh();
  const receipt = propose(dir, [], "0.04eth");
  assert.equal(cli(["approve", receipt.id], dir).status, 0);
  const policy = join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ maxPerDayWei: "0.19eth" }));
  const result = cli(["execute", receipt.id, "--policy", policy], dir);
  assert.equal(result.status, 4, result.stdout + result.stderr);
  assert.match(result.stderr, /grant_policy_mismatch/);
  assert.equal(cli(["approve", receipt.id, "--policy", policy], dir).status, 4);
  assert.equal(cli(["execute", receipt.id], dir).status, 0);
});
