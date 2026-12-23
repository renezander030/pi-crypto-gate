import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { appendEvent, appendReceipt, evaluate, generateKeypair, normalizePolicy, parseAssetAmount, readReceipts,
  resolveAsset, spentToday, verifyLog, writeKeyFile } from "../src/index.js";

const CLI = fileURLToPath(new URL("../bin/pi-crypto-gate.js", import.meta.url));
const TO = "0x1111111111111111111111111111111111111111";
const TOKEN = "0x4444444444444444444444444444444444444444";
const RULES = { symbol: "TKN", decimals: 6, maxPerTx: "250.0", maxPerDay: "300.0", requireApprovalOver: "300.0" };
const fresh = () => mkdtempSync(join(tmpdir(), "gate-input-"));

function cli(args, dir, env = {}) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: dir, env: { ...process.env,
    PI_CRYPTO_GATE_RECEIPT_LOG: join(dir, "receipts.jsonl"), PI_CRYPTO_GATE_APPROVAL_DIR: join(dir, "store"),
    PI_CRYPTO_GATE_APPROVER_KEY: join(dir, "store", "approver.key"), PI_CRYPTO_GATE_SIGNING_KEY: "", ...env } });
}
const PROPOSE = ["propose", "--to", TO, "--amount", "1", "--chain", "8453"];

test("a proved payment uses up the daily cap like an executed one", () => {
  const logPath = join(fresh(), "receipts.jsonl");
  const policy = { tokens: { [TOKEN]: RULES } };
  const payment = { to: TO, amount: "200.0", token: TOKEN, chainId: 8453 };
  const first = evaluate({ ...payment, nonce: "1" }, policy);
  const receipt = appendReceipt(first, { logPath });
  appendEvent(receipt.id, "proved", { logPath, proposal: first.proposal, actionHash: first.actionHash });
  assert.deepEqual(spentToday(readReceipts(logPath)), { [TOKEN]: "200000000" });
  const second = evaluate({ ...payment, nonce: "2" }, policy, spentToday(readReceipts(logPath)));
  assert.equal(second.decision, "block");
  assert.deepEqual(second.reasons, ["daily-cap-exceeded"]);
});

test("a misspelled policy rule is refused instead of falling back to the default", () => {
  assert.throws(() => normalizePolicy({ recipientDenyList: [TO] }), /policy\.recipientDenyList: unknown rule.*recipientDenylist/);
  assert.throws(() => normalizePolicy({ maxPerTxWie: "1" }), /policy\.maxPerTxWie: unknown rule.*maxPerTxWei/);
  assert.throws(() => normalizePolicy({ spendingMood: "low" }), /policy\.spendingMood: unknown rule$/);
  assert.throws(() => normalizePolicy({ tokens: { [TOKEN]: { ...RULES, requireApprovalover: "1.0" } } }),
    /requireApprovalover: unknown rule.*requireApprovalOver/);
  // Every documented rule, and a normalized policy fed back in, still loads.
  const example = JSON.parse(readFileSync(new URL("../examples/policy.json", import.meta.url), "utf8"));
  const loaded = normalizePolicy({ ...example, version: "mine" });
  assert.equal(normalizePolicy(loaded).version, "mine");

  const dir = fresh();
  writeFileSync(join(dir, "policy.json"), JSON.stringify({ recipientDenyList: [TO] }));
  const r = cli([...PROPOSE, "--policy", "policy.json"], dir);
  assert.equal(r.status, 4, r.stdout);
  assert.match(r.stderr, /unknown rule/);
  assert.equal(existsSync(join(dir, "receipts.jsonl")), false);
});

test("token amounts and caps refuse native-coin units", () => {
  const tokens = { [TOKEN]: RULES };
  for (const field of ["maxPerTx", "maxPerDay", "requireApprovalOver"]) {
    assert.throws(() => normalizePolicy({ tokens: { [TOKEN]: { ...RULES, [field]: "250eth" } } }),
      new RegExp(`${field}: .*250eth.*decimals`));
  }
  const asset = resolveAsset({ token: TOKEN }, normalizePolicy({ tokens }));
  for (const amount of ["1gwei", "1 ether", "5wei", "250e_th"]) {
    assert.throws(() => parseAssetAmount(amount, asset), /native-coin unit/);
    const r = evaluate({ to: TO, amount, token: TOKEN, chainId: 8453 }, { tokens });
    assert.equal(r.decision, "block", amount);
    assert.deepEqual(r.reasons, ["invalid-amount"]);
  }
  assert.equal(parseAssetAmount("1.5", asset), 1500000n);
  assert.equal(parseAssetAmount("1500000", asset), 1500000n);
  assert.equal(evaluate({ to: TO, amount: "1gwei", chainId: 8453 }).proposal.amount, "1000000000");
});

test("a policy public key must be a usable Ed25519 key", () => {
  const { publicKey, privateKey } = generateKeypair();
  for (const field of ["approverPublicKey", "gatePublicKey"]) {
    for (const value of ["", "not-a-key", publicKey.slice(0, -8), privateKey, 7, false]) {
      assert.throws(() => normalizePolicy({ [field]: value }), new RegExp(`policy\\.${field}: expected an Ed25519 public key`));
    }
    assert.equal(normalizePolicy({ [field]: publicKey })[field], publicKey);
    assert.equal(normalizePolicy({ [field]: null })[field], null);
  }
  // A blank gate key used to read as "no signatures required".
  const dir = fresh();
  writeFileSync(join(dir, "policy.json"), JSON.stringify({ gatePublicKey: "" }));
  assert.equal(cli([...PROPOSE, "--policy", "policy.json"], dir).status, 4);
  const typed = cli(["verify", "--pubkey", "not-a-key"], dir);
  assert.equal(typed.status, 2);
  assert.match(typed.stderr, /--pubkey: expected an Ed25519 public key/);
});

test("a configured signing key that cannot be used stops the command before it records anything", () => {
  const dir = fresh();
  const log = join(dir, "receipts.jsonl");
  writeFileSync(join(dir, "damaged.key"), "not a key\n");
  for (const file of ["missing.key", "damaged.key"]) {
    const r = cli(PROPOSE, dir, { PI_CRYPTO_GATE_SIGNING_KEY: join(dir, file) });
    assert.equal(r.status, 4, file);
    assert.match(r.stderr, /PI_CRYPTO_GATE_SIGNING_KEY/);
    assert.ok(r.stderr.includes(file));
    assert.equal(existsSync(log), false);
  }

  // An approval is spent once, so a bad key must not use it up.
  const { publicKey, privateKey } = generateKeypair();
  const keyed = fresh();
  writeKeyFile(join(keyed, "store", "approver.key"), privateKey);
  const agent = fresh();
  const env = { PI_CRYPTO_GATE_APPROVAL_DIR: join(keyed, "store"), PI_CRYPTO_GATE_APPROVER_KEY: join(keyed, "store", "approver.key") };
  writeFileSync(join(agent, "policy.json"), JSON.stringify({ approverPublicKey: publicKey, requireApprovalOverWei: "1" }));
  const at = ["--policy", "policy.json"];
  assert.equal(cli([...PROPOSE, ...at], agent, env).status, 0);
  const { id } = readReceipts(join(agent, "receipts.jsonl"))[0];
  assert.equal(cli(["approve", id, ...at], agent, env).status, 0);
  assert.equal(cli(["execute", id, ...at], agent, { ...env, PI_CRYPTO_GATE_SIGNING_KEY: join(agent, "damaged.key") }).status, 4);
  assert.equal(cli(["execute", id, ...at], agent, env).status, 0);

  const gate = generateKeypair();
  writeKeyFile(join(dir, "gate.key"), gate.privateKey);
  assert.equal(cli(PROPOSE, dir, { PI_CRYPTO_GATE_SIGNING_KEY: join(dir, "gate.key") }).status, 0);
  assert.equal(verifyLog(readReceipts(log), { publicKey: gate.publicKey }).ok, true);
});

test("commands refuse options they do not know, options without a value and repeated options", () => {
  const dir = fresh();
  const log = join(dir, "receipts.jsonl");
  const cases = [
    [[...PROPOSE, "--polcy", "strict.json"], /unknown option --polcy/],
    // Without its address this used to become a payment in the native coin.
    [["propose", "--to", TO, "--amount", "1", "--token", "--chain", "8453"], /--token needs a value/],
    [[...PROPOSE, "--token", ""], /--token needs a value/],
    [[...PROPOSE, "--token="], /--token needs a value/],
    [[...PROPOSE, "--policy"], /--policy needs a value/],
    [[...PROPOSE, "--amount=2"], /--amount given twice/],
    [[...PROPOSE, "--json=false"], /--json takes no value/],
    [[...PROPOSE, "extra"], /unexpected argument "extra"/],
    [["execute", "one", "two"], /unexpected argument "two"/],
    [["grants", "--log", "x"], /unknown option --log/],
    [["zk", "prove", "id", "--acount", TO], /unknown option --acount/],
    [["zk", "init", "--token"], /--token needs a value/],
    [["fhe", "evaluate", "--to", TO, "--to", TO], /--to given twice/],
  ];
  for (const [args, message] of cases) {
    const r = cli(args, dir);
    assert.equal(r.status, 2, `${args.join(" ")}\n${r.stdout}${r.stderr}`);
    assert.match(r.stderr, message);
    assert.equal(existsSync(log), false, args.join(" "));
  }
  // A switch no longer swallows the word after it, and a memo may be blank.
  assert.equal(cli([...PROPOSE, "--memo", "", "--json"], dir).status, 0);
  const { id } = readReceipts(log)[0];
  const run = cli(["execute", "--json", id], dir);
  assert.equal(run.status, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).broadcast, false);
});

test("the sealed policy refuses a chain ID that is not a positive whole number", () => {
  const dir = fresh();
  for (const chain of ["0", "-1", "1.5", "9007199254740993"]) {
    const r = cli(["fhe", "evaluate", "--to", TO, "--amount", "1.0", "--token", TOKEN, "--chain", chain], dir);
    assert.equal(r.status, 4, chain);
    assert.match(r.stderr, /chain ID must be a positive whole number/, chain);
  }
});
