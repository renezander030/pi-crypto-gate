// Policy: the rules the gate enforces before any payment can go onchain.
// Data only — it knows nothing about signing or execution.
import { readFileSync } from "node:fs";
import { parseAmount, parseTokenAmount, isAddress, isChainId } from "./money.js";
import { ACTION_CLASSES } from "./actions.js";
import { hashOf } from "./canonical.js";
import { isPublicKey } from "./signing.js";

const TOKEN_RULES = ["symbol", "decimals", "maxPerTx", "maxPerDay", "requireApprovalOver"];

/** Edits needed to turn one name into the other, ignoring case. */
function distance(a, b) {
  const s = a.toLowerCase();
  const t = b.toLowerCase();
  let row = Array.from({ length: t.length + 1 }, (_, j) => j);
  for (let i = 1; i <= s.length; i++) {
    const next = [i];
    for (let j = 1; j <= t.length; j++) {
      next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (s[i - 1] === t[j - 1] ? 0 : 1));
    }
    row = next;
  }
  return row[t.length];
}

/** A rule nobody reads is a rule nobody enforces, so a misspelled name is an error. */
function refuseUnknownRules(input, known, where) {
  for (const key of Object.keys(input)) {
    if (known.includes(key)) continue;
    const [closest] = known.map((name) => [distance(key, name), name]).sort((x, y) => x[0] - y[0]);
    const hint = closest[0] <= 2 ? `; did you mean ${closest[1]}?` : "";
    throw new TypeError(`${where}${key}: unknown rule${hint}`);
  }
}

/** Raw defaults, before normalization. Tuned for Base (8453) + Base Sepolia (84532). */
function baseDefaults() {
  return {
    // Empty allowlist => any chain / any recipient allowed.
    chainAllowlist: [8453, 84532],
    recipientAllowlist: [],
    recipientDenylist: [],
    maxPerTxWei: "0.05eth",
    maxPerDayWei: "0.20eth",
    // Payments at or above this need a human, even when under the caps.
    requireApprovalOverWei: "0.01eth",
    // Tokens are opt-in: an asset with no entry here has no caps to enforce.
    tokens: {},
    allowedActions: ACTION_CLASSES,
    allowUnlimitedAllowance: false,
    // How long an approval grant stays valid.
    approvalTtlSeconds: 900,
    // Base64 spki Ed25519 key. Required to release any held payment.
    approverPublicKey: null,
    // Base64 spki Ed25519 key `verify` checks receipt signatures against.
    gatePublicKey: null,
  };
}

/**
 * Demo defaults in the canonical BigInt shape.
 * Native amounts are wei; token amounts are that token's base units.
 */
export function defaultPolicy() {
  return normalizePolicy({});
}

/**
 * Normalize a loosely-typed policy into the canonical BigInt shape the gate
 * consumes. Missing fields fall back to defaults so a partial override is safe.
 *
 * Token entries require `decimals`, `maxPerTx` and `maxPerDay`. Omitting
 * `requireApprovalOver` holds every payment in that token for a human.
 */
export function normalizePolicy(input = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new TypeError("policy.expected an object");
  if (input.version !== undefined && input.version !== null &&
      (typeof input.version !== "string" || !input.version.trim())) {
    throw new TypeError("policy.version: expected a nonblank string label");
  }
  const d = baseDefaults();
  refuseUnknownRules(input, [...Object.keys(d), "version"], "policy.");
  const src = { ...d, ...input };
  const amt = (v, fallback) => parseAmount(v === undefined || v === null ? fallback : v);

  for (const field of ["chainAllowlist", "recipientAllowlist", "recipientDenylist", "allowedActions"]) {
    if (!Array.isArray(src[field])) throw new TypeError(`policy.${field}: expected an array`);
  }
  if (typeof src.allowUnlimitedAllowance !== "boolean") throw new TypeError("policy.allowUnlimitedAllowance: expected a boolean");
  if (!src.tokens || typeof src.tokens !== "object" || Array.isArray(src.tokens)) throw new TypeError("policy.tokens: expected an object");
  for (const field of ["recipientAllowlist", "recipientDenylist"]) {
    if (!src[field].every(isAddress)) throw new TypeError(`policy.${field}: expected addresses`);
  }

  for (const field of ["approverPublicKey", "gatePublicKey"]) {
    if (src[field] !== null && src[field] !== undefined && !isPublicKey(src[field])) {
      throw new TypeError(`policy.${field}: expected an Ed25519 public key as printed by keygen, or null`);
    }
  }

  const tokens = {};
  for (const [addr, raw] of Object.entries(src.tokens ?? {})) {
    if (!isAddress(addr)) throw new TypeError(`policy.tokens: invalid token address "${addr}"`);
    const key = String(addr).toLowerCase();
    if (Object.hasOwn(tokens, key)) throw new TypeError(`policy.tokens: duplicate token address "${addr}"`);
    if (raw === null || typeof raw !== "object") {
      throw new Error(`policy.tokens["${addr}"]: expected an object`);
    }
    refuseUnknownRules(raw, TOKEN_RULES, `policy.tokens["${addr}"].`);
    const { decimals } = raw;
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
      throw new Error(`policy.tokens["${addr}"]: decimals must be an integer 0-36`);
    }
    for (const required of ["maxPerTx", "maxPerDay"]) {
      if (raw[required] === undefined || raw[required] === null) {
        throw new Error(`policy.tokens["${addr}"]: ${required} is required`);
      }
    }
    const cap = (field) => {
      try {
        return parseTokenAmount(raw[field], decimals);
      } catch (error) {
        throw new Error(`policy.tokens["${addr}"].${field}: ${error.message}`);
      }
    };
    tokens[key] = {
      symbol: raw.symbol ?? null,
      decimals,
      maxPerTx: cap("maxPerTx"),
      maxPerDay: cap("maxPerDay"),
      requireApprovalOver:
        raw.requireApprovalOver === undefined || raw.requireApprovalOver === null
          ? 0n
          : cap("requireApprovalOver"),
    };
  }

  const allowedActions = (src.allowedActions ?? d.allowedActions).map(String);
  for (const a of allowedActions) {
    if (!ACTION_CLASSES.includes(a)) {
      throw new Error(`policy.allowedActions: unknown action class "${a}"`);
    }
  }

  const normalized = {
    chainAllowlist: (src.chainAllowlist ?? d.chainAllowlist).map(Number),
    recipientAllowlist: (src.recipientAllowlist ?? d.recipientAllowlist).map((a) => String(a).toLowerCase()),
    recipientDenylist: (src.recipientDenylist ?? d.recipientDenylist).map((a) => String(a).toLowerCase()),
    maxPerTxWei: amt(input.maxPerTxWei, d.maxPerTxWei),
    maxPerDayWei: amt(input.maxPerDayWei, d.maxPerDayWei),
    requireApprovalOverWei: amt(input.requireApprovalOverWei, d.requireApprovalOverWei),
    tokens,
    allowedActions,
    allowUnlimitedAllowance: Boolean(src.allowUnlimitedAllowance),
    approvalTtlSeconds: Number(src.approvalTtlSeconds ?? d.approvalTtlSeconds),
    approverPublicKey: src.approverPublicKey ?? null,
    gatePublicKey: src.gatePublicKey ?? null,
  };

  if (!normalized.chainAllowlist.every(isChainId)) {
    throw new TypeError("policy.chainAllowlist: expected positive safe integer chain IDs");
  }
  if (!Number.isSafeInteger(normalized.approvalTtlSeconds) || normalized.approvalTtlSeconds <= 0 ||
      normalized.approvalTtlSeconds > 8640000000000) {
    throw new TypeError("policy.approvalTtlSeconds: expected a positive safe integer within the supported date range");
  }
  for (const value of [normalized.maxPerTxWei, normalized.maxPerDayWei, normalized.requireApprovalOverWei,
    ...Object.values(tokens).flatMap((t) => [t.maxPerTx, t.maxPerDay, t.requireApprovalOver])]) {
    if (value < 0n) throw new TypeError("policy.caps: amounts must be nonnegative");
  }

  // Identifies the exact ruleset a decision was made under.
  normalized.version = input.version ?? `v${hashOf(normalized).slice(0, 12)}`;
  return normalized;
}

/** Load + normalize a policy from a JSON file path. */
export function loadPolicy(path) {
  return normalizePolicy(JSON.parse(readFileSync(path, "utf8")));
}
