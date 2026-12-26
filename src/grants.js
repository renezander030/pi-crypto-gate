// Approval grants. A grant authorises exactly one action, once, for a bounded
// window, and carries a signature the gate can check without the signing key.
//
// Isolation of the approver key and consumed-marker store is the integrator's
// responsibility. A separate path alone does not isolate a same-user process.
import { writeFileSync, readFileSync, existsSync, mkdirSync, readdirSync, realpathSync, renameSync, unlinkSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { canonicalJson } from "./canonical.js";
import { signMessage, verifyMessage } from "./signing.js";

/** Where grants and the approver key live. */
export function approvalDir() {
  return process.env.PI_CRYPTO_GATE_APPROVAL_DIR || join(homedir(), ".pi-crypto-gate", "approvals");
}

/** Approver private key path. */
export function approverKeyPath() {
  return process.env.PI_CRYPTO_GATE_APPROVER_KEY || join(approvalDir(), "approver.key");
}

function grantPath(actionHash, dir = approvalDir()) {
  validateActionHash(actionHash);
  return join(dir, `${actionHash}.grant.json`);
}

function consumedPath(actionHash, dir = approvalDir()) {
  validateActionHash(actionHash);
  return join(dir, `${actionHash}.consumed`);
}

function validateActionHash(actionHash) {
  if (typeof actionHash !== "string" || !/^[a-f0-9]{64}$/.test(actionHash)) {
    throw new TypeError("actionHash must be a lowercase SHA-256 digest");
  }
}

/**
 * Canonical absolute form of a path: symlinks resolved over the longest
 * existing prefix, the rest appended as written. Two spellings of one place
 * compare equal, so an alias (macOS `/var` -> `/private/var`, a symlinked
 * directory) cannot slip an approval store past the boundary check.
 */
export function canonicalPath(path) {
  const abs = resolve(path);
  const tail = [];
  let head = abs;
  for (;;) {
    try {
      return join(realpathSync.native(head), ...tail);
    } catch {
      const parent = dirname(head);
      if (parent === head) return abs;
      tail.unshift(basename(head));
      head = parent;
    }
  }
}

/** True when `child` sits inside `parent`, comparing canonical paths. */
export function isInside(parent, child) {
  const p = canonicalPath(parent);
  const c = canonicalPath(child);
  return c === p || c.startsWith(p.endsWith(sep) ? p : p + sep);
}

/**
 * Mint a signed grant for one action. `privateKey` is the approver key; without
 * it the grant is unsigned and verifyGrant/claimGrant reject it.
 */
export function issueGrant(
  { actionHash, decisionId = null, policyVersion = null, ttlSeconds = 900, approver = "human", privateKey = null },
  { dir = approvalDir(), now = new Date() } = {},
) {
  const path = grantPath(actionHash, dir);
  if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0 ||
      !Number.isFinite(now.getTime() + ttlSeconds * 1000) ||
      Math.abs(now.getTime() + ttlSeconds * 1000) > 8.64e15) {
    throw new TypeError("ttlSeconds must be a positive safe integer within the supported date range");
  }
  const issuedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
  const payload = { actionHash, decisionId, policyVersion, issuedAt, expiresAt, approver };
  const grant = {
    ...payload,
    signature: privateKey ? signMessage(canonicalJson(payload), privateKey) : null,
  };
  mkdirSync(dir, { recursive: true });
  // Publish only a complete document; a failed refresh keeps the previous grant.
  const temporary = join(dir, `.${actionHash}.${randomUUID()}.tmp`);
  try {
    writeFileSync(temporary, JSON.stringify(grant, null, 2) + "\n", { mode: 0o600, flag: "wx" });
    renameSync(temporary, path);
  } catch (error) {
    // An exclusive-create collision belongs to another writer.
    if (error.code !== "EEXIST") {
      try { unlinkSync(temporary); } catch {}
    }
    throw error;
  }
  return grant;
}

/** Read a grant. Returns null when absent or unparseable. */
export function readGrant(actionHash, { dir = approvalDir() } = {}) {
  const path = grantPath(actionHash, dir);
  if (!existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

/** True once a grant has been spent. */
export function isConsumed(actionHash, { dir = approvalDir() } = {}) {
  return existsSync(consumedPath(actionHash, dir));
}

/**
 * Check a grant against an action. Returns `{ valid, reason }`; `reason` is a
 * stable machine-readable code.
 */
export function verifyGrant(grant, { actionHash, decisionId, policyVersion, approverPublicKey = null, now = new Date() } = {}) {
  if (!grant) return { valid: false, reason: "grant_missing" };
  if (grant.actionHash !== actionHash) return { valid: false, reason: "grant_action_mismatch" };
  if (!approverPublicKey) return { valid: false, reason: "grant_approver_key_required" };
  if (decisionId !== undefined && grant.decisionId !== decisionId) return { valid: false, reason: "grant_decision_mismatch" };
  if (policyVersion !== undefined && grant.policyVersion !== policyVersion) return { valid: false, reason: "grant_policy_mismatch" };
  const issued = typeof grant.issuedAt === "string" ? Date.parse(grant.issuedAt) : NaN;
  const expires = typeof grant.expiresAt === "string" ? Date.parse(grant.expiresAt) : NaN;
  if (!Number.isFinite(issued) || !Number.isFinite(expires) || !Number.isFinite(now.getTime()) ||
      issued > now.getTime() || expires <= issued) {
    return { valid: false, reason: "grant_invalid_window" };
  }
  if (expires <= now.getTime()) {
    return { valid: false, reason: "grant_expired" };
  }
  if (approverPublicKey) {
    const { signature, ...payload } = grant;
    if (!signature) return { valid: false, reason: "grant_unsigned" };
    if (!verifyMessage(canonicalJson(payload), signature, approverPublicKey)) {
      return { valid: false, reason: "grant_bad_signature" };
    }
  }
  return { valid: true, reason: null };
}

/**
 * Spend a grant. The marker is created with O_EXCL, so of two concurrent
 * callers exactly one succeeds. A spent grant stays spent whatever happens
 * next — a failed broadcast needs a fresh approval, never a retry of this one.
 */
export function consumeGrant(actionHash, { dir = approvalDir(), now = new Date() } = {}) {
  const path = consumedPath(actionHash, dir);
  mkdirSync(dir, { recursive: true });
  try {
    writeFileSync(
      path,
      JSON.stringify({ actionHash, consumedAt: now.toISOString() }) + "\n",
      { flag: "wx", mode: 0o600 },
    );
    return { ok: true, reason: null };
  } catch (err) {
    if (err && err.code === "EEXIST") return { ok: false, reason: "grant_already_consumed" };
    throw err;
  }
}

/**
 * Full check-and-spend used before execution: verify, then consume atomically.
 */
export function claimGrant({ actionHash, decisionId, policyVersion, approverPublicKey = null, dir = approvalDir(), now = new Date() } = {}) {
  const grant = readGrant(actionHash, { dir });
  const verdict = verifyGrant(grant, { actionHash, decisionId, policyVersion, approverPublicKey, now });
  if (!verdict.valid) return { ok: false, reason: verdict.reason, grant };
  const consumed = consumeGrant(actionHash, { dir, now });
  if (!consumed.ok) return { ok: false, reason: consumed.reason, grant };
  return { ok: true, reason: null, grant };
}

/** List grants in the store, newest first. */
export function listGrants({ dir = approvalDir() } = {}) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => /^[a-f0-9]{64}\.grant\.json$/.test(f))
    .map((f) => {
      const actionHash = f.replace(/\.grant\.json$/, "");
      const grant = readGrant(actionHash, { dir });
      if (!grant || grant.actionHash !== actionHash) return null;
      return { ...grant, consumed: isConsumed(actionHash, { dir }) };
    })
    .filter((g) => g && g.actionHash)
    .sort((a, b) => String(b.issuedAt).localeCompare(String(a.issuedAt)));
}
