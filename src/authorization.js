// Shared by dry-run execution and proof issuance. Receipts are inputs, never
// approval authority: re-evaluate the exact action and claim a signed grant.
import { evaluate } from "./gate.js";
import { spentToday, verifyLog } from "./receipts.js";
import { claimGrant } from "./grants.js";

export function checkedReceipts(records, policy) {
  const result = verifyLog(records, { publicKey: policy.gatePublicKey, requireSignatures: Boolean(policy.gatePublicKey) });
  if (!result.ok) throw new Error(`refused: receipt log ${result.reason}`);
  return records;
}

export function checkReceipt(records, id, policy) {
  checkedReceipts(records, policy);
  const receipt = records.find((r) => r.id === id && r.event === "proposed");
  if (!receipt) throw new Error(`no proposed receipt with id ${id}`);
  if (receipt.status === "block") throw new Error(`refused: receipt ${id} was BLOCKED by policy`);
  if (records.some((r) => r.id === id && ["executed", "proved"].includes(r.event))) {
    throw new Error(`refused: receipt ${id} was already executed or proved`);
  }
  const recheck = evaluate(receipt.proposal, policy, spentToday(records));
  if (recheck.decision === "block") {
    throw new Error(`refused: receipt ${id} would now be blocked (${recheck.reasons.join(", ")})`);
  }
  if (recheck.actionHash !== receipt.actionHash) throw new Error("refused: receipt action hash mismatch");
  return { receipt, needsApproval: receipt.status === "needs_approval" || recheck.decision === "needs_approval" };
}

export function claimReceiptApproval(checked, policy, options = {}) {
  if (!checked.needsApproval) return;
  const claim = claimGrant({ ...options, actionHash: checked.receipt.actionHash, decisionId: checked.receipt.decisionId,
    policyVersion: policy.version, approverPublicKey: policy.approverPublicKey });
  if (!claim.ok) throw new Error(`refused: held for a human (${claim.reason})`);
}
