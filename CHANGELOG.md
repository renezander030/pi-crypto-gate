# Changelog

## 0.6.0

This version refuses invalid accounting inputs and ambiguous configuration. Check custom policy labels and signing-key configuration when upgrading.

- Sealed payments applied at the same time no longer lose a payment from the daily total; stale verdicts are refused until evaluated and opened again.

- When `gatePublicKey` is set, commands that accept a policy require `PI_CRYPTO_GATE_SIGNING_KEY` to name its matching private key before writing receipts or claiming approvals.

- Private parameter, key and verdict files are replaced atomically. On POSIX, replacing an existing file restores owner-only permissions (`0600`); a failed write preserves its previous contents.

- Library-supplied spend totals must be nonnegative exact base-unit integers, whether supplied directly, in a per-asset object, or in a `Map`.

- A token address may appear only once in `policy.tokens`, including across uppercase and lowercase spellings; duplicate entries are refused instead of replacing earlier caps.

- Sealed bundle policy and ledger files must both use the supported format version. Files from an incompatible version are refused before use.

- An explicit policy `version` must be a nonblank string. Omit it (or use `null`) to derive the version from the rules; custom labels must still change when their rules change.

- Approval listings ignore unrelated filenames, unreadable grant documents and documents whose action hash does not match their filename.

- Malformed receipt logs report their filename and physical line number, including with CRLF line endings and blank lines. Error messages omit the malformed record contents.

- `keygen` accepts one role per invocation: `--gate` or `--approver`. Giving both exits with usage code `2` before writing a key.

## 0.5.0

The gate now stops on input it does not understand, instead of carrying on under rules you did not mean. Check your policy file and scripts when you upgrade: a misspelled rule or option that used to be ignored is now an error.

- A payment released as a zero-knowledge proof counts toward the daily cap, like an executed one. Before, proofs left the daily total unchanged. `zk prove` checks the cap again right before it hands out the proof.
- A policy rule the gate does not know, such as `recipientDenyList` for `recipientDenylist`, is refused, with the closest name suggested. Before, the rule was ignored and the default applied.
- Commands refuse an unknown option, an option without its value, an option given twice and extra words. Before, `--token` without an address turned a token payment into one in the native coin.
- Token amounts and token caps refuse native-coin units. Write them in the token's own decimals, such as `"250.0"`.
- If `PI_CRYPTO_GATE_SIGNING_KEY` names a missing or damaged key, the command stops before it records anything or uses up an approval. Before, a missing key meant unsigned receipts.
- `approverPublicKey` and `gatePublicKey` are checked when the policy loads. Before, a blank `gatePublicKey` turned the signature check off.
- A chain ID must be a positive whole number, also when the policy has no chain allowlist.
- The lock left behind by an interrupted command says which process on which machine wrote it, and when.
- Renewing an approval replaces the old one only once the new one is completely written, so a full disk cannot damage it.

## 0.4.2

- Require a configured approver key and a signed grant for every held payment; unsigned grants are refused.
- Execution and proof issuance verify the receipt chain, re-evaluate current policy, check the exact action hash and claim the same single-use grant; an `approved` log event alone grants no authority.
- Refuse repeat execution or proof issuance of the same receipt.
- Grants bind to the decision and policy version on both release paths, and a configured gate key requires a valid signature on every receipt entry.
- Bind claimed approvals to the expected decision and policy version; refuse approval of proposals from a different policy. Evidence: https://github.com/x402-foundation/x402/issues/3866
- Serialize audit appends and CLI decision/execution transactions; concurrent writers refuse safely instead of forking the chain or sharing a stale daily total. Evidence: https://github.com/mark3labs/x402-go/issues/26
- Normalize labelled policies and reject invalid caps, approval lifetimes, allowlists and boolean rules. Evidence: https://github.com/Nodal-stellar/Nodal-AI/issues/920
- Block explicit unknown action classes and allowances without a valid spender. Evidence: https://github.com/x402-foundation/x402/issues/3866
- Reject unsafe JavaScript integer amounts and malformed decimal quantities instead of rounding or partially parsing them. Evidence: https://github.com/Nodal-stellar/Nodal-AI/issues/920
- Validate action digests before constructing grant-store paths or creating files. Evidence: https://github.com/renezander030/pi-crypto-gate/pull/1
- Reject malformed, future-dated, expired and nonpositive approval windows. Evidence: https://github.com/renezander030/pi-crypto-gate/pull/1
- Verify the receipt chain before approving or executing; configured gate keys require signatures. Evidence: https://github.com/x402-foundation/x402/issues/3866
- Apply current approval thresholds when executing an earlier allowed proposal. Evidence: https://github.com/x402-foundation/x402/issues/3866

## 0.4.1

- Compare unpacked npm archives when retrying publication, so equivalent packages compressed with different gzip encoders are recognized.
- Report archive and registry read failures separately from changed package contents.
