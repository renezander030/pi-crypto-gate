# Changelog

## 0.4.1

- Bind claimed approvals to the expected decision and policy version; refuse approval of proposals from a different policy. Evidence: https://github.com/x402-foundation/x402/issues/3866

- Serialize audit appends and CLI decision/execution transactions; concurrent writers refuse safely instead of forking the chain or sharing a stale daily total. Evidence: https://github.com/mark3labs/x402-go/issues/26

- Normalize labelled policies and reject invalid caps, approval lifetimes, allowlists and boolean rules. Evidence: https://github.com/Nodal-stellar/Nodal-AI/issues/920

- Block explicit unknown action classes and allowances without a valid spender. Evidence: https://github.com/x402-foundation/x402/issues/3866

- Reject unsafe JavaScript integer amounts and malformed decimal quantities instead of rounding or partially parsing them. Evidence: https://github.com/Nodal-stellar/Nodal-AI/issues/920

- Validate action digests before constructing grant-store paths or creating files. Evidence: https://github.com/renezander030/pi-crypto-gate/pull/1

- Reject malformed, future-dated, expired and nonpositive approval windows. Evidence: https://github.com/renezander030/pi-crypto-gate/pull/1

- Compare unpacked npm archives when retrying publication, so equivalent packages compressed with different gzip encoders are recognized.
- Report archive and registry read failures separately from changed package contents.
- Verify the receipt chain before approving or executing; configured gate keys require signatures. Evidence: https://github.com/x402-foundation/x402/issues/3866
- Apply current approval thresholds when executing an earlier allowed proposal. Evidence: https://github.com/x402-foundation/x402/issues/3866

