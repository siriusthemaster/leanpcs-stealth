# leanPCS-Stealth

Reference implementation, TypeScript SDK, cross-language parity vectors, stateful invariants, and gas benchmarks for self-funded stealth sweeps using 96-byte proof references and explicit-target EIP-8141 frames. Independent of any token or operator set.

Author: Sirius (@siriusthemaster)

## Architecture

- **Self-funded gas notes:** A stealth recipient pre-deposits ETH into an unlinked gas-note commitment so a later stealth sweep pays its own gas without requiring a public-mempool paymaster or sponsor.
- **96-byte proof references:** `LeanPcsStealthVerifier.sol` verifies a 96-byte proof-reference envelope bound to the sweep batch, chain ID, and verifier address.
- **Explicit-target EIP-8141 frame model:** `SelfFundedStealthFrame.sol` enforces explicit non-empty 20-byte frame targets (ACDT #109), rejects the verifier and the frame contract itself as SENDER frame targets, and enforces nullifier replay protection. Spending a gas note requires opening it and an ECDSA signature by the note owner over `frameTxDigest(tx)`.
- **Authorized sweeps:** Every sweep nullifier is bound to its stealth account, and every statement carries a signature by the stealth account key over the transaction, so only the stealth key holder can consume a sweep nullifier. The replay nonce belongs to the signing payer, notes are keyed by depositor and commitment, and the gas-note nullifier covers the commitment. See the interface changes in [`protocol/README.md`](protocol/README.md).

Full specification, threat model, and vector layout live in [`protocol/README.md`](protocol/README.md).

## #build quickstart

```sh
# 1. run Foundry unit, benchmark, vector, and stateful invariant suites
(cd protocol && forge test -vv)
# 2. run commit-SHA-seeded fuzzing
./scripts/fuzz-ci.sh
# 3. run zero-dependency TypeScript SDK tests (Node >= 22)
(cd protocol/sdk && npm test)
# 4. inspect gas benchmarks
(cd protocol && forge test --match-contract LeanPcsBenchmarkTest -vv)
# 5. run the Halmos symbolic checks
./scripts/halmos.sh
```

## Measured gas benchmarks

Measured with `forge test --match-contract LeanPcsBenchmarkTest -vv` (solc 0.8.28, optimizer 200 runs, via-ir, Cancun, warm external call execution gas):

| Operation | Single sweep | Batch of 8 | Batch of 8 per sweep |
| --- | ---: | ---: | ---: |
| `checkBinding` (96-byte envelope + binding) | 12,200 | 44,329 | 5,541 |
| `checkFresh` (binding + nullifier freshness) | 17,402 | 86,218 | 10,777 |
| `approveSelfFunded` (VERIFY frame model, incl. note openings, owner and stealth signatures) | 58,219 | 279,111 | 34,888 |
| `execute` (full model: validate, settle, sweep, fees) | 297,419 | 1,095,723 | 136,965 |

Verification summary: 76/76 Foundry tests across 13 suites, including `LeanPcsStealthTest` (25 tests), `AuthorizationRegressionsTest` (14 tests), `LeanPcsBenchmarkTest`, `LeanPcsInvariantTest` (stateful handler with 0 reverts, including copied-statement attempts), `VectorExport`, boundary fuzz tests and security regression tests; `protocol/sdk` (70/70 tests including Solidity parity of note derivations and signing digests, and the 0-outbound-call derivation guard); Halmos 6/6 symbolic checks.

## What proofs and tests do not cover

- **No on-chain FRI opening:** The Solidity verifier checks the 96-byte envelope and commitment binding; full recursive STARK / FRI opening is assumed to live in the aggregation layer.
- **Envelope interpretation:** Keeps the 96-byte size as `(commitmentRoot, evalChallenge, openingDigest)`; not a wire-compatible EIP-8288 dependency frame.
- **Frame model, not a client:** `SelfFundedStealthFrame` models frame execution with ordinary calls and does not implement EIP-8141 RLP decoding or real mempool admission rules.
- **Gas-note unlinkability and nullifier derivation:** Checks note existence and nullifier freshness, not a ZK membership proof hiding which deposit funded the sweep. Spend authorization is a reference stand-in, not a zero-knowledge proof: the note opening (`owner`, `salt`, `value`, `depositor`) is revealed on chain, so the nullifier and the owner key are linkable to the commitment and its deposit. Use a fresh one-time owner key per note; the replay nonce belongs to that key.
- **Sweep nullifier consumption:** Sweep nullifiers stay fresh only when the first SENDER frame reverts, so nothing committed and the batch can be retried with a fresh gas note. Once any SENDER frame has committed, a later failing frame does not roll it back, so every sweep nullifier of the batch is consumed. There is no mapping from statements to SENDER frames, so a statement whose own frame failed in such a batch needs a new sweep nullifier.
- **Sweep authorization is an ECDSA stand-in:** Only ECDSA (EOA) stealth accounts are supported (no ERC-1271). The verifier enforces the nullifier binding for every consumer, but the stealth signature check lives in `SelfFundedStealthFrame`; another consumer registered on the same verifier must enforce an equivalent check. The signature reveals the stealth public key; the stealth address was already public in the statement. A production design replaces it with a proof bound to the same digest.
- **SDK does not sign:** `protocol/sdk` computes note derivations and both signing digests (checked against Solidity vectors) but has no secp256k1 signer; the caller signs.
- **Symbolic checks are narrow:** The Halmos suite covers nullifier, note id and sweep nullifier separation, deposits and the payer nonce check, assuming keccak256 is collision resistant; it does not reason about ECDSA.
- **Unaudited reference code:** Local Foundry benchmarks only; nothing is deployed on mainnet.

## License

[MIT](LICENSE)
