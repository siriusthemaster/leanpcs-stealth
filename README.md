# leanPCS-Stealth

Reference implementation, TypeScript SDK, cross-language parity vectors, stateful invariants, and gas benchmarks for self-funded stealth sweeps using 96-byte proof references and explicit-target EIP-8141 frames. Independent of any token or operator set.

Author: Sirius (@siriusthemaster)

## Architecture

- **Self-funded gas notes:** A stealth recipient pre-deposits ETH into an unlinked gas-note commitment so a later stealth sweep pays its own gas without requiring a public-mempool paymaster or sponsor.
- **96-byte proof references:** `LeanPcsStealthVerifier.sol` verifies a 96-byte proof-reference envelope bound to the sweep batch, chain ID, and verifier address.
- **Explicit-target EIP-8141 frame model:** `SelfFundedStealthFrame.sol` enforces explicit non-empty 20-byte frame targets (ACDT #109), rejects the verifier and the frame contract itself as SENDER frame targets, and enforces nullifier replay protection. Spending a gas note requires opening it and an ECDSA signature by the note owner over `frameTxDigest(tx)`.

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
```

## Measured gas benchmarks

Measured with `forge test --match-contract LeanPcsBenchmarkTest -vv` (solc 0.8.28, optimizer 200 runs, via-ir, Cancun, warm external call execution gas):

| Operation | Single sweep | Batch of 8 | Batch of 8 per sweep |
| --- | ---: | ---: | ---: |
| `checkBinding` (96-byte envelope + binding) | 11,746 | 41,208 | 5,151 |
| `checkFresh` (binding + nullifier freshness) | 16,948 | 83,271 | 10,408 |
| `approveSelfFunded` (VERIFY frame model, incl. note openings and signatures) | 50,661 | 217,144 | 27,143 |
| `execute` (full model: validate, settle, sweep, fees) | 269,773 | 995,510 | 124,438 |

Verification summary: 60/60 Foundry tests across 11 suites, including `LeanPcsStealthTest` (25 tests), `LeanPcsBenchmarkTest`, `LeanPcsInvariantTest` (stateful handler with 0 reverts), `VectorExport`, boundary fuzz tests and security regression tests, and `protocol/sdk` (53/53 tests including 0-outbound-call derivation guard).

## What proofs and tests do not cover

- **No on-chain FRI opening:** The Solidity verifier checks the 96-byte envelope and commitment binding; full recursive STARK / FRI opening is assumed to live in the aggregation layer.
- **Envelope interpretation:** Keeps the 96-byte size as `(commitmentRoot, evalChallenge, openingDigest)`; not a wire-compatible EIP-8288 dependency frame.
- **Frame model, not a client:** `SelfFundedStealthFrame` models frame execution with ordinary calls and does not implement EIP-8141 RLP decoding or real mempool admission rules.
- **Gas-note unlinkability and nullifier derivation:** Checks note existence and nullifier freshness, not a ZK membership proof hiding which deposit funded the sweep. Spend authorization is a reference stand-in, not a zero-knowledge proof: the note opening (`owner`, `salt`, `value`) is revealed on chain, so the nullifier and the owner key are linkable to the commitment. Use a fresh one-time owner key per note.
- **SDK lags the contracts:** `protocol/sdk/src/gasNoteFrame.ts` still builds frame transactions without note openings and signatures and still reports a commitment-derived payer.
- **Unaudited reference code:** Local Foundry benchmarks only; nothing is deployed on mainnet.

## License

[MIT](LICENSE)
