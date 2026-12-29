# leanPCS-Stealth: self-funded stealth sweeps with 96-byte proof references

Reference implementation, TypeScript SDK, cross-language parity vectors, stateful invariants and gas
benchmarks for **self-funded stealth sweeps** that stay admissible to the public mempool after
paymasters and sponsored transactions were removed from the EIP-8141 public mempool.

Author: **Sirius (@siriusthemaster)**

## Problem

- FOCIL was declined for Hegota, so there is no inclusion-list path that forces a sponsor or builder to include a 0-ETH stealth sweep.
- `EIPs#12991` removed paymasters and sponsored transactions from the EIP-8141 public mempool, so a stealth account holding 0 ETH can no longer rely on an external payer in the public mempool.
- EIP-8288 (Vitalik Buterin, Thomas Coratger), *In-mempool signature and proof aggregation*, lets transactions carry 96-byte dependency references that a block-level recursive STARK proves, with a per-dependency verification charge of about 30,000 gas.
- ACDT #109 requires explicit, non-empty frame targets in EIP-8141.

leanPCS-Stealth answers this with a **self-funded gas note**: the stealth recipient pre-deposits ETH into
an unlinked Privacy Pool gas-note commitment, and the later sweep transaction pays its own gas from that
note. A 96-byte proof reference binds the batch of sweep statements to the gas-note commitments.

## Architecture

```text
  Recipient (offline, 0 outbound calls / 0 writes)
    viewing secret + spending pubkey + nonce
      -> deriveStealthReceive()  [guarded: fetch, storage, IndexedDB, WebSocket, clipboard trapped]
      -> stealthId

  Gas note pre-deposit (unlinked)
    owner (one-time key), salt -> secret = keccak256(NOTE_SECRET_DOMAIN, owner, salt)
    secret, value -> commitment = keccak256(NOTE_COMMIT_DOMAIN, secret, value)
    depositGasNote{value}(commitment)            ETH locked under the commitment

  Spend authorization (one NoteAuth per gas note)
    opening (owner, salt, value) must reproduce the commitment and the nullifier,
    value must equal the deposit, and owner signs frameTxDigest(tx), which binds
    chain, contract, nonce, sender (refund recipient), maxFeePerGas, proof reference,
    statements, commitments, nullifiers and every frame

  96-byte proof reference (leanPCS-style envelope)
    commitmentRoot || evalChallenge || openingDigest
      batchRoot    = merkle(sweep leaves: stealthAccount, destination, amount, stealthId, sweepNullifier, gasNoteCommitment)
      gasNotesRoot = merkle(gas-note commitment leaves)
      commitmentRoot = keccak256(COMMIT_DOMAIN, chainId, verifier, batchRoot, gasNotesRoot, count)
      evalChallenge  = keccak256(CHALLENGE_DOMAIN, commitmentRoot, batchRoot, gasNotesRoot, count)
      openingDigest  = keccak256(OPENING_DOMAIN, commitmentRoot, evalChallenge, batchRoot, gasNotesRoot)

  EIP-8141 frame transaction (self-funded, public-mempool admissible, no paymaster frame)
  +----------------------------------------------------------------------------------+
  | Frame 0  VERIFY   target = SelfFundedStealthFrame (explicit, non-zero)             |
  |          STATICCALL model: approveSelfFunded() is view, writes nothing             |
  |          checks explicit targets, layout, nonce, 96-byte binding, fresh            |
  |          nullifiers, known unspent notes, note openings and owner signatures,      |
  |          notes cover max cost                                                      |
  |          -> APPROVE(BOTH)  (execution + payment, payer = owner of the first note)  |
  +----------------------------------------------------------------------------------+
  | Frame 1  SENDER   target = sweep target (explicit, non-zero, never the verifier   |
  |                   or the frame contract itself)                                    |
  |          sweep call; revert isolation: a failed sweep rolls back its own effects  |
  +----------------------------------------------------------------------------------+
  | Frame 2  DEFAULT  target = SelfFundedStealthFrame (explicit, non-zero)             |
  |          settle: consume gas-note nullifiers, debit notes, credit refund;         |
  |          consume sweep nullifiers only if every sweep frame succeeded             |
  +----------------------------------------------------------------------------------+
```

Contracts:

- `src/LeanPcsStealthVerifier.sol`: 96-byte envelope decoding, batch binding, nullifier registry.
- `src/SelfFundedStealthFrame.sol`: gas-note deposits, explicit-target frame rules, APPROVE-style validation, execution and settlement model.

SDK (`sdk/`, no dependencies, runs on Node 24 with native type stripping):

- `src/leanpcs.ts`: builds and checks 96-byte proof references.
- `src/gasNoteFrame.ts`: builds ACDT #109 compliant self-funded frame transactions and provides the zero-outbound derivation guard.
- `vectors/solidity-parity.txt`: vectors exported from Solidity for batches of 1, 3 and 8.

## Quickstart

```bash
# 1. Build
forge build

# 2. Unit, fuzz, invariant and benchmark tests
forge test -vv

# 3. TypeScript SDK tests (parity, negatives, derivation guard)
cd sdk && npm test && cd ..

# 4. Commit-SHA-seeded fuzz for both layers (from the repository root)
../scripts/fuzz-ci.sh
```

## Gas benchmarks

Measured with `forge test --match-contract LeanPcsBenchmarkTest -vv`, solc 0.8.28, optimizer 200 runs, via-ir, Cancun.
Values are execution gas of the external call (warm path), excluding the transaction envelope.

| Operation | Single sweep | Batch of 8 | Batch of 8 per sweep |
| --- | ---: | ---: | ---: |
| `checkBinding` (96-byte envelope + binding) | 11,746 | 41,208 | 5,151 |
| `checkFresh` (binding + nullifier freshness) | 16,948 | 83,271 | 10,408 |
| `approveSelfFunded` (VERIFY frame model, incl. note openings and signatures) | 50,661 | 217,144 | 27,143 |
| `execute` (full model: validate, settle, sweep, fees) | 269,773 | 995,510 | 124,438 |

Re-measured after the spend-authorization change (one ECDSA recovery and three hashes per note in
the VERIFY frame, and a re-derived binding when sweep nullifiers are consumed).

For reference, the modeled aggregated reference cost constant `MODELED_REFERENCE_GAS` is 31,680, and
EIP-8288 prices one leanSTARK dependency at 30,000 gas. The binding check alone is cheaper than that
constant for a single sweep; the full VERIFY-frame model is above it because it also reads notes,
nullifiers and frame structure.

## What proofs and tests do not cover

- **No FRI opening on chain.** The Solidity verifier checks the 96-byte proof-reference envelope (length, three words) and its commitment binding to the batch, the chain id and the verifier address. It simulates the precompile / pre-Hegota execution path. It does **not** perform a full on-chain FRI polynomial opening, and it does not verify a recursive STARK. Soundness of the underlying leanPCS proof is assumed to be provided by the aggregation layer.
- **Envelope interpretation.** EIP-8288 encodes each 96-byte dependency as `(scheme, data_hash, verification_key_hash)`. This reference keeps the 96-byte size but interprets the three words as `(commitmentRoot, evalChallenge, openingDigest)`. It is not a wire-compatible EIP-8288 dependency frame.
- **Not a client.** `SelfFundedStealthFrame` models frame execution with ordinary calls. It does not implement EIP-8141 transaction decoding, the real STATICCALL validation context, frame receipts, or mempool admission rules of any client.
- **Gas note unlinkability is not proven.** Notes are addressed by commitment, and the contract checks that a note exists and is unspent. It does not verify a zero-knowledge membership proof that hides which deposit funds a sweep. Linking through timing, amounts or deposit patterns is out of scope.
- **Spend authorization is a reference stand-in, not a zero-knowledge proof.** To spend a gas note the transaction opens it (`owner`, `salt`, `value`) and carries an ECDSA signature by `owner` over `frameTxDigest(tx)`. The contract checks that the opening reproduces the commitment and the supplied nullifier, that the opened value equals the deposit, and that the owner signed this exact transaction, including the `sender` that receives the refund and `maxFeePerGas`. The opening is revealed on chain, so the nullifier and the owner key are linkable to the commitment; use a fresh owner key per note. A production design replaces this with a proof of knowledge of the note secret bound to the same digest. Only ECDSA (EOA) owner keys are accepted; there is no ERC-1271 path.
- **Gas used is modeled.** `execute` takes a modeled `gasUsed` and clamps it to the declared budget instead of metering real frame execution. The fee per gas and every frame gas limit are signed by the note owners, so the charge never exceeds the `maxCost` they authorized, but within that bound the executor picks `gasUsed`.
- **Frame targets.** SENDER frames may not target the verifier or the frame contract itself, because the frame contract is the verifier's registered consumer. Other targets are arbitrary; the sweep statements do not constrain what a SENDER frame calls, only the owner signature does.
- **Refund path.** Unused gas-note balance is credited to the frame transaction `sender` as a pull payment, withdrawable to `msg.sender` (`withdrawRefund()`) or to any non-zero address (`withdrawRefund(address to)`). Choosing the sender as refund recipient can itself be a link if the sender is reused.
- **SDK lags the contracts.** `sdk/src/gasNoteFrame.ts` still builds frame transactions without note openings and signatures and still reports a commitment-derived payer. The parity vectors (commitment, nullifier, proof reference) are unchanged.
- **Benchmarks are local.** Gas numbers come from Foundry on a local EVM and will differ on a client that implements EIP-8141/EIP-8288.
- **No audit.** This is unaudited reference code.
