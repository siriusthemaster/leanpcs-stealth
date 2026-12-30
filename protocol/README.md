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
    depositGasNote{value}(commitment)            ETH locked under
      noteId = keccak256(NOTE_ID_DOMAIN, depositor, commitment)   (depositor = msg.sender)
    nullifier = keccak256(NOTE_NULLIFIER_DOMAIN, secret, noteId)

  Spend authorization (one NoteAuth per gas note)
    opening (owner, salt, value, depositor) must reproduce the commitment and the
    nullifier, value must equal the deposit, and owner signs frameTxDigest(tx), which
    binds chain, contract, nonce, sender (refund recipient), maxFeePerGas, proof
    reference, statements, commitments, nullifiers and every frame

  Sweep authorization (one StealthAuth per statement)
    sweepNullifier = keccak256(SWEEP_NULLIFIER_DOMAIN, stealthAccount, stealthId)
    the stealth account key signs stealthAuthDigest(tx) = keccak256(STEALTH_AUTH_DOMAIN, frameTxDigest(tx))

  Nonce
    nonceOf[payer], payer = owner of the first gas note (a signer of the transaction)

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
  |          checks explicit targets, layout, payer nonce, 96-byte binding, bound      |
  |          and fresh nullifiers, known unspent notes, note openings, owner and       |
  |          stealth key signatures, notes cover max cost                              |
  |          -> APPROVE(BOTH)  (execution + payment, payer = owner of the first note)  |
  +----------------------------------------------------------------------------------+
  | Frame 1  SENDER   target = sweep target (explicit, non-zero, never the verifier   |
  |                   or the frame contract itself)                                    |
  |          sweep call; revert isolation: a failed sweep rolls back its own effects  |
  +----------------------------------------------------------------------------------+
  | Frame 2  DEFAULT  target = SelfFundedStealthFrame (explicit, non-zero)             |
  |          settle: consume gas-note nullifiers, debit notes, credit refund;         |
  |          consume sweep nullifiers once any sweep frame has committed              |
  +----------------------------------------------------------------------------------+
```

Contracts:

- `src/LeanPcsStealthVerifier.sol`: 96-byte envelope decoding, batch binding, nullifier registry.
- `src/SelfFundedStealthFrame.sol`: gas-note deposits, explicit-target frame rules, APPROVE-style validation, execution and settlement model.

SDK (`sdk/`, no dependencies, runs on Node 24 with native type stripping):

- `src/leanpcs.ts`: builds and checks 96-byte proof references and bound sweep nullifiers.
- `src/gasNoteFrame.ts`: note secret, note id and nullifier derivations, the two signing digests
  (`frameTxDigest`, `stealthAuthDigest`), ACDT #109 compliant self-funded frame transactions and the
  zero-outbound derivation guard. It does not sign; the caller signs the digests.
- `vectors/solidity-parity.txt`: vectors exported from Solidity for batches of 1, 3 and 8, including
  note derivations and both signing digests. `vectors/solidity-parity-ext.txt`: batch sizes 2, 4, 5,
  7, 8, 9 and 16.

## Interface changes (breaking)

Transactions, notes and vectors built for the previous interface are not accepted.

- `SweepStatement.sweepNullifier` must equal `sweepNullifierFor(stealthAccount, stealthId)`;
  otherwise `checkBinding` reverts with `UnboundSweepNullifier(i)`.
- `FrameTx` gains `stealthAuths` (one `StealthAuth {v, r, s}` per statement, a signature by the
  statement's stealth account key over `stealthAuthDigest(tx)`). Missing or wrong signatures revert
  with `LengthMismatch` or `BadStealthAuth(i)`. Stealth accounts must be ECDSA (EOA) keys.
- `NoteAuth` gains `depositor` (between `value` and `v`).
- `notes` is keyed by `noteId(depositor, commitment)` instead of the commitment.
  `depositGasNote` returns the note id; `GasNoteDeposited` is now
  `(noteId, commitment, depositor, value)` and `GasNoteSettled` carries the note id.
- `noteNullifier(secret)` is now `noteNullifier(secret, noteId)` with domain
  `leanpcs-stealth/gas-note-nullifier/v2`. Every gas-note nullifier changes.
- `nonceOf` is keyed by the payer (owner of the first gas note), not by `sender`. `sender` is only
  the refund recipient.
- Notes deposited under the previous interface are stored under their commitment and cannot be
  spent through this interface; this is a fresh deployment.
- SDK: `noteNullifier` takes the note id, `BuildInput.gasNotes` entries are
  `{owner, salt, value, depositor}`, `FrameTx.payer` is the first note owner and `notePayer` is
  removed. New: `noteSecret`, `noteId`, `sweepNullifierFor`, `frameTxDigest`, `stealthAuthDigest`.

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

# 5. Symbolic checks (Halmos)
../scripts/halmos.sh
```

## Gas benchmarks

Measured with `forge test --match-contract LeanPcsBenchmarkTest -vv`, solc 0.8.28, optimizer 200 runs, via-ir, Cancun.
Values are execution gas of the external call (warm path), excluding the transaction envelope.

| Operation | Single sweep | Batch of 8 | Batch of 8 per sweep |
| --- | ---: | ---: | ---: |
| `checkBinding` (96-byte envelope + binding) | 12,200 | 44,329 | 5,541 |
| `checkFresh` (binding + nullifier freshness) | 17,402 | 86,218 | 10,777 |
| `approveSelfFunded` (VERIFY frame model, incl. note openings and signatures) | 58,219 | 279,111 | 34,888 |
| `execute` (full model: validate, settle, sweep, fees) | 297,419 | 1,095,723 | 136,965 |

Re-measured after sweep authorization, payer nonces, depositor-scoped notes and note-bound
nullifiers were added: one more ECDSA recovery per statement (stealth key), one sweep nullifier
hash per statement in the binding check, and a note id hash per note. Before that change the same
benchmark measured `execute` at 269,793 (single) and 995,530 (batch of 8).

For reference, the modeled aggregated reference cost constant `MODELED_REFERENCE_GAS` is 31,680, and
EIP-8288 prices one leanSTARK dependency at 30,000 gas. The binding check alone is cheaper than that
constant for a single sweep; the full VERIFY-frame model is above it because it also reads notes,
nullifiers and frame structure.

## What proofs and tests do not cover

- **No FRI opening on chain.** The Solidity verifier checks the 96-byte proof-reference envelope (length, three words) and its commitment binding to the batch, the chain id and the verifier address. It simulates the precompile / pre-Hegota execution path. It does **not** perform a full on-chain FRI polynomial opening, and it does not verify a recursive STARK. Soundness of the underlying leanPCS proof is assumed to be provided by the aggregation layer.
- **Envelope interpretation.** EIP-8288 encodes each 96-byte dependency as `(scheme, data_hash, verification_key_hash)`. This reference keeps the 96-byte size but interprets the three words as `(commitmentRoot, evalChallenge, openingDigest)`. It is not a wire-compatible EIP-8288 dependency frame.
- **Not a client.** `SelfFundedStealthFrame` models frame execution with ordinary calls. It does not implement EIP-8141 transaction decoding, the real STATICCALL validation context, frame receipts, or mempool admission rules of any client.
- **Sweep nullifier consumption.** Sweep nullifiers stay fresh only when the first SENDER frame reverts, so nothing committed and the batch can be retried with a fresh gas note. Once any SENDER frame has committed, a later failing frame does not roll it back, so every sweep nullifier of the batch is consumed. There is no mapping from statements to SENDER frames, so a statement whose own frame failed in such a batch needs a new sweep nullifier.
- **Sweep authorization is an ECDSA stand-in.** Each statement needs a signature by its stealth account key over `stealthAuthDigest(tx)`, and the verifier binds every sweep nullifier to its stealth account, so only the stealth key holder can cause a sweep nullifier to be consumed, and only in the transaction it signed. Limits: stealth accounts must be ECDSA (EOA) keys, there is no ERC-1271 path for contract stealth accounts; the signature check lives in the registered consumer (`SelfFundedStealthFrame`), while the verifier enforces only the nullifier binding, so any other consumer registered on the same verifier must enforce an equivalent authorization; and a stealth output has exactly one sweep nullifier per `stealthId`.
- **Privacy of sweep authorization.** The stealth signature reveals the stealth public key, which is recoverable from it; the stealth address itself was already public in the statement. The sweep nullifier is a public function of the stealth account and the `stealthId`, both of which the statement already reveals, so it adds no new link. A production design replaces the signature with a proof bound to the same digest.
- **Gas note unlinkability is not proven.** Notes are addressed by a depositor-scoped id, and the contract checks that a note exists and is unspent. It does not verify a zero-knowledge membership proof that hides which deposit funds a sweep. The opening names the depositor; in this reference the commitment already links a spend to its deposit, so this adds no new link, but a zero-knowledge spend would have to keep the depositor inside the proof. Linking through timing, amounts or deposit patterns is out of scope.
- **Deposits.** A deposit by one account under a commitment never occupies another account's slot for that commitment, so a front-run deposit cannot block an honest one. One account still cannot deposit twice under one commitment.
- **Nonce.** The replay nonce belongs to the payer (the owner key of the first gas note), which signs the transaction, so a third party cannot advance it. Reusing a payer key across transactions links them through the nonce sequence as well as through the signatures; use one-time owner keys. Replay protection itself rests on the gas-note nullifiers, which every transaction spends.
- **Spend authorization is a reference stand-in, not a zero-knowledge proof.** To spend a gas note the transaction opens it (`owner`, `salt`, `value`, `depositor`) and carries an ECDSA signature by `owner` over `frameTxDigest(tx)`. The contract checks that the opening reproduces the commitment and the supplied nullifier, that the opened value equals the deposit, and that the owner signed this exact transaction, including the `sender` that receives the refund and `maxFeePerGas`. The opening is revealed on chain, so the nullifier and the owner key are linkable to the commitment; use a fresh owner key per note. A production design replaces this with a proof of knowledge of the note secret bound to the same digest. Only ECDSA (EOA) owner keys are accepted; there is no ERC-1271 path.
- **Gas used is modeled.** `execute` takes a modeled `gasUsed` and clamps it to the declared budget instead of metering real frame execution. The fee per gas and every frame gas limit are signed by the note owners, so the charge never exceeds the `maxCost` they authorized, but within that bound the executor picks `gasUsed`.
- **Frame targets.** SENDER frames may not target the verifier or the frame contract itself, because the frame contract is the verifier's registered consumer. Other targets are arbitrary; the sweep statements do not constrain what a SENDER frame calls, only the owner signature does.
- **Refund path.** Unused gas-note balance is credited to the frame transaction `sender` as a pull payment, withdrawable to `msg.sender` (`withdrawRefund()`) or to any non-zero address (`withdrawRefund(address to)`). Choosing the sender as refund recipient can itself be a link if the sender is reused.
- **SDK does not sign.** `sdk/src/gasNoteFrame.ts` computes the note derivations and both signing digests and checks them against Solidity vectors, but contains no secp256k1 implementation; the caller signs. The SDK `checkFrames` does not reject a SENDER frame into the verifier or the frame contract; the contract does.
- **Symbolic checks are narrow.** The Halmos suite (`test/halmos`) covers the separation of note ids and gas-note nullifiers, the sweep nullifier binding, foreign deposits not blocking an honest deposit, the verifier never recording an unbound sweep nullifier, and the payer-keyed nonce check. It models keccak256 as injective (collision resistance is assumed) and does not reason about ECDSA; signature checks are covered by Foundry tests and the stateful suite only.
- **Benchmarks are local.** Gas numbers come from Foundry on a local EVM and will differ on a client that implements EIP-8141/EIP-8288.
- **No audit.** This is unaudited reference code.
