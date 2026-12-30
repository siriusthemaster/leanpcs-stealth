// Reference builder for 96-byte leanPCS proof references.
// Mirrors protocol/src/LeanPcsStealthVerifier.sol exactly.
import { abiEncode, bytesToHex, concat, domain, hexToBytes, keccak256 } from "./keccak.ts";

export const PROOF_REF_BYTES = 96;
export const MAX_BATCH = 8;

export const SWEEP_LEAF_DOMAIN = domain("leanpcs-stealth/sweep-leaf/v1");
export const GAS_NOTE_LEAF_DOMAIN = domain("leanpcs-stealth/gas-note-leaf/v1");
export const COMMIT_DOMAIN = domain("leanpcs-stealth/commitment-root/v1");
export const CHALLENGE_DOMAIN = domain("leanpcs-stealth/eval-challenge/v1");
export const OPENING_DOMAIN = domain("leanpcs-stealth/opening-digest/v1");
export const SWEEP_NULLIFIER_DOMAIN = domain("leanpcs-stealth/sweep-nullifier/v1");

export interface SweepStatement {
  stealthAccount: string;
  destination: string;
  amount: bigint;
  stealthId: string;
  sweepNullifier: string;
  gasNoteCommitment: string;
}

export interface ProofReference {
  commitmentRoot: string;
  evalChallenge: string;
  openingDigest: string;
}

const ZERO32 = "0x" + "00".repeat(32);
const ZERO_ADDR = "0x" + "00".repeat(20);

function k(bytes: Uint8Array): string {
  return bytesToHex(keccak256(bytes));
}

export function sweepLeaf(s: SweepStatement): string {
  return k(
    abiEncode([
      { type: "bytes32", value: SWEEP_LEAF_DOMAIN },
      { type: "address", value: s.stealthAccount },
      { type: "address", value: s.destination },
      { type: "uint256", value: s.amount },
      { type: "bytes32", value: s.stealthId },
      { type: "bytes32", value: s.sweepNullifier },
      { type: "bytes32", value: s.gasNoteCommitment },
    ]),
  );
}

/** Canonical sweep nullifier of the stealth output (stealthAccount, stealthId). */
export function sweepNullifierFor(stealthAccount: string, stealthId: string): string {
  return k(
    abiEncode([
      { type: "bytes32", value: SWEEP_NULLIFIER_DOMAIN },
      { type: "address", value: stealthAccount },
      { type: "bytes32", value: stealthId },
    ]),
  );
}

export function gasNoteLeaf(commitment: string): string {
  return k(abiEncode([{ type: "bytes32", value: GAS_NOTE_LEAF_DOMAIN }, { type: "bytes32", value: commitment }]));
}

/** Binary keccak tree; an odd trailing node is promoted unchanged. */
export function merkleRoot(leaves: string[]): string {
  if (leaves.length === 0) return ZERO32;
  let layer = leaves.slice();
  while (layer.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      if (i + 1 < layer.length) next.push(k(concat(hexToBytes(layer[i]), hexToBytes(layer[i + 1]))));
      else next.push(layer[i]);
    }
    layer = next;
  }
  return layer[0];
}

export function validateBatch(statements: SweepStatement[], commitments: string[]): void {
  if (statements.length === 0) throw new Error("EmptyBatch");
  if (statements.length > MAX_BATCH) throw new Error("BatchTooLarge");
  if (commitments.length !== statements.length) throw new Error("LengthMismatch");
  const seen = new Set<string>();
  statements.forEach((s, i) => {
    if (
      s.stealthAccount.toLowerCase() === ZERO_ADDR ||
      s.destination.toLowerCase() === ZERO_ADDR ||
      s.stealthId === ZERO32 ||
      s.sweepNullifier === ZERO32
    ) {
      throw new Error("ZeroStatementField");
    }
    if (s.sweepNullifier.toLowerCase() !== sweepNullifierFor(s.stealthAccount, s.stealthId)) {
      throw new Error("UnboundSweepNullifier");
    }
    if (commitments[i] === ZERO32 || s.gasNoteCommitment.toLowerCase() !== commitments[i].toLowerCase()) {
      throw new Error("ZeroGasNoteCommitment");
    }
    const key = s.sweepNullifier.toLowerCase();
    if (seen.has(key)) throw new Error("DuplicateInBatch");
    seen.add(key);
  });
}

export function deriveProofReference(
  chainId: bigint,
  verifier: string,
  statements: SweepStatement[],
  commitments: string[],
): ProofReference {
  validateBatch(statements, commitments);
  const bRoot = merkleRoot(statements.map(sweepLeaf));
  const gRoot = merkleRoot(commitments.map(gasNoteLeaf));
  const count = BigInt(statements.length);
  const commitmentRoot = k(
    abiEncode([
      { type: "bytes32", value: COMMIT_DOMAIN },
      { type: "uint256", value: chainId },
      { type: "address", value: verifier },
      { type: "bytes32", value: bRoot },
      { type: "bytes32", value: gRoot },
      { type: "uint256", value: count },
    ]),
  );
  const evalChallenge = k(
    abiEncode([
      { type: "bytes32", value: CHALLENGE_DOMAIN },
      { type: "bytes32", value: commitmentRoot },
      { type: "bytes32", value: bRoot },
      { type: "bytes32", value: gRoot },
      { type: "uint256", value: count },
    ]),
  );
  const openingDigest = k(
    abiEncode([
      { type: "bytes32", value: OPENING_DOMAIN },
      { type: "bytes32", value: commitmentRoot },
      { type: "bytes32", value: evalChallenge },
      { type: "bytes32", value: bRoot },
      { type: "bytes32", value: gRoot },
    ]),
  );
  return { commitmentRoot, evalChallenge, openingDigest };
}

export function encodeProofRef(ref: ProofReference): string {
  const out = concat(hexToBytes(ref.commitmentRoot), hexToBytes(ref.evalChallenge), hexToBytes(ref.openingDigest));
  if (out.length !== PROOF_REF_BYTES) throw new Error("BadProofRefLength");
  return bytesToHex(out);
}

export function decodeProofRef(hex: string): ProofReference {
  const b = hexToBytes(hex);
  if (b.length !== PROOF_REF_BYTES) throw new Error("BadProofRefLength");
  return {
    commitmentRoot: bytesToHex(b.subarray(0, 32)),
    evalChallenge: bytesToHex(b.subarray(32, 64)),
    openingDigest: bytesToHex(b.subarray(64, 96)),
  };
}

/** Local binding check of a 96-byte reference against a batch (same rules as checkBinding). */
export function verifyProofRefBinding(
  proofRef: string,
  chainId: bigint,
  verifier: string,
  statements: SweepStatement[],
  commitments: string[],
): boolean {
  const got = decodeProofRef(proofRef);
  const want = deriveProofReference(chainId, verifier, statements, commitments);
  if (got.commitmentRoot !== want.commitmentRoot) throw new Error("CommitmentRootMismatch");
  if (got.evalChallenge !== want.evalChallenge) throw new Error("EvalChallengeMismatch");
  if (got.openingDigest !== want.openingDigest) throw new Error("OpeningDigestMismatch");
  return true;
}
