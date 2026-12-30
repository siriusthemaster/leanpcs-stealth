// Extended cross-language parity and deterministic fuzz checks.
// Vectors come from protocol/test/vectors/VectorExportExt.t.sol (sizes 2, 4, 5, 7, 8, 9, 16).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  MAX_BATCH,
  decodeProofRef,
  deriveProofReference,
  encodeProofRef,
  gasNoteLeaf,
  merkleRoot,
  sweepLeaf,
  sweepNullifierFor,
  verifyProofRefBinding,
  type SweepStatement,
} from "../src/leanpcs.ts";
import { noteCommitment, noteId, noteNullifier } from "../src/gasNoteFrame.ts";
import { bytesToHex, hexToBytes, keccak256 } from "../src/keccak.ts";

interface ExtVector {
  n: number;
  chainId: bigint;
  verifier: string;
  depositor: string;
  secrets: string[];
  noteIds: string[];
  commitments: string[];
  nullifiers: string[];
  statements: SweepStatement[];
  batchRoot: string;
  gasNotesRoot: string;
  commitmentRoot: string;
  evalChallenge: string;
  openingDigest: string;
}

function loadExt(): ExtVector[] {
  const text = readFileSync(new URL("../vectors/solidity-parity-ext.txt", import.meta.url), "utf8");
  const out: ExtVector[] = [];
  let cur: ExtVector | undefined;
  let p: Record<string, string> = {};
  for (const raw of text.split("\n")) {
    const parts = raw.trim().split(/\s+/);
    const key = parts[0];
    const value = parts[1];
    if (!key) continue;
    if (key === "VECTOR") {
      cur = {
        n: Number(parts[2]), chainId: 0n, verifier: "", depositor: "", secrets: [], noteIds: [], commitments: [], nullifiers: [], statements: [],
        batchRoot: "", gasNotesRoot: "", commitmentRoot: "", evalChallenge: "", openingDigest: "",
      };
      out.push(cur);
    } else if (!cur) continue;
    else if (key === "chainid") cur.chainId = BigInt(value);
    else if (key === "verifier") cur.verifier = value;
    else if (key === "depositor") cur.depositor = value;
    else if (key === "sweepnull") {
      cur.secrets.push(p.secret);
      cur.noteIds.push(p.noteid);
      cur.commitments.push(p.commitment);
      cur.nullifiers.push(p.nullifier);
      cur.statements.push({
        stealthAccount: p.stealth, destination: p.dest, amount: BigInt(p.amount), stealthId: p.id,
        sweepNullifier: value, gasNoteCommitment: p.commitment,
      });
    } else if (key === "batchRoot") cur.batchRoot = value;
    else if (key === "gasNotesRoot") cur.gasNotesRoot = value;
    else if (key === "commitmentRoot") cur.commitmentRoot = value;
    else if (key === "evalChallenge") cur.evalChallenge = value;
    else if (key === "openingDigest") cur.openingDigest = value;
    else p[key] = value;
  }
  return out;
}

const vectors = loadExt();

test("extended vectors cover the batch boundary sizes", () => {
  assert.deepEqual(vectors.map((v) => v.n), [2, 4, 5, 7, 8, 9, 16]);
  for (const v of vectors) {
    assert.equal(v.statements.length, v.n);
    assert.equal(v.chainId, 31337n);
  }
});

for (const v of vectors) {
  test(`Merkle roots match Solidity for batch of ${v.n}`, () => {
    assert.equal(merkleRoot(v.statements.map(sweepLeaf)), v.batchRoot);
    assert.equal(merkleRoot(v.commitments.map(gasNoteLeaf)), v.gasNotesRoot);
  });

  test(`gas-note commitment and nullifier match Solidity for batch of ${v.n}`, () => {
    v.secrets.forEach((s, i) => {
      assert.equal(noteCommitment(s, 10n ** 18n), v.commitments[i]);
      assert.equal(noteId(v.depositor, v.commitments[i]), v.noteIds[i]);
      assert.equal(noteNullifier(s, v.noteIds[i]), v.nullifiers[i]);
    });
  });

  test(`sweep nullifiers are bound to their stealth accounts for batch of ${v.n}`, () => {
    for (const st of v.statements) assert.equal(sweepNullifierFor(st.stealthAccount, st.stealthId), st.sweepNullifier);
  });

  if (v.n <= MAX_BATCH) {
    test(`proof reference matches Solidity for batch of ${v.n}`, () => {
      const ref = deriveProofReference(v.chainId, v.verifier, v.statements, v.commitments);
      assert.equal(ref.commitmentRoot, v.commitmentRoot);
      assert.equal(ref.evalChallenge, v.evalChallenge);
      assert.equal(ref.openingDigest, v.openingDigest);
      assert.deepEqual(decodeProofRef(encodeProofRef(ref)), ref);
      assert.equal(verifyProofRefBinding(encodeProofRef(ref), v.chainId, v.verifier, v.statements, v.commitments), true);
    });
  } else {
    test(`SDK rejects batch of ${v.n} as BatchTooLarge, matching the Solidity cap`, () => {
      assert.throws(() => deriveProofReference(v.chainId, v.verifier, v.statements, v.commitments), /BatchTooLarge/);
    });
  }
}

// ---------------- independent Merkle reference ----------------

function refRoot(leaves: string[]): string {
  // Recursive formulation of the same rule: pair neighbours, promote a lone tail node.
  if (leaves.length === 1) return leaves[0];
  const next: string[] = [];
  for (let i = 0; i < leaves.length; i += 2) {
    next.push(
      i + 1 < leaves.length
        ? bytesToHex(keccak256(Uint8Array.from([...hexToBytes(leaves[i]), ...hexToBytes(leaves[i + 1])])))
        : leaves[i],
    );
  }
  return refRoot(next);
}

// Deterministic xorshift32 so the fuzz loop is reproducible with no external entropy.
function rng(seed: number): () => number {
  let x = seed >>> 0 || 1;
  return () => {
    x ^= x << 13; x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5; x >>>= 0;
    return x;
  };
}

function hex32(r: () => number): string {
  const b = new Uint8Array(32);
  for (let i = 0; i < 32; i++) b[i] = r() & 0xff;
  b[31] |= 1; // never all zero
  return bytesToHex(b);
}

function addr(r: () => number): string {
  const b = new Uint8Array(20);
  for (let i = 0; i < 20; i++) b[i] = r() & 0xff;
  b[19] |= 1;
  return bytesToHex(b);
}

function randomBatch(r: () => number, n: number): { st: SweepStatement[]; c: string[] } {
  const st: SweepStatement[] = [];
  const c: string[] = [];
  for (let i = 0; i < n; i++) {
    const commitment = hex32(r);
    c.push(commitment);
    const stealthAccount = addr(r);
    const destination = addr(r);
    const amount = BigInt(r()) + 1n;
    const stealthId = hex32(r);
    st.push({
      stealthAccount, destination, amount, stealthId,
      sweepNullifier: sweepNullifierFor(stealthAccount, stealthId), gasNoteCommitment: commitment,
    });
  }
  return { st, c };
}

test("merkleRoot agrees with the independent reference for sizes 1 to 16", () => {
  const r = rng(0x5eed);
  for (let n = 1; n <= 16; n++) {
    const leaves = Array.from({ length: n }, () => hex32(r));
    assert.equal(merkleRoot(leaves), refRoot(leaves), `size ${n}`);
  }
});

test("fuzz: any single-field mutation of any statement changes the proof reference", () => {
  const r = rng(0x1ea9);
  const verifier = addr(r);
  for (let iter = 0; iter < 200; iter++) {
    const n = (r() % MAX_BATCH) + 1;
    const { st, c } = randomBatch(r, n);
    const base = deriveProofReference(1n, verifier, st, c);
    const idx = r() % n;
    const field = r() % 5;
    const m = st.map((s) => ({ ...s }));
    const mc = c.slice();
    if (field === 0) m[idx].stealthAccount = addr(r);
    else if (field === 1) m[idx].destination = addr(r);
    else if (field === 2) m[idx].amount += 1n;
    else if (field === 3) m[idx].stealthId = hex32(r);
    else {
      const fresh = hex32(r);
      m[idx].gasNoteCommitment = fresh;
      mc[idx] = fresh;
    }
    // Keep the mutated statement well formed: its sweep nullifier follows its stealth account.
    m[idx].sweepNullifier = sweepNullifierFor(m[idx].stealthAccount, m[idx].stealthId);
    const mut = deriveProofReference(1n, verifier, m, mc);
    assert.notEqual(mut.commitmentRoot, base.commitmentRoot, `iter ${iter} field ${field}`);
    assert.throws(
      () => verifyProofRefBinding(encodeProofRef(base), 1n, verifier, m, mc),
      /CommitmentRootMismatch/,
    );
  }
});

test("fuzz: chain id and verifier address are bound into the reference", () => {
  const r = rng(0x5eed);
  for (let iter = 0; iter < 100; iter++) {
    const { st, c } = randomBatch(r, (r() % MAX_BATCH) + 1);
    const v1 = addr(r);
    const base = deriveProofReference(1n, v1, st, c).commitmentRoot;
    assert.notEqual(deriveProofReference(2n, v1, st, c).commitmentRoot, base);
    assert.notEqual(deriveProofReference(1n, addr(r), st, c).commitmentRoot, base);
  }
});

test("fuzz: swapping two distinct statements changes the root", () => {
  const r = rng(0xabcd);
  for (let iter = 0; iter < 100; iter++) {
    const n = (r() % (MAX_BATCH - 1)) + 2;
    const { st, c } = randomBatch(r, n);
    const verifier = addr(r);
    const a = r() % n;
    const b = (a + 1 + (r() % (n - 1))) % n;
    const st2 = st.slice();
    const c2 = c.slice();
    [st2[a], st2[b]] = [st2[b], st2[a]];
    [c2[a], c2[b]] = [c2[b], c2[a]];
    assert.notEqual(
      deriveProofReference(1n, verifier, st2, c2).commitmentRoot,
      deriveProofReference(1n, verifier, st, c).commitmentRoot,
    );
  }
});

test("fuzz: batches above the cap and duplicate sweep nullifiers are always rejected", () => {
  const r = rng(0xd00d);
  for (let n = MAX_BATCH + 1; n <= 16; n++) {
    const { st, c } = randomBatch(r, n);
    assert.throws(() => deriveProofReference(1n, addr(r), st, c), /BatchTooLarge/);
  }
  for (let iter = 0; iter < 50; iter++) {
    const n = (r() % (MAX_BATCH - 1)) + 2;
    const { st, c } = randomBatch(r, n);
    const dup = st[r() % (n - 1)];
    st[n - 1].stealthAccount = dup.stealthAccount;
    st[n - 1].stealthId = dup.stealthId;
    st[n - 1].sweepNullifier = dup.sweepNullifier;
    assert.throws(() => deriveProofReference(1n, addr(r), st, c), /DuplicateInBatch/);
  }
});

test("fuzz: encode and decode round trip, any bit flip in the 96 bytes fails binding", () => {
  const r = rng(0xfeed);
  const verifier = addr(r);
  const { st, c } = randomBatch(r, MAX_BATCH);
  const ref = deriveProofReference(7n, verifier, st, c);
  const enc = encodeProofRef(ref);
  assert.deepEqual(decodeProofRef(enc), ref);
  for (let bit = 0; bit < 768; bit++) {
    const b = hexToBytes(enc);
    b[bit >> 3] ^= 1 << (bit & 7);
    assert.throws(() => verifyProofRefBinding(bytesToHex(b), 7n, verifier, st, c), /Mismatch/);
  }
});
