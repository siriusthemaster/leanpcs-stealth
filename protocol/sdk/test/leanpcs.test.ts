import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  decodeProofRef,
  deriveProofReference,
  encodeProofRef,
  merkleRoot,
  sweepNullifierFor,
  validateBatch,
  verifyProofRefBinding,
  type SweepStatement,
} from "../src/leanpcs.ts";
import {
  APPROVE_BOTH,
  MODE_DEFAULT,
  MODE_SENDER,
  MODE_VERIFY,
  buildSelfFundedSweep,
  checkFrames,
  deriveStealthReceive,
  frameTxDigest,
  intrinsicGas,
  noteCommitment,
  noteId,
  noteNullifier,
  noteSecret,
  stealthAuthDigest,
  withZeroOutboundGuard,
  type BuildInput,
} from "../src/gasNoteFrame.ts";
import { keccak256, bytesToHex } from "../src/keccak.ts";

test("keccak256 empty matches Ethereum", () => {
  assert.equal(bytesToHex(keccak256(new Uint8Array())), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
});

// ---------------- cross-language parity ----------------

interface Seed {
  owner: string;
  salt: string;
  secret: string;
  commitment: string;
  noteid: string;
  nullifier: string;
}

interface Vector {
  n: number;
  chainId: bigint;
  verifier: string;
  frames: string;
  depositor: string;
  sweepTarget: string;
  sweepData: string;
  txNonce: bigint;
  txSender: string;
  seeds: Seed[];
  statements: SweepStatement[];
  commitmentRoot: string;
  evalChallenge: string;
  openingDigest: string;
  frameTxDigest: string;
  stealthAuthDigest: string;
}

function loadVectors(): Vector[] {
  const lines = readFileSync(new URL("../vectors/solidity-parity.txt", import.meta.url), "utf8").split("\n");
  const out: Vector[] = [];
  let cur: Vector | undefined;
  let pending: Partial<Seed & SweepStatement> = {};
  for (const raw of lines) {
    let [key, value] = raw.trim().split(/\s+/);
    if (!key) continue;
    if (key === "VECTOR") {
      value = raw.trim().split(/\s+/)[2];
      cur = {
        n: Number(value), chainId: 0n, verifier: "", frames: "", depositor: "", sweepTarget: "", sweepData: "",
        txNonce: 0n, txSender: "", seeds: [], statements: [], commitmentRoot: "", evalChallenge: "", openingDigest: "",
        frameTxDigest: "", stealthAuthDigest: "",
      };
      out.push(cur);
    } else if (!cur) continue;
    else if (key === "chainid") cur.chainId = BigInt(value);
    else if (key === "verifier") cur.verifier = value;
    else if (key === "frames") cur.frames = value;
    else if (key === "depositor") cur.depositor = value;
    else if (key === "sweeptarget") cur.sweepTarget = value;
    else if (key === "sweepdata") cur.sweepData = value;
    else if (key === "txnonce") cur.txNonce = BigInt(value);
    else if (key === "txsender") cur.txSender = value;
    else if (key === "owner") pending = { owner: value };
    else if (key === "salt") pending.salt = value;
    else if (key === "secret") pending.secret = value;
    else if (key === "noteid") pending.noteid = value;
    else if (key === "commitment") pending.commitment = value;
    else if (key === "nullifier") pending.nullifier = value;
    else if (key === "stealth") pending.stealthAccount = value;
    else if (key === "dest") pending.destination = value;
    else if (key === "amount") pending.amount = BigInt(value) as unknown as bigint;
    else if (key === "id") pending.stealthId = value;
    else if (key === "sweepnull") {
      cur.seeds.push({
        owner: pending.owner!, salt: pending.salt!, secret: pending.secret!, commitment: pending.commitment!,
        noteid: pending.noteid!, nullifier: pending.nullifier!,
      });
      cur.statements.push({
        stealthAccount: pending.stealthAccount!,
        destination: pending.destination!,
        amount: pending.amount as unknown as bigint,
        stealthId: pending.stealthId!,
        sweepNullifier: value,
        gasNoteCommitment: pending.commitment!,
      });
    } else if (key === "commitmentRoot") cur.commitmentRoot = value;
    else if (key === "evalChallenge") cur.evalChallenge = value;
    else if (key === "openingDigest") cur.openingDigest = value;
    else if (key === "frameTxDigest") cur.frameTxDigest = value;
    else if (key === "stealthAuthDigest") cur.stealthAuthDigest = value;
  }
  return out;
}

const vectors = loadVectors();

test("parity vectors exported for batches 1, 3 and 8", () => {
  assert.deepEqual(vectors.map((v) => v.n), [1, 3, 8]);
});

for (const v of vectors) {
  test(`TS proof reference matches Solidity for batch of ${v.n}`, () => {
    const commitments = v.statements.map((s) => s.gasNoteCommitment);
    const ref = deriveProofReference(v.chainId, v.verifier, v.statements, commitments);
    assert.equal(ref.commitmentRoot, v.commitmentRoot);
    assert.equal(ref.evalChallenge, v.evalChallenge);
    assert.equal(ref.openingDigest, v.openingDigest);
    const encoded = encodeProofRef(ref);
    assert.equal((encoded.length - 2) / 2, 96);
    assert.deepEqual(decodeProofRef(encoded), ref);
    assert.equal(verifyProofRefBinding(encoded, v.chainId, v.verifier, v.statements, commitments), true);
  });

  test(`gas-note secret, commitment, note id and nullifier match Solidity for batch of ${v.n}`, () => {
    for (const s of v.seeds) {
      assert.equal(noteSecret(s.owner, s.salt), s.secret);
      assert.equal(noteCommitment(s.secret, 10n ** 18n), s.commitment);
      assert.equal(noteId(v.depositor, s.commitment), s.noteid);
      assert.equal(noteNullifier(s.secret, s.noteid), s.nullifier);
    }
  });

  test(`sweep nullifiers are bound to their stealth accounts for batch of ${v.n}`, () => {
    for (const st of v.statements) assert.equal(sweepNullifierFor(st.stealthAccount, st.stealthId), st.sweepNullifier);
  });

  test(`frame transaction and stealth signing digests match Solidity for batch of ${v.n}`, () => {
    const tx = buildSelfFundedSweep({
      chainId: v.chainId,
      nonce: v.txNonce,
      sender: v.txSender,
      maxFeePerGas: 1_000_000_000n,
      verifier: v.verifier,
      frameContract: v.frames,
      sweepTarget: v.sweepTarget,
      statements: v.statements.map((s) => ({ ...s })),
      gasNotes: v.seeds.map((s) => ({ owner: s.owner, salt: s.salt, value: 10n ** 18n, depositor: v.depositor })),
      sweepCalldata: [v.sweepData],
    });
    assert.deepEqual(tx.gasNoteNullifiers, v.seeds.map((s) => s.nullifier));
    assert.equal(frameTxDigest(tx, v.frames, v.verifier), v.frameTxDigest);
    assert.equal(stealthAuthDigest(tx, v.frames, v.verifier), v.stealthAuthDigest);
    assert.equal(tx.payer, v.seeds[0].owner);
  });
}

test("merkle root of one leaf is the leaf, odd node promoted", () => {
  const a = "0x" + "11".repeat(32);
  const b = "0x" + "22".repeat(32);
  const c = "0x" + "33".repeat(32);
  assert.equal(merkleRoot([a]), a);
  const ab = bytesToHex(keccak256(Uint8Array.from([...Buffer.from(a.slice(2), "hex"), ...Buffer.from(b.slice(2), "hex")])));
  assert.equal(merkleRoot([a, b, c]), bytesToHex(keccak256(Uint8Array.from([...Buffer.from(ab.slice(2), "hex"), ...Buffer.from(c.slice(2), "hex")]))));
});

// ---------------- negative tests: proof reference ----------------

test("wrong proof-ref binding is rejected", () => {
  const [a, b] = [vectors[1], vectors[2]];
  const refB = encodeProofRef({ commitmentRoot: b.commitmentRoot, evalChallenge: b.evalChallenge, openingDigest: b.openingDigest });
  assert.throws(
    () => verifyProofRefBinding(refB, a.chainId, a.verifier, a.statements, a.statements.map((s) => s.gasNoteCommitment)),
    /CommitmentRootMismatch/,
  );
});

test("tampered challenge or opening digest is rejected", () => {
  const v = vectors[0];
  const commitments = v.statements.map((s) => s.gasNoteCommitment);
  const flip = (hex: string, byteIndex: number) => {
    const arr = hex.split("");
    const pos = 2 + byteIndex * 2 + 1;
    arr[pos] = arr[pos] === "0" ? "1" : "0";
    return arr.join("");
  };
  const good = encodeProofRef({ commitmentRoot: v.commitmentRoot, evalChallenge: v.evalChallenge, openingDigest: v.openingDigest });
  assert.throws(() => verifyProofRefBinding(flip(good, 40), v.chainId, v.verifier, v.statements, commitments), /EvalChallengeMismatch/);
  assert.throws(() => verifyProofRefBinding(flip(good, 95), v.chainId, v.verifier, v.statements, commitments), /OpeningDigestMismatch/);
});

test("proof reference of wrong length is rejected", () => {
  assert.throws(() => decodeProofRef("0x" + "00".repeat(95)), /BadProofRefLength/);
  assert.throws(() => decodeProofRef("0x" + "00".repeat(97)), /BadProofRefLength/);
});

test("reference bound to another chain or verifier is rejected", () => {
  const v = vectors[2];
  const commitments = v.statements.map((s) => s.gasNoteCommitment);
  const good = encodeProofRef({ commitmentRoot: v.commitmentRoot, evalChallenge: v.evalChallenge, openingDigest: v.openingDigest });
  assert.throws(() => verifyProofRefBinding(good, 1n, v.verifier, v.statements, commitments), /CommitmentRootMismatch/);
  assert.throws(
    () => verifyProofRefBinding(good, v.chainId, "0x" + "12".repeat(20), v.statements, commitments),
    /CommitmentRootMismatch/,
  );
});

test("duplicate sweep nullifier inside a batch is rejected", () => {
  const v = vectors[1];
  const st = v.statements.map((s) => ({ ...s }));
  st[1].stealthAccount = st[0].stealthAccount;
  st[1].stealthId = st[0].stealthId;
  st[1].sweepNullifier = st[0].sweepNullifier;
  assert.throws(() => deriveProofReference(v.chainId, v.verifier, st, st.map((s) => s.gasNoteCommitment)), /DuplicateInBatch/);
});

test("sweep nullifier not bound to its stealth account is rejected", () => {
  const v = vectors[1];
  const st = v.statements.map((s) => ({ ...s }));
  st[1].sweepNullifier = st[0].sweepNullifier; // another account's nullifier
  assert.throws(() => validateBatch(st, st.map((s) => s.gasNoteCommitment)), /UnboundSweepNullifier/);
  const own = v.statements.map((s) => ({ ...s }));
  own[2].stealthAccount = "0x" + "42".repeat(20); // account changed, nullifier not re-derived
  assert.throws(() => validateBatch(own, own.map((s) => s.gasNoteCommitment)), /UnboundSweepNullifier/);
});

test("gas-note nullifier separates value and depositor for one owner and salt", () => {
  const owner = "0x" + "a1".repeat(20);
  const salt = "0x" + "5a".repeat(32);
  const secret = noteSecret(owner, salt);
  const d1 = "0x" + "d1".repeat(20);
  const d2 = "0x" + "d2".repeat(20);
  const c1 = noteCommitment(secret, 1n);
  const c2 = noteCommitment(secret, 2n);
  const n11 = noteNullifier(secret, noteId(d1, c1));
  assert.notEqual(n11, noteNullifier(secret, noteId(d1, c2)));
  assert.notEqual(n11, noteNullifier(secret, noteId(d2, c1)));
  assert.notEqual(noteId(d1, c1), noteId(d2, c1));
});

test("signing digests cover every signed field and are role separated", () => {
  const v = vectors[0];
  const base = buildSelfFundedSweep({ ...input(1), frameContract: v.frames, sweepTarget: v.sweepTarget });
  const d = frameTxDigest(base, v.frames, v.verifier);
  assert.notEqual(d, stealthAuthDigest(base, v.frames, v.verifier));
  const mutants = [
    { ...base, nonce: base.nonce + 1n },
    { ...base, sender: "0x" + "99".repeat(20) },
    { ...base, maxFeePerGas: base.maxFeePerGas + 1n },
    { ...base, chainId: base.chainId + 1n },
    { ...base, gasNoteNullifiers: ["0x" + "77".repeat(32)] },
    { ...base, frames: base.frames.map((f, i) => (i === 1 ? { ...f, data: "0x01" } : f)) },
    { ...base, statements: base.statements.map((s) => ({ ...s, amount: s.amount + 1n })) },
  ];
  for (const m of mutants) assert.notEqual(frameTxDigest(m, v.frames, v.verifier), d);
  assert.notEqual(frameTxDigest(base, "0x" + "ee".repeat(20), v.verifier), d);
  assert.notEqual(frameTxDigest(base, v.frames, "0x" + "ee".repeat(20)), d);
});

test("payer is the first note owner, not the refund sender", () => {
  const tx = buildSelfFundedSweep(input(3));
  assert.equal(tx.payer, vectors[1].seeds[0].owner);
  assert.notEqual(tx.payer.toLowerCase(), tx.sender.toLowerCase());
});

// ---------------- frame builder ----------------

function input(n: number): BuildInput {
  const v = vectors.find((x) => x.n === n)!;
  return {
    chainId: v.chainId,
    nonce: 0n,
    sender: "0x" + "00".repeat(18) + "5e4d",
    maxFeePerGas: 1_000_000_000n,
    verifier: v.verifier,
    frameContract: "0x" + "ab".repeat(20),
    sweepTarget: "0x" + "cd".repeat(20),
    statements: v.statements.map((s) => ({ ...s })),
    gasNotes: v.seeds.map((s) => ({ owner: s.owner, salt: s.salt, value: 10n ** 18n, depositor: v.depositor })),
  };
}

test("builder emits VERIFY, SENDER, DEFAULT with explicit targets and APPROVE_BOTH", () => {
  const tx = buildSelfFundedSweep(input(1));
  assert.equal(tx.frames.length, 3);
  assert.deepEqual(tx.frames.map((f) => f.mode), [MODE_VERIFY, MODE_SENDER, MODE_DEFAULT]);
  assert.equal(tx.frames[0].flags, APPROVE_BOTH);
  for (const f of tx.frames) assert.notEqual(f.target, "0x" + "00".repeat(20));
  assert.equal((tx.proofRef.length - 2) / 2, 96);
  const v = vectors[0];
  assert.equal(tx.proofRef, encodeProofRef({ commitmentRoot: v.commitmentRoot, evalChallenge: v.evalChallenge, openingDigest: v.openingDigest }));
  checkFrames(tx.frames, input(1).frameContract);
});

test("builder supports a batch of 8", () => {
  const tx = buildSelfFundedSweep(input(8));
  assert.equal(tx.statements.length, 8);
  assert.equal(tx.gasNoteNullifiers.length, 8);
});

test("intrinsic gas is 9000 plus 475 per frame", () => {
  assert.equal(intrinsicGas(3), 10_425n);
});

test("empty frame target rejection: zero address, empty string, null", () => {
  const zero = "0x" + "00".repeat(20);
  assert.throws(() => buildSelfFundedSweep({ ...input(1), sweepTarget: zero }), /EmptyTarget\(1\)/);
  assert.throws(() => buildSelfFundedSweep({ ...input(1), frameContract: "" }), /EmptyTarget/);
  assert.throws(() => buildSelfFundedSweep({ ...input(1), sweepTarget: null as unknown as string }), /EmptyTarget/);
  const tx = buildSelfFundedSweep(input(1));
  const frames = tx.frames.map((f) => ({ ...f }));
  frames[2].target = zero;
  assert.throws(() => checkFrames(frames, input(1).frameContract), /EmptyTarget\(2\)/);
});

test("builder rejects a sponsor/verify frame after the sender frame", () => {
  const tx = buildSelfFundedSweep(input(1));
  const frames = tx.frames.map((f) => ({ ...f }));
  frames[2].mode = MODE_VERIFY;
  assert.throws(() => checkFrames(frames, input(1).frameContract), /BadLayout/);
});

test("builder rejects insufficient gas note", () => {
  const i = input(1);
  i.gasNotes[0].value = 1n;
  i.statements[0].gasNoteCommitment = noteCommitment(noteSecret(i.gasNotes[0].owner, i.gasNotes[0].salt), 1n);
  assert.throws(() => buildSelfFundedSweep(i), /InsufficientGasNote/);
});

test("builder rejects a statement bound to a different gas note", () => {
  const i = input(1);
  i.statements[0].gasNoteCommitment = "0x" + "77".repeat(32);
  assert.throws(() => buildSelfFundedSweep(i), /GasNoteMismatch/);
});

// ---------------- double-spend nullifier (local tracker mirroring on-chain sets) ----------------

class NullifierSet {
  private spent = new Set<string>();
  consume(nullifiers: string[]): void {
    for (const n of nullifiers) if (this.spent.has(n)) throw new Error("GasNoteNullifierSpent");
    for (const n of nullifiers) this.spent.add(n);
  }
}

test("double-spend nullifier rejection", () => {
  const tx = buildSelfFundedSweep(input(3));
  const set = new NullifierSet();
  set.consume(tx.gasNoteNullifiers);
  assert.throws(() => set.consume(tx.gasNoteNullifiers), /GasNoteNullifierSpent/);
  assert.throws(() => set.consume([tx.gasNoteNullifiers[2]]), /GasNoteNullifierSpent/);
});

// ---------------- derivation guard ----------------

test("derivation performs zero outbound calls and zero writes", async () => {
  const cfg = { chainId: 1n, expectedChainId: 1n, deploymentVerified: true };
  const { result, report } = await withZeroOutboundGuard(() =>
    deriveStealthReceive("0x" + "01".repeat(32), "0x" + "02".repeat(32), "0x" + "03".repeat(32), cfg),
  );
  assert.equal(report.outboundCalls, 0);
  assert.equal(report.writes, 0);
  assert.match(result.stealthId, /^0x[0-9a-f]{64}$/);
});

test("guard detects an outbound call or write if derivation attempted one", async () => {
  await assert.rejects(
    withZeroOutboundGuard(() => (globalThis as unknown as { fetch: () => void }).fetch()),
    /outbound/,
  );
  await assert.rejects(
    withZeroOutboundGuard(() =>
      (globalThis as unknown as { localStorage: { setItem: () => void } }).localStorage.setItem(),
    ),
    /outbound/,
  );
});

test("derivation refuses unverified chain or deployment", () => {
  assert.throws(
    () => deriveStealthReceive("0x" + "01".repeat(32), "0x" + "02".repeat(32), "0x" + "03".repeat(32), { chainId: 1n, expectedChainId: 10n, deploymentVerified: true }),
    /ChainMismatch/,
  );
  assert.throws(
    () => deriveStealthReceive("0x" + "01".repeat(32), "0x" + "02".repeat(32), "0x" + "03".repeat(32), { chainId: 1n, expectedChainId: 1n, deploymentVerified: false }),
    /DeploymentUnverified/,
  );
});
