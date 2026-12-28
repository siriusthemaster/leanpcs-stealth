// Builder for ACDT #109 compliant, self-funded EIP-8141 stealth sweep frame transactions.
// Mirrors protocol/src/SelfFundedStealthFrame.sol.
import { abiEncode, bytesToHex, domain, hexToBytes, keccak256 } from "./keccak.ts";
import { deriveProofReference, encodeProofRef, type SweepStatement } from "./leanpcs.ts";

export const MODE_DEFAULT = 0;
export const MODE_VERIFY = 1;
export const MODE_SENDER = 2;

export const APPROVE_NONE = 0;
export const APPROVE_PAYMENT = 1;
export const APPROVE_EXECUTION = 2;
export const APPROVE_BOTH = 3;

export const FRAME_TX_INTRINSIC_COST = 9_000n;
export const FRAME_TX_PER_FRAME_COST = 475n;
export const MAX_FRAMES = 16;

export const ZERO_ADDRESS = "0x" + "00".repeat(20);

export const NOTE_COMMIT_DOMAIN = domain("leanpcs-stealth/gas-note-commitment/v1");
export const NOTE_NULLIFIER_DOMAIN = domain("leanpcs-stealth/gas-note-nullifier/v1");
export const STEALTH_DOMAIN = domain("leanpcs-stealth/receive-derivation/v1");

export interface Frame {
  mode: number;
  flags: number;
  target: string;
  gasLimit: bigint;
  value: bigint;
  data: string;
}

export interface FrameTx {
  chainId: bigint;
  nonce: bigint;
  sender: string;
  maxFeePerGas: bigint;
  proofRef: string;
  statements: SweepStatement[];
  gasNoteCommitments: string[];
  gasNoteNullifiers: string[];
  frames: Frame[];
  /** Modeled payer: derived from the first gas-note commitment, never an external paymaster. */
  payer: string;
}

function isAddress(a: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(a);
}

/** ACDT #109: every frame target must be explicit and non-empty. */
export function assertExplicitTarget(target: string | null | undefined, index = 0): void {
  if (target === null || target === undefined || target === "" || target === "0x") {
    throw new Error(`EmptyTarget(${index})`);
  }
  if (!isAddress(target) || target.toLowerCase() === ZERO_ADDRESS) throw new Error(`EmptyTarget(${index})`);
}

export function noteCommitment(secret: string, value: bigint): string {
  return bytesToHex(
    keccak256(abiEncode([{ type: "bytes32", value: NOTE_COMMIT_DOMAIN }, { type: "bytes32", value: secret }, { type: "uint256", value }])),
  );
}

export function noteNullifier(secret: string): string {
  return bytesToHex(keccak256(abiEncode([{ type: "bytes32", value: NOTE_NULLIFIER_DOMAIN }, { type: "bytes32", value: secret }])));
}

export function notePayer(commitment: string): string {
  return "0x" + commitment.slice(-40);
}

export function intrinsicGas(frameCount: number): bigint {
  return FRAME_TX_INTRINSIC_COST + BigInt(frameCount) * FRAME_TX_PER_FRAME_COST;
}

export function maxCost(tx: Pick<FrameTx, "frames" | "maxFeePerGas">): bigint {
  let budget = intrinsicGas(tx.frames.length);
  for (const f of tx.frames) budget += f.gasLimit;
  return budget * tx.maxFeePerGas;
}

export interface BuildInput {
  chainId: bigint;
  nonce: bigint;
  sender: string;
  maxFeePerGas: bigint;
  verifier: string;
  frameContract: string;
  sweepTarget: string;
  statements: SweepStatement[];
  gasNotes: { secret: string; value: bigint }[];
  sweepCalldata?: string[];
}

/**
 * Layout (self-funded, public-mempool admissible, no paymaster frame):
 *   Frame 0  VERIFY   target = frameContract   flags = APPROVE_BOTH
 *   Frame 1  SENDER   target = sweepTarget
 *   Frame 2  DEFAULT  target = frameContract   (settlement)
 */
export function buildSelfFundedSweep(input: BuildInput): FrameTx {
  assertExplicitTarget(input.frameContract, 0);
  assertExplicitTarget(input.sweepTarget, 1);
  assertExplicitTarget(input.sender, -1);
  if (input.gasNotes.length !== input.statements.length) throw new Error("LengthMismatch");

  const gasNoteCommitments = input.gasNotes.map((n) => noteCommitment(n.secret, n.value));
  const gasNoteNullifiers = input.gasNotes.map((n) => noteNullifier(n.secret));
  input.statements.forEach((s, i) => {
    if (s.gasNoteCommitment.toLowerCase() !== gasNoteCommitments[i].toLowerCase()) throw new Error("GasNoteMismatch");
  });

  const frames: Frame[] = [
    { mode: MODE_VERIFY, flags: APPROVE_BOTH, target: input.frameContract, gasLimit: 200_000n, value: 0n, data: "0x" },
    {
      mode: MODE_SENDER,
      flags: APPROVE_NONE,
      target: input.sweepTarget,
      gasLimit: 100_000n,
      value: 0n,
      data: input.sweepCalldata?.[0] ?? "0x",
    },
    { mode: MODE_DEFAULT, flags: APPROVE_NONE, target: input.frameContract, gasLimit: 150_000n, value: 0n, data: "0x" },
  ];
  frames.forEach((f, i) => assertExplicitTarget(f.target, i));

  const available = input.gasNotes.reduce((a, n) => a + n.value, 0n);
  const proofRef = encodeProofRef(deriveProofReference(input.chainId, input.verifier, input.statements, gasNoteCommitments));

  const tx: FrameTx = {
    chainId: input.chainId,
    nonce: input.nonce,
    sender: input.sender,
    maxFeePerGas: input.maxFeePerGas,
    proofRef,
    statements: input.statements,
    gasNoteCommitments,
    gasNoteNullifiers,
    frames,
    payer: notePayer(gasNoteCommitments[0]),
  };
  if (available < maxCost(tx)) throw new Error("InsufficientGasNote");
  return tx;
}

/** Validate an arbitrary frame list against the explicit-target and self-funded layout rules. */
export function checkFrames(frames: Frame[], frameContract: string): void {
  if (frames.length < 2 || frames.length > MAX_FRAMES) throw new Error("BadFrameCount");
  frames.forEach((f, i) => {
    assertExplicitTarget(f.target, i);
    if (![MODE_DEFAULT, MODE_VERIFY, MODE_SENDER].includes(f.mode)) throw new Error(`BadMode(${i})`);
    if (f.value !== 0n) throw new Error(`ValueNotAllowed(${i})`);
  });
  if (frames[0].mode !== MODE_VERIFY || frames[0].target.toLowerCase() !== frameContract.toLowerCase()) {
    throw new Error("BadLayout");
  }
  if ((frames[0].flags & APPROVE_BOTH) !== APPROVE_BOTH) throw new Error("ScopeFlags(0)");
  let seenSender = false;
  for (let i = 1; i < frames.length; i++) {
    const f = frames[i];
    if (f.mode === MODE_VERIFY) throw new Error("BadLayout");
    if (f.mode === MODE_SENDER) {
      if (seenSender && frames[i - 1].mode !== MODE_SENDER) throw new Error("BadLayout");
      seenSender = true;
    } else if (i !== frames.length - 1 || f.target.toLowerCase() !== frameContract.toLowerCase()) {
      throw new Error("BadLayout");
    }
    if ((f.flags & APPROVE_BOTH) !== 0) throw new Error(`ScopeFlags(${i})`);
  }
  if (!seenSender) throw new Error("BadLayout");
}

// ---------------------------------------------------------------------------
// Offline receive derivation with a zero-outbound guard.
// ---------------------------------------------------------------------------

export interface GuardReport {
  outboundCalls: number;
  writes: number;
}

/**
 * Run `fn` with fetch, storage, IndexedDB, WebSocket and clipboard instrumented.
 * Throws if derivation performs any outbound call or write.
 */
export async function withZeroOutboundGuard<T>(fn: () => T | Promise<T>): Promise<{ result: T; report: GuardReport }> {
  const g = globalThis as Record<string, unknown>;
  const report: GuardReport = { outboundCalls: 0, writes: 0 };
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const trap = (kind: keyof GuardReport) =>
    function () {
      report[kind] += 1;
      throw new Error(`outbound ${kind} during derivation`);
    };
  const install = (name: string, value: unknown) => {
    saved.set(name, Object.getOwnPropertyDescriptor(g, name));
    Object.defineProperty(g, name, { value, configurable: true, writable: true });
  };
  const storageTrap = {
    getItem: trap("outboundCalls"),
    setItem: trap("writes"),
    removeItem: trap("writes"),
    clear: trap("writes"),
  };
  install("fetch", trap("outboundCalls"));
  install("XMLHttpRequest", trap("outboundCalls"));
  install("WebSocket", trap("outboundCalls"));
  install("localStorage", storageTrap);
  install("sessionStorage", storageTrap);
  install("indexedDB", { open: trap("writes"), deleteDatabase: trap("writes") });
  install("navigator", { clipboard: { writeText: trap("writes"), readText: trap("outboundCalls") }, sendBeacon: trap("outboundCalls") });
  try {
    const result = await fn();
    return { result, report };
  } finally {
    for (const [name, desc] of saved) {
      if (desc) Object.defineProperty(g, name, desc);
      else delete g[name];
    }
  }
}

/**
 * Derive a one-time stealth receive identifier from viewing/spending material and a nonce.
 * Pure: no network, storage or clipboard access. Returns identifiers only when the chain
 * and deployment configuration are verified by the caller.
 */
export function deriveStealthReceive(
  viewingSecret: string,
  spendingPubKey: string,
  nonce: string,
  config: { chainId: bigint; expectedChainId: bigint; deploymentVerified: boolean },
): { stealthId: string; viewTag: string } {
  if (config.chainId !== config.expectedChainId) throw new Error("ChainMismatch");
  if (!config.deploymentVerified) throw new Error("DeploymentUnverified");
  const stealthId = bytesToHex(
    keccak256(
      abiEncode([
        { type: "bytes32", value: STEALTH_DOMAIN },
        { type: "bytes32", value: viewingSecret },
        { type: "bytes32", value: spendingPubKey },
        { type: "bytes32", value: nonce },
      ]),
    ),
  );
  return { stealthId, viewTag: stealthId.slice(0, 4) };
}

export function toHex(b: Uint8Array): string {
  return bytesToHex(b);
}

export function fromHex(h: string): Uint8Array {
  return hexToBytes(h);
}
