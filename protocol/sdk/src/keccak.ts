import { createHash } from "node:crypto";

export function keccak256(input: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("keccak-256").update(input).digest());
}

export function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || /[^0-9a-fA-F]/.test(h)) throw new Error("bad hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return "0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export type AbiValue = { type: "bytes32" | "address" | "uint256"; value: string | bigint };

/** Minimal ABI encoder for static 32-byte words (bytes32, address, uint256). */
export function abiEncode(values: AbiValue[]): Uint8Array {
  const out = new Uint8Array(values.length * 32);
  values.forEach((v, i) => {
    const slot = out.subarray(i * 32, i * 32 + 32);
    if (v.type === "bytes32") {
      const b = hexToBytes(String(v.value));
      if (b.length !== 32) throw new Error("bytes32 length");
      slot.set(b);
    } else if (v.type === "address") {
      const b = hexToBytes(String(v.value));
      if (b.length !== 20) throw new Error("address length");
      slot.set(b, 12);
    } else {
      let x = BigInt(v.value);
      if (x < 0n || x >= 1n << 256n) throw new Error("uint256 range");
      for (let j = 31; j >= 0; j--) {
        slot[j] = Number(x & 0xffn);
        x >>= 8n;
      }
    }
  });
  return out;
}

export function domain(label: string): string {
  return bytesToHex(keccak256(new TextEncoder().encode(label)));
}
