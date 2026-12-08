import { Cl } from "@stacks/transactions";
import { describe, expect, it } from "vitest";
import { concat, hash, OneTimeKey, u16, u32 } from "./helpers/lmots";
import { vector } from "./helpers/rfc9858";

const deployer = simnet.deployer;
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));

const callReadOnly = (fn: string, ...args: Uint8Array[]) =>
  simnet.callReadOnlyFn("lmots", fn, args.map(Cl.buffer), deployer).result;

const verify = (key: Uint8Array, message: Uint8Array, sig: Uint8Array) => callReadOnly("verify", key, message, sig);

/** A copy of `bytes` with one bit flipped in the byte at `index`. */
function corrupt(bytes: Uint8Array, index: number) {
  const copy = Uint8Array.from(bytes);
  copy[index] ^= 1;
  return copy;
}

const key = new OneTimeKey(hex("00".repeat(24)), hex("11".repeat(16)), 0);
const publicKey = key.publicKey();
const message = new TextEncoder().encode("message");
const sig = key.sign(message);

describe("RFC 9858 test vector", () => {
  const i = hex(vector.i);
  const vectorMessage = hex(vector.message);
  const vectorSig = hex(vector.otsSignature);

  it("is reproduced by the test signer", () => {
    expect(new OneTimeKey(hex(vector.seed), i, vector.q).sign(vectorMessage)).toEqual(vectorSig);
  });

  it("leads to the LMS public key through the contract's candidate key", () => {
    const candidate = callReadOnly("candidate-key", concat(i, u32(vector.q)), vectorMessage, vectorSig);
    const candidateBytes = hex((candidate as any).value.value);

    // RFC 8554 algorithm 6a: hash up the Merkle tree from the leaf
    let node = 2 ** vector.path.length + vector.q;
    let value = hash(i, u32(node), u16(0x8282), candidateBytes);
    for (const sibling of vector.path.map(hex)) {
      const children = node % 2 ? [sibling, value] : [value, sibling];
      node = Math.floor(node / 2);
      value = hash(i, u32(node), u16(0x8383), ...children);
    }
    expect(value).toEqual(hex(vector.root));
  });
});

describe("verify", () => {
  it("accepts a valid signature", () => {
    expect(verify(publicKey, message, sig)).toBeBool(true);
  });

  it("accepts signatures whose digits cover every chain length", () => {
    // 20 messages give 1020 digits, so each value from 0 to 15 is all but certain to appear
    for (let n = 0; n < 20; n++) {
      const k = new OneTimeKey(hex("22".repeat(24)), hex("33".repeat(16)), n);
      const m = Uint8Array.of(n);
      expect(verify(k.publicKey(), m, k.sign(m))).toBeBool(true);
    }
  });

  it("accepts an empty message and one of the maximum length", () => {
    for (const m of [new Uint8Array(0), new Uint8Array(1024).fill(7)]) {
      expect(verify(publicKey, m, key.sign(m))).toBeBool(true);
    }
  });

  it("rejects a different message", () => {
    expect(verify(publicKey, new TextEncoder().encode("massage"), sig)).toBeBool(false);
  });

  it("rejects a signature from a different key", () => {
    const other = new OneTimeKey(hex("00".repeat(24)), hex("11".repeat(16)), 1);
    expect(verify(publicKey, message, other.sign(message))).toBeBool(false);
  });

  it.each([
    ["type", 3],
    ["randomizer", 4],
    ["first chain", 28],
    ["last chain", 1251],
  ])("rejects a signature with a corrupted %s", (_, index) => {
    expect(verify(publicKey, message, corrupt(sig, index))).toBeBool(false);
  });

  it.each([
    ["type", 3],
    ["I", 4],
    ["q", 23],
    ["K", 47],
  ])("rejects a public key with a corrupted %s", (_, index) => {
    expect(verify(corrupt(publicKey, index), message, sig)).toBeBool(false);
  });

  it("rejects a truncated signature or public key", () => {
    expect(verify(publicKey, message, sig.subarray(0, 1251))).toBeBool(false);
    expect(verify(publicKey.subarray(0, 47), message, sig)).toBeBool(false);
  });
});

describe("candidate-key", () => {
  it("returns none for malformed arguments", () => {
    const iq = publicKey.subarray(4, 24);
    expect(callReadOnly("candidate-key", iq.subarray(0, 19), message, sig)).toBeNone();
    expect(callReadOnly("candidate-key", iq, message, sig.subarray(0, 1251))).toBeNone();
    expect(callReadOnly("candidate-key", iq, message, corrupt(sig, 3))).toBeNone();
  });
});

describe("is-public-key", () => {
  it("checks the length and type", () => {
    expect(callReadOnly("is-public-key", publicKey)).toBeBool(true);
    expect(callReadOnly("is-public-key", publicKey.subarray(0, 47))).toBeBool(false);
    expect(callReadOnly("is-public-key", corrupt(publicKey, 3))).toBeBool(false);
  });
});
