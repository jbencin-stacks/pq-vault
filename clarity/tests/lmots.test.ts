import { Cl } from "@stacks/transactions";
import { describe, expect, it } from "vitest";
import { concat, hash, OneTimeKey, otsParams, u16, u32, WIDTHS } from "./helpers/lmots";
import { vectors } from "./helpers/rfc9858";

const deployer = simnet.deployer;
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));

/** A copy of `bytes` with one bit flipped in the byte at `index`. */
function corrupt(bytes: Uint8Array, index: number) {
  const copy = Uint8Array.from(bytes);
  copy[index] ^= 1;
  return copy;
}

// `lmots-w4` verifies keys of width 4 and `lmots-w8` keys of width 8. They take
// the same arguments, so every test runs against both.
describe.each(WIDTHS)("with w = %i", (w) => {
  const { contract, maxDigit, signatureLen } = otsParams(w);

  const callReadOnly = (fn: string, ...args: Uint8Array[]) =>
    simnet.callReadOnlyFn(contract, fn, args.map(Cl.buffer), deployer).result;

  const verify = (key: Uint8Array, message: Uint8Array, sig: Uint8Array) => callReadOnly("verify", key, message, sig);

  const key = new OneTimeKey(hex("00".repeat(24)), hex("11".repeat(16)), 0, w);
  const publicKey = key.publicKey();
  const message = new TextEncoder().encode("message");
  const sig = key.sign(message);

  describe("RFC 9858 test vector", () => {
    const vector = vectors[w];
    const i = hex(vector.i);
    const vectorMessage = hex(vector.message);
    const vectorSig = hex(vector.otsSignature);

    it("is reproduced by the test signer", () => {
      expect(new OneTimeKey(hex(vector.seed), i, vector.q, w).sign(vectorMessage)).toEqual(vectorSig);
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
    it("has the signature length of its parameter set", () => {
      expect(sig).toHaveLength(signatureLen);
    });

    it("accepts a valid signature", () => {
      expect(verify(publicKey, message, sig)).toBeBool(true);
    });

    it("accepts signatures whose digits cover every chain length", () => {
      // A digit says how many steps of its chain are left to the verifier.
      // Only messages that bring a digit not yet seen are verified.
      const seen = new Set<number>();
      for (let n = 0; seen.size <= maxDigit; n++) {
        const k = new OneTimeKey(hex("22".repeat(24)), hex("33".repeat(16)), n, w);
        const m = Uint8Array.of(n >> 8, n & 0xff);
        const digits = k.digits(m);
        if (digits.every((digit) => seen.has(digit))) continue;
        digits.forEach((digit) => seen.add(digit));
        expect(verify(k.publicKey(), m, k.sign(m))).toBeBool(true);
      }
    });

    it("accepts an empty message and one of the maximum length", () => {
      for (const m of [new Uint8Array(0), new Uint8Array(8192).fill(7)]) {
        expect(verify(publicKey, m, key.sign(m))).toBeBool(true);
      }
    });

    it("rejects a different message", () => {
      expect(verify(publicKey, new TextEncoder().encode("massage"), sig)).toBeBool(false);
    });

    it("rejects a signature from a different key", () => {
      const other = new OneTimeKey(hex("00".repeat(24)), hex("11".repeat(16)), 1, w);
      expect(verify(publicKey, message, other.sign(message))).toBeBool(false);
    });

    it.each([
      ["type", 3],
      ["randomizer", 4],
      ["first chain", 28],
      ["last chain", signatureLen - 1],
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
      expect(verify(publicKey, message, sig.subarray(0, signatureLen - 1))).toBeBool(false);
      expect(verify(publicKey.subarray(0, 47), message, sig)).toBeBool(false);
    });
  });

  describe("candidate-key", () => {
    it("returns none if the key identifiers have the wrong length", () => {
      expect(callReadOnly("candidate-key", publicKey.subarray(4, 23), message, sig)).toBeNone();
    });
  });
});
