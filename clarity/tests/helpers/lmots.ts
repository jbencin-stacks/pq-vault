// LM-OTS signing (RFC 8554) for LMOTS_SHA256_N24_W4 and LMOTS_SHA256_N24_W8
// (RFC 9858). The contracts only verify, so the tests need this to produce
// signatures.

import { createHash } from "node:crypto";

const HASH_LEN = 24;

const D_PBLC = Uint8Array.of(0x80, 0x80);
const D_MESG = Uint8Array.of(0x81, 0x81);

export const concat = (...parts: Uint8Array[]) => Uint8Array.from(Buffer.concat(parts));
export const u16 = (n: number) => Uint8Array.of(n >> 8, n & 0xff);
export const u32 = (n: number) => Uint8Array.of(n >>> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);

/** The Winternitz parameter `w`: how many bits of the message hash one chain signs. */
export type Width = 4 | 8;

/** Every width the contracts verify, for tests that run once for each. */
export const WIDTHS: Width[] = [4, 8];

const SETS = {
  4: { name: "LMOTS_SHA256_N24_W4", contract: "lmots-w4", type: 7, chains: 51 },
  8: { name: "LMOTS_SHA256_N24_W8", contract: "lmots-w8", type: 8, chains: 26 },
};

/** The parameter set of width `w`. */
export function otsParams(w: Width) {
  const set = SETS[w];
  return {
    ...set,
    /** The type code, as four bytes */
    typeBytes: u32(set.type),
    /** The highest digit, which is also the number of steps in a chain */
    maxDigit: 2 ** w - 1,
    /** `type || C || y[0] || ... || y[chains - 1]` */
    signatureLen: 4 + HASH_LEN * (1 + set.chains),
  };
}

/** SHA-256/192 */
export function hash(...parts: Uint8Array[]) {
  return Uint8Array.from(createHash("sha256").update(concat(...parts)).digest().subarray(0, HASH_LEN));
}

/** Advance chain `i` from step `from` to step `to`. */
function chain(iq: Uint8Array, i: number, from: number, to: number, value: Uint8Array) {
  for (let j = from; j < to; j++) value = hash(iq, u16(i), Uint8Array.of(j), value);
  return value;
}

/** The base-`2^w` digits of `q` followed by those of its checksum: one for each chain. */
function digits(q: Uint8Array, w: Width) {
  const { chains, maxDigit } = otsParams(w);
  const split = (bytes: Uint8Array) => (w === 8 ? [...bytes] : [...bytes].flatMap((byte) => [byte >> 4, byte & 15]));
  const out = split(q);
  const checksum = out.reduce((sum, digit) => sum + maxDigit - digit, 0);
  // RFC 8554 section 4.4: the checksum is shifted left to fill 16 bits
  const shift = 16 - w * (chains - out.length);
  return [...out, ...split(u16(checksum << shift))].slice(0, chains);
}

/** A one-time key, derived from a seed as in RFC 8554 appendix A. */
export class OneTimeKey {
  private readonly iq: Uint8Array;

  /**
   * @param seed The secret that every key is derived from
   * @param i The 16-byte identifier shared by all keys of this seed
   * @param q This key's index
   * @param w The width of the key's parameter set
   */
  constructor(private readonly seed: Uint8Array, i: Uint8Array, q: number, readonly w: Width) {
    this.iq = concat(i, u32(q));
  }

  private secret(i: number) {
    return hash(this.iq, u16(i), Uint8Array.of(0xff), this.seed);
  }

  /** `type || I || q || K` */
  publicKey() {
    const { typeBytes, chains, maxDigit } = otsParams(this.w);
    const ends = Array.from({ length: chains }, (_, i) => chain(this.iq, i, 0, maxDigit, this.secret(i)));
    return concat(typeBytes, this.iq, hash(this.iq, D_PBLC, ...ends));
  }

  /** The randomizer `C`, derived the way the RFC 8554 reference implementation does. */
  private randomizer() {
    return this.secret(0xfffd);
  }

  /**
   * The digit that each chain signs in a signature of `message`: the signer
   * takes that many steps along the chain, and the verifier takes the rest.
   */
  digits(message: Uint8Array) {
    return digits(hash(this.iq, D_MESG, this.randomizer(), message), this.w);
  }

  /**
   * `type || C || y[0] || ... || y[chains - 1]`
   *
   * Deterministic, so signing the same message twice is harmless. Signing two
   * different messages breaks the key.
   */
  sign(message: Uint8Array) {
    const ys = this.digits(message).map((digit, i) => chain(this.iq, i, 0, digit, this.secret(i)));
    return concat(otsParams(this.w).typeBytes, this.randomizer(), ...ys);
  }
}
