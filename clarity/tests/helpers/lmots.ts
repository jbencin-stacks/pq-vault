// LM-OTS signing (RFC 8554) for LMOTS_SHA256_N24_W4 (RFC 9858).
// The contract only verifies, so the tests need this to produce signatures.

import { createHash } from "node:crypto";

const TYPE = Uint8Array.of(0, 0, 0, 7);
const HASH_LEN = 24;
const CHAINS = 51;
const MAX_DIGIT = 15;

const D_PBLC = Uint8Array.of(0x80, 0x80);
const D_MESG = Uint8Array.of(0x81, 0x81);

export const concat = (...parts: Uint8Array[]) => Uint8Array.from(Buffer.concat(parts));
export const u16 = (n: number) => Uint8Array.of(n >> 8, n & 0xff);
export const u32 = (n: number) => Uint8Array.of(n >>> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);

/** SHA-256/192 */
export function hash(...parts: Uint8Array[]) {
  return Uint8Array.from(createHash("sha256").update(concat(...parts)).digest().subarray(0, HASH_LEN));
}

/** Advance chain `i` from step `from` to step `to`. */
function chain(iq: Uint8Array, i: number, from: number, to: number, value: Uint8Array) {
  for (let j = from; j < to; j++) value = hash(iq, u16(i), Uint8Array.of(j), value);
  return value;
}

/** The base-16 digits of `q` followed by those of its checksum. */
function digits(q: Uint8Array) {
  const out = [...q].flatMap((byte) => [byte >> 4, byte & 15]);
  const checksum = out.reduce((sum, digit) => sum + MAX_DIGIT - digit, 0);
  return [...out, checksum >> 8, (checksum >> 4) & 15, checksum & 15];
}

/** A one-time key, derived from a seed as in RFC 8554 appendix A. */
export class OneTimeKey {
  private readonly iq: Uint8Array;

  /**
   * @param seed The secret that every key is derived from
   * @param i The 16-byte identifier shared by all keys of this seed
   * @param q This key's index
   */
  constructor(private readonly seed: Uint8Array, i: Uint8Array, q: number) {
    this.iq = concat(i, u32(q));
  }

  private secret(i: number) {
    return hash(this.iq, u16(i), Uint8Array.of(0xff), this.seed);
  }

  /** `type || I || q || K` */
  publicKey() {
    const ends = Array.from({ length: CHAINS }, (_, i) => chain(this.iq, i, 0, MAX_DIGIT, this.secret(i)));
    return concat(TYPE, this.iq, hash(this.iq, D_PBLC, ...ends));
  }

  /**
   * `type || C || y[0] || ... || y[50]`
   *
   * Deterministic, so signing the same message twice is harmless. Signing two
   * different messages breaks the key.
   */
  sign(message: Uint8Array) {
    // The randomizer, derived the way the RFC 8554 reference implementation does
    const c = this.secret(0xfffd);
    const q = hash(this.iq, D_MESG, c, message);
    const ys = digits(q).map((digit, i) => chain(this.iq, i, 0, digit, this.secret(i)));
    return concat(TYPE, c, ...ys);
  }
}
