// LMS and LM-OTS (RFC 8554) for LMS_SHA256_M24_H5 to H25 with
// LMOTS_SHA256_N24_W4 (RFC 9858), written to be read alongside the diagrams.
//
// This is a browser port of the signer in `clarity/tests/helpers`. It exists
// to draw pictures with real values and is not hardened for real funds.

import { sha256 } from "@noble/hashes/sha2.js";

/** Bytes in a hash: SHA-256 truncated to 192 bits */
export const HASH_LEN = 24;
/** Hash chains in a one-time key: 48 for the message hash, 3 for its checksum */
export const CHAINS = 51;
/** Chains that carry the message hash */
export const MESSAGE_CHAINS = 48;
/** The highest digit, and the number of steps in a chain */
export const MAX_DIGIT = 15;

const OTS_TYPE = Uint8Array.of(0, 0, 0, 7);
const D_PBLC = Uint8Array.of(0x80, 0x80);
const D_MESG = Uint8Array.of(0x81, 0x81);
const D_LEAF = Uint8Array.of(0x82, 0x82);
const D_INTR = Uint8Array.of(0x83, 0x83);

export function concat(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

export const u16 = (n: number) => Uint8Array.of(n >> 8, n & 0xff);
export const u32 = (n: number) => Uint8Array.of(n >>> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
export const utf8 = (text: string) => new TextEncoder().encode(text);
export const toHex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
export const fromHex = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
export const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, i) => byte === b[i]);

/** SHA-256/192 */
export const hash = (...parts: Uint8Array[]) => sha256(concat(...parts)).subarray(0, HASH_LEN);

// LM-OTS

/** One step of chain `i`: from position `j` to position `j + 1`. `iq` is `I || q`. */
export const chainStep = (iq: Uint8Array, i: number, j: number, value: Uint8Array) =>
  hash(iq, u16(i), Uint8Array.of(j), value);

/** Walk chain `i` from position `from` to position `to`. */
export function chain(iq: Uint8Array, i: number, from: number, to: number, value: Uint8Array) {
  for (let j = from; j < to; j++) value = chainStep(iq, i, j, value);
  return value;
}

/** The checksum of 48 digits: how far they all are from 15, in total. */
export const checksum = (digits: number[]) => digits.reduce((sum, digit) => sum + MAX_DIGIT - digit, 0);

/** The three hex digits of a checksum, highest first. */
export const checksumDigits = (sum: number) => [sum >> 8, (sum >> 4) & 15, sum & 15];

/** The 51 digits a one-time key signs: those of the hash `q`, then those of its checksum. */
export function digits(q: Uint8Array) {
  const out = Array.from(q).flatMap((byte) => [byte >> 4, byte & 15]);
  return [...out, ...checksumDigits(checksum(out))];
}

/** What the chains sign: the hash of the message, the randomizer `c` and the key's identifiers. */
export const messageHash = (iq: Uint8Array, c: Uint8Array, message: Uint8Array) => hash(iq, D_MESG, c, message);

/** The one-time public key `K`: the hash of where the 51 chains end. */
export const otsPublicKey = (iq: Uint8Array, ends: Uint8Array[]) => hash(iq, D_PBLC, ...ends);

export type OtsSignature = { c: Uint8Array; ys: Uint8Array[] };

/** A one-time key, derived from a seed as in RFC 8554 appendix A. */
export class OneTimeKey {
  /** `I || q` */
  readonly iq: Uint8Array;
  readonly q: number;
  private readonly seed: Uint8Array;

  constructor(seed: Uint8Array, i: Uint8Array, q: number) {
    this.seed = seed;
    this.q = q;
    this.iq = concat(i, u32(q));
  }

  /** Where chain `i` starts. Never published. */
  secret(i: number) {
    return hash(this.iq, u16(i), Uint8Array.of(0xff), this.seed);
  }

  /** Every position of chain `i`, from its secret start to its end. */
  positions(i: number) {
    const out = [this.secret(i)];
    for (let j = 0; j < MAX_DIGIT; j++) out.push(chainStep(this.iq, i, j, out[j]));
    return out;
  }

  /** `K` */
  publicKey() {
    const ends = Array.from({ length: CHAINS }, (_, i) => chain(this.iq, i, 0, MAX_DIGIT, this.secret(i)));
    return otsPublicKey(this.iq, ends);
  }

  /** The randomizer, derived the way the RFC 8554 reference implementation does. */
  randomizer() {
    return this.secret(0xfffd);
  }

  /** Signing the same message twice is harmless. Signing two different messages breaks the key. */
  sign(message: Uint8Array): OtsSignature {
    const c = this.randomizer();
    const q = messageHash(this.iq, c, message);
    return { c, ys: digits(q).map((digit, i) => chain(this.iq, i, 0, digit, this.secret(i))) };
  }
}

/** The `K` that would make `sig` a valid signature of `message`: RFC 8554 algorithm 4b. */
export function otsCandidate(iq: Uint8Array, message: Uint8Array, sig: OtsSignature) {
  const ds = digits(messageHash(iq, sig.c, message));
  return otsPublicKey(
    iq,
    ds.map((digit, i) => chain(iq, i, digit, MAX_DIGIT, sig.ys[i])),
  );
}

// LMS

export const HEIGHTS = [5, 10, 15, 20, 25] as const;

/** The type code of the tree of each height. */
export const lmsType = (height: number) => u32(9 + height / 5);

/** The hash of leaf number `node`, whose one-time public key is `k`. */
export const leafHash = (i: Uint8Array, node: number, k: Uint8Array) => hash(i, u32(node), D_LEAF, k);

/** The hash of node number `node` from those of its children. */
export const nodeHash = (i: Uint8Array, node: number, left: Uint8Array, right: Uint8Array) =>
  hash(i, u32(node), D_INTR, left, right);

export type LmsSignature = { q: number; ots: OtsSignature; height: number; path: Uint8Array[] };

/** `q || ots-signature || type || path[0] || ... || path[h-1]`: 1260 + 24h bytes */
export const serializeSignature = (sig: LmsSignature) =>
  concat(u32(sig.q), OTS_TYPE, sig.ots.c, ...sig.ots.ys, lmsType(sig.height), ...sig.path);

/** A Merkle tree of one-time keys, derived from a seed as in RFC 8554 appendix A. */
export class Tree {
  private readonly nodes = new Map<number, Uint8Array>();
  private readonly seed: Uint8Array;
  readonly i: Uint8Array;
  readonly height: number;
  readonly leaves: number;

  /**
   * @param seed The secret that every one-time key is derived from
   * @param i The 16-byte identifier of this tree
   * @param height A tree is only built as far as it is used, but a public key
   *   or a signature needs all of it, so keep this small in a browser.
   */
  constructor(seed: Uint8Array, i: Uint8Array, height: number) {
    this.seed = seed;
    this.i = i;
    this.height = height;
    this.leaves = 2 ** height;
  }

  /** The one-time key at leaf `q`. */
  leaf(q: number) {
    return new OneTimeKey(this.seed, this.i, q);
  }

  /** `T[node]`: the root is node 1, and the leaves are nodes `2^h` to `2^(h+1) - 1`. */
  node(node: number): Uint8Array {
    let value = this.nodes.get(node);
    if (!value) {
      value =
        node >= this.leaves
          ? leafHash(this.i, node, this.leaf(node - this.leaves).publicKey())
          : nodeHash(this.i, node, this.node(2 * node), this.node(2 * node + 1));
      this.nodes.set(node, value);
    }
    return value;
  }

  get root() {
    return this.node(1);
  }

  /** `type || otstype || I || T[1]`: 48 bytes */
  publicKey() {
    return concat(lmsType(this.height), OTS_TYPE, this.i, this.root);
  }

  sign(q: number, message: Uint8Array): LmsSignature {
    const path = Array.from({ length: this.height }, (_, level) => this.node(((this.leaves + q) >> level) ^ 1));
    return { q, ots: this.leaf(q).sign(message), height: this.height, path };
  }
}

/**
 * Every hash a verifier computes on the way from a signature to a root:
 * RFC 8554 algorithm 6a. The signature is valid if the last one is the root
 * in the public key.
 */
export function climb(i: Uint8Array, message: Uint8Array, sig: LmsSignature) {
  const k = otsCandidate(concat(i, u32(sig.q)), message, sig.ots);
  let node = 2 ** sig.height + sig.q;
  const values = [{ node, value: leafHash(i, node, k) }];
  for (const sibling of sig.path) {
    const value = values[values.length - 1].value;
    const parent = node >> 1;
    values.push({
      node: parent,
      value: node & 1 ? nodeHash(i, parent, sibling, value) : nodeHash(i, parent, value, sibling),
    });
    node = parent;
  }
  return { k, values };
}

/** Whether `sig` is a valid signature of `message` under the tree `i` with root `root`. */
export function verify(i: Uint8Array, root: Uint8Array, message: Uint8Array, sig: LmsSignature) {
  if (sig.q < 0 || sig.q >= 2 ** sig.height || sig.path.length !== sig.height) return false;
  const { values } = climb(i, message, sig);
  return equal(values[values.length - 1].value, root);
}
