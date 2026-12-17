// LMS signing (RFC 8554) for LMS_SHA256_M24_H5 to LMS_SHA256_M24_H25 with
// LMOTS_SHA256_N24_W4 or LMOTS_SHA256_N24_W8 (RFC 9858). The contract only
// verifies, so the tests need this to produce signatures.

import { concat, hash, OneTimeKey, otsParams, u32, Width } from "./lmots";

const D_LEAF = Uint8Array.of(0x82, 0x82);
const D_INTR = Uint8Array.of(0x83, 0x83);

/** The type code of the tree of each height. */
export const lmsType = (height: number) => u32(9 + height / 5);

/** The hash of leaf number `node`, whose one-time public key ends in `k`. */
export const leafHash = (i: Uint8Array, node: number, k: Uint8Array) => hash(i, u32(node), D_LEAF, k);

/** The hash of node number `node` from those of its children. */
export const nodeHash = (i: Uint8Array, node: number, left: Uint8Array, right: Uint8Array) =>
  hash(i, u32(node), D_INTR, left, right);

/** `type || otstype`: the first eight bytes of a public key, which say what kind of tree it is the root of. */
export const keyTypes = (height: number, w: Width) => concat(lmsType(height), otsParams(w).typeBytes);

/** `type || otstype || I || T[1]` */
export const lmsPublicKey = (height: number, w: Width, i: Uint8Array, root: Uint8Array) =>
  concat(keyTypes(height, w), i, root);

/** The length of a signature: `q`, the one-time signature, `type` and the path. */
export const lmsSignatureLen = (height: number, w: Width) => 8 + otsParams(w).signatureLen + 24 * height;

/** `q || ots-signature || type || path[0] || ... || path[h-1]` */
export const lmsSignature = (height: number, q: number, otsSignature: Uint8Array, path: Uint8Array[]) =>
  concat(u32(q), otsSignature, lmsType(height), ...path);

/**
 * A public key and a signature by leaf `q` of a tree that is never built:
 * every hash beside the path is made up, which a verifier cannot tell. So it
 * is quick at any height. `q` may be past the last leaf, to give what a
 * verifier that does not check it would accept. `n` tells apart trees of one
 * height.
 */
export function loneLeaf(height: number, w: Width, q: number, message: Uint8Array, n = 0) {
  const i = hash(Uint8Array.of(height, n)).subarray(0, 16);
  const key = new OneTimeKey(hash(i), i, q, w);
  const path = Array.from({ length: height }, (_, level) => hash(i, Uint8Array.of(level)));

  // RFC 8554 algorithm 6a: hash up the tree from the leaf
  let node = 2 ** height + q;
  let value = leafHash(i, node, key.publicKey().subarray(24));
  for (const sibling of path) {
    const children: [Uint8Array, Uint8Array] = node % 2 ? [sibling, value] : [value, sibling];
    node = Math.floor(node / 2);
    value = nodeHash(i, node, ...children);
  }
  return { publicKey: lmsPublicKey(height, w, i, value), sig: lmsSignature(height, q, key.sign(message), path) };
}

/** A Merkle tree of one-time keys, derived from a seed as in RFC 8554 appendix A. */
export class Tree {
  private readonly nodes = new Map<number, Uint8Array>();
  readonly leaves: number;

  /**
   * @param seed The secret that every one-time key is derived from
   * @param i The 16-byte identifier of this tree
   * @param height 5, 10, 15, 20 or 25. A tree is only built as far as it is
   *   used, but a public key or a signature needs all of it.
   * @param w The width of the one-time keys
   */
  constructor(
    private readonly seed: Uint8Array,
    readonly i: Uint8Array,
    readonly height: number,
    readonly w: Width,
  ) {
    this.leaves = 2 ** height;
  }

  /** The one-time key at leaf `q`. */
  leaf(q: number) {
    return new OneTimeKey(this.seed, this.i, q, this.w);
  }

  /** `T[node]`: the root is node 1, and the leaves are nodes `2^h` to `2^(h+1) - 1`. */
  node(node: number): Uint8Array {
    let value = this.nodes.get(node);
    if (!value) {
      value =
        node >= this.leaves
          ? leafHash(this.i, node, this.leaf(node - this.leaves).publicKey().subarray(24))
          : nodeHash(this.i, node, this.node(2 * node), this.node(2 * node + 1));
      this.nodes.set(node, value);
    }
    return value;
  }

  publicKey() {
    return lmsPublicKey(this.height, this.w, this.i, this.node(1));
  }

  /**
   * Sign with leaf `q`.
   *
   * Deterministic, so signing the same message twice with one leaf is
   * harmless. Signing two different messages with it breaks the leaf.
   */
  sign(q: number, message: Uint8Array) {
    const path = Array.from({ length: this.height }, (_, level) => this.node(((this.leaves + q) >> level) ^ 1));
    return lmsSignature(this.height, q, this.leaf(q).sign(message), path);
  }
}
