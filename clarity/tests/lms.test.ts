import { Cl } from "@stacks/transactions";
import { describe, expect, it } from "vitest";
import { hash, OneTimeKey } from "./helpers/lmots";
import { leafHash, lmsPublicKey, lmsSignature, nodeHash, Tree } from "./helpers/lms";
import { vector } from "./helpers/rfc9858";

const deployer = simnet.deployer;
const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));

const callReadOnly = (fn: string, ...args: Uint8Array[]) =>
  simnet.callReadOnlyFn("lms", fn, args.map(Cl.buffer), deployer).result;

const verify = (key: Uint8Array, message: Uint8Array, sig: Uint8Array) => callReadOnly("verify", key, message, sig);

/** What `verify` returns for a valid signature by leaf `leaf` of a tree of height `height`. */
const signedBy = (leaf: number, height: number) => Cl.tuple({ leaf: Cl.uint(leaf), leaves: Cl.uint(2 ** height) });

/** A copy of `bytes` with one bit flipped in the byte at `index`. */
function corrupt(bytes: Uint8Array, index: number) {
  const copy = Uint8Array.from(bytes);
  copy[index] ^= 1;
  return copy;
}

/**
 * A public key and a signature by leaf `q` of a tree that is never built:
 * every hash beside the path is made up, which a verifier cannot tell. `q` may
 * be past the last leaf, to give what a verifier that does not check it would
 * accept.
 */
function loneLeaf(height: number, q: number, message: Uint8Array) {
  const i = hash(Uint8Array.of(height)).subarray(0, 16);
  const key = new OneTimeKey(hash(i), i, q);
  const path = Array.from({ length: height }, (_, level) => hash(i, Uint8Array.of(level)));

  // RFC 8554 algorithm 6a: hash up the tree from the leaf
  let node = 2 ** height + q;
  let value = leafHash(i, node, key.publicKey().subarray(24));
  for (const sibling of path) {
    const children: [Uint8Array, Uint8Array] = node % 2 ? [sibling, value] : [value, sibling];
    node = Math.floor(node / 2);
    value = nodeHash(i, node, ...children);
  }
  return { publicKey: lmsPublicKey(height, i, value), sig: lmsSignature(height, q, key.sign(message), path) };
}

const message = new TextEncoder().encode("message");
const tree = new Tree(hex("00".repeat(24)), hex("11".repeat(16)), 5);
const publicKey = tree.publicKey();
const sig = tree.sign(9, message);

// Where each part of a signature of height 5 starts
const OTS_TYPE = 4;
const RANDOMIZER = 8;
const LMS_TYPE = 1256;
const PATH = 1260;

describe("RFC 9858 test vector", () => {
  const i = hex(vector.i);
  const height = vector.path.length;

  it("is reproduced by the test signer in the lower levels of its path", () => {
    // The whole tree has a million leaves, but the hash beside the path at
    // level `n` only needs `2^n` of them.
    const vectorTree = new Tree(hex(vector.seed), i, height);
    for (let level = 0; level < 8; level++) {
      expect(vectorTree.node(((2 ** height + vector.q) >> level) ^ 1)).toEqual(hex(vector.path[level]));
    }
  });

  it("is accepted", () => {
    const key = lmsPublicKey(height, i, hex(vector.root));
    const vectorSig = lmsSignature(height, vector.q, hex(vector.otsSignature), vector.path.map(hex));
    expect(key).toEqual(hex("0000000d00000007" + vector.i + vector.root));
    expect(verify(key, hex(vector.message), vectorSig)).toBeSome(signedBy(vector.q, height));
  });
});

describe("verify", () => {
  it("accepts a signature from every leaf", () => {
    for (let q = 0; q < tree.leaves; q++) {
      expect(verify(publicKey, message, tree.sign(q, message))).toBeSome(signedBy(q, 5));
    }
  });

  it("accepts a tree of height 10", () => {
    const tall = new Tree(hex("22".repeat(24)), hex("33".repeat(16)), 10);
    for (const q of [0, 682, 1023]) {
      expect(verify(tall.publicKey(), message, tall.sign(q, message))).toBeSome(signedBy(q, 10));
    }
  });

  it.each([15, 20, 25])("accepts a path of height %i", (height) => {
    // 0x…5555 and 0x…aaaa are a left and a right child in turn all the way up
    for (const q of [0, 0x1555555 % 2 ** height, 0x2aaaaaa % 2 ** height, 2 ** height - 1]) {
      const lone = loneLeaf(height, q, message);
      expect(verify(lone.publicKey, message, lone.sig)).toBeSome(signedBy(q, height));
    }
  });

  it("accepts an empty message and one of the maximum length", () => {
    for (const m of [new Uint8Array(0), new Uint8Array(8192).fill(7)]) {
      expect(verify(publicKey, m, tree.sign(3, m))).toBeSome(signedBy(3, 5));
    }
  });

  it("rejects a different message", () => {
    expect(verify(publicKey, new TextEncoder().encode("massage"), sig)).toBeNone();
  });

  it("rejects a signature from a different tree", () => {
    const other = new Tree(hex("00".repeat(24)), hex("12".repeat(16)), 5);
    expect(verify(publicKey, message, other.sign(9, message))).toBeNone();
  });

  it("rejects a signature that names a different leaf", () => {
    const moved = Uint8Array.from(sig);
    moved[3] = 8;
    expect(verify(publicKey, message, moved)).toBeNone();
    // Even with that leaf's path
    moved.set(tree.sign(8, message).subarray(PATH), PATH);
    expect(verify(publicKey, message, moved)).toBeNone();
  });

  it.each([
    ["leaf number", 3],
    ["one-time signature type", OTS_TYPE + 3],
    ["randomizer", RANDOMIZER],
    ["first chain", RANDOMIZER + 24],
    ["last chain", LMS_TYPE - 1],
    ["type", LMS_TYPE + 3],
    ["first hash of the path", PATH],
    ["last hash of the path", PATH + 5 * 24 - 1],
  ])("rejects a signature with a corrupted %s", (_, index) => {
    expect(verify(publicKey, message, corrupt(sig, index))).toBeNone();
  });

  it.each([
    ["type", 3],
    ["one-time signature type", 7],
    ["I", 8],
    ["root", 47],
  ])("rejects a public key with a corrupted %s", (_, index) => {
    expect(verify(corrupt(publicKey, index), message, sig)).toBeNone();
  });

  it.each([5, 10])("rejects a leaf past the last one at height %i, even if its path leads to the key", (height) => {
    for (const q of [2 ** height, 2 ** height + 1, 2 ** 32 - 1]) {
      const lone = loneLeaf(height, q, message);
      expect(verify(lone.publicKey, message, lone.sig)).toBeNone();
    }
  });

  it("rejects a signature whose length does not match the key's height", () => {
    expect(verify(publicKey, message, sig.subarray(0, sig.length - 1))).toBeNone();
    expect(verify(publicKey, message, sig.subarray(0, PATH))).toBeNone();
    expect(verify(publicKey, message, sig.subarray(0, 3))).toBeNone();
    expect(verify(publicKey, message, new Uint8Array(0))).toBeNone();
    expect(verify(publicKey, message, Uint8Array.of(...sig, 0))).toBeNone();

    // A taller path under a key of height 5, and the other way round
    const lone = loneLeaf(10, 9, message);
    expect(verify(publicKey, message, lone.sig)).toBeNone();
    expect(verify(lone.publicKey, message, sig)).toBeNone();
  });

  it("rejects a truncated public key", () => {
    expect(verify(publicKey.subarray(0, 47), message, sig)).toBeNone();
  });
});

describe("height", () => {
  const key = (type: string) => hex(type + "11".repeat(40));

  it.each([
    ["0000000a00000007", 5],
    ["0000000b00000007", 10],
    ["0000000c00000007", 15],
    ["0000000d00000007", 20],
    ["0000000e00000007", 25],
  ])("reads the type %s as height %i", (type, height) => {
    expect(callReadOnly("height", key(type))).toBeSome(Cl.uint(height));
    expect(callReadOnly("is-public-key", key(type))).toBeBool(true);
  });

  it.each([
    ["an unknown tree type", "0000000900000007"],
    ["a tree over another hash", "0000000500000007"],
    ["a tree type with a high byte set", "0100000a00000007"],
    ["another one-time signature type", "0000000a00000006"],
    ["a one-time signature type with a high byte set", "0000000a01000007"],
  ])("rejects %s", (_, type) => {
    expect(callReadOnly("height", key(type))).toBeNone();
    expect(callReadOnly("is-public-key", key(type))).toBeBool(false);
  });

  it("rejects a truncated key", () => {
    expect(callReadOnly("height", key("0000000a00000007").subarray(0, 47))).toBeNone();
    expect(callReadOnly("height", new Uint8Array(0))).toBeNone();
  });
});
