// Key derivation for a pqSTX vault, as in the notes for wallet developers at
// the top of `pqstx.clar`. The contract enforces none of it, so the tests pin
// it down with a test vector.

import { createHash, createHmac, pbkdf2Sync } from "node:crypto";
import { Cl, serializeCVBytes, signMessageHashRsv } from "@stacks/transactions";
import { concat, u32, Width } from "./lmots";
import { keyTypes, Tree } from "./lms";

const CURVE_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HARDENED = 0x80000000;

const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

/**
 * The secp256k1 private key at `m/5757'/20561'/0'/<account>'/<key_index>'`
 * of a BIP-39 seed phrase. Every component is hardened, so BIP-32 needs no
 * curve arithmetic here.
 */
export function signingKey(mnemonic: string, account: number, keyIndex: number) {
  const seed = pbkdf2Sync(mnemonic, "mnemonic", 2048, 64, "sha512");
  let node = createHmac("sha512", "Bitcoin seed").update(seed).digest();
  for (const index of [5757, 20561, 0, account, keyIndex]) {
    const [key, chainCode] = [node.subarray(0, 32), node.subarray(32)];
    const child = createHmac("sha512", chainCode)
      .update(concat(Uint8Array.of(0), key, u32(index + HARDENED)))
      .digest();
    const sum = (BigInt(`0x${toHex(child.subarray(0, 32))}`) + BigInt(`0x${toHex(key)}`)) % CURVE_ORDER;
    node = Buffer.concat([Buffer.from(sum.toString(16).padStart(64, "0"), "hex"), child.subarray(32)]);
  }
  return Uint8Array.from(node.subarray(0, 32));
}

/** What the key signs: SHA-256 of `pqSTX` as a Stacks signed message (prefix, length, text). */
export const messageHash = () =>
  Uint8Array.from(createHash("sha256").update("\x17Stacks Signed Message:\n\x05pqSTX").digest());

/** `r || s` of the signature of `pqSTX`, with the nonce of RFC 6979 and the lower `s`. */
export function signature(privateKey: Uint8Array) {
  const rsv = signMessageHashRsv({ messageHash: toHex(messageHash()), privateKey: toHex(privateKey) });
  return Uint8Array.from(Buffer.from(rsv, "hex").subarray(0, 64));
}

/**
 * What SHAKE256 hashes: the Clarity serialization of the tuple
 * `{signature: r || s, types: types, chain: chain, vault: vault, owner: owner}`.
 * `types` is the first eight bytes of the key being derived.
 */
export const hashInput = (sig: Uint8Array, types: Uint8Array, chainId: number, vault: string, owner: string) =>
  serializeCVBytes(
    Cl.tuple({
      signature: Cl.buffer(sig),
      types: Cl.buffer(types),
      chain: Cl.uint(chainId),
      vault: Cl.principal(vault),
      owner: Cl.principal(owner),
    }),
  );

/** The 24-byte seed and the 16-byte `I` of a tree: 40 bytes of SHAKE256 of `hashInput`. */
export function secrets(input: Uint8Array) {
  const out = createHash("shake256", { outputLength: 40 }).update(input).digest();
  return { seed: Uint8Array.from(out.subarray(0, 24)), i: Uint8Array.from(out.subarray(24)) };
}

export type Vault = {
  /** The path's `account` */
  account: number;
  /** The vault's `key-index` */
  keyIndex: number;
  chainId: number;
  /** The `pqstx` contract */
  vault: string;
  owner: string;
};

/**
 * The tree of height `height` that holds a vault's key number `keyIndex`. Its
 * leaves are one-time keys of width `w`. Both are hashed into the tree's
 * secrets, so each kind of tree at a key index has its own.
 */
export function deriveTree(mnemonic: string, v: Vault, height = 5, w: Width = 4) {
  const sig = signature(signingKey(mnemonic, v.account, v.keyIndex));
  const { seed, i } = secrets(hashInput(sig, keyTypes(height, w), v.chainId, v.vault, v.owner));
  return new Tree(seed, i, height, w);
}
