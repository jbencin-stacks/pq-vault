// The key that the diagrams draw. Its seed is public, so it protects nothing.

import { sha256 } from "@noble/hashes/sha2.js";
import { toHex, Tree, utf8 } from "./lms.ts";

/** A tree of height 5 for key number `keyIndex` of the demo. */
export function demoTree(keyIndex = 0) {
  const label = `pqSTX explained: demo key ${keyIndex}`;
  const seed = sha256(utf8(`${label}: seed`)).subarray(0, 24);
  const i = sha256(utf8(`${label}: I`)).subarray(0, 16);
  return new Tree(seed, i, 5);
}

/** The first and last hex digits of a value, for labels too small to hold it all. */
export function short(bytes: Uint8Array, digits = 4) {
  const hex = toHex(bytes);
  return hex.length <= 2 * digits ? hex : `${hex.slice(0, digits)}…${hex.slice(-digits)}`;
}
