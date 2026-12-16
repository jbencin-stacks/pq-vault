// How much work it takes to forge a one-time signature once the key has
// signed one or more messages.

import { checksumDigits, CHAINS, MAX_DIGIT, MESSAGE_CHAINS } from "./lms.ts";

/**
 * The lowest position revealed on each chain by a set of signed digit rows.
 * Anyone can walk forward from there, so every position at or above it is
 * known.
 */
export function exposed(signed: number[][]) {
  return Array.from({ length: CHAINS }, (_, i) => Math.min(MAX_DIGIT + 1, ...signed.map((digits) => digits[i])));
}

/**
 * The chance that a random message hash can be signed with only the exposed
 * positions: every one of its 51 digits must be at or above the lowest
 * position revealed on its chain.
 *
 * The three checksum digits depend on the other 48, so this counts exactly:
 * it finds how the checksum is distributed over the hashes that fit the first
 * 48 chains, then keeps the checksums that fit the last three.
 *
 * @returns The base-2 logarithm of the chance, so `-192` means one hash in
 *   `2^192`. `-Infinity` if nothing has been signed.
 */
export function forgeryOdds(signed: number[][]) {
  if (signed.length === 0) return Number.NEGATIVE_INFINITY;
  const low = exposed(signed);

  // `odds[s]` is the chance that the digits so far all fit and are `s` short
  // of 15 in total
  let odds = [1];
  for (let i = 0; i < MESSAGE_CHAINS; i++) {
    const next = new Array<number>(odds.length + MAX_DIGIT).fill(0);
    for (let s = 0; s < odds.length; s++) {
      for (let digit = low[i]; digit <= MAX_DIGIT; digit++) next[s + MAX_DIGIT - digit] += odds[s] / 16;
    }
    odds = next;
  }

  let total = 0;
  for (let s = 0; s < odds.length; s++) {
    if (checksumDigits(s).every((digit, k) => digit >= low[MESSAGE_CHAINS + k])) total += odds[s];
  }
  return Math.log2(total);
}
