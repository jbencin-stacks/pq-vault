// Run with `npm test`. Node runs TypeScript directly, so this needs no test
// framework.

import assert from "node:assert/strict";
import { test } from "node:test";
import { forgeryOdds } from "./forge.ts";
import { climb, digits, fromHex, messageHash, serializeSignature, toHex, Tree, utf8, verify } from "./lms.ts";

// The test vector in the notes for wallet developers in `pqstx.clar`
const SEED = fromHex("e7f7022504b3e401890f2403cb1778672fb6d8b8d36bbe99");
const I = fromHex("17a6d3e8354e61bf11bed7af3c117117");
const PUBLIC_KEY =
  "0000000a0000000717a6d3e8354e61bf11bed7af3c1171174891ddf2850a3fa176d9d87421ff49c1adb62f72f9beca70";

const tree = new Tree(SEED, I, 5);

test("the tree matches the contract's test vector", () => {
  assert.equal(toHex(tree.publicKey()), PUBLIC_KEY);
});

test("a signature has the RFC's length and verifies", () => {
  const message = utf8("withdraw 10 STX");
  for (const q of [0, 3, 31]) {
    const sig = tree.sign(q, message);
    assert.equal(serializeSignature(sig).length, 1260 + 24 * 5);
    assert.ok(verify(tree.i, tree.root, message, sig));
    assert.ok(!verify(tree.i, tree.root, utf8("withdraw 11 STX"), sig));
  }
});

test("the verifier's climb ends at the root", () => {
  const message = utf8("hello");
  const { values } = climb(tree.i, message, tree.sign(7, message));
  assert.deepEqual(
    values.map((step) => step.node),
    [39, 19, 9, 4, 2, 1],
  );
  assert.equal(toHex(values[5].value), toHex(tree.root));
  assert.equal(toHex(values[0].value), toHex(tree.node(39)));
});

test("one signature leaves no other hash signable, and two leave many", () => {
  const key = tree.leaf(0);
  const row = (text: string) => digits(messageHash(key.iq, key.randomizer(), utf8(text)));
  assert.equal(forgeryOdds([]), Number.NEGATIVE_INFINITY);
  // Only the signed hash itself fits: one in 16^48
  assert.ok(Math.abs(forgeryOdds([row("first")]) + 192) < 1e-6);
  const two = forgeryOdds([row("first"), row("second")]);
  assert.ok(two > -80 && two < -15, `two signatures: 2^${two}`);
  assert.ok(forgeryOdds([row("first"), row("second"), row("third")]) > two);
});
