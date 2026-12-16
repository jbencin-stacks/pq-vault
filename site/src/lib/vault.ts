// The rules of `use-leaf` in `pqstx.clar`, for the vault diagram. The
// contract is the authority: this follows it line by line so the diagram
// can show what each call returns.

import { demoTree } from "./demo.ts";
import { type LmsSignature, type Tree, utf8, verify } from "./lms.ts";

export type Vault = {
  /** The tree whose root is the vault's key. The contract stores only the 48-byte public key. */
  key: Tree;
  /** How many keys the vault has replaced */
  keyIndex: number;
  /** The first leaf of `key` that the vault still accepts */
  leaf: number;
  /** The owner's pqSTX */
  balance: number;
};

export type Outcome =
  | { ok: true; sent: boolean; vault: Vault }
  /** 103: not a valid signature. 106: the leaf was used or skipped. 107: the last leaf must name a next key. */
  | { ok: false; error: 103 | 106 | 107 };

export const ERRORS = {
  103: "ERR_INVALID_SIGNATURE",
  106: "ERR_LEAF_USED",
  107: "ERR_NEXT_KEY_REQUIRED",
} as const;

export const openVault = (balance: number): Vault => ({ key: demoTree(0), keyIndex: 0, leaf: 0, balance });

/** What the diagram signs. The real messages are Clarity tuples with more fields. */
export const message = (vault: Vault, action: string, nextKey: boolean) =>
  utf8(JSON.stringify({ "key-index": vault.keyIndex, action, "next-key": nextKey ? vault.keyIndex + 1 : null }));

/**
 * A call that needs a signature: a withdrawal of `amount`, or a key rotation
 * if `amount` is `null`.
 *
 * @param nextKey Whether the call names a key to replace the vault's key
 */
export function call(vault: Vault, sig: LmsSignature, signed: Uint8Array, amount: number | null, nextKey: boolean): Outcome {
  if (!verify(vault.key.i, vault.key.root, signed, sig)) return { ok: false, error: 103 };
  if (sig.q < vault.leaf) return { ok: false, error: 106 };

  let next: Vault;
  if (nextKey) {
    next = { ...vault, key: demoTree(vault.keyIndex + 1), keyIndex: vault.keyIndex + 1, leaf: 0 };
  } else {
    if (sig.q + 1 >= vault.key.leaves) return { ok: false, error: 107 };
    next = { ...vault, leaf: sig.q + 1 };
  }

  // The leaf is used up whether or not the asset moves
  const sent = amount === null || amount <= vault.balance;
  if (amount !== null && sent) next.balance -= amount;
  return { ok: true, sent, vault: next };
}
