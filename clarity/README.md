# pqSTX contracts

A vault for STX, SIP-010 tokens and SIP-009 NFTs on Stacks. Withdrawals need a
hash-based, post-quantum signature in addition to the owner's ordinary
transaction signature, so funds stay safe even if the owner's secp256k1 key is
broken.

STX in a vault shows up in the owner's wallet as a SIP-10 token named "pqSTX".
The SIP-10 transfer function **always fails**, since it cannot accept PQ signatures.
pqSTX moves between vaults with `transfer-stx` instead, which takes one.
`transfer-ft` and `transfer-nft` do the same for the other assets in a vault.

These contracts have not been audited.

| Contract | Purpose |
|---|---|
| [`pqstx`](contracts/pqstx.clar) | Holds the assets and the keys, and is the pqSTX token |
| [`lms`](contracts/lms.clar) | Verifies LMS signatures |
| [`lmots`](contracts/lmots.clar) | Verifies the LM-OTS signature inside each LMS signature |

## How it works

1. **Register.** A principal calls `register` with an LMS public key. This
   opens their vault. The key cannot be replaced except with a signature made
   with it.
2. **Deposit.** Anyone calls `deposit-stx`, `deposit-ft` or `deposit-nft`,
   naming the vault's owner.
3. **Withdraw.** The owner calls `withdraw-stx`, `withdraw-ft` or
   `withdraw-nft` with a recipient and a signature made with the vault's key.
   The recipient can be any principal.
4. **Transfer.** The owner calls `transfer-stx`, `transfer-ft` or
   `transfer-nft` to move an asset to another vault, again with a signature
   made with the vault's key. The asset stays in the contract.
5. **Replace the key.** Any withdrawal or transfer can name a key that
   replaces the vault's key. `rotate-key` replaces the key and does nothing
   else.

An LMS key is the root of a Merkle tree whose leaves are one-time keys. Each
signature uses one leaf, and once a leaf has signed two different messages,
others can forge its signatures. So the vault remembers the first leaf that
has not signed, and accepts that leaf or any after it. A tree of height 5 has
32 leaves, and its last leaf can only sign a message that names the next key.
See [Keys](#keys).

There is no admin, no upgrade path and no recovery. If the seed that the keys
are derived from is lost, so are the vault's contents.

## The pqSTX token

`deposit-stx` mints pqSTX to the vault's owner, one for each STX deposited,
and `withdraw-stx` burns them. The contract implements the SIP-010 trait so
that wallets and explorers show the balance, but `transfer` always fails with
`(err u104)`: moving pqSTX would move the STX behind it without the
post-quantum signature.

`transfer-stx` moves pqSTX to another vault. It takes the arguments of
SIP-010's `transfer`, then an optional next key and a signature made with the
sender's key. See [Transfers between vaults](#transfers-between-vaults).

A withdrawal burns pqSTX from the owner and a transfer sends them. Both count
as the owner sending pqSTX, so a transaction in deny mode needs a
post-condition that allows it.

Other tokens and NFTs in a vault have no such token. Read them with
`get-ft-balance` and `get-nft-owner`.

## Transfers between vaults

Each asset has a transfer that takes the arguments of its standard's
`transfer`, then an optional next key and a signature made with the sender's
key. `transfer-ft` and `transfer-nft` also name the token contract:

```clarity
(transfer-stx amount sender recipient memo next-key sig)
(transfer-ft token amount sender recipient memo next-key sig)
(transfer-nft token id sender recipient next-key sig)
```

- `sender` must be the caller, or the call fails with `(err u105)`.
- The recipient must have a vault, so that no asset rests with a principal
  that has no post-quantum key. If they have none, the transfer returns
  `(ok false)` and nothing moves.
- A transfer of nothing, or to the sender's own vault, also returns
  `(ok false)`.
- The memo is signed with the rest, and is in the event.
- The asset stays in the contract and only the vault's records change. The
  token contract is not called, so `token` is a plain principal and a token
  cannot make a transfer fail or abort. For the same reason these transfers
  need no post-conditions, except for pqSTX as above.

## Keys

A vault holds one LMS public key at a time, and with it two counters, which
`get-vault` returns:

| Field | Meaning |
|---|---|
| `key` | The vault's LMS public key |
| `key-index` | How many keys the vault has replaced: 0 for the key it was registered with |
| `leaf` | The first leaf of `key` that the vault still accepts |

- **Leaves.** A signature names the leaf that made it. The vault accepts any
  leaf from `leaf` on, then sets `leaf` to the one after it. A lower leaf
  fails with `(err u106)`. Leaves that are skipped are lost.
- **Replacing the key.** `withdraw-*` and `transfer-*` take an optional
  `next-key`. If it is given, the signature covers it, and the vault moves to
  that key at leaf 0 and adds one to `key-index`. The new key can have a
  different height. `rotate-key` does the same without moving an asset:

  ```clarity
  (rotate-key next-key sig)
  ```

- **The last leaf.** A signature made with the key's last leaf must name a
  next key, or the call fails with `(err u107)`. This keeps a vault from
  ending up with a key that has no leaves left.
- **Recovery.** A wallet that has only the seed phrase reads `key-index` and
  `leaf`, derives the key for that index and goes on from that leaf. See the
  notes for wallet developers at the top of
  [`pqstx.clar`](contracts/pqstx.clar) for the derivation path.

## Signatures

The scheme is LMS ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554)) over
SHA-256 truncated to 192 bits, with the one-time signature
`LMOTS_SHA256_N24_W4` ([RFC 9858](https://www.rfc-editor.org/rfc/rfc9858)).
This gives 192 bits of classical and 96 bits of quantum security. Keys and
signatures use the RFC's serialization:

| | Layout | Bytes |
|---|---|---|
| Public key | `type \|\| otstype \|\| I \|\| T[1]` | 48 |
| Signature | `q \|\| ots-signature \|\| type \|\| path[0] \|\| ... \|\| path[h-1]` | 1260 + 24h |

`otstype` is `0x00000007`, `T[1]` is the root of the tree, `q` is the leaf
that signed and `ots-signature` is that leaf's 1252-byte LM-OTS signature.
`type` sets the height `h`:

| `type` | Parameter set | Height | Signatures | Signature bytes |
|---|---|---|---|---|
| `0x0000000a` | `LMS_SHA256_M24_H5` | 5 | 32 | 1,380 |
| `0x0000000b` | `LMS_SHA256_M24_H10` | 10 | 1,024 | 1,500 |
| `0x0000000c` | `LMS_SHA256_M24_H15` | 15 | 32,768 | 1,620 |
| `0x0000000d` | `LMS_SHA256_M24_H20` | 20 | 1,048,576 | 1,740 |
| `0x0000000e` | `LMS_SHA256_M24_H25` | 25 | 33,554,432 | 1,860 |

A taller tree costs little more to verify, but the whole tree must be built to
get its public key, at about 820 hashes for each leaf: under a million hashes
at height 10, 27 million at height 15, 860 million at height 20 and 27 billion
at height 25. The contract does not interpret `I`, but each tree needs its
own.

The wallet chooses the height, and the contract takes any of the five. Height
5 is the recommended default. It gives the smallest signature, so the
smallest transaction: about 5% larger than one with the bare one-time
signature, against 12% at height 10 and 35% at height 25. And a key that runs
out after 32 signatures means every wallet replaces keys routinely, so that
path is exercised rather than left for a day that never comes.

The message is the consensus encoding of this tuple, which
`withdrawal-message` returns:

| Field | Type | Value |
|---|---|---|
| `vault` | `principal` | The `pqstx` contract |
| `chain` | `uint` | The chain ID |
| `owner` | `principal` | The vault's owner |
| `key-index` | `uint` | The vault's key index, from `get-vault` |
| `asset` | `(string-ascii 3)` | `"stx"`, `"ft"` or `"nft"` |
| `token` | `(optional principal)` | The token contract, or `none` for STX |
| `amount` | `uint` | The amount, or the token ID for an NFT |
| `recipient` | `principal` | Who receives the asset |
| `next-key` | `(optional (buff 48))` | The key that replaces the vault's key, or `none` to keep it |

A transfer signs a tuple of its own, which `transfer-message` returns. Its
fields differ from a withdrawal's, so a signature for one never passes for the
other:

| Field | Type | Value |
|---|---|---|
| `vault` | `principal` | The `pqstx` contract |
| `chain` | `uint` | The chain ID |
| `sender` | `principal` | The owner of the vault that sends |
| `key-index` | `uint` | That vault's key index, from `get-vault` |
| `asset` | `(string-ascii 3)` | `"stx"`, `"ft"` or `"nft"` |
| `token` | `(optional principal)` | The token contract, or `none` for pqSTX |
| `amount` | `uint` | The amount, or the token ID for an NFT |
| `recipient` | `principal` | The owner of the vault that receives |
| `memo` | `(optional (buff 34))` | The memo, or `none` for an NFT |
| `next-key` | `(optional (buff 48))` | The key that replaces the sending vault's key, or `none` to keep it |

`rotate-key` signs a third, which `rotation-message` returns:

| Field | Type | Value |
|---|---|---|
| `vault` | `principal` | The `pqstx` contract |
| `chain` | `uint` | The chain ID |
| `owner` | `principal` | The vault's owner |
| `key-index` | `uint` | The vault's key index, from `get-vault` |
| `next-key` | `(buff 48)` | The key that replaces the vault's key |

No message carries a nonce, because the signature names its leaf and the
vault accepts each leaf once. The key index is there so that a signature does
not pass again if a vault ever returns to a key it held before.

[`tests/helpers/lms.ts`](tests/helpers/lms.ts) is a small signer that derives
a tree from a seed as in RFC 8554 appendix A. It exists for the tests and is
not hardened for use with real funds.

## What a wallet must get right

All of this holds for transfers and `rotate-key` as it does for withdrawals.

- **Never sign two different messages with one leaf.** Record a leaf as used
  before its signature leaves the device. If in doubt whether a leaf has
  signed, skip it: the vault accepts any later leaf.
- **A valid signature always uses up its leaf.** If the vault's balance is too
  low, the token refuses the transfer or the recipient of a transfer between
  vaults has none, the call returns `(ok false)`, nothing is sent, and the
  vault moves past the leaf. Check the result rather than assuming that a
  successful transaction moved funds.
- **A transaction that aborts does not use up its leaf, but still publishes
  the signature.** This happens if a post-condition fails, the next key is
  malformed, or the token contract hits a runtime error. Submit the same
  transaction again, or sign what you want instead with a later leaf. Never
  sign something else with the same leaf.
- **Replace the key before its leaves run out.** Do not wait for the last
  leaf: replace the key while at least 5 to 10 leaves are left. Spare leaves
  are what lets a wallet skip ahead after an aborted transaction, and after
  the last leaf there is nothing to skip to. If the call that uses the last
  leaf aborts, the only ways on are the same transaction again or a second
  signature from that leaf.
- **Validate the next key before signing.** A next key that is malformed or
  equal to the current key aborts the call. A next key that is well-formed
  but wrong, such as one from a seed the wallet does not have, locks the
  vault for good.
- **Never go back to a key the vault has held before.** The vault would start
  it again at leaf 0, and its leaves have already signed.
- **Call the vault directly.** The vault identifies its owner by
  `contract-caller`, so a call through another contract acts on that
  contract's vault.

## Limitations

- Balances are tracked by the amounts deposited. Tokens that take a fee on
  transfer or change balances on their own are not supported.
- **Tokens with approvals keyed on `tx-sender` are not safe to deposit.**
  A withdrawal calls the token contract as the vault, and anyone can open a
  vault and withdraw from a token contract of their own. The vault's
  allowances stop that contract from moving any asset, but not from, say,
  approving a spender on another token that the vault holds. SIP-010 and
  SIP-009 define no approvals, but some tokens add them.
- Deposits call the token contract as the depositor. Use post-conditions.
- Assets sent to the contract without calling a deposit function cannot be
  recovered.

## Costs

Measured on simnet at epoch 4.0 with Clarity 6:

| Call | Runtime |
|---|---|
| `register` | 26,000 |
| `deposit-stx` | 26,000 |
| `withdraw-*`, `transfer-*` and `rotate-key`, with a key of height 5 | 540,000 to 660,000 |
| For each 5 more levels of height | add 15,000 |
| For naming a next key in a withdrawal or transfer | add 8,000 |

The range is that of the one-time signature, whose cost depends on the
message. The block limit is 5,000,000,000. A withdrawal transaction is about
1.6 KB at height 5 and 2.1 KB at height 25, most of it the signature.

## Development

Requires [Clarinet](https://docs.stacks.co/clarinet) 4 and Node.js.

```sh
clarinet check       # type-check and lint the contracts
npm install
npm test             # run the tests on simnet
npm run test:report  # also report coverage and costs
```

The verifiers are tested against the RFC 9858 test vector for
`LMS_SHA256_M24_H20` with `LMOTS_SHA256_N24_W4` (appendix A.4).
