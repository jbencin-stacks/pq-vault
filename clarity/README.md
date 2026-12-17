# pqSTX contracts

A vault for STX, SIP-010 tokens and SIP-009 NFTs on Stacks. Taking an asset
out of a vault needs a hash-based, post-quantum signature as well as the
owner's ordinary transaction signature, so funds stay safe even if the
owner's secp256k1 key is broken.

These contracts have not been audited.

| Contract | Purpose |
|---|---|
| [`pqstx`](contracts/pqstx.clar) | Holds the assets and the keys, and is the pqSTX token |
| [`lms`](contracts/lms.clar) | Verifies LMS signatures |
| [`lmots`](contracts/lmots.clar) | Verifies the LM-OTS signature inside each LMS signature |

## Calls

| Call | Caller | Effect |
|---|---|---|
| `register` | Anyone | Opens the caller's vault with an LMS public key |
| `deposit-stx`, `deposit-ft`, `deposit-nft` | Anyone | Puts an asset in the vault of the owner it names |
| `withdraw-stx`, `withdraw-ft`, `withdraw-nft` | Owner | Sends an asset to any principal |
| `transfer-stx`, `transfer-ft`, `transfer-nft` | Owner | Moves an asset to another vault |
| `rotate-key` | Owner | Replaces the vault's key |

- The owner's calls each take a signature made with the vault's key.
- A withdrawal or transfer can also name a key that replaces the vault's key.
- There is no admin, no upgrade path and no recovery. If the seed that the
  keys are derived from is lost, so are the vault's contents.

| Result | Meaning |
|---|---|
| `(ok true)` | The call did what it was asked |
| `(ok false)` | The signature was valid and its leaf is used up, but no asset moved |
| `(err u100)` | The caller already has a vault |
| `(err u101)` | The caller, or the owner a deposit names, has no vault |
| `(err u102)` | A key is malformed, or the next key is the current one |
| `(err u103)` | The signature is not valid |
| `(err u104)` | SIP-010's `transfer` was called |
| `(err u105)` | A transfer's `sender` is not the caller |
| `(err u106)` | The leaf was already used or skipped |
| `(err u107)` | The key's last leaf signed without naming a next key |

A deposit also passes on any error from the token's own transfer.

## The pqSTX token

STX in a vault shows up in the owner's wallet as the SIP-010 token pqSTX.

- `deposit-stx` mints one pqSTX for each STX, and `withdraw-stx` burns them.
- SIP-010's `transfer` **always fails**, since it takes no post-quantum
  signature. `transfer-stx` moves pqSTX to another vault instead.
- A withdrawal or transfer counts as the owner sending pqSTX, so a
  transaction in deny mode needs a post-condition that allows it.
- Other tokens and NFTs in a vault have no such token. Read them with
  `get-ft-balance` and `get-nft-owner`.

## Transfers between vaults

Each transfer takes the arguments of its standard's `transfer`, then an
optional next key and a signature. `transfer-ft` and `transfer-nft` also name
the token contract:

```clarity
(transfer-stx amount sender recipient memo next-key sig)
(transfer-ft token amount sender recipient memo next-key sig)
(transfer-nft token id sender recipient next-key sig)
```

- `sender` must be the caller.
- The recipient must have a vault, so that no asset rests with a principal
  that has no post-quantum key.
- A transfer returns `(ok false)` if the recipient has no vault, the
  recipient is the sender, the amount is zero or the sender does not have the
  asset.
- The memo is signed, and is in the event.
- Only the vault's records change. The token contract is not called, so a
  token cannot make a transfer fail, and no post-conditions are needed except
  for pqSTX.

## Keys

An LMS key is the root of a Merkle tree whose leaves are one-time keys. Each
signature uses one leaf, and a leaf that signs two different messages lets
others forge its signatures. So the vault keeps track of the leaves, in what
`get-vault` returns:

| Field | Meaning |
|---|---|
| `key` | The vault's LMS public key |
| `key-index` | How many keys the vault has replaced: 0 for the key it was registered with |
| `leaf` | The first leaf of `key` that the vault still accepts |

A signature is made with leaf `q` of a key of height `h`, and may name a next
key:

| Signature | What the vault does |
|---|---|
| `q < leaf` | Fails with `(err u106)` |
| `q >= leaf`, no next key | Sets `leaf` to `q + 1`. Leaves that are skipped are lost |
| `q >= leaf`, with a next key | Sets `key` to the next key, `key-index` to `key-index + 1` and `leaf` to `0`. The next key can have a different height |
| `q = 2^h - 1`, no next key | Fails with `(err u107)`, so that a vault never has a key with no leaves left |

`rotate-key` replaces the key without moving an asset:

```clarity
(rotate-key next-key sig)
```

A wallet that has only the seed phrase reads `key`, `key-index` and `leaf`,
derives the key for that index and goes on from that leaf. See
[Key derivation](#key-derivation).

## Signatures

The scheme is LMS ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554)) over
SHA-256 truncated to 192 bits, with the one-time signature
`LMOTS_SHA256_N24_W4` ([RFC 9858](https://www.rfc-editor.org/rfc/rfc9858)).
This gives 192 bits of classical and 96 bits of quantum security.

### Format

Keys and signatures use the RFC's serialization:

| | Layout | Bytes |
|---|---|---|
| Public key | `type \|\| otstype \|\| I \|\| T[1]` | 48 |
| Signature | `q \|\| ots-signature \|\| type \|\| path[0] \|\| ... \|\| path[h-1]` | 1260 + 24h |

| Part | Meaning |
|---|---|
| `type` | Sets the height `h` of the tree, as in the next table |
| `otstype` | `0x00000007`, for `LMOTS_SHA256_N24_W4` |
| `I` | The tree's identifier. The contract does not interpret it, but each tree needs its own |
| `T[1]` | The root of the tree |
| `q` | The leaf that signed |
| `ots-signature` | That leaf's 1252-byte LM-OTS signature |
| `path[i]` | The 24-byte sibling of the node at level `i` on the way from the leaf to the root |

### Height

| `type` | Parameter set | Height | Signatures | Signature bytes | Hashes to make the key |
|---|---|---|---|---|---|
| `0x0000000a` | `LMS_SHA256_M24_H5` | 5 | 32 | 1,380 | 26 thousand |
| `0x0000000b` | `LMS_SHA256_M24_H10` | 10 | 1,024 | 1,500 | 840 thousand |
| `0x0000000c` | `LMS_SHA256_M24_H15` | 15 | 32,768 | 1,620 | 27 million |
| `0x0000000d` | `LMS_SHA256_M24_H20` | 20 | 1,048,576 | 1,740 | 860 million |
| `0x0000000e` | `LMS_SHA256_M24_H25` | 25 | 33,554,432 | 1,860 | 27 billion |

The wallet chooses the height, and the contract takes any of the five.
**Height 5 is the recommended default.** It gives the smallest transaction,
and a key that runs out after 32 signatures keeps every wallet's key
replacement in regular use.

### Messages

Each call signs the Clarity serialization of a tuple, which a read-only
function returns:

```clarity
(withdrawal-message owner key-index asset token amount recipient next-key)
(transfer-message sender key-index asset token amount recipient memo next-key)
(rotation-message owner key-index next-key)
```

| Field | Type | `withdrawal-message` | `transfer-message` | `rotation-message` | Value |
|---|---|:-:|:-:|:-:|---|
| `vault` | `principal` | ✓ | ✓ | ✓ | The `pqstx` contract |
| `chain` | `uint` | ✓ | ✓ | ✓ | The chain ID |
| `owner` | `principal` | ✓ | | ✓ | The vault's owner |
| `sender` | `principal` | | ✓ | | The owner of the vault that sends |
| `key-index` | `uint` | ✓ | ✓ | ✓ | The signing vault's `key-index`, from `get-vault` |
| `asset` | `(string-ascii 3)` | ✓ | ✓ | | `"stx"`, `"ft"` or `"nft"` |
| `token` | `(optional principal)` | ✓ | ✓ | | The token contract, or `none` for STX |
| `amount` | `uint` | ✓ | ✓ | | The amount, or the token ID for an NFT |
| `recipient` | `principal` | ✓ | ✓ | | Who receives the asset |
| `memo` | `(optional (buff 34))` | | ✓ | | The memo, or `none` for an NFT |
| `next-key` | `(optional (buff 48))` | ✓ | ✓ | | The key that replaces the vault's key, or `none` to keep it |
| `next-key` | `(buff 48)` | | | ✓ | The key that replaces the vault's key |

- The messages have different fields, so a signature for one call never
  passes for another.
- No message carries a nonce, because the signature names its leaf and the
  vault accepts each leaf once.
- The key index keeps a signature from passing again if a vault ever returns
  to a key it held before.

## Key derivation

The contract takes any well-formed key, but wallets must derive keys the same
way to recover each other's vaults. The notes for wallet developers at the top
of [`pqstx.clar`](contracts/pqstx.clar) are the specification, since they stay
with the deployed contract. In short:

1. Take the secp256k1 key at `m/5757'/20561'/0'/<account>'/<key_index>'`,
   where `key_index` is the vault's `key-index`.
2. Sign `pqSTX` with it as a text message, with the nonce of RFC 6979 and the
   lower `s`. The digest is
   `SHA256("\x17Stacks Signed Message:\n" || 0x05 || "pqSTX")`.
3. Hash with `SHAKE256(input, 320)`, for 40 bytes of output. `input` is the
   Clarity serialization of this tuple:

   ```clarity
   {signature: r || s, types: types, chain: chain, vault: vault, owner: owner}
   ```

   | Field | Type | Value |
   |---|---|---|
   | `signature` | `(buff 64)` | `r`, then `s`: 32 bytes each, big-endian, without the recovery ID |
   | `types` | `(buff 8)` | The first eight bytes of the key: `type`, then `otstype` |
   | `chain` | `uint` | The chain ID |
   | `vault` | `principal` | The `pqstx` contract |
   | `owner` | `principal` | The vault's owner |

   Clarity serialization is what `to-consensus-buff?` returns, and SIP-005
   specifies it.

4. The first 24 bytes are the seed of the tree and the last 16 are its `I`,
   for RFC 8554 appendix A.

The chain ID, the contract and the owner are hashed so that every vault has a
tree of its own. A tree shared between two vaults, such as one on testnet and
one on mainnet, would sign a different message for each with the same leaf.

`types` is hashed so that every kind of tree has secrets of its own. Without
it, the trees of two heights at one key index would share their leaves. A
wallet that signs for a vault takes `types` from the vault's `key`.

### Test vector

The seed phrase is public. Never use it to secure funds.

| | Value |
|---|---|
| Seed phrase | `abandon` eleven times, then `about`, with no passphrase |
| Path | `m/5757'/20561'/0'/0'/0'` |
| Private key | `5583e7e00b54e777bd64cc9a8b6ac8f532f93aa912f6306bccc41705628ec042` |
| Digest of `pqSTX` | `946f3253d6d334b12cf3d3353e7f6e8c288b1bc53e592b8d9643f13d41d696a7` |
| `types` | `0000000a00000007`, for a tree of height 5 |
| Seed | `e7f7022504b3e401890f2403cb1778672fb6d8b8d36bbe99` |
| `I` | `17a6d3e8354e61bf11bed7af3c117117` |
| Public key, height 5 | `0000000a0000000717a6d3e8354e61bf11bed7af3c1171174891ddf2850a3fa176d9d87421ff49c1adb62f72f9beca70` |
| Public key at `key_index` 1 | `0000000a00000007ae048784702cfc55097613dda21868e017173c649fa7ebc18648c8e79c78446576cc3359c26710c4` |
| Public key, height 10 | `0000000b00000007f23f60ef9634c4d966c9ff1435126904c011b0be8154f58326c9baa87e9eb63c9910b003c1c1c035` |

The tuple that is hashed, where `signature` is `r` and then `s`:

```clarity
{
  signature: 0x406fbe8c7cf738e2052033ce9e066aaa3808d4a56bf327dfe6a47cbfe1bb71be15f792999928b1743bda8678a4bb7cee8aa09e67fbdd3b46097654b50159f2eb,
  types: 0x0000000a00000007,
  chain: u2147483648,
  vault: 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM.pqstx,
  owner: 'ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5
}
```

RFC 6979 gives a high `s` for this key, so the `s` in `signature` is `n - s`.
A wallet that skips `s = min(s, n - s)` gets a different seed.

## What a wallet must get right

These hold for withdrawals, transfers and `rotate-key` alike.

- **Never sign two different messages with one leaf.** Record a leaf as used
  before its signature leaves the device. If in doubt whether a leaf has
  signed, skip it.
- **Check the result.** A valid signature uses up its leaf even if the call
  returns `(ok false)` and nothing moves.
- **An aborted transaction still publishes its signature.** This happens if
  a post-condition fails, the next key is malformed or the token contract
  hits a runtime error. The vault does not move past the leaf, so the same
  transaction can be submitted again, but anything else must be signed with a
  later leaf.
- **Replace the key early**, while at least 5 to 10 leaves are left. After
  the last leaf there is nothing to skip to: if the call that uses it aborts,
  only the same transaction again will do.
- **Validate the next key before signing.** A next key that is well-formed
  but wrong, such as one from a seed the wallet does not have, locks the
  vault for good.
- **Never go back to a key the vault has held before.** The vault would start
  it again at leaf 0, and its leaves have already signed.
- **Call the vault directly.** The vault identifies its owner by
  `contract-caller`, so a call through another contract acts on that
  contract's vault.

## Limitations

- **Tokens with approvals keyed on `tx-sender` are not safe to deposit.**
  A withdrawal calls the token contract as the vault, and anyone can open a
  vault and withdraw from a token contract of their own. The vault's
  allowances stop that contract from moving any asset, but not from, say,
  approving a spender on another token that the vault holds. SIP-010 and
  SIP-009 define no approvals, but some tokens add them.
- Balances are tracked by the amounts deposited. Tokens that take a fee on
  transfer or change balances on their own are not supported.
- Deposits call the token contract as the depositor. Use post-conditions.
- Assets sent to the contract without calling a deposit function cannot be
  recovered.

## Costs

Measured on simnet at epoch 4.1 with Clarity 7:

| Call | Runtime |
|---|---|
| `register` | 28,000 |
| `deposit-stx` | 27,000 |
| `withdraw-*`, `transfer-*` and `rotate-key`, with a key of height 5 | 540,000 to 660,000 |
| For each 5 more levels of height | add 15,000 |
| For naming a next key in a withdrawal or transfer | add 8,000 |

- The range is that of the one-time signature, whose cost depends on the
  message.
- The block limit is 5,000,000,000.
- A withdrawal transaction is about 1.6 KB at height 5 and 2.1 KB at height
  25, most of it the signature.

## Development

Requires [Clarinet](https://docs.stacks.co/clarinet) 4 and Node.js.

```sh
clarinet check       # type-check and lint the contracts
npm install
npm test             # run the tests on simnet
npm run test:report  # also report coverage and costs
```

- The verifiers are tested against the RFC 9858 test vector for
  `LMS_SHA256_M24_H20` with `LMOTS_SHA256_N24_W4` (appendix A.4).
- [`tests/helpers/lms.ts`](tests/helpers/lms.ts) is a small signer that
  derives a tree from a seed as in RFC 8554 appendix A, and
  [`tests/helpers/derive.ts`](tests/helpers/derive.ts) derives that seed from
  a seed phrase. They exist for the tests and are not hardened for use with
  real funds.
