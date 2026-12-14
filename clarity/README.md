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
| [`lmots`](contracts/lmots.clar) | Verifies LM-OTS signatures |

## How it works

1. **Register.** A principal calls `register` with an LM-OTS public key. This
   opens their vault. The key cannot be replaced except by a withdrawal or a
   transfer.
2. **Deposit.** Anyone calls `deposit-stx`, `deposit-ft` or `deposit-nft`,
   naming the vault's owner.
3. **Withdraw.** The owner calls `withdraw-stx`, `withdraw-ft` or
   `withdraw-nft` with a recipient, the vault's next public key and a signature
   made with its current key. The recipient can be any principal.
4. **Transfer.** The owner calls `transfer-stx`, `transfer-ft` or
   `transfer-nft` to move an asset to another vault, again with the vault's
   next public key and a signature made with its current key. The asset stays
   in the contract.

LM-OTS is a one-time signature scheme: once a key has signed two different
messages, others can forge its signatures. So every withdrawal and transfer
names the key that replaces the one it uses, and the owner only ever needs the
seed that all their keys are derived from.

There is no admin, no upgrade path and no recovery. If the seed is lost, so
are the vault's contents.

## The pqSTX token

`deposit-stx` mints pqSTX to the vault's owner, one for each STX deposited,
and `withdraw-stx` burns them. The contract implements the SIP-010 trait so
that wallets and explorers show the balance, but `transfer` always fails with
`(err u104)`: moving pqSTX would move the STX behind it without the
post-quantum signature.

`transfer-stx` moves pqSTX to another vault. It takes the arguments of
SIP-010's `transfer`, then the sender's next public key and a signature made
with their current key. See [Transfers between vaults](#transfers-between-vaults).

A withdrawal burns pqSTX from the owner and a transfer sends them. Both count
as the owner sending pqSTX, so a transaction in deny mode needs a
post-condition that allows it.

Other tokens and NFTs in a vault have no such token. Read them with
`get-ft-balance` and `get-nft-owner`.

## Transfers between vaults

Each asset has a transfer that takes the arguments of its standard's
`transfer`, then the sender's next public key and a signature made with their
current key. `transfer-ft` and `transfer-nft` also name the token contract:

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

## Signatures

The scheme is LM-OTS ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554)) with
the parameter set `LMOTS_SHA256_N24_W4`
([RFC 9858](https://www.rfc-editor.org/rfc/rfc9858)), which gives 192 bits of
classical and 96 bits of quantum security. Keys and signatures use the RFC's
serialization:

| | Layout | Bytes |
|---|---|---|
| Public key | `type \|\| I \|\| q \|\| K` | 48 |
| Signature | `type \|\| C \|\| y[0] \|\| ... \|\| y[50]` | 1252 |

`type` is `0x00000007`. The contract does not interpret `I` and `q`, but each
key needs a different pair. Use one random `I` per seed and the vault's nonce
as `q`.

The message is the consensus encoding of this tuple, which
`withdrawal-message` returns:

| Field | Type | Value |
|---|---|---|
| `vault` | `principal` | The `pqstx` contract |
| `chain` | `uint` | The chain ID |
| `owner` | `principal` | The vault's owner |
| `nonce` | `uint` | The vault's nonce, from `get-vault` |
| `asset` | `(string-ascii 3)` | `"stx"`, `"ft"` or `"nft"` |
| `token` | `(optional principal)` | The token contract, or `none` for STX |
| `amount` | `uint` | The amount, or the token ID for an NFT |
| `recipient` | `principal` | Who receives the asset |
| `next-key` | `(buff 48)` | The vault's next public key |

A transfer signs a tuple of its own, which `transfer-message` returns. Its
fields differ from a withdrawal's, so a signature for one never passes for the
other:

| Field | Type | Value |
|---|---|---|
| `vault` | `principal` | The `pqstx` contract |
| `chain` | `uint` | The chain ID |
| `sender` | `principal` | The owner of the vault that sends |
| `nonce` | `uint` | That vault's nonce, from `get-vault` |
| `asset` | `(string-ascii 3)` | `"stx"`, `"ft"` or `"nft"` |
| `token` | `(optional principal)` | The token contract, or `none` for pqSTX |
| `amount` | `uint` | The amount, or the token ID for an NFT |
| `recipient` | `principal` | The owner of the vault that receives |
| `memo` | `(optional (buff 34))` | The memo, or `none` for an NFT |
| `next-key` | `(buff 48)` | The sending vault's next public key |

[`tests/helpers/lmots.ts`](tests/helpers/lmots.ts) is a small signer that
derives keys from a seed as in RFC 8554 appendix A. It exists for the tests and
is not hardened for use with real funds.

## What a wallet must get right

All of this holds for transfers as it does for withdrawals.

- **Never sign two different messages with one key.** Store a signed
  withdrawal before broadcasting it. If the transaction is dropped, broadcast
  the same one again rather than signing a new one.
- **A valid signature always uses up the key.** If the vault's balance is too
  low, the token refuses the transfer or the recipient of a transfer between
  vaults has none, the call returns `(ok false)`, nothing is sent, and the
  vault moves to the next key. Check the result rather than assuming that a
  successful transaction moved funds.
- **A transaction that aborts does not use up the key, but still publishes the
  signature.** This happens if a post-condition fails, the next key is
  malformed, or the token contract hits a runtime error. The only safe move is
  then to submit the same withdrawal again. If that would abort again, the
  vault is stuck: the only way on is a second signature from the same key,
  which weakens it. So validate the next key before signing, and do not sign
  for a token whose transfer might abort.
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
| `register` | 21,000 |
| `deposit-stx` | 21,000 |
| `withdraw-stx` | 900,000 to 1,000,000 |
| `transfer-stx`, `transfer-ft`, `transfer-nft` | 850,000 to 1,000,000 |

The block limit is 5,000,000,000. A withdrawal transaction is about 1.5 KB,
most of it the signature.

## Development

Requires [Clarinet](https://docs.stacks.co/clarinet) 4 and Node.js.

```sh
clarinet check       # type-check and lint the contracts
npm install
npm test             # run the tests on simnet
npm run test:report  # also report coverage and costs
```

The verifier is tested against the RFC 9858 test vector for
`LMOTS_SHA256_N24_W4` (appendix A.4).
