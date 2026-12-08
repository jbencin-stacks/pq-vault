# PQ Vault contracts

A vault for STX, SIP-010 tokens and SIP-009 NFTs on Stacks. Withdrawals need a
hash-based, post-quantum signature in addition to the owner's ordinary
transaction signature, so funds stay safe even if the owner's secp256k1 key is
broken.

These contracts have not been audited.

| Contract | Purpose |
|---|---|
| [`pq-vault`](contracts/pq-vault.clar) | Holds the assets and the keys |
| [`lmots`](contracts/lmots.clar) | Verifies LM-OTS signatures |

## How it works

1. **Register.** A principal calls `register` with an LM-OTS public key. This
   opens their vault. The key cannot be replaced except by a withdrawal.
2. **Deposit.** Anyone calls `deposit-stx`, `deposit-ft` or `deposit-nft`,
   naming the vault's owner.
3. **Withdraw.** The owner calls `withdraw-stx`, `withdraw-ft` or
   `withdraw-nft` with a recipient, the vault's next public key and a signature
   made with its current key. The recipient can be any principal.

LM-OTS is a one-time signature scheme: a key that signs two different messages
can be forged. So every withdrawal names the key that replaces the one it
uses, and the owner only ever needs the seed that all their keys are derived
from.

There is no admin, no upgrade path and no recovery. If the seed is lost, so
are the vault's contents.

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
| `vault` | `principal` | The `pq-vault` contract |
| `chain` | `uint` | The chain ID |
| `owner` | `principal` | The vault's owner |
| `nonce` | `uint` | The vault's nonce, from `get-vault` |
| `asset` | `(string-ascii 3)` | `"stx"`, `"ft"` or `"nft"` |
| `token` | `(optional principal)` | The token contract, or `none` for STX |
| `amount` | `uint` | The amount, or the token ID for an NFT |
| `recipient` | `principal` | Who receives the asset |
| `next-key` | `(buff 48)` | The vault's next public key |

[`tests/helpers/lmots.ts`](tests/helpers/lmots.ts) is a small signer that
derives keys from a seed as in RFC 8554 appendix A. It exists for the tests and
is not hardened for use with real funds.

## What a wallet must get right

- **Never sign two different messages with one key.** Store a signed
  withdrawal before broadcasting it. If the transaction is dropped, broadcast
  the same one again rather than signing a new one.
- **A valid signature always uses up the key.** If the vault's balance is too
  low or the token refuses the transfer, the withdrawal returns `(ok false)`,
  nothing is sent, and the vault moves to the next key. Check the result
  rather than assuming that a successful transaction moved funds.
- **A transaction that aborts does not use up the key, but still publishes the
  signature.** This happens if a post-condition fails or the next key is
  malformed. The only safe move is then to submit the same withdrawal again in
  a transaction that will not abort.
- **Call the vault directly.** The vault identifies its owner by
  `contract-caller`, so a call through another contract acts on that
  contract's vault.

## Limitations

- Balances are tracked by the amounts deposited. Tokens that take a fee on
  transfer or change balances on their own are not supported.
- A token contract is trusted with its own token only. Withdrawals let it move
  the amount withdrawn and nothing else.
- Deposits and the owner's vault are public, as is everything else on chain.

## Costs

Measured on simnet at epoch 4.0 with Clarity 6:

| Call | Runtime |
|---|---|
| `register` | 16,000 |
| `deposit-stx` | 14,000 |
| `withdraw-stx` | 900,000 to 1,000,000 |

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
