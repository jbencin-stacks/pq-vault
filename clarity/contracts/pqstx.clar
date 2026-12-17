;; pqSTX: a vault for STX, fungible tokens and NFTs. Taking an asset out of a
;; vault needs a hash-based signature (see `lms.clar`) as well as the owner's
;; ordinary transaction signature.
;;
;; - A vault belongs to the principal that registered it and holds one key at
;;   a time: the root of a tree whose leaves are one-time keys.
;; - Each withdrawal, transfer to another vault and `rotate-key` is signed
;;   with a leaf. The vault stores `leaf`, the first leaf it still accepts.
;;   It takes leaf `q` if `q >= leaf`, then sets `leaf` to `q + 1`.
;; - A signature may name a key that replaces the vault's key, and one made
;;   with the key's last leaf must.
;; - A valid signature uses up its leaf even if the asset then fails to move,
;;   because the signature is now public. Such a call returns `(ok false)`.
;; - STX in a vault are the SIP-010 token pqSTX. SIP-010's `transfer` always
;;   fails, since it takes no hash-based signature. Use `transfer-stx`.
;; - A withdrawal calls the token contract as this contract. The allowances
;;   stop it from moving any other asset, but not from, say, approving a
;;   spender on another token. Tokens with approvals are not safe here.
;; - There is no admin, no upgrade and no recovery of a vault whose key is
;;   lost.
;;
;; # NOTES FOR WALLET DEVELOPERS
;;
;; The contract takes any well-formed key, so none of this is enforced. But a
;; wallet that departs from it cannot recover a vault another wallet opened.
;;
;; ## Choosing and replacing keys
;;
;; - A key is an LMS public key. Its LMS type sets the height `h` of its
;;   tree: 5, 10, 15, 20 or 25, for `2^h` signatures, from 32 to 33,554,432.
;; - Its LM-OTS type sets the width `w` of its one-time keys: 4 or 8, the
;;   bits of the message hash that each hash chain signs. A signature is
;;   `1260 + 24h` bytes at width 4 and `660 + 24h` at width 8. Width 8 takes
;;   about three times the runtime to verify, and about eight times the
;;   hashing in the wallet.
;; - Use height 5 and width 4 unless there is a reason not to. A key that
;;   runs out after 32 signatures keeps the wallet's key replacement in
;;   regular use.
;; - The key that replaces a key can have another height or width.
;; - Replace a key while at least 5 to 10 leaves are left, not at the last
;;   leaf. Spare leaves let a wallet skip ahead when a transaction aborts or
;;   an earlier signature may still be pending.
;;
;; ## Deriving a key
;;
;; 1. Read `key`, `key-index` and `leaf` from `get-vault`. Use 0 for
;;    `key-index` and `leaf` if the vault is not registered yet.
;; 2. Take the secp256k1 key at `m/5757'/20561'/0'/<account>'/<key_index>'`,
;;    with all components hardened.
;; 3. Sign `pqSTX` with it as a text message, the way stacks.js and the
;;    Stacks Ledger app sign text. They hash a fixed prefix and the length
;;    of the text before the text itself, so the digest is
;;    `SHA256("\x17Stacks Signed Message:\n" || 0x05 || "pqSTX")`.
;; 4. Hash with `SHAKE256(input, 320)`, where `input` is the Clarity
;;    serialization of the tuple
;;    `{signature: r || s, types: types, chain: chain, vault: vault,
;;    owner: owner}`. The length is in bits, as in FIPS 202, so the output
;;    is 40 bytes.
;; 5. The first 24 bytes are `SEED` and the last 16 are `I`. They give the
;;    leaves as in RFC 8554 appendix A, where `H` is the first 24 bytes of
;;    SHA-256:
;;    `x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)`.
;; 6. Sign with `leaf` or a later leaf.
;;
;; A wallet that has only the seed phrase recovers a vault the same way.
;;
;; | In the path | Meaning                                              |
;; |-------------|------------------------------------------------------|
;; | `20561`     | `0x5051`, ASCII for `PQ`                             |
;; | `0`         | The scheme, pqSTX                                    |
;; | `account`   | The user's account                                   |
;; | `key_index` | The vault's `key-index`: 0 for the key it registers, |
;; |             | 1 for the key that replaces it, and so on            |
;;
;; | Field        | Type        | Value                                    |
;; |--------------|-------------|------------------------------------------|
;; | `signature`  | `(buff 64)` | `r`, then `s`: 32 bytes each, big-endian |
;; | `types`      | `(buff 8)`  | The first eight bytes of the key: its    |
;; |              |             | LMS type, then its LM-OTS type           |
;; | `chain`      | `uint`      | The chain ID, as `chain-id` gives it     |
;; | `vault`      | `principal` | This contract                            |
;; | `owner`      | `principal` | The vault's owner                        |
;;
;; - Clarity serialization is what `to-consensus-buff?` returns. SIP-005
;;   specifies it, and the signed messages use it too.
;; - The chain, contract and owner give every vault a tree of its own.
;;   Without them one leaf would sign a different message for each vault.
;; - `types` gives every kind of tree secrets of its own. Without it two
;;   trees of different heights or widths at one key index would share the
;;   secrets of their leaves. To sign for a vault, take it from the vault's
;;   `key`. For a key that no vault holds yet, it is what that key will
;;   start with.
;; - Treat the signature as a seed. It gives the tree of every vault that
;;   uses its path, on every chain.
;; - Use the secp256k1 key for nothing else and never export its public key:
;;   whoever can turn that public key into the private key can sign `pqSTX`
;;   too.
;; - The path is from the draft SIP "Post-quantum Stacks [Phase 1]"
;;   (stacksgov/sips pull request 287).
;;
;; ## The secp256k1 signature
;;
;; - `s` must be the lower of its two possible values, as SIP-005 requires:
;;   `s = min(s, n - s)`, where `n` is the curve's order.
;; - The recovery ID is not hashed. Signers put it before `r` or after `s`.
;; - The signature must come out the same every time, or the seed cannot be
;;   derived again and the vault is lost. Generate the nonce as in RFC 6979,
;;   with no additional entropy.
;; - No SIP requires that and a verifier cannot check it, though the Stacks
;;   Ledger app, stacks.js and stacks-core did so when this was written.
;;   Before registering a vault, sign twice and compare.
;;
;; ## Test vector
;;
;; The seed phrase is public. Never use it to secure funds.
;;
;; - Seed phrase: `abandon` eleven times, then `about`, with no passphrase
;; - `account` and `key_index`: 0
;; - `r`: `0x406fbe8c7cf738e2052033ce9e066aaa3808d4a56bf327dfe6a47cbfe1bb71be`
;; - `s`: `0x15f792999928b1743bda8678a4bb7cee8aa09e67fbdd3b46097654b50159f2eb`,
;;   which is `n - s` of what RFC 6979 gives
;; - `types`: `0x0000000a00000007`, for height 5 and width 4
;; - `chain`: `u2147483648`
;; - `vault`: `'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM.pqstx`
;; - `owner`: `'ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5`
;; - `SEED`: `0xe7f7022504b3e401890f2403cb1778672fb6d8b8d36bbe99`
;; - `I`: `0x17a6d3e8354e61bf11bed7af3c117117`
;; - Root of the tree of height 5:
;;   `0x4891ddf2850a3fa176d9d87421ff49c1adb62f72f9beca70`

(impl-trait 'SP3FBR2AGK5H9QBDH3EEN6DF8EK8JY7RX8QJ5SVTE.sip-010-trait-ft-standard.sip-010-trait)
(use-trait ft-trait 'SP3FBR2AGK5H9QBDH3EEN6DF8EK8JY7RX8QJ5SVTE.sip-010-trait-ft-standard.sip-010-trait)
(use-trait nft-trait 'SP2PABAF9FTAJYNFZH93XENAJ8FVY99RRM50D2JG9.nft-trait.nft-trait)

(define-constant ERR_ALREADY_REGISTERED (err u100))
(define-constant ERR_NOT_REGISTERED (err u101))
(define-constant ERR_INVALID_KEY (err u102))
(define-constant ERR_INVALID_SIGNATURE (err u103))
(define-constant ERR_NOT_TRANSFERABLE (err u104))
(define-constant ERR_NOT_OWNER (err u105))
(define-constant ERR_LEAF_USED (err u106))
(define-constant ERR_NEXT_KEY_REQUIRED (err u107))

(define-constant MAX_UINT u340282366920938463463374607431768211455)

(define-fungible-token pqstx)

;; `key-index` counts the keys the vault has replaced, and `leaf` is the first
;; leaf of `key` that it still accepts
(define-map vaults principal {key: (buff 48), key-index: uint, leaf: uint})
(define-map ft-balances {owner: principal, token: principal} uint)
(define-map nft-owners {token: principal, id: uint} principal)

(define-read-only (get-vault (owner principal))
  (map-get? vaults owner))

(define-read-only (get-ft-balance (owner principal) (token principal))
  (default-to u0 (map-get? ft-balances {owner: owner, token: token})))

(define-read-only (get-nft-owner (token principal) (id uint))
  (map-get? nft-owners {token: token, id: id}))

;; The bytes the owner signs to authorize a withdrawal.
;;
;; - `key-index` is the vault's current key index. A signature names its leaf,
;;   so the message needs no nonce, but without the key index a signature
;;   would pass again if the vault ever returned to the key that made it.
;; - `asset` is "stx", "ft" or "nft".
;; - `token` is the token contract, or `none` for STX.
;; - `amount` is the token ID for an NFT.
;; - `next-key` is the key that replaces the vault's key, or `none` to keep
;;   it.
(define-read-only (withdrawal-message
    (owner principal) (key-index uint) (asset (string-ascii 3)) (token (optional principal))
    (amount uint) (recipient principal) (next-key (optional (buff 48))))
  (unwrap-panic (to-consensus-buff?
    {vault: current-contract, chain: chain-id, owner: owner, key-index: key-index, asset: asset,
     token: token, amount: amount, recipient: recipient, next-key: next-key})))

;; The bytes the sender signs to authorize a transfer to another vault. The
;; arguments are as for a withdrawal, and `memo` is `none` for an NFT. The
;; fields differ from a withdrawal's, so a signature over one never passes for
;; the other.
(define-read-only (transfer-message
    (sender principal) (key-index uint) (asset (string-ascii 3)) (token (optional principal))
    (amount uint) (recipient principal) (memo (optional (buff 34)))
    (next-key (optional (buff 48))))
  (unwrap-panic (to-consensus-buff?
    {vault: current-contract, chain: chain-id, sender: sender, key-index: key-index, asset: asset,
     token: token, amount: amount, recipient: recipient, memo: memo, next-key: next-key})))

;; The bytes the owner signs to replace their vault's key with `next-key` and
;; do nothing else.
(define-read-only (rotation-message (owner principal) (key-index uint) (next-key (buff 48)))
  (unwrap-panic (to-consensus-buff?
    {vault: current-contract, chain: chain-id, owner: owner, key-index: key-index,
     next-key: next-key})))

;; SIP-010

;; #[allow(unnecessary_public)]
(define-public (transfer
    (amount_ uint) (sender_ principal) (recipient_ principal) (memo_ (optional (buff 34))))
  ERR_NOT_TRANSFERABLE)

(define-read-only (get-name)
  (ok "pqSTX"))

(define-read-only (get-symbol)
  (ok "pqSTX"))

(define-read-only (get-decimals)
  (ok u6))

(define-read-only (get-balance (owner principal))
  (ok (ft-get-balance pqstx owner)))

(define-read-only (get-total-supply)
  (ok (ft-get-supply pqstx)))

(define-read-only (get-token-uri)
  (ok none))

;; Open the caller's vault. Only a signature made with `key` can replace it.
(define-public (register (key (buff 48)))
  (begin
    (asserts! (contract-call? .lms is-public-key key) ERR_INVALID_KEY)
    (asserts! (map-insert vaults contract-caller {key: key, key-index: u0, leaf: u0})
      ERR_ALREADY_REGISTERED)
    (print {event: "register", owner: contract-caller, key: key})
    (ok true)))

(define-public (deposit-stx (amount uint) (owner principal))
  (begin
    (asserts! (is-some (map-get? vaults owner)) ERR_NOT_REGISTERED)
    (try! (stx-transfer? amount tx-sender current-contract))
    (try! (ft-mint? pqstx amount owner))
    (print {event: "deposit-stx", owner: owner, amount: amount})
    (ok true)))

;; A token that takes a fee on transfer or changes balances on its own will not
;; match the amount recorded here.
(define-public (deposit-ft (token <ft-trait>) (amount uint) (owner principal))
  (let ((asset (contract-of token)))
    (asserts! (is-some (map-get? vaults owner)) ERR_NOT_REGISTERED)
    (try! (contract-call? token transfer amount tx-sender current-contract none))
    (map-set ft-balances {owner: owner, token: asset} (+ (get-ft-balance owner asset) amount))
    (print {event: "deposit-ft", owner: owner, token: asset, amount: amount})
    (ok true)))

(define-public (deposit-nft (token <nft-trait>) (id uint) (owner principal))
  (let ((asset (contract-of token)))
    (asserts! (is-some (map-get? vaults owner)) ERR_NOT_REGISTERED)
    (try! (contract-call? token transfer id tx-sender current-contract))
    (map-set nft-owners {token: asset, id: id} owner)
    (print {event: "deposit-nft", owner: owner, token: asset, id: id})
    (ok true)))

;; Check the caller's signature over `message`, use up the leaf that made it,
;; and replace the key if `next-key` is given. `vault` is the caller's vault,
;; and `message` must cover its key index and `next-key`.
(define-private (use-leaf
    (vault {key: (buff 48), key-index: uint, leaf: uint}) (message (buff 1024))
    (next-key (optional (buff 48))) (sig (buff 1860)))
  (let ((key (get key vault)))
    (asserts!
      (match next-key next
        (and (contract-call? .lms is-public-key next) (not (is-eq next key)))
        true)
      ERR_INVALID_KEY)
    (let ((signed (unwrap! (contract-call? .lms verify key message sig) ERR_INVALID_SIGNATURE))
          (leaf (get leaf signed)))
      (asserts! (>= leaf (get leaf vault)) ERR_LEAF_USED)
      (match next-key next
        (let ((key-index (+ (get key-index vault) u1)))
          (print {event: "rotate-key", owner: contract-caller, key: next, key-index: key-index})
          (ok (map-set vaults contract-caller {key: next, key-index: key-index, leaf: u0})))
        (begin
          ;; The last leaf must hand over to a new key, or the vault would be
          ;; left with a key that cannot sign.
          (asserts! (< (+ leaf u1) (get leaves signed)) ERR_NEXT_KEY_REQUIRED)
          (ok (map-set vaults contract-caller (merge vault {leaf: (+ leaf u1)}))))))))

(define-private (use-leaf-to-withdraw
    (asset (string-ascii 3)) (token (optional principal)) (amount uint) (recipient principal)
    (next-key (optional (buff 48))) (sig (buff 1860)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED)))
    (use-leaf vault
      (withdrawal-message
        contract-caller (get key-index vault) asset token amount recipient next-key)
      next-key sig)))

(define-private (use-leaf-to-transfer
    (asset (string-ascii 3)) (token (optional principal)) (amount uint) (sender principal)
    (recipient principal) (memo (optional (buff 34))) (next-key (optional (buff 48)))
    (sig (buff 1860)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED)))
    (asserts! (is-eq sender contract-caller) ERR_NOT_OWNER)
    (use-leaf vault
      (transfer-message sender (get key-index vault) asset token amount recipient memo next-key)
      next-key sig)))

;; Replace the caller's key with `next-key`. The current key signs
;; `rotation-message`.
(define-public (rotate-key (next-key (buff 48)) (sig (buff 1860)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED)))
    (use-leaf vault
      (rotation-message contract-caller (get key-index vault) next-key) (some next-key) sig)))

;; WITHDRAWALS
;;
;; They return `(ok true)` if the asset was sent, and `(ok false)` if the
;; signature was valid but the caller does not have the asset or the token's
;; transfer failed. Either way the leaf has been used up.

(define-public (withdraw-stx
    (amount uint) (recipient principal) (next-key (optional (buff 48))) (sig (buff 1860)))
  (let ((owner contract-caller)
        (balance (ft-get-balance pqstx owner)))
    (try! (use-leaf-to-withdraw "stx" none amount recipient next-key sig))
    (let ((sent (and
            (<= amount balance)
            (is-eq (ok true) (as-contract? ((with-stx amount))
              (is-ok (stx-transfer? amount tx-sender recipient))))
            (is-ok (ft-burn? pqstx amount owner)))))
      (print {event: "withdraw-stx", owner: owner, amount: amount, recipient: recipient, sent: sent})
      (ok sent))))

(define-public (withdraw-ft
    (token <ft-trait>) (amount uint) (recipient principal) (next-key (optional (buff 48)))
    (sig (buff 1860)))
  (let ((owner contract-caller)
        (asset (contract-of token))
        (balance (get-ft-balance owner asset)))
    (try! (use-leaf-to-withdraw "ft" (some asset) amount recipient next-key sig))
    (let ((sent (and
            (<= amount balance)
            (is-eq (ok true) (as-contract? ((with-ft asset "*" amount))
              (is-ok (contract-call? token transfer amount tx-sender recipient none))))
            (map-set ft-balances {owner: owner, token: asset} (- balance amount)))))
      (print {event: "withdraw-ft", owner: owner, token: asset, amount: amount, recipient: recipient, sent: sent})
      (ok sent))))

(define-public (withdraw-nft
    (token <nft-trait>) (id uint) (recipient principal) (next-key (optional (buff 48)))
    (sig (buff 1860)))
  (let ((owner contract-caller)
        (asset (contract-of token))
        (nft {token: asset, id: id}))
    (try! (use-leaf-to-withdraw "nft" (some asset) id recipient next-key sig))
    (let ((sent (and
            (is-eq (map-get? nft-owners nft) (some owner))
            (is-eq (ok true) (as-contract? ((with-nft asset "*" (list id)))
              (is-ok (contract-call? token transfer id tx-sender recipient))))
            (map-delete nft-owners nft))))
      (print {event: "withdraw-nft", owner: owner, token: asset, id: id, recipient: recipient, sent: sent})
      (ok sent))))

;; TRANSFERS TO ANOTHER VAULT
;;
;; - They take the arguments of the SIP-010 or SIP-009 `transfer`, then the
;;   next key and the signature as a withdrawal does. `transfer-ft` and
;;   `transfer-nft` take the token contract first.
;; - `sender` must be the caller.
;; - The asset stays in this contract, and the token contract is not called.
;; - They return `(ok true)` if the asset moved, and `(ok false)` if the
;;   signature was valid but the recipient has no vault, the recipient is the
;;   sender, the amount is zero or the sender does not have the asset. Either
;;   way the leaf has been used up.

(define-public (transfer-stx
    (amount uint) (sender principal) (recipient principal) (memo (optional (buff 34)))
    (next-key (optional (buff 48))) (sig (buff 1860)))
  (begin
    (try! (use-leaf-to-transfer "stx" none amount sender recipient memo next-key sig))
    (let ((sent (and
            (is-some (map-get? vaults recipient))
            (is-ok (ft-transfer? pqstx amount sender recipient)))))
      (print {event: "transfer-stx", sender: sender, amount: amount, recipient: recipient, memo: memo, sent: sent})
      (ok sent))))

;; Also returns `(ok false)` if the recipient's balance would overflow, which
;; takes a token that reports transfers it did not make.
(define-public (transfer-ft
    (token principal) (amount uint) (sender principal) (recipient principal)
    (memo (optional (buff 34))) (next-key (optional (buff 48))) (sig (buff 1860)))
  (let ((balance (get-ft-balance sender token))
        (credit (get-ft-balance recipient token)))
    (try! (use-leaf-to-transfer "ft" (some token) amount sender recipient memo next-key sig))
    (let ((sent (and
            (is-some (map-get? vaults recipient))
            (not (is-eq sender recipient))
            (> amount u0)
            (<= amount balance)
            (<= amount (- MAX_UINT credit))
            (map-set ft-balances {owner: sender, token: token} (- balance amount))
            (map-set ft-balances {owner: recipient, token: token} (+ credit amount)))))
      (print {event: "transfer-ft", sender: sender, token: token, amount: amount, recipient: recipient, memo: memo, sent: sent})
      (ok sent))))

(define-public (transfer-nft
    (token principal) (id uint) (sender principal) (recipient principal)
    (next-key (optional (buff 48))) (sig (buff 1860)))
  (let ((nft {token: token, id: id}))
    (try! (use-leaf-to-transfer "nft" (some token) id sender recipient none next-key sig))
    (let ((sent (and
            (is-some (map-get? vaults recipient))
            (not (is-eq sender recipient))
            (is-eq (map-get? nft-owners nft) (some sender))
            (map-set nft-owners nft recipient))))
      (print {event: "transfer-nft", sender: sender, token: token, id: id, recipient: recipient, sent: sent})
      (ok sent))))
