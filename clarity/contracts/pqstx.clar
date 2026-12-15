;; pqSTX: a vault for STX, fungible tokens and NFTs whose withdrawals need a
;; hash-based signature (see `lms.clar`) in addition to the owner's ordinary
;; transaction signature.
;;
;; STX in a vault are represented by the SIP-010 token pqSTX, minted to the
;; owner on deposit and burned on withdrawal. SIP-010's `transfer` always
;; fails, since it would move the STX behind the token without the hash-based
;; signature. `transfer-stx` takes one, and moves pqSTX to another vault.
;; `transfer-ft` and `transfer-nft` do the same for the other assets.
;;
;; A vault belongs to the principal that registered it and holds one public
;; key at a time. The key is the root of a tree whose leaves are one-time
;; keys. Every withdrawal, and every transfer to another vault, is signed with
;; a leaf. The vault keeps the number of the first leaf it still accepts, and
;; takes that leaf or any after it, so it never takes one leaf twice.
;;
;; A signature may name a key that replaces the vault's key, and one made
;; with the key's last leaf must. `rotate-key` replaces the key and does
;; nothing else.
;;
;; A valid signature uses up its leaf even if the asset then fails to move,
;; because the signature is public from then on and the leaf must not sign
;; anything else. Such a call returns `(ok false)`.
;;
;; Withdrawing a token calls its contract as this contract. The allowances
;; stop that call from moving any other asset, but not from doing whatever
;; else this contract's principal is allowed to do elsewhere, such as approving
;; a spender on a token that supports approvals. Anyone can withdraw from any
;; token contract, so such tokens are not safe here.
;;
;; There is no admin and no way to upgrade. A vault whose key is lost cannot
;; be recovered.
;;
;; # NOTES FOR WALLET DEVELOPERS
;;
;; The contract takes any well-formed key, so none of this is enforced. But a
;; wallet that departs from it cannot recover a vault another wallet opened.
;;
;; ## Keys
;;
;; - A key is an LMS public key. Its type sets the height of its tree: 5, 10,
;;   15, 20 or 25, for 32 to 33,554,432 signatures. Making a key takes work in
;;   proportion to its leaves.
;; - Use height 5 unless there is a reason not to. The contract takes any of
;;   the heights, but 5 gives the smallest signature, and a key that runs out
;;   after 32 signatures keeps the wallet's key replacement in regular use.
;; - The vault counts the keys it has replaced in `key-index`, and `leaf` is
;;   the first leaf of its key that it still accepts. `get-vault` returns
;;   both.
;; - Do not wait for the last leaf to replace a key. Replace it while at
;;   least 5 to 10 leaves are left. Spare leaves let a wallet skip ahead when
;;   a transaction aborts or an earlier signature may still be pending, and
;;   after the last leaf there is nothing to skip to.
;;
;; ## Derivation path
;;
;; - A key and all its leaves come from one seed. The seed is a hash of a
;;   secp256k1 signature of the message `pqSTX`.
;; - The key that signs it is at `m/5757'/20561'/0'/<account>'/<key_index>'`,
;;   with all five components hardened.
;; - `20561` is `0x5051`, ASCII for `PQ`, and scheme `0` is pqSTX. See the
;;   draft SIP "Post-quantum Stacks [Phase 1]" (stacksgov/sips pull request
;;   287).
;; - `account` identifies the user's account. `key_index` is the vault's
;;   `key-index`: 0 for the key the vault is registered with, 1 for the key
;;   that replaces it, and so on.
;; - To recover a vault from a seed phrase, read `key-index` and `leaf`, sign
;;   `pqSTX` at that `key_index`, and go on from that leaf.
;; - Use this key for nothing else and never export its public key. Whoever
;;   can turn that public key into the private key can sign `pqSTX` too.
;;
;; ## Signature format
;;
;; - Hash the 65-byte recoverable signature in VRS order: the recovery ID,
;;   then `r`, then `s`. SIP-005 gives a transaction signature in this order.
;; - A signer that returns RSV, the order `secp256k1-recover?` takes, needs
;;   reordering first.
;; - `s` must be the lower of its two possible values, as SIP-005 requires.
;; - A wallet that lowers `s` itself must also flip the low bit of the
;;   recovery ID.
;;
;; ## Determinism
;;
;; - The same secp256k1 key and message must give the same signature every
;;   time, or the seed cannot be derived again and the vault is lost.
;; - Generate the nonce as in RFC 6979, with no additional entropy.
;; - The Stacks Ledger app, stacks.js and stacks-core all did so when this was
;;   written, but no SIP requires it and a verifier cannot check it.
;; - Before registering a vault, sign twice and compare.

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

;; `key-index` counts the keys this vault has replaced, and `leaf` is the first
;; leaf of `key` that may still sign
(define-map vaults principal {key: (buff 48), key-index: uint, leaf: uint})
(define-map ft-balances {owner: principal, token: principal} uint)
(define-map nft-owners {token: principal, id: uint} principal)

(define-read-only (get-vault (owner principal))
  (map-get? vaults owner))

(define-read-only (get-ft-balance (owner principal) (token principal))
  (default-to u0 (map-get? ft-balances {owner: owner, token: token})))

(define-read-only (get-nft-owner (token principal) (id uint))
  (map-get? nft-owners {token: token, id: id}))

;; The bytes the owner signs to authorize a withdrawal. `asset` is "stx", "ft"
;; or "nft", `token` is the token contract (`none` for STX), and `amount` is
;; the token ID for an NFT. `next-key` is the key that replaces the vault's
;; key, or `none` to keep it.
;;
;; `key-index` is the vault's current key index. A signature names its leaf,
;; so the message needs no nonce, but without the key index a signature would
;; pass again if the vault ever returned to the key that made it.
(define-read-only (withdrawal-message
    (owner principal) (key-index uint) (asset (string-ascii 3)) (token (optional principal))
    (amount uint) (recipient principal) (next-key (optional (buff 48))))
  (unwrap-panic (to-consensus-buff?
    {vault: current-contract, chain: chain-id, owner: owner, key-index: key-index, asset: asset,
     token: token, amount: amount, recipient: recipient, next-key: next-key})))

;; The bytes the sender signs to authorize a transfer to another vault. `asset`,
;; `token`, `amount` and `next-key` are as for a withdrawal, `memo` is `none`
;; for an NFT, and `key-index` is the current key index of the sender's vault.
;; The fields differ from a withdrawal's, so a signature over one never passes
;; for the other.
(define-read-only (transfer-message
    (sender principal) (key-index uint) (asset (string-ascii 3)) (token (optional principal))
    (amount uint) (recipient principal) (memo (optional (buff 34)))
    (next-key (optional (buff 48))))
  (unwrap-panic (to-consensus-buff?
    {vault: current-contract, chain: chain-id, sender: sender, key-index: key-index, asset: asset,
     token: token, amount: amount, recipient: recipient, memo: memo, next-key: next-key})))

;; The bytes the owner signs to replace their vault's key with `next-key` and
;; do nothing else. Its fields differ from those of the other messages too.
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

;; Open the caller's vault. The key cannot be replaced except with a signature
;; made with it.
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

;; Check the caller's signature over `message` and use up the leaf that made
;; it. Replace the key if `next-key` is given. `vault` is the caller's vault,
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

;; Check the caller's signature over a withdrawal and use up its leaf.
(define-private (use-leaf-to-withdraw
    (asset (string-ascii 3)) (token (optional principal)) (amount uint) (recipient principal)
    (next-key (optional (buff 48))) (sig (buff 1860)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED)))
    (use-leaf vault
      (withdrawal-message
        contract-caller (get key-index vault) asset token amount recipient next-key)
      next-key sig)))

;; Check the caller's signature over a transfer from their vault and use up
;; its leaf.
(define-private (use-leaf-to-transfer
    (asset (string-ascii 3)) (token (optional principal)) (amount uint) (sender principal)
    (recipient principal) (memo (optional (buff 34))) (next-key (optional (buff 48)))
    (sig (buff 1860)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED)))
    (asserts! (is-eq sender contract-caller) ERR_NOT_OWNER)
    (use-leaf vault
      (transfer-message sender (get key-index vault) asset token amount recipient memo next-key)
      next-key sig)))

;; Replace the caller's key with `next-key`. The signature is made with the
;; current key, over `rotation-message`.
(define-public (rotate-key (next-key (buff 48)) (sig (buff 1860)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED)))
    (use-leaf vault
      (rotation-message contract-caller (get key-index vault) next-key) (some next-key) sig)))

;; The withdrawals return `(ok true)` if the asset was sent and `(ok false)`
;; if the signature was valid but the caller's balance or the transfer fell
;; short. Either way the leaf has been used up.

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

;; The transfers move an asset from the caller's vault to another vault. They
;; take the arguments of the SIP-010 or SIP-009 `transfer`, then the next key
;; and the signature as a withdrawal does. `sender` must be the caller. The
;; asset stays in this contract, and the token contract is not called.
;;
;; They return `(ok true)` if the asset moved and `(ok false)` if the signature
;; was valid but the recipient has no vault, the recipient is the sender, the
;; amount is zero or the sender does not have the asset. Either way the leaf
;; has been used up.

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
