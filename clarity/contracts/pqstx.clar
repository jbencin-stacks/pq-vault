;; pqSTX: a vault for STX, fungible tokens and NFTs whose withdrawals need a
;; hash-based one-time signature (see `lmots.clar`) in addition to the owner's
;; ordinary transaction signature.
;;
;; STX in a vault are represented by the SIP-010 token pqSTX, minted to the
;; owner on deposit and burned on withdrawal. SIP-010's `transfer` always
;; fails, since it would move the STX behind the token without the one-time
;; signature. `transfer-stx` takes one, and moves pqSTX to another vault.
;; `transfer-ft` and `transfer-nft` do the same for the other assets.
;;
;; A vault belongs to the principal that registered it and holds one public
;; key at a time. Every withdrawal, and every transfer to another vault, is
;; signed with the current key and names the key that replaces it, so no key
;; signs twice.
;;
;; A valid signature replaces the key even if the asset then fails to move,
;; because the signature is public from then on and the key must not sign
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
;; # Notes for wallet developers
;;
;; The contract takes any well-formed key, so none of this is enforced. But a
;; wallet that departs from it cannot recover a vault another wallet opened.
;;
;; ## Derivation path
;;
;; - A vault's keys all come from one seed. The seed is a hash of a secp256k1
;;   signature of the message `pqSTX`.
;; - The key that signs it is at `m/5757'/20561'/0'/<account>'/<key_index>'`,
;;   with all five components hardened.
;; - `20561` is `0x5051`, ASCII for `PQ`, and scheme `0` is pqSTX. See the
;;   draft SIP "Post-quantum Stacks [Phase 1]" (stacksgov/sips pull request
;;   287).
;; - `account` identifies the user's account. `key_index` selects a signing
;;   key within it, and so a seed.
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
;; - The same key and message must give the same signature every time, or the
;;   seed cannot be derived again and the vault is lost.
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

(define-constant MAX_UINT u340282366920938463463374607431768211455)

(define-fungible-token pqstx)

;; `nonce` counts the keys this vault has used up
(define-map vaults principal {key: (buff 48), nonce: uint})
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
;; the token ID for an NFT. `nonce` is the vault's current nonce.
(define-read-only (withdrawal-message
    (owner principal) (nonce uint) (asset (string-ascii 3)) (token (optional principal))
    (amount uint) (recipient principal) (next-key (buff 48)))
  (unwrap-panic (to-consensus-buff?
    {vault: current-contract, chain: chain-id, owner: owner, nonce: nonce, asset: asset,
     token: token, amount: amount, recipient: recipient, next-key: next-key})))

;; The bytes the sender signs to authorize a transfer to another vault. `asset`,
;; `token` and `amount` are as for a withdrawal, `memo` is `none` for an NFT,
;; and `nonce` is the current nonce of the sender's vault. The fields differ
;; from a withdrawal's, so a signature over one never passes for the other.
(define-read-only (transfer-message
    (sender principal) (nonce uint) (asset (string-ascii 3)) (token (optional principal))
    (amount uint) (recipient principal) (memo (optional (buff 34))) (next-key (buff 48)))
  (unwrap-panic (to-consensus-buff?
    {vault: current-contract, chain: chain-id, sender: sender, nonce: nonce, asset: asset,
     token: token, amount: amount, recipient: recipient, memo: memo, next-key: next-key})))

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

;; Open the caller's vault. The key cannot be replaced except by a withdrawal
;; or a transfer.
(define-public (register (key (buff 48)))
  (begin
    (asserts! (contract-call? .lmots is-public-key key) ERR_INVALID_KEY)
    (asserts! (map-insert vaults contract-caller {key: key, nonce: u0}) ERR_ALREADY_REGISTERED)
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

;; Check the caller's signature over `message` and replace their key. `vault`
;; is the caller's vault, and `message` must cover its nonce and `next-key`.
(define-private (replace-key
    (vault {key: (buff 48), nonce: uint}) (message (buff 1024)) (next-key (buff 48))
    (sig (buff 1252)))
  (let ((key (get key vault)))
    (asserts! (and (contract-call? .lmots is-public-key next-key) (not (is-eq next-key key)))
      ERR_INVALID_KEY)
    (asserts! (contract-call? .lmots verify key message sig) ERR_INVALID_SIGNATURE)
    (map-set vaults contract-caller {key: next-key, nonce: (+ (get nonce vault) u1)})
    (ok true)))

;; Check the caller's signature over a withdrawal and replace their key.
(define-private (use-key
    (asset (string-ascii 3)) (token (optional principal)) (amount uint) (recipient principal)
    (next-key (buff 48)) (sig (buff 1252)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED)))
    (replace-key vault
      (withdrawal-message contract-caller (get nonce vault) asset token amount recipient next-key)
      next-key sig)))

;; Check the caller's signature over a transfer from their vault and replace
;; their key.
(define-private (use-key-to-transfer
    (asset (string-ascii 3)) (token (optional principal)) (amount uint) (sender principal)
    (recipient principal) (memo (optional (buff 34))) (next-key (buff 48)) (sig (buff 1252)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED)))
    (asserts! (is-eq sender contract-caller) ERR_NOT_OWNER)
    (replace-key vault
      (transfer-message sender (get nonce vault) asset token amount recipient memo next-key)
      next-key sig)))

;; The withdrawals return `(ok true)` if the asset was sent and `(ok false)`
;; if the signature was valid but the caller's balance or the transfer fell
;; short. Either way the key has been replaced.

(define-public (withdraw-stx
    (amount uint) (recipient principal) (next-key (buff 48)) (sig (buff 1252)))
  (let ((owner contract-caller)
        (balance (ft-get-balance pqstx owner)))
    (try! (use-key "stx" none amount recipient next-key sig))
    (let ((sent (and
            (<= amount balance)
            (is-eq (ok true) (as-contract? ((with-stx amount))
              (is-ok (stx-transfer? amount tx-sender recipient))))
            (is-ok (ft-burn? pqstx amount owner)))))
      (print {event: "withdraw-stx", owner: owner, amount: amount, recipient: recipient, sent: sent})
      (ok sent))))

(define-public (withdraw-ft
    (token <ft-trait>) (amount uint) (recipient principal) (next-key (buff 48)) (sig (buff 1252)))
  (let ((owner contract-caller)
        (asset (contract-of token))
        (balance (get-ft-balance owner asset)))
    (try! (use-key "ft" (some asset) amount recipient next-key sig))
    (let ((sent (and
            (<= amount balance)
            (is-eq (ok true) (as-contract? ((with-ft asset "*" amount))
              (is-ok (contract-call? token transfer amount tx-sender recipient none))))
            (map-set ft-balances {owner: owner, token: asset} (- balance amount)))))
      (print {event: "withdraw-ft", owner: owner, token: asset, amount: amount, recipient: recipient, sent: sent})
      (ok sent))))

(define-public (withdraw-nft
    (token <nft-trait>) (id uint) (recipient principal) (next-key (buff 48)) (sig (buff 1252)))
  (let ((owner contract-caller)
        (asset (contract-of token))
        (nft {token: asset, id: id}))
    (try! (use-key "nft" (some asset) id recipient next-key sig))
    (let ((sent (and
            (is-eq (map-get? nft-owners nft) (some owner))
            (is-eq (ok true) (as-contract? ((with-nft asset "*" (list id)))
              (is-ok (contract-call? token transfer id tx-sender recipient))))
            (map-delete nft-owners nft))))
      (print {event: "withdraw-nft", owner: owner, token: asset, id: id, recipient: recipient, sent: sent})
      (ok sent))))

;; The transfers move an asset from the caller's vault to another vault. They
;; take the arguments of the SIP-010 or SIP-009 `transfer`, then the next key
;; and the signature that every use of a key needs. `sender` must be the
;; caller. The asset stays in this contract, and the token contract is not
;; called.
;;
;; They return `(ok true)` if the asset moved and `(ok false)` if the signature
;; was valid but the recipient has no vault, the recipient is the sender, the
;; amount is zero or the sender does not have the asset. Either way the key has
;; been replaced.

(define-public (transfer-stx
    (amount uint) (sender principal) (recipient principal) (memo (optional (buff 34)))
    (next-key (buff 48)) (sig (buff 1252)))
  (begin
    (try! (use-key-to-transfer "stx" none amount sender recipient memo next-key sig))
    (let ((sent (and
            (is-some (map-get? vaults recipient))
            (is-ok (ft-transfer? pqstx amount sender recipient)))))
      (print {event: "transfer-stx", sender: sender, amount: amount, recipient: recipient, memo: memo, sent: sent})
      (ok sent))))

;; Also returns `(ok false)` if the recipient's balance would overflow, which
;; takes a token that reports transfers it did not make.
(define-public (transfer-ft
    (token principal) (amount uint) (sender principal) (recipient principal)
    (memo (optional (buff 34))) (next-key (buff 48)) (sig (buff 1252)))
  (let ((balance (get-ft-balance sender token))
        (credit (get-ft-balance recipient token)))
    (try! (use-key-to-transfer "ft" (some token) amount sender recipient memo next-key sig))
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
    (next-key (buff 48)) (sig (buff 1252)))
  (let ((nft {token: token, id: id}))
    (try! (use-key-to-transfer "nft" (some token) id sender recipient none next-key sig))
    (let ((sent (and
            (is-some (map-get? vaults recipient))
            (not (is-eq sender recipient))
            (is-eq (map-get? nft-owners nft) (some sender))
            (map-set nft-owners nft recipient))))
      (print {event: "transfer-nft", sender: sender, token: token, id: id, recipient: recipient, sent: sent})
      (ok sent))))
