;; pqSTX: a vault for STX, fungible tokens and NFTs whose withdrawals need a
;; hash-based one-time signature (see `lmots.clar`) in addition to the owner's
;; ordinary transaction signature.
;;
;; STX in a vault are represented by the SIP-010 token pqSTX, minted to the
;; owner on deposit and burned on withdrawal. It cannot be transferred, since a
;; transfer would move the STX behind it without the one-time signature.
;;
;; A vault belongs to the principal that registered it and holds one public
;; key at a time. Every withdrawal is signed with the current key and names
;; the key that replaces it, so no key signs twice.
;;
;; A withdrawal with a valid signature replaces the key even if the transfer
;; then fails, because the signature is public from then on and the key must
;; not sign anything else. Such a withdrawal returns `(ok false)`.
;;
;; Withdrawing a token calls its contract as this contract. The allowances
;; stop that call from moving any other asset, but not from doing whatever
;; else this contract's principal is allowed to do elsewhere, such as approving
;; a spender on a token that supports approvals. Anyone can withdraw from any
;; token contract, so such tokens are not safe here.
;;
;; There is no admin and no way to upgrade. A vault whose key is lost cannot
;; be recovered.

(impl-trait 'SP3FBR2AGK5H9QBDH3EEN6DF8EK8JY7RX8QJ5SVTE.sip-010-trait-ft-standard.sip-010-trait)
(use-trait ft-trait 'SP3FBR2AGK5H9QBDH3EEN6DF8EK8JY7RX8QJ5SVTE.sip-010-trait-ft-standard.sip-010-trait)
(use-trait nft-trait 'SP2PABAF9FTAJYNFZH93XENAJ8FVY99RRM50D2JG9.nft-trait.nft-trait)

(define-constant ERR_ALREADY_REGISTERED (err u100))
(define-constant ERR_NOT_REGISTERED (err u101))
(define-constant ERR_INVALID_KEY (err u102))
(define-constant ERR_INVALID_SIGNATURE (err u103))
(define-constant ERR_NOT_TRANSFERABLE (err u104))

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

;; Open the caller's vault. The key cannot be replaced except by a withdrawal.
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

;; Check the caller's signature over a withdrawal and replace their key.
(define-private (use-key
    (asset (string-ascii 3)) (token (optional principal)) (amount uint) (recipient principal)
    (next-key (buff 48)) (sig (buff 1252)))
  (let ((vault (unwrap! (map-get? vaults contract-caller) ERR_NOT_REGISTERED))
        (key (get key vault))
        (nonce (get nonce vault)))
    (asserts! (and (contract-call? .lmots is-public-key next-key) (not (is-eq next-key key)))
      ERR_INVALID_KEY)
    (asserts!
      (contract-call? .lmots verify key
        (withdrawal-message contract-caller nonce asset token amount recipient next-key) sig)
      ERR_INVALID_SIGNATURE)
    (map-set vaults contract-caller {key: next-key, nonce: (+ nonce u1)})
    (ok true)))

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
