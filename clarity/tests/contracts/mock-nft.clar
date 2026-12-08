(impl-trait 'SP2PABAF9FTAJYNFZH93XENAJ8FVY99RRM50D2JG9.nft-trait.nft-trait)

(define-non-fungible-token mock uint)

(define-public (mint (id uint) (recipient principal))
  (nft-mint? mock id recipient))

(define-public (transfer (id uint) (sender principal) (recipient principal))
  (begin
    (asserts! (is-eq tx-sender sender) (err u4))
    (nft-transfer? mock id sender recipient)))

(define-read-only (get-last-token-id) (ok u0))
(define-read-only (get-token-uri (id uint)) (ok none))
(define-read-only (get-owner (id uint)) (ok (nft-get-owner? mock id)))
