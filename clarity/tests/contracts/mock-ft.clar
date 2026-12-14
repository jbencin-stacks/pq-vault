;; A SIP-010 token whose transfers can be made to fail, to take extra tokens
;; from the sender, or to succeed without moving anything.

(impl-trait 'SP3FBR2AGK5H9QBDH3EEN6DF8EK8JY7RX8QJ5SVTE.sip-010-trait-ft-standard.sip-010-trait)

(define-fungible-token mock)

(define-data-var failing bool false)
(define-data-var skim uint u0)
(define-data-var hollow bool false)

(define-public (set-failing (value bool))
  (ok (var-set failing value)))

(define-public (set-skim (amount uint))
  (ok (var-set skim amount)))

(define-public (set-hollow (value bool))
  (ok (var-set hollow value)))

(define-public (mint (amount uint) (recipient principal))
  (ft-mint? mock amount recipient))

(define-public (transfer (amount uint) (sender principal) (recipient principal) (memo (optional (buff 34))))
  (begin
    (asserts! (is-eq tx-sender sender) (err u4))
    (asserts! (not (var-get failing)) (err u500))
    (if (> (var-get skim) u0)
      (try! (ft-transfer? mock (var-get skim) sender current-contract))
      true)
    (if (var-get hollow)
      (ok true)
      (ft-transfer? mock amount sender recipient))))

(define-read-only (get-name) (ok "Mock"))
(define-read-only (get-symbol) (ok "MOCK"))
(define-read-only (get-decimals) (ok u0))
(define-read-only (get-balance (who principal)) (ok (ft-get-balance mock who)))
(define-read-only (get-total-supply) (ok (ft-get-supply mock)))
(define-read-only (get-token-uri) (ok none))
