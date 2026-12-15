;; Forwards calls to the vault, so that the vault's caller is this contract
;; rather than the transaction's sender.

(define-public (register (key (buff 48)))
  (contract-call? .pqstx register key))

(define-public (rotate-key (next-key (buff 48)) (sig (buff 1860)))
  (contract-call? .pqstx rotate-key next-key sig))

(define-public (withdraw-stx
    (amount uint) (recipient principal) (next-key (optional (buff 48))) (sig (buff 1860)))
  (contract-call? .pqstx withdraw-stx amount recipient next-key sig))

(define-public (transfer-stx
    (amount uint) (sender principal) (recipient principal) (memo (optional (buff 34)))
    (next-key (optional (buff 48))) (sig (buff 1860)))
  (contract-call? .pqstx transfer-stx amount sender recipient memo next-key sig))
