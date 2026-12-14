;; Forwards calls to the vault, so that the vault's caller is this contract
;; rather than the transaction's sender.

(define-public (register (key (buff 48)))
  (contract-call? .pqstx register key))

(define-public (withdraw-stx (amount uint) (recipient principal) (next-key (buff 48)) (sig (buff 1252)))
  (contract-call? .pqstx withdraw-stx amount recipient next-key sig))

(define-public (transfer-stx
    (amount uint) (sender principal) (recipient principal) (memo (optional (buff 34)))
    (next-key (buff 48)) (sig (buff 1252)))
  (contract-call? .pqstx transfer-stx amount sender recipient memo next-key sig))
