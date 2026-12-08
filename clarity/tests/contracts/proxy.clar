;; Forwards calls to the vault, so that the vault's caller is this contract
;; rather than the transaction's sender.

(define-public (register (key (buff 48)))
  (contract-call? .pq-vault register key))

(define-public (withdraw-stx (amount uint) (recipient principal) (next-key (buff 48)) (sig (buff 1252)))
  (contract-call? .pq-vault withdraw-stx amount recipient next-key sig))
