;; LM-OTS signature verification (RFC 8554) for the parameter set
;; LMOTS_SHA256_N24_W4 (RFC 9858): SHA-256 truncated to 24 bytes, 51 hash
;; chains of up to 15 steps each.
;;
;; A public key is `type || I || q || K` (48 bytes) and a signature is
;; `type || C || y[0] || ... || y[50]` (1252 bytes), as serialized in RFC 8554.
;;
;; A key must sign only one message. Two signatures from the same key let an
;; attacker forge others.

(define-constant TYPE 0x00000007)
(define-constant PUBLIC_KEY_LEN u48)
(define-constant SIGNATURE_LEN u1252)

;; Domain separators
(define-constant D_PBLC 0x8080)
(define-constant D_MESG 0x8181)

;; Each chain's index, as it appears in the hash input
(define-constant CHAINS (list
  0x0000 0x0001 0x0002 0x0003 0x0004 0x0005 0x0006 0x0007 0x0008 0x0009
  0x000a 0x000b 0x000c 0x000d 0x000e 0x000f 0x0010 0x0011 0x0012 0x0013
  0x0014 0x0015 0x0016 0x0017 0x0018 0x0019 0x001a 0x001b 0x001c 0x001d
  0x001e 0x001f 0x0020 0x0021 0x0022 0x0023 0x0024 0x0025 0x0026 0x0027
  0x0028 0x0029 0x002a 0x002b 0x002c 0x002d 0x002e 0x002f 0x0030 0x0031
  0x0032))

;; Each chain step's index, as it appears in the hash input
(define-constant STEPS (list
  0x00 0x01 0x02 0x03 0x04 0x05 0x06 0x07 0x08 0x09 0x0a 0x0b 0x0c 0x0d 0x0e))

;; SHA-256/192
(define-private (hash (data (buff 1246)))
  (unwrap-panic (as-max-len? (unwrap-panic (slice? (sha256 data) u0 u24)) u24)))

(define-private (add-digits (byte (buff 1)) (sum uint))
  (let ((b (buff-to-uint-be byte)))
    (+ sum (/ b u16) (mod b u16))))

;; RFC 8554 section 4.4: the sum of `15 - digit` over the 48 digits of `q`,
;; shifted left 4 bits and encoded as two bytes.
(define-private (checksum (q (buff 24)))
  (let ((sum (* u16 (- u720 (fold add-digits q u0)))))
    ;; A uint's consensus encoding is a type byte and 16 big-endian bytes.
    (unwrap-panic (as-max-len?
      (unwrap-panic (slice? (unwrap-panic (to-consensus-buff? sum)) u15 u17))
      u2))))

;; The functions below avoid passing the signature around, because the cost
;; of using a value grows with its size. `map` takes every argument as a list,
;; so `candidate-key` gives it one copy of `iq` and one slice of the signature
;; for each chain.

(define-private (repeat-iq (iq (buff 20)))
  (list
    iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq
    iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq
    iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq iq))

;; The signature's `y[0]` to `y[50]`
(define-private (split-ys (sig (buff 1252)))
  (list
    (slice? sig u28 u52) (slice? sig u52 u76) (slice? sig u76 u100)
    (slice? sig u100 u124) (slice? sig u124 u148) (slice? sig u148 u172)
    (slice? sig u172 u196) (slice? sig u196 u220) (slice? sig u220 u244)
    (slice? sig u244 u268) (slice? sig u268 u292) (slice? sig u292 u316)
    (slice? sig u316 u340) (slice? sig u340 u364) (slice? sig u364 u388)
    (slice? sig u388 u412) (slice? sig u412 u436) (slice? sig u436 u460)
    (slice? sig u460 u484) (slice? sig u484 u508) (slice? sig u508 u532)
    (slice? sig u532 u556) (slice? sig u556 u580) (slice? sig u580 u604)
    (slice? sig u604 u628) (slice? sig u628 u652) (slice? sig u652 u676)
    (slice? sig u676 u700) (slice? sig u700 u724) (slice? sig u724 u748)
    (slice? sig u748 u772) (slice? sig u772 u796) (slice? sig u796 u820)
    (slice? sig u820 u844) (slice? sig u844 u868) (slice? sig u868 u892)
    (slice? sig u892 u916) (slice? sig u916 u940) (slice? sig u940 u964)
    (slice? sig u964 u988) (slice? sig u988 u1012) (slice? sig u1012 u1036)
    (slice? sig u1036 u1060) (slice? sig u1060 u1084) (slice? sig u1084 u1108)
    (slice? sig u1108 u1132) (slice? sig u1132 u1156) (slice? sig u1156 u1180)
    (slice? sig u1180 u1204) (slice? sig u1204 u1228) (slice? sig u1228 u1252)))

;; One step of a chain. The hash is written out rather than calling `hash`,
;; which would add a fifth to the cost of a step.
(define-private (chain-step (j (buff 1)) (acc {prefix: (buff 22), tmp: (buff 24)}))
  {prefix: (get prefix acc),
   tmp: (unwrap-panic (as-max-len?
     (unwrap-panic (slice? (sha256 (concat (get prefix acc) j (get tmp acc))) u0 u24))
     u24))})

;; Finish chain `i` from the signature's `y[i]`. `digit` is the hex digit of
;; the message hash that says how many steps the signer already took.
(define-private (chain
    (i (buff 2)) (iq (buff 20)) (digit (string-ascii 1)) (y (optional (buff 1252))))
  (get tmp (fold chain-step
    ;; `slice?` returns `none` for digit 15, where no steps remain
    (default-to (list) (slice? STEPS (unwrap-panic (index-of? "0123456789abcdef" digit)) u15))
    {prefix: (concat iq i), tmp: (unwrap-panic (as-max-len? (unwrap-panic y) u24))})))

(define-private (append-z (z (buff 24)) (zs (buff 1224)))
  (unwrap-panic (as-max-len? (concat zs z) u1224)))

;; The `K` that would make `sig` a valid signature of `message` under the key
;; identifiers `iq` (`I || q`): RFC 8554 algorithm 4b. Returns `none` if an
;; argument is malformed.
(define-read-only (candidate-key (iq (buff 20)) (message (buff 1024)) (sig (buff 1252)))
  (if (and (is-eq (len iq) u20)
           (is-eq (len sig) SIGNATURE_LEN)
           (is-eq (slice? sig u0 u4) (some TYPE)))
    (let ((c (unwrap-panic (as-max-len? (unwrap-panic (slice? sig u4 u28)) u24)))
          (q (hash (concat iq D_MESG c message)))
          ;; "0x" and 52 hex digits: one for each chain, then a digit of padding
          (digits (unwrap-panic (to-ascii? (concat q (checksum q)))))
          (zs (map chain CHAINS (repeat-iq iq) (unwrap-panic (slice? digits u2 u53)) (split-ys sig))))
      (some (hash (concat iq D_PBLC (fold append-z zs 0x)))))
    none))

(define-read-only (is-public-key (key (buff 48)))
  (and (is-eq (len key) PUBLIC_KEY_LEN)
       (is-eq (slice? key u0 u4) (some TYPE))))

(define-read-only (verify (key (buff 48)) (message (buff 1024)) (sig (buff 1252)))
  (and (is-public-key key)
       (is-eq
         (candidate-key
           (unwrap-panic (as-max-len? (unwrap-panic (slice? key u4 u24)) u20)) message sig)
         (some (unwrap-panic (as-max-len? (unwrap-panic (slice? key u24 u48)) u24))))))
