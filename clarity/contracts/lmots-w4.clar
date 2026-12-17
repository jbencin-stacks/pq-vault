;; LM-OTS signature verification (RFC 8554) for the parameter set
;; LMOTS_SHA256_N24_W4 (RFC 9858): SHA-256 truncated to 24 bytes, 51 hash
;; chains of up to 15 steps each.
;;
;; `lmots-w8.clar` verifies LMOTS_SHA256_N24_W8.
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

;; Each chain step's index, as it appears in the hash input, and then the
;; index that marks the end of a chain. One byte each.
(define-constant STEPS 0x000102030405060708090a0b0c0d0e0f)

;; The same indexes from 0x04 on, four to an entry, for `chain-step-4`
(define-constant STEPS_4 (list 0x04050607 0x08090a0b 0x0c0d0e0f))

;; One divisor for each byte of `q`, to split off its high digit
(define-constant SIXTEENS (list
  u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16
  u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16))

;; SHA-256/192. The longest input is `I || q || D_MESG || C` (46 bytes) and a
;; message of the maximum length.
(define-private (hash (data (buff 8238)))
  (unwrap-panic (as-max-len? (unwrap-panic (slice? (sha256 data) u0 u24)) u24)))

;; RFC 8554 section 4.4: the sum of `15 - digit` over the 48 digits of `q`,
;; shifted left 4 bits and encoded as two bytes.
(define-private (checksum (q (buff 24)))
  (let ((bytes (map buff-to-uint-be q))
        ;; A byte is `16 * high + low`, so its two digits add up to
        ;; `byte - 15 * high`.
        (digits (- (fold + bytes u0) (* u15 (fold + (map / bytes SIXTEENS) u0))))
        (sum (* u16 (- u720 digits))))
    ;; A uint's Clarity serialization is a type byte and 16 big-endian bytes.
    (unwrap-panic (as-max-len?
      (unwrap-panic (slice? (unwrap-panic (to-consensus-buff? sum)) u15 u17))
      u2))))

;; One step of a chain. `input` is what the step hashes,
;; `I || q || i || j || tmp`, and `next` is the index of the step after it.
;; Returns what that step hashes.
(define-private (chain-step (next (buff 1)) (input (buff 47)))
  (unwrap-panic (as-max-len?
    (concat
      (unwrap-panic (slice? input u0 u22)) next (unwrap-panic (slice? (sha256 input) u0 u24)))
    u47)))

;; Four steps of a chain at once. `input` is what the first of them hashes
;; and `next` holds the indexes of the four steps after it. Returns what the
;; last of those hashes.
;;
;; The hashes are written out, the first of them innermost, because checking
;; a signature costs about 10% less this way than with a `fold` iteration for
;; each step.
(define-private (chain-step-4 (next (buff 4)) (input (buff 47)))
  (let ((prefix (unwrap-panic (slice? input u0 u22))))
    (unwrap-panic (as-max-len?
      (concat prefix (unwrap-panic (element-at? next u3))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u2))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u1))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u0))
        (unwrap-panic (slice? (sha256 input) u0 u24))
        )) u0 u24)))) u0 u24)))) u0 u24)))
      u47))))

;; Finish chain `i` from the signature's `y[i]`. `digit` is the hex digit of
;; the message hash that says how many steps the signer already took.
;;
;; The steps are taken one at a time up to an index that is one less than a
;; multiple of four, and four at a time from there.
(define-private (chain
    (i (buff 2)) (iq (buff 20)) (digit (string-ascii 1)) (y (optional (buff 1252))))
  (let ((j (unwrap-panic (index-of? "0123456789abcdef" digit)))
        ;; The entry of `STEPS_4` that the single steps lead up to, counted
        ;; from 1
        (entry (/ (+ j u4) u4)))
    (unwrap-panic (slice?
      (fold chain-step-4
        ;; No four steps remain from digit 12 on
        (default-to (list) (slice? STEPS_4 (- entry u1) u3))
        (fold chain-step
          ;; No steps remain for digit 15
          (default-to 0x (slice? STEPS (+ j u1) (* u4 entry)))
          (unwrap-panic (as-max-len?
            (concat iq i (unwrap-panic (element-at? STEPS j)) (unwrap-panic y)) u47))))
      u23 u47))))

(define-private (append-z (z (buff 47)) (zs (buff 192)))
  (unwrap-panic (as-max-len? (concat zs z) u192)))

;; Finish up to eight chains in a row and join their ends. `ys` is the part of
;; the signature that holds their `y` values. `map` stops at the end of its
;; shortest list, so the last three chains can use this too.
;;
;; The chains are handled a few at a time because the cost of using a value
;; grows with its size: this way no chain reads the whole signature, and the
;; ends are joined into short buffers.
(define-private (chain-ends
    (chains (optional (list 51 (buff 2)))) (iq (buff 20)) (digits (optional (string-ascii 54)))
    (ys (optional (buff 1252))))
  (let ((part (unwrap-panic ys)))
    (fold append-z
      (map chain (unwrap-panic chains) (list iq iq iq iq iq iq iq iq) (unwrap-panic digits)
        (list
          (slice? part u0 u24) (slice? part u24 u48) (slice? part u48 u72) (slice? part u72 u96)
          (slice? part u96 u120) (slice? part u120 u144) (slice? part u144 u168)
          (slice? part u168 u192)))
      0x)))

;; The `K` that would make `sig` a valid signature of `message` under the key
;; identifiers `iq` (`I || q`): RFC 8554 algorithm 4b. Returns `none` if an
;; argument is malformed.
(define-read-only (candidate-key (iq (buff 20)) (message (buff 8192)) (sig (buff 1252)))
  (if (and (is-eq (len iq) u20)
           (is-eq (len sig) SIGNATURE_LEN)
           (is-eq (slice? sig u0 u4) (some TYPE)))
    (let ((c (unwrap-panic (as-max-len? (unwrap-panic (slice? sig u4 u28)) u24)))
          (q (hash (concat iq D_MESG c message)))
          ;; "0x" and 52 hex digits: one for each chain, then a digit of padding
          (digits (unwrap-panic (to-ascii? (concat q (checksum q))))))
      (some (hash (concat iq D_PBLC
        (chain-ends (slice? CHAINS u0 u8) iq (slice? digits u2 u10) (slice? sig u28 u220))
        (chain-ends (slice? CHAINS u8 u16) iq (slice? digits u10 u18) (slice? sig u220 u412))
        (chain-ends (slice? CHAINS u16 u24) iq (slice? digits u18 u26) (slice? sig u412 u604))
        (chain-ends (slice? CHAINS u24 u32) iq (slice? digits u26 u34) (slice? sig u604 u796))
        (chain-ends (slice? CHAINS u32 u40) iq (slice? digits u34 u42) (slice? sig u796 u988))
        (chain-ends (slice? CHAINS u40 u48) iq (slice? digits u42 u50) (slice? sig u988 u1180))
        (chain-ends (slice? CHAINS u48 u51) iq (slice? digits u50 u53) (slice? sig u1180 u1252))))))
    none))

(define-read-only (is-public-key (key (buff 48)))
  (and (is-eq (len key) PUBLIC_KEY_LEN)
       (is-eq (slice? key u0 u4) (some TYPE))))

(define-read-only (verify (key (buff 48)) (message (buff 8192)) (sig (buff 1252)))
  (and (is-public-key key)
       (is-eq
         (candidate-key
           (unwrap-panic (as-max-len? (unwrap-panic (slice? key u4 u24)) u20)) message sig)
         (some (unwrap-panic (as-max-len? (unwrap-panic (slice? key u24 u48)) u24))))))
