;; LM-OTS signature verification (RFC 8554) for the parameter set
;; LMOTS_SHA256_N24_W8 (RFC 9858): SHA-256 truncated to 24 bytes, 26 hash
;; chains of up to 255 steps each.
;;
;; `lmots-w4.clar` verifies LMOTS_SHA256_N24_W4. A signature here is about half
;; as long, and takes about eight times as many hashes to make or to verify.
;;
;; A public key is `type || I || q || K` (48 bytes) and a signature is
;; `type || C || y[0] || ... || y[25]` (652 bytes), as serialized in RFC 8554.
;;
;; A key must sign only one message. Two signatures from the same key let an
;; attacker forge others.

(define-constant TYPE 0x00000008)
(define-constant PUBLIC_KEY_LEN u48)
(define-constant SIGNATURE_LEN u652)

;; Domain separators
(define-constant D_PBLC 0x8080)
(define-constant D_MESG 0x8181)

;; Each chain's index, as it appears in the hash input
(define-constant CHAINS (list
  0x0000 0x0001 0x0002 0x0003 0x0004 0x0005 0x0006 0x0007 0x0008 0x0009
  0x000a 0x000b 0x000c 0x000d 0x000e 0x000f 0x0010 0x0011 0x0012 0x0013
  0x0014 0x0015 0x0016 0x0017 0x0018 0x0019))

;; Each chain step's index, as it appears in the hash input, and then the
;; index that marks the end of a chain. One byte each: 0x00 to 0xff.
(define-constant STEPS 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff)

;; The same indexes from 0x08 on, eight to an entry, for `chain-step-8`
(define-constant STEPS_8 (list
  0x08090a0b0c0d0e0f 0x1011121314151617 0x18191a1b1c1d1e1f 0x2021222324252627
  0x28292a2b2c2d2e2f 0x3031323334353637 0x38393a3b3c3d3e3f 0x4041424344454647
  0x48494a4b4c4d4e4f 0x5051525354555657 0x58595a5b5c5d5e5f 0x6061626364656667
  0x68696a6b6c6d6e6f 0x7071727374757677 0x78797a7b7c7d7e7f 0x8081828384858687
  0x88898a8b8c8d8e8f 0x9091929394959697 0x98999a9b9c9d9e9f 0xa0a1a2a3a4a5a6a7
  0xa8a9aaabacadaeaf 0xb0b1b2b3b4b5b6b7 0xb8b9babbbcbdbebf 0xc0c1c2c3c4c5c6c7
  0xc8c9cacbcccdcecf 0xd0d1d2d3d4d5d6d7 0xd8d9dadbdcdddedf 0xe0e1e2e3e4e5e6e7
  0xe8e9eaebecedeeef 0xf0f1f2f3f4f5f6f7 0xf8f9fafbfcfdfeff))

;; SHA-256/192. The longest input is `I || q || D_MESG || C` (46 bytes) and a
;; message of the maximum length.
(define-private (hash (data (buff 8238)))
  (unwrap-panic (as-max-len? (unwrap-panic (slice? (sha256 data) u0 u24)) u24)))

;; RFC 8554 section 4.4: the sum of `255 - digit` over the 24 digits of `q`,
;; encoded as two bytes. A digit is a whole byte.
(define-private (checksum (q (buff 24)))
  ;; A uint's Clarity serialization is a type byte and 16 big-endian bytes.
  (unwrap-panic (as-max-len?
    (unwrap-panic (slice?
      (unwrap-panic (to-consensus-buff? (- u6120 (fold + (map buff-to-uint-be q) u0))))
      u15 u17))
    u2)))

;; One step of a chain. `input` is what the step hashes,
;; `I || q || i || j || tmp`, and `next` is the index of the step after it.
;; Returns what that step hashes.
(define-private (chain-step (next (buff 1)) (input (buff 47)))
  (unwrap-panic (as-max-len?
    (concat
      (unwrap-panic (slice? input u0 u22)) next (unwrap-panic (slice? (sha256 input) u0 u24)))
    u47)))

;; Eight steps of a chain at once. `input` is what the first of them hashes
;; and `next` holds the indexes of the eight steps after it. Returns what the
;; last of those hashes.
;;
;; The hashes are written out, the first of them innermost, because a chain
;; costs about 40% less this way than with a `fold` iteration for each step.
(define-private (chain-step-8 (next (buff 8)) (input (buff 47)))
  (let ((prefix (unwrap-panic (slice? input u0 u22))))
    (unwrap-panic (as-max-len?
      (concat prefix (unwrap-panic (element-at? next u7))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u6))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u5))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u4))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u3))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u2))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u1))
        (unwrap-panic (slice? (sha256 (concat prefix (unwrap-panic (element-at? next u0))
        (unwrap-panic (slice? (sha256 input) u0 u24))
        )) u0 u24)))) u0 u24)))) u0 u24)))) u0 u24))
        )) u0 u24)))) u0 u24)))) u0 u24)))
      u47))))

;; Finish chain `i` from the signature's `y[i]`. `digit` is the byte of the
;; message hash that says how many steps the signer already took, which is
;; also the index of the first step that remains.
;;
;; The steps are taken one at a time up to an index that is one less than a
;; multiple of eight, and eight at a time from there.
(define-private (chain
    (i (buff 2)) (iq (buff 20)) (digit (buff 1)) (y (optional (buff 652))))
  (let ((d (buff-to-uint-be digit))
        ;; The entry of `STEPS_8` that the single steps lead up to, counted
        ;; from 1
        (entry (/ (+ d u8) u8)))
    (unwrap-panic (slice?
      (fold chain-step-8
        ;; No eight steps remain from digit 248 on
        (default-to (list) (slice? STEPS_8 (- entry u1) u31))
        (fold chain-step
          ;; No steps remain for digit 255
          (default-to 0x (slice? STEPS (+ d u1) (* u8 entry)))
          (unwrap-panic (as-max-len? (concat iq i digit (unwrap-panic y)) u47))))
      u23 u47))))

(define-private (append-z (z (buff 47)) (zs (buff 192)))
  (unwrap-panic (as-max-len? (concat zs z) u192)))

;; Finish up to eight chains in a row and join their ends. `ys` is the part of
;; the signature that holds their `y` values. `map` stops at the end of its
;; shortest list, so the last two chains can use this too.
;;
;; The chains are handled a few at a time because the cost of using a value
;; grows with its size: this way no chain reads the whole signature, and the
;; ends are joined into short buffers.
(define-private (chain-ends
    (chains (optional (list 26 (buff 2)))) (iq (buff 20)) (digits (optional (buff 26)))
    (ys (optional (buff 652))))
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
(define-read-only (candidate-key (iq (buff 20)) (message (buff 8192)) (sig (buff 652)))
  (if (and (is-eq (len iq) u20)
           (is-eq (len sig) SIGNATURE_LEN)
           (is-eq (slice? sig u0 u4) (some TYPE)))
    (let ((c (unwrap-panic (as-max-len? (unwrap-panic (slice? sig u4 u28)) u24)))
          (q (hash (concat iq D_MESG c message)))
          ;; One digit for each chain
          (digits (concat q (checksum q))))
      (some (hash (concat iq D_PBLC
        (chain-ends (slice? CHAINS u0 u8) iq (slice? digits u0 u8) (slice? sig u28 u220))
        (chain-ends (slice? CHAINS u8 u16) iq (slice? digits u8 u16) (slice? sig u220 u412))
        (chain-ends (slice? CHAINS u16 u24) iq (slice? digits u16 u24) (slice? sig u412 u604))
        (chain-ends (slice? CHAINS u24 u26) iq (slice? digits u24 u26) (slice? sig u604 u652))))))
    none))

(define-read-only (is-public-key (key (buff 48)))
  (and (is-eq (len key) PUBLIC_KEY_LEN)
       (is-eq (slice? key u0 u4) (some TYPE))))

(define-read-only (verify (key (buff 48)) (message (buff 8192)) (sig (buff 652)))
  (and (is-public-key key)
       (is-eq
         (candidate-key
           (unwrap-panic (as-max-len? (unwrap-panic (slice? key u4 u24)) u20)) message sig)
         (some (unwrap-panic (as-max-len? (unwrap-panic (slice? key u24 u48)) u24))))))
