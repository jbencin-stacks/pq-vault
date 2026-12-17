;; LMS signature verification (RFC 8554) for the parameter sets
;; LMS_SHA256_M24_H5 to LMS_SHA256_M24_H25 (RFC 9858): a Merkle tree of height
;; 5, 10, 15, 20 or 25 over SHA-256 truncated to 24 bytes, whose leaves are
;; LM-OTS keys. Those are of one of two kinds: LMOTS_SHA256_N24_W4 (see
;; `lmots-w4.clar`) or LMOTS_SHA256_N24_W8 (see `lmots-w8.clar`).
;;
;; A public key is `type || otstype || I || T[1]` (48 bytes) and a signature is
;; `q || ots-signature || type || path[0] || ... || path[h-1]`, as serialized
;; in RFC 8554: 1260 + 24h bytes with W4 and 660 + 24h bytes with W8. `type`
;; gives the height `h`, `otstype` the kind of one-time key, `T[1]` is the root
;; of the tree and `q` is the leaf that signed.
;;
;; A leaf must sign only one message. Two signatures from the same leaf let an
;; attacker forge others.

;; `type || otstype` for each height, lowest first: the five with
;; LMOTS_SHA256_N24_W4, then the five with LMOTS_SHA256_N24_W8
(define-constant KEY_TYPES (list
  0x0000000a00000007 0x0000000b00000007 0x0000000c00000007 0x0000000d00000007
  0x0000000e00000007
  0x0000000a00000008 0x0000000b00000008 0x0000000c00000008 0x0000000d00000008
  0x0000000e00000008))

(define-constant PUBLIC_KEY_LEN u48)

;; Where the one-time signature ends in a signature: `q` comes before it
(define-constant OTS_END_W4 u1256)
(define-constant OTS_END_W8 u656)

;; Domain separators
(define-constant D_LEAF 0x8282)
(define-constant D_INTR 0x8383)

;; One level up the tree: RFC 8554 algorithm 6a, step 4. `value` is the hash
;; of node number `node` and `sibling` is the hash of the node beside it.
;; Returns the hash of the node above them, SHA-256/192 of
;; `I || parent || D_INTR || left || right`.
(define-private (parent (i (buff 16)) (node uint) (value (buff 32)) (sibling (buff 1860)))
  (unwrap-panic (slice?
    (sha256 (concat
      i
      ;; The parent's number as four bytes. A uint's Clarity serialization is a
      ;; type byte and 16 big-endian bytes.
      (unwrap-panic (slice? (unwrap-panic (to-consensus-buff? (/ node u2))) u13 u17))
      D_INTR
      (if (is-eq (mod node u2) u1) (concat sibling value) (concat value sibling))))
    u0 u24)))

;; Five levels up the tree, or none if the path has ended. `part` holds the
;; five siblings.
;;
;; Every height is a multiple of five. The path is handled in parts, and the
;; levels are written out, because the cost of using a value grows with its
;; size and a `fold` over the levels costs twice as much.
(define-private (climb-five
    (part (optional (buff 1860))) (state {i: (buff 16), node: uint, value: (buff 32)}))
  (match part siblings
    (let ((i (get i state))
          (node (get node state))
          (v1 (parent i node (get value state) (unwrap-panic (slice? siblings u0 u24))))
          (v2 (parent i (/ node u2) v1 (unwrap-panic (slice? siblings u24 u48))))
          (v3 (parent i (/ node u4) v2 (unwrap-panic (slice? siblings u48 u72))))
          (v4 (parent i (/ node u8) v3 (unwrap-panic (slice? siblings u72 u96)))))
      {i: i, node: (/ node u32),
       value: (parent i (/ node u16) v4 (unwrap-panic (slice? siblings u96 u120)))})
    state))

;; The height of the tree that `key` is the root of, or `none` if `key` is
;; malformed.
(define-read-only (height (key (buff 48)))
  (if (is-eq (len key) PUBLIC_KEY_LEN)
    (match (index-of? KEY_TYPES (unwrap-panic (as-max-len? (unwrap-panic (slice? key u0 u8)) u8)))
      index (some (* u5 (+ (mod index u5) u1)))
      none)
    none))

(define-read-only (is-public-key (key (buff 48)))
  (is-some (height key)))

;; RFC 8554 algorithm 6. Returns the leaf that signed and the number of leaves
;; that `key` has, or `none` if `sig` is not a valid signature of `message`.
(define-read-only (verify (key (buff 48)) (message (buff 8192)) (sig (buff 1860)))
  (let ((h (unwrap! (height key) none))
        (leaves (pow u2 h))
        (q (unwrap! (as-max-len? (unwrap! (slice? sig u0 u4) none) u4) none))
        (leaf (buff-to-uint-be q))
        ;; The last byte of `otstype`. `height` allows only the two kinds.
        (w8 (is-eq (element-at? key u7) (some 0x08)))
        (ots-end (if w8 OTS_END_W8 OTS_END_W4))
        (end (+ ots-end u4 (* u24 h)))
        ;; `type || path`, or nothing if the signature is too short
        (tail (unwrap! (slice? sig ots-end end) none)))
    (asserts!
      (and (is-eq (len sig) end)
           (is-eq (slice? tail u0 u4) (slice? key u0 u4))
           (< leaf leaves))
      none)
    (let ((i (unwrap-panic (as-max-len? (unwrap-panic (slice? key u8 u24)) u16)))
          ;; The one-time signature is sliced out in each branch, because
          ;; giving it a name first costs more.
          (k (unwrap!
            (if w8
              (contract-call? .lmots-w8 candidate-key (concat i q) message
                (unwrap-panic (as-max-len? (unwrap-panic (slice? sig u4 OTS_END_W8)) u652)))
              (contract-call? .lmots-w4 candidate-key (concat i q) message
                (unwrap-panic (as-max-len? (unwrap-panic (slice? sig u4 OTS_END_W4)) u1252))))
            none))
          (node (+ leaves leaf))
          (root (get value (fold climb-five
            (list
              (slice? tail u4 u124) (slice? tail u124 u244) (slice? tail u244 u364)
              (slice? tail u364 u484) (slice? tail u484 u604))
            {i: i, node: node,
             value: (unwrap-panic (slice?
               (sha256 (concat
                 i (unwrap-panic (slice? (unwrap-panic (to-consensus-buff? node)) u13 u17))
                 D_LEAF k))
               u0 u24))}))))
      (if (is-eq (some root) (slice? key u24 u48))
        (some {leaf: leaf, leaves: leaves})
        none))))
