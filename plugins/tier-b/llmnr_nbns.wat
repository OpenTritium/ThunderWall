;; ThunderWall Tier B Plugin: LLMNR (UDP/5355) & NBNS (UDP/137)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "llmnr")
  (data (i32.const 16400) "nbns")
  (data (i32.const 16416) "query")
  (data (i32.const 16432) "response")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $sp i32)
    (local $dp i32)
    (local $is_llmnr i32)
    (local $qr i32)
    (local $qdcount i32)
    (local $ancount i32)
    (local $label_len i32)
    (local $proto_ptr i32)
    (local $proto_len i32)
    (local $tag i32)
    (local $det_ptr i32)
    (local $det_len i32)

    ;; Require UDP (ip_proto == 17) and >= 15 bytes (12B hdr + len byte + >=1 label byte + tail).
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 17))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 15))
      (then (return (i32.const 0))))

    (local.set $sp (i32.load16_u (i32.const 0)))
    (local.set $dp (i32.load16_u (i32.const 2)))
    (if (i32.or (i32.eq (local.get $sp) (i32.const 5355)) (i32.eq (local.get $dp) (i32.const 5355)))
      (then
        (local.set $is_llmnr (i32.const 1))
        (local.set $proto_ptr (i32.const 16384))
        (local.set $proto_len (i32.const 5))
        (local.set $tag (i32.const 14)))
      (else
        (if (i32.or (i32.eq (local.get $sp) (i32.const 137)) (i32.eq (local.get $dp) (i32.const 137)))
          (then
            (local.set $is_llmnr (i32.const 0))
            (local.set $proto_ptr (i32.const 16400))
            (local.set $proto_len (i32.const 4))
            (local.set $tag (i32.const 15)))
          (else (return (i32.const 0))))))

    (local.set $qr (i32.and (i32.shr_u (i32.load8_u (i32.const 26)) (i32.const 7)) (i32.const 1)))
    (local.set $qdcount
      (i32.or
        (i32.shl (i32.load8_u (i32.const 28)) (i32.const 8))
        (i32.load8_u (i32.const 29))))
    (local.set $ancount
      (i32.or
        (i32.shl (i32.load8_u (i32.const 30)) (i32.const 8))
        (i32.load8_u (i32.const 31))))

    (if (i32.eqz (local.get $qr))
      (then
        (if (i32.or (i32.eq (local.get $qdcount) (i32.const 0)) (i32.gt_u (local.get $qdcount) (i32.const 16)))
          (then (return (i32.const 0))))
        (local.set $det_ptr (i32.const 16416))
        (local.set $det_len (i32.const 5)))
      (else
        (if (i32.and
              (i32.or (i32.eq (local.get $qdcount) (i32.const 0)) (i32.gt_u (local.get $qdcount) (i32.const 16)))
              (i32.eq (local.get $ancount) (i32.const 0)))
          (then (return (i32.const 0))))
        (local.set $det_ptr (i32.const 16432))
        (local.set $det_len (i32.const 8))))

    ;; First DNS label length at offset 12 (mem 36): 1..=63 and strictly within payload.
    (local.set $label_len (i32.load8_u (i32.const 36)))
    (if (i32.or (i32.eq (local.get $label_len) (i32.const 0)) (i32.gt_u (local.get $label_len) (i32.const 63)))
      (then (return (i32.const 0))))
    (if (i32.ge_u (i32.add (i32.const 13) (local.get $label_len)) (local.get $len))
      (then (return (i32.const 0))))
    ;; NBNS queries always use 32-byte first-level encoded NetBIOS name (RFC 1002).
    (if (i32.and (i32.eqz (local.get $is_llmnr)) (i32.eqz (local.get $qr)))
      (then
        (if (i32.ne (local.get $label_len) (i32.const 32))
          (then (return (i32.const 0))))))

    (i32.store8 (i32.const 8192) (i32.const 1))
    (i32.store8 (i32.const 8193) (i32.const 1))
    (i32.store16 (i32.const 8194) (local.get $tag))
    (i32.store (i32.const 8196) (local.get $qdcount))
    (i32.store8 (i32.const 8200) (local.get $proto_len))
    (memory.copy (i32.const 8201) (local.get $proto_ptr) (local.get $proto_len))
    (i32.store8 (i32.const 8224) (local.get $det_len))
    (memory.copy (i32.const 8225) (local.get $det_ptr) (local.get $det_len))
    (i32.const 1))
)
