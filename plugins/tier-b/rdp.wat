;; ThunderWall Tier B Plugin: RDP X.224 Connection Request (TPKT/COTP, TCP)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "rdp")
  (data (i32.const 16400) "x224_neg_req")
  (data (i32.const 16416) "x224_cookie")
  (data (i32.const 16448) "Cookie: mstshash=")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $tpkt_len i32)
    (local $li i32)
    (local $neg_off i32)
    (local $pos i32)
    (local $found_cookie i32)
    (local $aux i32)
    (local $det_ptr i32)
    (local $det_len i32)

    ;; Require TCP (ip_proto == 6) and >= 11 bytes.
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 11))
      (then (return (i32.const 0))))
    ;; TPKT header: version == 3, reserved == 0, BE length == $len.
    (if (i32.ne (i32.load8_u (i32.const 24)) (i32.const 3))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.load8_u (i32.const 25)) (i32.const 0))
      (then (return (i32.const 0))))
    (local.set $tpkt_len
      (i32.or
        (i32.shl (i32.load8_u (i32.const 26)) (i32.const 8))
        (i32.load8_u (i32.const 27))))
    (if (i32.ne (local.get $tpkt_len) (local.get $len))
      (then (return (i32.const 0))))

    ;; COTP Connection Request (CR): li >= 6, 5 + li == tpkt_len, (pdu & 0xf0) == 0xe0, dst_ref == 0.
    (local.set $li (i32.load8_u (i32.const 28)))
    (if (i32.lt_u (local.get $li) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.add (i32.const 5) (local.get $li)) (local.get $tpkt_len))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.and (i32.load8_u (i32.const 29)) (i32.const 0xf0)) (i32.const 0xe0))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.load16_u (i32.const 30)) (i32.const 0))
      (then (return (i32.const 0))))

    ;; Prefer trailing 8-byte RDP_NEG_REQ ([0x01, 0x00, 0x08, 0x00, requestedProtocols: u32 LE]).
    (if (i32.ge_u (local.get $tpkt_len) (i32.const 19))
      (then
        (local.set $neg_off (i32.add (i32.const 24) (i32.sub (local.get $tpkt_len) (i32.const 8))))
        (if (i32.eq (i32.load (local.get $neg_off)) (i32.const 0x00080001))
          (then
            (local.set $aux (i32.load (i32.add (local.get $neg_off) (i32.const 4))))
            (local.set $det_ptr (i32.const 16400))
            (local.set $det_len (i32.const 12))
            (i32.store8 (i32.const 8192) (i32.const 1))
            (i32.store8 (i32.const 8193) (i32.const 1))
            (i32.store16 (i32.const 8194) (i32.const 12))
            (i32.store (i32.const 8196) (local.get $aux))
            (i32.store8 (i32.const 8200) (i32.const 3))
            (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 3))
            (i32.store8 (i32.const 8224) (local.get $det_len))
            (memory.copy (i32.const 8225) (local.get $det_ptr) (local.get $det_len))
            (return (i32.const 1))))))

    ;; Fallback: bounded scan for "Cookie: mstshash=" (17 bytes) in payload[11..tpkt_len].
    (local.set $pos (i32.const 11))
    (local.set $found_cookie (i32.const 0))
    (block $done
      (loop $scan
        (br_if $done (i32.gt_u (i32.add (local.get $pos) (i32.const 17)) (local.get $tpkt_len)))
        (if (i32.and
              (i32.and
                (i64.eq
                  (i64.load (i32.add (i32.const 24) (local.get $pos)))
                  (i64.load (i32.const 16448)))
                (i64.eq
                  (i64.load (i32.add (i32.const 32) (local.get $pos)))
                  (i64.load (i32.const 16456))))
              (i32.eq
                (i32.load8_u (i32.add (i32.const 40) (local.get $pos)))
                (i32.const 0x3d))) ;; '='
          (then
            (local.set $found_cookie (i32.const 1))
            (br $done)))
        (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
        (br $scan)))

    (if (i32.eqz (local.get $found_cookie))
      (then (return (i32.const 0))))

    (i32.store8 (i32.const 8192) (i32.const 1))
    (i32.store8 (i32.const 8193) (i32.const 1))
    (i32.store16 (i32.const 8194) (i32.const 12))
    (i32.store (i32.const 8196) (i32.const 0))
    (i32.store8 (i32.const 8200) (i32.const 3))
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 3))
    (i32.store8 (i32.const 8224) (i32.const 11))
    (memory.copy (i32.const 8225) (i32.const 16416) (i32.const 11))
    (i32.const 1))
)
