;; ThunderWall Tier B Plugin: DHCPv4 / BOOTP (UDP)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "dhcp")
  (data (i32.const 16400) "discover")
  (data (i32.const 16416) "offer")
  (data (i32.const 16432) "request")
  (data (i32.const 16448) "ack")
  (data (i32.const 16464) "nak")
  (data (i32.const 16480) "bootp")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $op i32)
    (local $pos i32)
    (local $steps i32)
    (local $opt i32)
    (local $olen i32)
    (local $msg_type i32)
    (local $det_ptr i32)
    (local $det_len i32)

    ;; Require UDP (ip_proto == 17) and >= 240 bytes (236B BOOTP + 4B magic cookie).
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 17))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 240))
      (then (return (i32.const 0))))
    ;; op in {1 (BOOTREQUEST), 2 (BOOTREPLY)}, htype == 1 (Ethernet), hlen == 6, hops <= 16.
    (local.set $op (i32.load8_u (i32.const 24)))
    (if (i32.and (i32.ne (local.get $op) (i32.const 1)) (i32.ne (local.get $op) (i32.const 2)))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.load8_u (i32.const 25)) (i32.const 1))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.load8_u (i32.const 26)) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.gt_u (i32.load8_u (i32.const 27)) (i32.const 16))
      (then (return (i32.const 0))))
    ;; DHCP magic cookie 0x63 0x82 0x53 0x63 at payload offset 236 (mem 260).
    (if (i32.ne (i32.load (i32.const 260)) (i32.const 0x63538263))
      (then (return (i32.const 0))))

    ;; Bounded TLV scan (max 64 options) for option 53 (DHCP Message Type).
    (local.set $pos (i32.const 240))
    (local.set $steps (i32.const 0))
    (local.set $msg_type (i32.const 0))
    (block $done
      (loop $opts
        (br_if $done (i32.ge_u (local.get $steps) (i32.const 64)))
        (br_if $done (i32.ge_u (local.get $pos) (local.get $len)))
        (local.set $opt (i32.load8_u (i32.add (i32.const 24) (local.get $pos))))
        (if (i32.eq (local.get $opt) (i32.const 0))
          (then
            (local.set $pos (i32.add (local.get $pos) (i32.const 1)))
            (local.set $steps (i32.add (local.get $steps) (i32.const 1)))
            (br $opts)))
        (br_if $done (i32.eq (local.get $opt) (i32.const 255)))
        (br_if $done (i32.ge_u (i32.add (local.get $pos) (i32.const 1)) (local.get $len)))
        (local.set $olen (i32.load8_u (i32.add (i32.const 25) (local.get $pos))))
        (br_if $done
          (i32.gt_u
            (i32.add (i32.add (local.get $pos) (i32.const 2)) (local.get $olen))
            (local.get $len)))
        (if (i32.and (i32.eq (local.get $opt) (i32.const 53)) (i32.eq (local.get $olen) (i32.const 1)))
          (then
            (local.set $msg_type (i32.load8_u (i32.add (i32.const 26) (local.get $pos))))
            (if (i32.or (i32.lt_u (local.get $msg_type) (i32.const 1)) (i32.gt_u (local.get $msg_type) (i32.const 8)))
              (then (local.set $msg_type (i32.const 0))))
            (br $done)))
        (local.set $pos (i32.add (i32.add (local.get $pos) (i32.const 2)) (local.get $olen)))
        (local.set $steps (i32.add (local.get $steps) (i32.const 1)))
        (br $opts)))

    (if (i32.eq (local.get $msg_type) (i32.const 1))
      (then (local.set $det_ptr (i32.const 16400)) (local.set $det_len (i32.const 8)))
      (else
        (if (i32.eq (local.get $msg_type) (i32.const 2))
          (then (local.set $det_ptr (i32.const 16416)) (local.set $det_len (i32.const 5)))
          (else
            (if (i32.eq (local.get $msg_type) (i32.const 3))
              (then (local.set $det_ptr (i32.const 16432)) (local.set $det_len (i32.const 7)))
              (else
                (if (i32.eq (local.get $msg_type) (i32.const 5))
                  (then (local.set $det_ptr (i32.const 16448)) (local.set $det_len (i32.const 3)))
                  (else
                    (if (i32.eq (local.get $msg_type) (i32.const 6))
                      (then (local.set $det_ptr (i32.const 16464)) (local.set $det_len (i32.const 3)))
                      (else
                        (if (i32.ne (local.get $msg_type) (i32.const 0))
                          (then (local.set $det_ptr (i32.const 16384)) (local.set $det_len (i32.const 4)))
                          (else (local.set $det_ptr (i32.const 16480)) (local.set $det_len (i32.const 5))))))))))))))

    (i32.store8 (i32.const 8192) (i32.const 1))
    (i32.store8 (i32.const 8193) (i32.const 1))
    (i32.store16 (i32.const 8194) (i32.const 13))
    (i32.store (i32.const 8196) (local.get $msg_type))
    (i32.store8 (i32.const 8200) (i32.const 4))
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 4))
    (i32.store8 (i32.const 8224) (local.get $det_len))
    (memory.copy (i32.const 8225) (local.get $det_ptr) (local.get $det_len))
    (i32.const 1))
)
