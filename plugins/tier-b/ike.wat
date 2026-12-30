;; ThunderWall Tier B Plugin: Plaintext IKEv1/IKEv2 negotiation (UDP, incl. NAT-T 4B zero marker)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "ike")
  (data (i32.const 16400) "ikev2_sa_init")
  (data (i32.const 16416) "ikev1_main")
  (data (i32.const 16432) "ikev1_aggr")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $off i32)
    (local $ike_len i32)
    (local $base i32)
    (local $ver i32)
    (local $exch i32)
    (local $flags i32)
    (local $wire_len i32)
    (local $det_ptr i32)
    (local $det_len i32)

    ;; Require UDP (ip_proto == 17) and >= 28 bytes.
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 17))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 28))
      (then (return (i32.const 0))))

    ;; Handle optional 4-byte NAT-T non-ESP zero marker (UDP/4500).
    (if (i32.and
          (i32.ge_u (local.get $len) (i32.const 32))
          (i32.eq (i32.load (i32.const 24)) (i32.const 0)))
      (then
        (local.set $off (i32.const 4))
        (local.set $ike_len (i32.sub (local.get $len) (i32.const 4))))
      (else
        (local.set $off (i32.const 0))
        (local.set $ike_len (local.get $len))))

    (local.set $base (i32.add (i32.const 24) (local.get $off)))

    ;; Initiator SPI != 0, Responder SPI == 0.
    (if (i64.eq (i64.load (local.get $base)) (i64.const 0))
      (then (return (i32.const 0))))
    (if (i64.ne (i64.load (i32.add (local.get $base) (i32.const 8))) (i64.const 0))
      (then (return (i32.const 0))))
    ;; next_payload != 0
    (if (i32.eq (i32.load8_u (i32.add (local.get $base) (i32.const 16))) (i32.const 0))
      (then (return (i32.const 0))))
    ;; message_id == 0
    (if (i32.ne (i32.load (i32.add (local.get $base) (i32.const 20))) (i32.const 0))
      (then (return (i32.const 0))))

    ;; BE length at +24 must equal ike_len.
    (local.set $wire_len
      (i32.or
        (i32.or
          (i32.shl (i32.load8_u (i32.add (local.get $base) (i32.const 24))) (i32.const 24))
          (i32.shl (i32.load8_u (i32.add (local.get $base) (i32.const 25))) (i32.const 16)))
        (i32.or
          (i32.shl (i32.load8_u (i32.add (local.get $base) (i32.const 26))) (i32.const 8))
          (i32.load8_u (i32.add (local.get $base) (i32.const 27))))))
    (if (i32.ne (local.get $wire_len) (local.get $ike_len))
      (then (return (i32.const 0))))

    (local.set $ver (i32.load8_u (i32.add (local.get $base) (i32.const 17))))
    (local.set $exch (i32.load8_u (i32.add (local.get $base) (i32.const 18))))
    (local.set $flags (i32.load8_u (i32.add (local.get $base) (i32.const 19))))

    (if (i32.eq (local.get $ver) (i32.const 0x20))
      (then
        ;; IKEv2 IKE_SA_INIT: exch==34, initiator flag (0x08) set, no undefined/resp/ver bits (0xe7).
        (if (i32.ne (local.get $exch) (i32.const 34))
          (then (return (i32.const 0))))
        (if (i32.eq (i32.and (local.get $flags) (i32.const 0x08)) (i32.const 0))
          (then (return (i32.const 0))))
        (if (i32.ne (i32.and (local.get $flags) (i32.const 0xe7)) (i32.const 0))
          (then (return (i32.const 0))))
        (local.set $det_ptr (i32.const 16400))
        (local.set $det_len (i32.const 13)))
      (else
        (if (i32.eq (local.get $ver) (i32.const 0x10))
          (then
            ;; IKEv1 plaintext (encryption bit 0 == 0, upper reserved bits 0xf8 == 0).
            (if (i32.ne (i32.and (local.get $flags) (i32.const 0xf9)) (i32.const 0))
              (then (return (i32.const 0))))
            (if (i32.eq (local.get $exch) (i32.const 2))
              (then
                (local.set $det_ptr (i32.const 16416))
                (local.set $det_len (i32.const 10)))
              (else
                (if (i32.eq (local.get $exch) (i32.const 4))
                  (then
                    (local.set $det_ptr (i32.const 16432))
                    (local.set $det_len (i32.const 10)))
                  (else (return (i32.const 0)))))))
          (else (return (i32.const 0))))))

    (i32.store8 (i32.const 8192) (i32.const 1))        ;; matched
    (i32.store8 (i32.const 8193) (i32.const 1))        ;; done
    (i32.store16 (i32.const 8194) (i32.const 10))      ;; tag_id = 10
    (i32.store (i32.const 8196) (local.get $ver))      ;; aux_u32 = version byte
    (i32.store8 (i32.const 8200) (i32.const 3))
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 3))
    (i32.store8 (i32.const 8224) (local.get $det_len))
    (memory.copy (i32.const 8225) (local.get $det_ptr) (local.get $det_len))
    (i32.const 1))
)
