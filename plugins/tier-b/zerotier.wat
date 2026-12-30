;; ThunderWall Tier B Plugin: ZeroTier plaintext HELLO (UDP, any port)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "zerotier")
  (data (i32.const 16400) "hello")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $ver i32)
    ;; Require UDP (ip_proto == 17) and >= 33 bytes for unencrypted HELLO.
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 17))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 33))
      (then (return (i32.const 0))))
    ;; Packet byte 18 (offset 42): cipher bits [4:2] (0x1c) must be 0 (plaintext).
    (if (i32.ne (i32.and (i32.load8_u (i32.const 42)) (i32.const 0x1c)) (i32.const 0))
      (then (return (i32.const 0))))
    ;; Packet byte 19 (offset 43): hops <= 7.
    (if (i32.gt_u (i32.load8_u (i32.const 43)) (i32.const 7))
      (then (return (i32.const 0))))
    ;; Packet byte 28 (offset 52): VERB_HELLO == 0x01.
    (if (i32.ne (i32.load8_u (i32.const 52)) (i32.const 0x01))
      (then (return (i32.const 0))))
    ;; Packet byte 29 (offset 53): protocol version >= 4.
    (if (i32.lt_u (i32.load8_u (i32.const 53)) (i32.const 4))
      (then (return (i32.const 0))))

    ;; aux_u32 = (major << 16) | (minor << 8) | rev
    (local.set $ver
      (i32.or
        (i32.shl (i32.load8_u (i32.const 54)) (i32.const 16))
        (i32.or
          (i32.shl (i32.load8_u (i32.const 55)) (i32.const 8))
          (i32.load8_u (i32.const 56)))))

    (i32.store8 (i32.const 8192) (i32.const 1))   ;; matched
    (i32.store8 (i32.const 8193) (i32.const 1))   ;; done
    (i32.store16 (i32.const 8194) (i32.const 1))  ;; tag_id = 1
    (i32.store (i32.const 8196) (local.get $ver)) ;; aux_u32 = client version
    (i32.store8 (i32.const 8200) (i32.const 8))   ;; proto_name_len
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 8))
    (i32.store8 (i32.const 8224) (i32.const 5))   ;; detail_len
    (memory.copy (i32.const 8225) (i32.const 16400) (i32.const 5))
    (i32.const 1))
)
