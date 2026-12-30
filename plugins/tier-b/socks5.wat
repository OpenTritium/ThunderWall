;; ThunderWall Tier B Plugin: SOCKS5 client greeting (TCP)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "socks5")
  (data (i32.const 16400) "greeting")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $nmethods i32)
    (local $i i32)
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 3))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.load8_u (i32.const 24)) (i32.const 5))
      (then (return (i32.const 0))))
    (local.set $nmethods (i32.load8_u (i32.const 25)))
    (if (i32.eq (local.get $nmethods) (i32.const 0))
      (then (return (i32.const 0))))
    (if (i32.ne (local.get $len) (i32.add (i32.const 2) (local.get $nmethods)))
      (then (return (i32.const 0))))

    ;; Bounded loop confirming client does not propose method 0xff (NO ACCEPTABLE METHODS).
    (local.set $i (i32.const 0))
    (block $done
      (loop $chk
        (br_if $done (i32.ge_u (local.get $i) (local.get $nmethods)))
        (if (i32.eq (i32.load8_u (i32.add (i32.const 26) (local.get $i))) (i32.const 0xff))
          (then (return (i32.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $chk)))

    (i32.store8 (i32.const 8192) (i32.const 1))        ;; matched
    (i32.store8 (i32.const 8193) (i32.const 1))        ;; done
    (i32.store16 (i32.const 8194) (i32.const 5))       ;; tag_id = 5
    (i32.store (i32.const 8196) (local.get $nmethods)) ;; aux_u32 = nmethods
    (i32.store8 (i32.const 8200) (i32.const 6))        ;; proto_name_len
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 6))
    (i32.store8 (i32.const 8224) (i32.const 8))        ;; detail_len
    (memory.copy (i32.const 8225) (i32.const 16400) (i32.const 8))
    (i32.const 1))
)
