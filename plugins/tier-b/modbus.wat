;; ThunderWall Tier B Plugin: Modbus/TCP MBAP framing (TCP)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "modbus")
  (data (i32.const 16400) "tcp")
  (data (i32.const 16416) "exception")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $mbap_len i32)
    (local $fc i32)
    (local $det_ptr i32)
    (local $det_len i32)

    ;; Require TCP (ip_proto == 6) and >= 8 bytes (7B MBAP + 1B function code).
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 8))
      (then (return (i32.const 0))))
    ;; MBAP Protocol Identifier == 0x0000.
    (if (i32.ne (i32.load16_u (i32.const 26)) (i32.const 0))
      (then (return (i32.const 0))))
    ;; MBAP Length (BE) in 2..=254 and 6 + mbap_len == $len.
    (local.set $mbap_len
      (i32.or
        (i32.shl (i32.load8_u (i32.const 28)) (i32.const 8))
        (i32.load8_u (i32.const 29))))
    (if (i32.or (i32.lt_u (local.get $mbap_len) (i32.const 2)) (i32.gt_u (local.get $mbap_len) (i32.const 254)))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.add (i32.const 6) (local.get $mbap_len)) (local.get $len))
      (then (return (i32.const 0))))

    ;; Function code: 1..=127 normal request/response; 0x81..=0xff exception.
    (local.set $fc (i32.load8_u (i32.const 31)))
    (if (i32.and (i32.ge_u (local.get $fc) (i32.const 1)) (i32.le_u (local.get $fc) (i32.const 127)))
      (then
        (local.set $det_ptr (i32.const 16400))
        (local.set $det_len (i32.const 3)))
      (else
        (if (i32.ge_u (local.get $fc) (i32.const 0x81))
          (then
            (local.set $det_ptr (i32.const 16416))
            (local.set $det_len (i32.const 9)))
          (else (return (i32.const 0))))))

    (i32.store8 (i32.const 8192) (i32.const 1))
    (i32.store8 (i32.const 8193) (i32.const 1))
    (i32.store16 (i32.const 8194) (i32.const 16))
    (i32.store (i32.const 8196) (local.get $fc))
    (i32.store8 (i32.const 8200) (i32.const 6))
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 6))
    (i32.store8 (i32.const 8224) (local.get $det_len))
    (memory.copy (i32.const 8225) (local.get $det_ptr) (local.get $det_len))
    (i32.const 1))
)
