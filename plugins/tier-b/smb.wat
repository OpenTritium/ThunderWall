;; ThunderWall Tier B Plugin: SMB1 / SMB2 / SMB3 NetBIOS session framing (TCP)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "smb")
  (data (i32.const 16400) "smb2_negotiate")
  (data (i32.const 16416) "smb2")
  (data (i32.const 16432) "smb1_negotiate")
  (data (i32.const 16448) "smb1")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $nb_len i32)
    (local $magic i32)
    (local $cmd i32)
    (local $det_ptr i32)
    (local $det_len i32)

    ;; Require TCP (ip_proto == 6) and >= 36 bytes.
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 36))
      (then (return (i32.const 0))))
    ;; NBSS Session Message type == 0x00.
    (if (i32.ne (i32.load8_u (i32.const 24)) (i32.const 0x00))
      (then (return (i32.const 0))))
    (local.set $nb_len
      (i32.or
        (i32.shl (i32.load8_u (i32.const 25)) (i32.const 16))
        (i32.or
          (i32.shl (i32.load8_u (i32.const 26)) (i32.const 8))
          (i32.load8_u (i32.const 27)))))
    (if (i32.lt_u (local.get $nb_len) (i32.const 32))
      (then (return (i32.const 0))))
    (if (i32.gt_u (i32.add (i32.const 4) (local.get $nb_len)) (local.get $len))
      (then (return (i32.const 0))))

    (local.set $magic (i32.load (i32.const 28)))
    (if (i32.eq (local.get $magic) (i32.const 0x424d53fe))
      (then
        ;; SMB2/3: require 64-byte header, StructureSize == 64 (LE), Command <= 18.
        (if (i32.lt_u (local.get $nb_len) (i32.const 64))
          (then (return (i32.const 0))))
        (if (i32.ne (i32.load16_u (i32.const 32)) (i32.const 64))
          (then (return (i32.const 0))))
        (local.set $cmd (i32.load16_u (i32.const 40)))
        (if (i32.gt_u (local.get $cmd) (i32.const 18))
          (then (return (i32.const 0))))
        (if (i32.eq (local.get $cmd) (i32.const 0))
          (then
            (local.set $det_ptr (i32.const 16400))
            (local.set $det_len (i32.const 14)))
          (else
            (local.set $det_ptr (i32.const 16416))
            (local.set $det_len (i32.const 4)))))
      (else
        (if (i32.eq (local.get $magic) (i32.const 0x424d53ff))
          (then
            ;; SMB1: command byte at offset 8 (mem 32).
            (local.set $cmd (i32.load8_u (i32.const 32)))
            (if (i32.eq (local.get $cmd) (i32.const 0x72))
              (then
                (local.set $det_ptr (i32.const 16432))
                (local.set $det_len (i32.const 14)))
              (else
                (local.set $det_ptr (i32.const 16448))
                (local.set $det_len (i32.const 4)))))
          (else (return (i32.const 0))))))

    (i32.store8 (i32.const 8192) (i32.const 1))        ;; matched
    (i32.store8 (i32.const 8193) (i32.const 1))        ;; done
    (i32.store16 (i32.const 8194) (i32.const 11))      ;; tag_id = 11
    (i32.store (i32.const 8196) (local.get $cmd))      ;; aux_u32 = command
    (i32.store8 (i32.const 8200) (i32.const 3))
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 3))
    (i32.store8 (i32.const 8224) (local.get $det_len))
    (memory.copy (i32.const 8225) (local.get $det_ptr) (local.get $det_len))
    (i32.const 1))
)
