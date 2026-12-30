;; ThunderWall Tier B Plugin: SOCKS4 / SOCKS4a request (TCP)
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "socks4")
  (data (i32.const 16400) "connect")
  (data (i32.const 16416) "bind")
  (data (i32.const 16432) "4a_connect")
  (data (i32.const 16448) "4a_bind")

  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $cmd i32)
    (local $dst_port i32)
    (local $is_4a i32)
    (local $i i32)
    (local $j i32)
    (local $b i32)
    (local $last i32)

    ;; Require TCP (ip_proto == 6) and >= 9 bytes.
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 9))
      (then (return (i32.const 0))))
    ;; VN == 4
    (if (i32.ne (i32.load8_u (i32.const 24)) (i32.const 4))
      (then (return (i32.const 0))))
    ;; CD in {1 (CONNECT), 2 (BIND)}
    (local.set $cmd (i32.load8_u (i32.const 25)))
    (if (i32.and (i32.ne (local.get $cmd) (i32.const 1)) (i32.ne (local.get $cmd) (i32.const 2)))
      (then (return (i32.const 0))))
    ;; DSTPORT (BE) != 0
    (local.set $dst_port
      (i32.or
        (i32.shl (i32.load8_u (i32.const 26)) (i32.const 8))
        (i32.load8_u (i32.const 27))))
    (if (i32.eq (local.get $dst_port) (i32.const 0))
      (then (return (i32.const 0))))

    ;; Detect SOCKS4a marker IP: 0.0.0.x (x != 0)
    (local.set $is_4a
      (i32.and
        (i32.and
          (i32.eq (i32.load8_u (i32.const 28)) (i32.const 0))
          (i32.eq (i32.load8_u (i32.const 29)) (i32.const 0)))
        (i32.and
          (i32.eq (i32.load8_u (i32.const 30)) (i32.const 0))
          (i32.ne (i32.load8_u (i32.const 31)) (i32.const 0)))))

    ;; Bounded scan from offset 8 for NUL terminating USERID (max $len <= 4096).
    (local.set $i (i32.const 8))
    (block $found
      (loop $scan_user
        (if (i32.ge_u (local.get $i) (local.get $len))
          (then (return (i32.const 0))))
        (br_if $found (i32.eq (i32.load8_u (i32.add (i32.const 24) (local.get $i))) (i32.const 0)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $scan_user)))

    (local.set $last (i32.sub (local.get $len) (i32.const 1)))
    (if (local.get $is_4a)
      (then
        ;; Require at least 1 hostname byte + trailing NUL at len-1.
        (if (i32.ge_u (i32.add (local.get $i) (i32.const 2)) (local.get $len))
          (then (return (i32.const 0))))
        (if (i32.ne (i32.load8_u (i32.add (i32.const 24) (local.get $last))) (i32.const 0))
          (then (return (i32.const 0))))
        (local.set $j (i32.add (local.get $i) (i32.const 1)))
        (block $host_ok
          (loop $scan_host
            (br_if $host_ok (i32.ge_u (local.get $j) (local.get $last)))
            (local.set $b (i32.load8_u (i32.add (i32.const 24) (local.get $j))))
            (if (i32.or (i32.lt_u (local.get $b) (i32.const 0x21)) (i32.gt_u (local.get $b) (i32.const 0x7e)))
              (then (return (i32.const 0))))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $scan_host))))
      (else
        ;; Plain SOCKS4: USERID NUL must sit at len - 1.
        (if (i32.ne (local.get $i) (local.get $last))
          (then (return (i32.const 0))))))

    (i32.store8 (i32.const 8192) (i32.const 1))         ;; matched
    (i32.store8 (i32.const 8193) (i32.const 1))         ;; done
    (i32.store16 (i32.const 8194) (i32.const 4))        ;; tag_id = 4
    (i32.store (i32.const 8196) (local.get $dst_port))  ;; aux_u32 = dst_port
    (i32.store8 (i32.const 8200) (i32.const 6))
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 6))

    (if (local.get $is_4a)
      (then
        (if (i32.eq (local.get $cmd) (i32.const 1))
          (then
            (i32.store8 (i32.const 8224) (i32.const 10))
            (memory.copy (i32.const 8225) (i32.const 16432) (i32.const 10)))
          (else
            (i32.store8 (i32.const 8224) (i32.const 7))
            (memory.copy (i32.const 8225) (i32.const 16448) (i32.const 7)))))
      (else
        (if (i32.eq (local.get $cmd) (i32.const 1))
          (then
            (i32.store8 (i32.const 8224) (i32.const 7))
            (memory.copy (i32.const 8225) (i32.const 16400) (i32.const 7)))
          (else
            (i32.store8 (i32.const 8224) (i32.const 4))
            (memory.copy (i32.const 8225) (i32.const 16416) (i32.const 4))))))
    (i32.const 1))
)
