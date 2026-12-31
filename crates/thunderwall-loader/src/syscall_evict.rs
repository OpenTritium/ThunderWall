//! Pure-Rust `BPF_PROG_TYPE_SYSCALL` in-kernel `flow_gen`-checked atomic eviction helper.
//!
//! Executes `ALLOW_FLOW_MAP` lookup, `flow_gen` equality guard, `BLOCK_FLOW_MAP` insert, and
//! `ALLOW_FLOW_MAP` delete in a single kernel invocation via `SYS_bpf(BPF_PROG_TEST_RUN)`,
//! eliminating userspace multi-syscall scheduling race windows.
//!
//! Assembled directly here because `aya-ebpf 0.3` / `aya 0.16` do not yet provide a
//! `BPF_PROG_TYPE_SYSCALL` program type.

use std::ffi::CString;
use std::mem::{offset_of, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use aya_obj::generated::{
    BPF_ADD, BPF_ALU, BPF_ALU64, BPF_ANY, BPF_CALL, BPF_DW, BPF_EXIT, BPF_F_SLEEPABLE, BPF_IMM,
    BPF_JEQ, BPF_JMP, BPF_JNE, BPF_K, BPF_LD, BPF_LDX, BPF_MEM, BPF_MOV, BPF_PSEUDO_MAP_FD,
    BPF_STX, BPF_W, BPF_X, bpf_attr, bpf_cmd, bpf_func_id, bpf_insn,
    bpf_prog_type::BPF_PROG_TYPE_SYSCALL,
};
use thunderwall_common::{AllowFlowVal, BlockFlowVal, CanonicalFlowKey, WireFlowKey};

/// Context struct passed to the `BPF_PROG_TYPE_SYSCALL` eviction helper (exact 72 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EvictArgs {
    key: WireFlowKey,
    block: BlockFlowVal,
    expected_flow_gen: u32,
    pad: u32,
}

const _: () = assert!(size_of::<EvictArgs>() == 72);
const _: () = assert!(offset_of!(EvictArgs, key) == 0);
const _: () = assert!(offset_of!(EvictArgs, block) == 40);
const _: () = assert!(offset_of!(EvictArgs, expected_flow_gen) == 64);
const _: () = assert!(offset_of!(AllowFlowVal, flow_gen) == 24);

fn insn(code: u32, dst: u8, src: u8, off: i16, imm: i32) -> bpf_insn {
    bpf_insn {
        code: u8::try_from(code).expect("BPF opcode fits one byte"),
        _bitfield_1: bpf_insn::new_bitfield_1(dst, src),
        off,
        imm,
    }
}

fn ld_imm64_map_fd(dst: u8, fd: i32) -> [bpf_insn; 2] {
    [
        insn(
            BPF_LD | BPF_DW | BPF_IMM,
            dst,
            BPF_PSEUDO_MAP_FD as u8,
            0,
            fd,
        ),
        insn(0, 0, 0, 0, 0),
    ]
}

fn call(helper: bpf_func_id) -> bpf_insn {
    insn(BPF_JMP | BPF_CALL, 0, 0, 0, helper as i32)
}

/// Builds the `BPF_PROG_TYPE_SYSCALL` instruction sequence performing:
/// lookup `ALLOW_FLOW_MAP`, compare `flow_gen`, insert `BLOCK_FLOW_MAP`, delete `ALLOW_FLOW_MAP`.
///
/// Returns `1` on successful eviction and `0` on miss, `flow_gen` mismatch, or map error.
///
/// # Panics
/// Panics if a generated internal jump offset does not fit in `i16`.
fn build_evict_program(allow_map_fd: i32, block_map_fd: i32) -> Vec<bpf_insn> {
    let mut prog = Vec::with_capacity(48);

    // r6 = r1 (ctx: *const EvictArgs)
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0));

    // Keep the stack copy at the same relative offsets as the input context.
    let key_off = -i16::try_from(size_of::<EvictArgs>()).expect("context fits BPF stack");
    let block_off = key_off + i16::try_from(offset_of!(EvictArgs, block)).unwrap();
    let expected_off = i16::try_from(offset_of!(EvictArgs, expected_flow_gen)).unwrap();
    for src_off in (0..expected_off).step_by(size_of::<u64>()) {
        prog.push(insn(BPF_LDX | BPF_DW | BPF_MEM, 7, 6, src_off, 0));
        prog.push(insn(
            BPF_STX | BPF_DW | BPF_MEM,
            10,
            7,
            key_off + src_off,
            0,
        ));
    }

    // r7 = ctx->expected_flow_gen
    prog.push(insn(BPF_LDX | BPF_W | BPF_MEM, 7, 6, expected_off, 0));

    // r0 = bpf_map_lookup_elem(allow_map_fd, &key)
    prog.extend_from_slice(&ld_imm64_map_fd(1, allow_map_fd));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    prog.push(insn(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        i32::from(key_off),
    ));
    prog.push(call(bpf_func_id::BPF_FUNC_map_lookup_elem));

    let j_null = prog.len();
    prog.push(insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // r8 = ((AllowFlowVal*)r0)->flow_gen (offset 24, zero-extended u32)
    prog.push(insn(
        BPF_LDX | BPF_W | BPF_MEM,
        8,
        0,
        i16::try_from(offset_of!(AllowFlowVal, flow_gen)).unwrap(),
        0,
    ));
    let j_mismatch = prog.len();
    prog.push(insn(BPF_JMP | BPF_JNE | BPF_X, 8, 7, 0, 0));

    // r0 = bpf_map_update_elem(block_map_fd, &key, &block, BPF_ANY)
    prog.extend_from_slice(&ld_imm64_map_fd(1, block_map_fd));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    prog.push(insn(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        i32::from(key_off),
    ));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    prog.push(insn(
        BPF_ALU64 | BPF_ADD | BPF_K,
        3,
        0,
        0,
        i32::from(block_off),
    ));
    prog.push(insn(
        BPF_ALU64 | BPF_MOV | BPF_K,
        4,
        0,
        0,
        BPF_ANY.cast_signed(),
    ));
    prog.push(call(bpf_func_id::BPF_FUNC_map_update_elem));

    let j_update_err = prog.len();
    prog.push(insn(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 0, 0));

    // r0 = bpf_map_delete_elem(allow_map_fd, &key)
    prog.extend_from_slice(&ld_imm64_map_fd(1, allow_map_fd));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    prog.push(insn(
        BPF_ALU64 | BPF_ADD | BPF_K,
        2,
        0,
        0,
        i32::from(key_off),
    ));
    prog.push(call(bpf_func_id::BPF_FUNC_map_delete_elem));

    let j_delete_err = prog.len();
    prog.push(insn(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 0, 0));

    // return 1
    prog.push(insn(BPF_ALU | BPF_MOV | BPF_K, 0, 0, 0, 1));
    prog.push(insn(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    // ret_zero: return 0
    let ret_zero = prog.len();
    prog.push(insn(BPF_ALU | BPF_MOV | BPF_K, 0, 0, 0, 0));
    prog.push(insn(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    for jidx in [j_null, j_mismatch, j_update_err, j_delete_err] {
        let off = i16::try_from(ret_zero - jidx - 1).expect("jump offset fits i16");
        prog[jidx].off = off;
    }

    prog
}

fn empty_attr() -> bpf_attr {
    // SAFETY: bpf_attr is a C union of integer fields. Linux requires unused fields to be zero.
    unsafe { std::mem::zeroed() }
}

/// # Safety
/// The caller must populate the arm for `cmd` and keep every referenced buffer valid
/// with the required access for the duration of the synchronous call.
unsafe fn sys_bpf(cmd: bpf_cmd, attr: &mut bpf_attr) -> libc::c_long {
    // SAFETY: caller upholds the command-specific pointer and lifetime requirements.
    unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as libc::c_long,
            &raw mut *attr,
            size_of::<bpf_attr>(),
        )
    }
}

fn sys_bpf_obj_get(path: &Path) -> Result<OwnedFd, String> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| format!("invalid pin path {}: {e}", path.display()))?;
    let mut attr = empty_attr();
    attr.__bindgen_anon_4.pathname = cpath.as_ptr() as u64;
    // SAFETY: the OBJ_GET arm points to a live NUL-terminated string. On success the kernel
    // returns a new descriptor owned by this caller.
    unsafe {
        let fd = sys_bpf(bpf_cmd::BPF_OBJ_GET, &mut attr);
        if fd < 0 {
            return Err(format!(
                "BPF_OBJ_GET {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(OwnedFd::from_raw_fd(fd as i32))
    }
}

/// Loaded `BPF_PROG_TYPE_SYSCALL` handle bound to pinned `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP`.
#[derive(Debug)]
#[expect(clippy::struct_field_names)]
pub struct SyscallEvictProg {
    prog_fd: OwnedFd,
    _allow_fd: OwnedFd,
    _block_fd: OwnedFd,
}

impl SyscallEvictProg {
    /// Opens pinned `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP` under `maps_dir` and loads the
    /// `BPF_PROG_TYPE_SYSCALL` atomic eviction helper into the kernel.
    ///
    /// # Errors
    /// Returns an error (including the verifier log when available) if opening either pinned map
    /// or loading the program fails.
    pub fn load_from_pinned_maps(maps_dir: &Path) -> Result<Self, String> {
        let allow_fd = sys_bpf_obj_get(&maps_dir.join("ALLOW_FLOW_MAP"))?;
        let block_fd = sys_bpf_obj_get(&maps_dir.join("BLOCK_FLOW_MAP"))?;
        let insns = build_evict_program(allow_fd.as_raw_fd(), block_fd.as_raw_fd());
        let mut log_buf = vec![0u8; 16 * 1024];
        let mut attr = empty_attr();
        // SAFETY: the zero-initialized union is valid for the PROG_LOAD arm.
        let load = unsafe { &mut attr.__bindgen_anon_3 };
        load.prog_type = BPF_PROG_TYPE_SYSCALL as u32;
        load.insn_cnt = u32::try_from(insns.len()).map_err(|_| "insn_cnt overflow")?;
        load.insns = insns.as_ptr() as u64;
        load.license = c"GPL".as_ptr() as u64;
        load.log_level = 1;
        load.log_size = u32::try_from(log_buf.len()).map_err(|_| "log_size overflow")?;
        load.log_buf = log_buf.as_mut_ptr() as u64;
        load.prog_flags = BPF_F_SLEEPABLE;
        let name = *b"tw_evict_gen";
        load.prog_name[..name.len()]
            .copy_from_slice(&name.map(|byte| libc::c_char::from_ne_bytes([byte])));
        // SAFETY: the instruction, license and writable log buffers all outlive this call.
        let raw_fd = unsafe { sys_bpf(bpf_cmd::BPF_PROG_LOAD, &mut attr) };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            let nul = log_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(log_buf.len());
            let vlog = String::from_utf8_lossy(&log_buf[..nul]);
            return Err(format!("BPF_PROG_LOAD failed: {err}; log={vlog}"));
        }
        // SAFETY: `raw_fd` is a valid new BPF program descriptor owned exclusively by `prog_fd`.
        let prog_fd = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };
        Ok(Self {
            prog_fd,
            _allow_fd: allow_fd,
            _block_fd: block_fd,
        })
    }

    /// Runs `BPF_PROG_TYPE_SYSCALL` via `BPF_PROG_TEST_RUN` to check `flow_gen`, insert `block`
    /// into `BLOCK_FLOW_MAP`, and delete `key` from `ALLOW_FLOW_MAP` inside one kernel call.
    ///
    /// # Errors
    /// Returns a kernel error if the eviction program did not run.
    ///
    /// # Panics
    /// Panics if the fixed-size `EvictArgs` struct size does not fit in `u32`.
    pub fn evict_if_gen_matches(
        &self,
        key: &CanonicalFlowKey,
        expected_flow_gen: u32,
        block: &BlockFlowVal,
    ) -> std::io::Result<bool> {
        let mut args = EvictArgs {
            key: key.to_wire(),
            block: *block,
            expected_flow_gen,
            pad: 0,
        };
        let mut attr = empty_attr();
        attr.test.prog_fd = self.prog_fd.as_raw_fd().cast_unsigned();
        attr.test.ctx_size_in = u32::try_from(size_of::<EvictArgs>()).expect("EvictArgs fits u32");
        attr.test.ctx_in = (&raw mut args) as u64;
        // SAFETY: the input context outlives this call. On success the kernel sets test.retval.
        unsafe {
            let rc = sys_bpf(bpf_cmd::BPF_PROG_TEST_RUN, &mut attr);
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(attr.test.retval == 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_evict_program_has_valid_map_fds_flow_gen_offset_and_jump_targets() {
        let prog = build_evict_program(11, 22);
        let ret_zero = prog.len() - 2;
        let fields = |i: &bpf_insn| (u32::from(i.code), i.dst_reg(), i.src_reg(), i.off, i.imm);
        let mov = BPF_ALU | BPF_MOV | BPF_K;
        assert_eq!(fields(&prog[ret_zero]), (mov, 0, 0, 0, 0));
        assert_eq!(
            fields(&prog[ret_zero + 1]),
            (BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
        );
        assert_eq!(fields(&prog[ret_zero - 2]), (mov, 0, 0, 0, 1));

        let pseudo_fds: Vec<i32> = prog
            .iter()
            .filter(|i| {
                u32::from(i.code) == (BPF_LD | BPF_DW | BPF_IMM)
                    && u32::from(i.src_reg()) == BPF_PSEUDO_MAP_FD
            })
            .map(|i| i.imm)
            .collect();
        assert_eq!(pseudo_fds, vec![11, 22, 11]);

        let flow_gen_loads: Vec<i16> = prog
            .iter()
            .filter(|i| u32::from(i.code) == (BPF_LDX | BPF_W | BPF_MEM) && i.dst_reg() == 8)
            .map(|i| i.off)
            .collect();
        assert_eq!(flow_gen_loads, vec![24]);

        let jumps: Vec<usize> = prog
            .iter()
            .enumerate()
            .filter(|(_, i)| i.off != 0 && u32::from(i.code & 0x07) == BPF_JMP)
            .map(|(idx, i)| (idx.cast_signed() + 1 + isize::from(i.off)).cast_unsigned())
            .collect();
        assert_eq!(jumps.len(), 4);
        assert!(jumps.iter().all(|&target| target == ret_zero));
    }
}
