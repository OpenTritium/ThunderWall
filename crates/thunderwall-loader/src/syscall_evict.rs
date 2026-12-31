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

use thunderwall_common::{AllowFlowVal, BlockFlowVal, CanonicalFlowKey};

const BPF_OBJ_GET: libc::c_long = 7;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_PROG_TEST_RUN: libc::c_long = 10;
const BPF_PROG_TYPE_SYSCALL: u32 = 31;
const BPF_F_SLEEPABLE: u32 = 1 << 4;

const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_STX: u8 = 0x03;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;

const BPF_W: u8 = 0x00;
const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_ADD: u8 = 0x00;
const BPF_MOV: u8 = 0xb0;
const BPF_JEQ: u8 = 0x10;
const BPF_JNE: u8 = 0x50;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_MAP_UPDATE_ELEM: i32 = 2;
const BPF_FUNC_MAP_DELETE_ELEM: i32 = 3;

const ALLOW_FLOW_GEN_OFFSET: i16 = 24;

/// Context struct passed to the `BPF_PROG_TYPE_SYSCALL` eviction helper (exact 72 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvictArgs {
    pub key: CanonicalFlowKey,
    pub block: BlockFlowVal,
    pub expected_flow_gen: u32,
    pub pad: u32,
}

const _: () = assert!(size_of::<EvictArgs>() == 72);
const _: () = assert!(offset_of!(EvictArgs, key) == 0);
const _: () = assert!(offset_of!(EvictArgs, block) == 40);
const _: () = assert!(offset_of!(EvictArgs, expected_flow_gen) == 64);
const _: () = assert!(offset_of!(AllowFlowVal, flow_gen) == 24);

/// Raw Linux `struct bpf_insn` (exact 8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub dst_src: u8,
    pub off: i16,
    pub imm: i32,
}

const _: () = assert!(size_of::<BpfInsn>() == 8);

const fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> BpfInsn {
    BpfInsn {
        code,
        dst_src: ((src & 0x0F) << 4) | (dst & 0x0F),
        off,
        imm,
    }
}

const fn ld_imm64_map_fd(dst: u8, fd: i32) -> [BpfInsn; 2] {
    [
        insn(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, fd),
        insn(0, 0, 0, 0, 0),
    ]
}

/// Builds the `BPF_PROG_TYPE_SYSCALL` instruction sequence performing:
/// lookup `ALLOW_FLOW_MAP`, compare `flow_gen`, insert `BLOCK_FLOW_MAP`, delete `ALLOW_FLOW_MAP`.
///
/// Returns `1` on successful eviction and `0` on miss, `flow_gen` mismatch, or map error.
///
/// # Panics
/// Panics if a generated internal jump offset does not fit in `i16`.
pub fn build_evict_program(allow_map_fd: i32, block_map_fd: i32) -> Vec<BpfInsn> {
    let mut prog = Vec::with_capacity(48);

    // r6 = r1 (ctx: *const EvictArgs)
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0));

    // Copy 64B (key: 40B + block: 24B) from ctx[0..64] to stack [r10 - 72 .. r10 - 8].
    for i in 0..8i16 {
        let src_off = i * 8;
        let dst_off = -72 + i * 8;
        prog.push(insn(BPF_LDX | BPF_DW | BPF_MEM, 7, 6, src_off, 0));
        prog.push(insn(BPF_STX | BPF_DW | BPF_MEM, 10, 7, dst_off, 0));
    }

    // r7 = ctx->expected_flow_gen (offset 64, zero-extended u32)
    prog.push(insn(BPF_LDX | BPF_W | BPF_MEM, 7, 6, 64, 0));

    // r0 = bpf_map_lookup_elem(allow_map_fd, r10 - 72)
    prog.extend_from_slice(&ld_imm64_map_fd(1, allow_map_fd));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    prog.push(insn(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -72));
    prog.push(insn(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));

    let j_null = prog.len();
    prog.push(insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, 0));

    // r8 = ((AllowFlowVal*)r0)->flow_gen (offset 24, zero-extended u32)
    prog.push(insn(
        BPF_LDX | BPF_W | BPF_MEM,
        8,
        0,
        ALLOW_FLOW_GEN_OFFSET,
        0,
    ));
    let j_mismatch = prog.len();
    prog.push(insn(BPF_JMP | BPF_JNE | BPF_X, 8, 7, 0, 0));

    // r0 = bpf_map_update_elem(block_map_fd, r10 - 72, r10 - 32, BPF_ANY=0)
    prog.extend_from_slice(&ld_imm64_map_fd(1, block_map_fd));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    prog.push(insn(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -72));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    prog.push(insn(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -32));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 0));
    prog.push(insn(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_UPDATE_ELEM));

    let j_update_err = prog.len();
    prog.push(insn(BPF_JMP | BPF_JNE | BPF_K, 0, 0, 0, 0));

    // r0 = bpf_map_delete_elem(allow_map_fd, r10 - 72)
    prog.extend_from_slice(&ld_imm64_map_fd(1, allow_map_fd));
    prog.push(insn(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    prog.push(insn(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -72));
    prog.push(insn(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_DELETE_ELEM));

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

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfObjGetAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    path_fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfProgTestRunAttr {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
}

fn sys_bpf_obj_get(path: &Path) -> Result<OwnedFd, String> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| format!("invalid pin path {}: {e}", path.display()))?;
    let mut attr_buf = [0u64; 24];
    let attr_len = size_of_val(&attr_buf);
    let attr = BpfObjGetAttr {
        pathname: cpath.as_ptr() as u64,
        bpf_fd: 0,
        file_flags: 0,
        path_fd: 0,
    };
    // SAFETY: `attr_buf` is 8-byte aligned, zero-initialized, and larger than `BpfObjGetAttr`.
    unsafe {
        std::ptr::write(attr_buf.as_mut_ptr().cast::<BpfObjGetAttr>(), attr);
        let fd = libc::syscall(libc::SYS_bpf, BPF_OBJ_GET, attr_buf.as_ptr(), attr_len);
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
        let license = b"GPL\0";
        let mut prog_name = [0u8; 16];
        let name_bytes = b"tw_evict_gen";
        prog_name[..name_bytes.len()].copy_from_slice(name_bytes);
        let mut log_buf = vec![0u8; 16 * 1024];

        let mut attr_buf = [0u64; 24];
        let attr_len = size_of_val(&attr_buf);
        let attr = BpfProgLoadAttr {
            prog_type: BPF_PROG_TYPE_SYSCALL,
            insn_cnt: u32::try_from(insns.len()).map_err(|_| "insn_cnt overflow")?,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 1,
            log_size: u32::try_from(log_buf.len()).map_err(|_| "log_size overflow")?,
            log_buf: log_buf.as_mut_ptr() as u64,
            kern_version: 0,
            prog_flags: BPF_F_SLEEPABLE,
            prog_name,
        };
        // SAFETY: All pointers in `attr` remain live across the synchronous `SYS_bpf` call, and
        // `attr_buf` is 8-byte aligned, zero-initialized, and exceeds `union bpf_attr`.
        let raw_fd = unsafe {
            std::ptr::write(attr_buf.as_mut_ptr().cast::<BpfProgLoadAttr>(), attr);
            libc::syscall(libc::SYS_bpf, BPF_PROG_LOAD, attr_buf.as_ptr(), attr_len)
        };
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
            key: *key,
            block: *block,
            expected_flow_gen,
            pad: 0,
        };
        let mut attr_buf = [0u64; 24];
        let attr_len = size_of_val(&attr_buf);
        let attr = BpfProgTestRunAttr {
            prog_fd: self.prog_fd.as_raw_fd().cast_unsigned(),
            retval: 0,
            data_size_in: 0,
            data_size_out: 0,
            data_in: 0,
            data_out: 0,
            repeat: 0,
            duration: 0,
            ctx_size_in: u32::try_from(size_of::<EvictArgs>()).expect("EvictArgs fits u32"),
            ctx_size_out: 0,
            ctx_in: (&raw mut args) as u64,
            ctx_out: 0,
            flags: 0,
            cpu: 0,
            batch_size: 0,
        };
        // SAFETY: `args` and `attr_buf` remain valid across the synchronous `SYS_bpf` call, and
        // `attr_buf` is 8-byte aligned.
        unsafe {
            std::ptr::write(attr_buf.as_mut_ptr().cast::<BpfProgTestRunAttr>(), attr);
            let rc = libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_TEST_RUN,
                attr_buf.as_ptr(),
                attr_len,
            );
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let out = std::ptr::read(attr_buf.as_ptr().cast::<BpfProgTestRunAttr>());
            Ok(out.retval == 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_evict_program_has_valid_map_fds_flow_gen_offset_and_jump_targets() {
        assert_eq!(BPF_PROG_TYPE_SYSCALL, 31);
        assert_eq!(BPF_F_SLEEPABLE, 16);
        let prog = build_evict_program(11, 22);
        let ret_zero = prog.len() - 2;
        assert_eq!(prog[ret_zero], insn(BPF_ALU | BPF_MOV | BPF_K, 0, 0, 0, 0));
        assert_eq!(prog[ret_zero + 1], insn(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
        assert_eq!(
            prog[ret_zero - 2],
            insn(BPF_ALU | BPF_MOV | BPF_K, 0, 0, 0, 1)
        );

        let pseudo_fds: Vec<i32> = prog
            .iter()
            .filter(|i| {
                i.code == (BPF_LD | BPF_DW | BPF_IMM) && (i.dst_src >> 4) == BPF_PSEUDO_MAP_FD
            })
            .map(|i| i.imm)
            .collect();
        assert_eq!(pseudo_fds, vec![11, 22, 11]);

        let flow_gen_loads: Vec<i16> = prog
            .iter()
            .filter(|i| i.code == (BPF_LDX | BPF_W | BPF_MEM) && (i.dst_src & 0x0F) == 8)
            .map(|i| i.off)
            .collect();
        assert_eq!(flow_gen_loads, vec![24]);

        let jumps: Vec<usize> = prog
            .iter()
            .enumerate()
            .filter(|(_, i)| i.off != 0 && (i.code & 0x07) == BPF_JMP)
            .map(|(idx, i)| (idx.cast_signed() + 1 + isize::from(i.off)).cast_unsigned())
            .collect();
        assert_eq!(jumps.len(), 4);
        assert!(jumps.iter().all(|&target| target == ret_zero));
    }
}
