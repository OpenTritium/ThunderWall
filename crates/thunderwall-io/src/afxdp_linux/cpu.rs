//! CPU list parsing and Linux thread affinity helpers (`sched_{get,set}affinity`).

use std::collections::BTreeSet;
use std::io;
use std::mem::{size_of, zeroed};

pub(super) fn cpu_set_capacity() -> Result<usize, String> {
    usize::try_from(libc::CPU_SETSIZE)
        .map_err(|_| format!("invalid libc::CPU_SETSIZE ({})", libc::CPU_SETSIZE))
}

fn parse_cpu_id(raw: &str, max_cpus: usize) -> Result<usize, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid CPU ID '{raw}'"));
    }
    let cpu = raw
        .parse::<usize>()
        .map_err(|_| format!("CPU ID '{raw}' overflows usize"))?;
    if cpu >= max_cpus {
        return Err(format!("CPU {cpu} exceeds CPU_SETSIZE ({max_cpus})"));
    }
    Ok(cpu)
}

/// Parses a comma-separated list of CPU IDs and inclusive `start-end` ranges.
///
/// Whitespace around the list, tokens, and range bounds is trimmed. Duplicate CPUs,
/// inverted ranges, empty tokens, non-digit characters, and CPUs `>= libc::CPU_SETSIZE`
/// are rejected.
///
/// # Errors
/// Returns an error message describing the malformed token, duplicate CPU, inverted range,
/// or out-of-range CPU ID.
pub fn parse_cpu_list(spec: &str) -> Result<Vec<usize>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("CPU list must not be empty".to_owned());
    }
    let max_cpus = cpu_set_capacity()?;
    let mut cpus = Vec::new();
    let mut seen = BTreeSet::new();

    for raw_token in trimmed.split(',') {
        let token = raw_token.trim();
        if token.is_empty() {
            return Err(format!("empty token in CPU list '{spec}'"));
        }
        if let Some((start_raw, end_raw)) = token.split_once('-') {
            let start = parse_cpu_id(start_raw.trim(), max_cpus)?;
            let end = parse_cpu_id(end_raw.trim(), max_cpus)?;
            if start > end {
                return Err(format!("inverted CPU range '{token}'"));
            }
            for cpu in start..=end {
                if !seen.insert(cpu) {
                    return Err(format!("duplicate CPU {cpu} in CPU list '{spec}'"));
                }
                cpus.push(cpu);
            }
        } else {
            let cpu = parse_cpu_id(token, max_cpus)?;
            if !seen.insert(cpu) {
                return Err(format!("duplicate CPU {cpu} in CPU list '{spec}'"));
            }
            cpus.push(cpu);
        }
    }

    Ok(cpus)
}

/// Returns all CPUs currently permitted for the calling thread via `sched_getaffinity(2)`.
///
/// # Errors
/// Returns [`io::Error`] if `libc::CPU_SETSIZE` is invalid or `sched_getaffinity(2)` fails.
pub fn current_thread_allowed_cpus() -> io::Result<Vec<usize>> {
    let max_cpus = cpu_set_capacity().map_err(io::Error::other)?;
    // SAFETY: `libc::cpu_set_t` is plain-old-data and zero-initialization is valid.
    let mut set: libc::cpu_set_t = unsafe { zeroed() };
    // SAFETY: PID `0` targets the calling thread and `set` is writable for `size_of::<cpu_set_t>()`.
    let rc = unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &raw mut set) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut allowed = Vec::new();
    for cpu in 0..max_cpus {
        // SAFETY: `cpu < max_cpus == libc::CPU_SETSIZE` and `set` was initialized by `sched_getaffinity`.
        if unsafe { libc::CPU_ISSET(cpu, &set) } {
            allowed.push(cpu);
        }
    }
    Ok(allowed)
}

/// Pins the calling thread to a single logical `cpu` via `sched_setaffinity(2)`.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidInput`] if `cpu >= libc::CPU_SETSIZE`, or the OS error
/// if `sched_setaffinity(2)` fails.
pub fn pin_current_thread(cpu: usize) -> io::Result<()> {
    let max_cpus = cpu_set_capacity().map_err(io::Error::other)?;
    if cpu >= max_cpus {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("CPU {cpu} exceeds CPU_SETSIZE ({max_cpus})"),
        ));
    }
    // SAFETY: `libc::cpu_set_t` is plain-old-data and zero-initialization produces an empty set.
    let mut set: libc::cpu_set_t = unsafe { zeroed() };
    // SAFETY: `cpu < max_cpus == libc::CPU_SETSIZE` and `set` is uniquely owned and zero-initialized.
    unsafe {
        libc::CPU_SET(cpu, &mut set);
    }
    // SAFETY: PID `0` targets the calling thread and `set` is readable for `size_of::<cpu_set_t>()`.
    let rc = unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const set) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
