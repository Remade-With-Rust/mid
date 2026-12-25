//! Callgrind's collection switch, for the mID/KMS instruction-count drivers.
//! Run under `valgrind --tool=callgrind --collect-atstart=no`: only the code
//! between [`on`] and [`off`] is counted, whatever it calls and however async
//! or closure-heavy it is (toggling on a function name breaks when a matching
//! name nests inside itself). Outside valgrind the request is a no-op: four
//! rotations of rdi by 128 bits in total and `xchg rbx, rbx`.
//! Measurement-only code: never linked into a deliverable.
#![allow(dead_code)]

/// `VG_USERREQ_TOOL_BASE('C','T') + 2`, `VG_USERREQ__TOGGLE_COLLECT` in callgrind.h.
const TOGGLE_COLLECT: usize = 0x4354_0002;

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn request(code: usize) {
    let args: [usize; 6] = [code, 0, 0, 0, 0, 0];
    let mut result: usize = 0;
    // SAFETY: valgrind's documented client-request sequence. Natively it changes
    // nothing: rdi is rotated by 3+13+61+51 = 128 bits and rbx swapped with itself;
    // rdx (the result) starts and stays 0. `args` lives across the asm block.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51", "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") result,
            out("rdi") _,
            options(nostack),
        );
    }
    let _ = result;
}

#[cfg(not(target_arch = "x86_64"))]
fn request(_code: usize) {}

/// Start counting.
pub fn on() {
    request(TOGGLE_COLLECT);
}

/// Stop counting.
pub fn off() {
    request(TOGGLE_COLLECT);
}
