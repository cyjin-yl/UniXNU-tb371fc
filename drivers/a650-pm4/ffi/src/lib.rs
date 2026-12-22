// SPDX-License-Identifier: MIT
//! C interface of `a650_pm4::n2` for the kernel (`a650_pm4_n2.h`). It encodes into the caller's
//! structure: no allocation, no locks, no hardware access.
#![no_std]

use a650_pm4::{compute, n2};

const COMMAND_DWORDS: usize = 64;

/// `struct a650_n2_job`.
#[repr(C)]
pub struct Job {
    pub commands: [u32; COMMAND_DWORDS],
    pub command_dwords: u32,
    pub descriptors: [u32; compute::DESCRIPTOR_DWORDS],
    pub shader: [u32; n2::SHADER_BYTES / 4],
}

/// Encode the job for objects at the given GPU addresses. Returns 0, or -1 if the encoder refuses
/// them; `job` is then unspecified.
///
/// # Safety
/// `job` must point to writable, aligned memory for one `Job` that nothing else uses during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn a650_n2_encode(output: u64, shader: u64, descriptors: u64, job: *mut Job) -> i32 {
    let at = n2::Addresses { output, shader, descriptors };
    let mut built = Job {
        commands: [0; COMMAND_DWORDS],
        command_dwords: 0,
        descriptors: [0; compute::DESCRIPTOR_DWORDS],
        shader: [0; n2::SHADER_BYTES / 4],
    };
    let (Ok(table), Ok(used)) = (n2::descriptors(&at), n2::commands(&at, &mut built.commands)) else {
        return -1;
    };
    built.command_dwords = used as u32;
    built.descriptors = table;
    for (pair, word) in built.shader.chunks_exact_mut(2).zip(n2::CODE) {
        pair.copy_from_slice(&[word as u32, (word >> 32) as u32]);
    }
    // SAFETY: the caller gives one writable `Job`.
    unsafe { job.write(built) };
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn a650_n2_expected(word: u32) -> u32 {
    n2::expected(word as usize)
}

unsafe extern "C" {
    safe fn a650_pm4_panic() -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    a650_pm4_panic()
}
