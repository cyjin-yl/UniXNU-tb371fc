// SPDX-License-Identifier: MIT
//! The first compute job of the N2 stage: two groups of 64 threads store 3*j+7 to word j.
//!
//! One encoding serves the host example, the kernel driver's self test and the guest client.
//! The caller chooses every GPU address, so a client can stay inside its own window.

use crate::compute::{self, Dispatch, Shader, StorageBuffer};
use crate::{Error, Stream};

/// The IR3 that NativeMetal's AIR reader and Mesa's compiler, at the revision named in `tables`,
/// produce for chip 0x06050002 from NativeMetal's own `a650_compute.bc`; the rest is `nop`.
pub const CODE: [u64; 16] = [
    0x46d000c0_200600c0, // shl.b r48.x, r48.x, 6
    0x42181800_000000c0, // (ss)(nop3) add.u r0.x, r48.x, r0.x
    0x46180803_20030000, // (nop3) mul.u24 r0.w, r0.x, 3
    0x42180803_20070003, // (nop3) add.u r0.w, r0.w, 7
    0x00000200_00000000, // (rpt2)nop
    0xc0260003_00674100, // stib.b.untyped.1d.u32.1.imm.base0 r0.w, r0.x, 0
    0x03000000_00000000, // end
    0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Bytes of shader code the dispatch loads.
pub const SHADER_BYTES: usize = 8 * CODE.len();
/// Where the storage buffer starts in the output page; everything around it is guard.
pub const OUTPUT_OFFSET: usize = 0x120;
pub const OUTPUT_WORDS: usize = 128;

/// GPU addresses of the job's objects, each at the start of its own page.
#[derive(Clone, Copy, Debug)]
pub struct Addresses {
    pub output: u64,
    pub shader: u64,
    pub descriptors: u64,
}

/// What the shader stores to word `j`.
pub const fn expected(j: usize) -> u32 {
    3 * j as u32 + 7
}

/// The dispatch; `sets` is the address of the descriptor table.
pub fn dispatch<'a>(shader: u64, sets: &'a [u64; 1]) -> Dispatch<'a> {
    Dispatch {
        shader: Shader {
            address: shader,
            bytes: SHADER_BYTES as u32,
            local_size: [64, 1, 1],
            wave_threads: 64,
            full_registers: 1,
            half_registers: 0,
            branch_stack: 0,
            constant_vec4s: 0,
            private_bytes: 0,
            shared_bytes: 0,
            workgroup_id: 192,
            local_id: 0,
        },
        groups: [2, 1, 1],
        sets,
    }
}

/// The descriptor table: one storage buffer inside the output page.
pub fn descriptors(at: &Addresses) -> Result<[u32; compute::DESCRIPTOR_DWORDS], Error> {
    let mut table = [0; compute::DESCRIPTOR_DWORDS];
    let bytes = 4 * OUTPUT_WORDS as u64;
    compute::write_descriptors(&mut table, &[StorageBuffer {
        address: at.output + OUTPUT_OFFSET as u64,
        bytes,
        used_bytes: bytes, // one word per thread
    }])?;
    Ok(table)
}

/// Encode the indirect buffer into `words`; returns its length in dwords.
pub fn commands(at: &Addresses, words: &mut [u32]) -> Result<usize, Error> {
    let mut stream = Stream::new(words);
    stream.dispatch(&dispatch(at.shader, &[at.descriptors]))?;
    Ok(stream.words().len())
}
