// SPDX-License-Identifier: MIT
//! The first compute job of the N2 stage: two groups of 64 threads store 3*j+7 to word j.

use a650_pm4::compute::{self, Dispatch, Shader, StorageBuffer};
use a650_pm4::{Error, Stream, tables};

/// The IR3 that NativeMetal's AIR reader and Mesa's compiler, at the revision named in `tables`,
/// produce for chip 0x06050002 from NativeMetal's own `a650_compute.bc`; the rest is `nop`.
const CODE: [u64; 16] = [
    0x46d000c0_200600c0, // shl.b r48.x, r48.x, 6
    0x42181800_000000c0, // (ss)(nop3) add.u r0.x, r48.x, r0.x
    0x46180803_20030000, // (nop3) mul.u24 r0.w, r0.x, 3
    0x42180803_20070003, // (nop3) add.u r0.w, r0.w, 7
    0x00000200_00000000, // (rpt2)nop
    0xc0260003_00674100, // stib.b.untyped.1d.u32.1.imm.base0 r0.w, r0.x, 0
    0x03000000_00000000, // end
    0, 0, 0, 0, 0, 0, 0, 0, 0,
];

pub const FENCE_PAGE: u64 = 0x20000;
pub const OUTPUT_PAGE: u64 = 0x21000;
pub const SHADER: u64 = 0x22000;
pub const DESCRIPTORS: u64 = 0x23000;
pub const INDIRECT_BUFFER: u64 = 0x24000;
pub const PAGE_BYTES: usize = 4096;
/// Where the storage buffer starts in the output page; everything around it is guard.
pub const OUTPUT_OFFSET: usize = 0x120;
pub const OUTPUT_WORDS: usize = 128;
pub const FILL: u8 = 0xa5;
pub const SEQNO: u32 = 42;

pub struct Job {
    pub ring: Vec<u32>,
    pub indirect_buffer: Vec<u32>,
    pub descriptors: [u32; compute::DESCRIPTOR_DWORDS],
    pub shader: Vec<u8>,
    pub output_before: Vec<u8>,
    pub output_expected: Vec<u8>,
}

/// Encode the job. With `inline`, the ring holds the commands themselves instead of a jump to the
/// indirect buffer; the driver always submits indirect buffers.
pub fn build(inline: bool) -> Result<Job, Error> {
    let shader: Vec<u8> = CODE.iter().flat_map(|word| word.to_le_bytes()).collect();
    let dispatch = Dispatch {
        shader: Shader {
            address: SHADER,
            bytes: shader.len() as u32,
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
        sets: &[DESCRIPTORS],
    };
    let mut descriptors = [0; compute::DESCRIPTOR_DWORDS];
    let bytes = 4 * OUTPUT_WORDS as u64;
    compute::write_descriptors(&mut descriptors, &[StorageBuffer {
        address: OUTPUT_PAGE + OUTPUT_OFFSET as u64,
        bytes,
        used_bytes: bytes, // one word per thread
    }])?;

    let mut commands = vec![0; dispatch.dwords()];
    let mut stream = Stream::new(&mut commands);
    stream.dispatch(&dispatch)?;
    let indirect_buffer = stream.words().to_vec();

    // The framing NativeAdrenoRing generation 6 puts around a submission.
    let mut words = [0; 128];
    let mut ring = Stream::new(&mut words);
    for event in [
        tables::event::CACHE_INVALIDATE,
        tables::event::PC_CCU_INVALIDATE_DEPTH,
        tables::event::PC_CCU_INVALIDATE_COLOR,
    ] {
        ring.op(tables::op::CP_EVENT_WRITE, &[event as u32])?;
    }
    if inline {
        ring.dispatch(&dispatch)?;
    } else {
        ring.indirect_buffer(INDIRECT_BUFFER, indirect_buffer.len() as u32)?;
    }
    ring.write_regs(tables::reg::CP_SCRATCH + 2, &[SEQNO])?;
    ring.timestamp(FENCE_PAGE + 4, SEQNO, true)?;

    let output_before = vec![FILL; PAGE_BYTES];
    let mut output_expected = output_before.clone();
    for (j, word) in output_expected[OUTPUT_OFFSET..].chunks_exact_mut(4).take(OUTPUT_WORDS).enumerate() {
        word.copy_from_slice(&(3 * j as u32 + 7).to_le_bytes());
    }
    Ok(Job { ring: ring.words().to_vec(), indirect_buffer, descriptors, shader, output_before, output_expected })
}
