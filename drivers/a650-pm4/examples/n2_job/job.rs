// SPDX-License-Identifier: MIT
//! The N2 job (`a650_pm4::n2`) with the ring framing of the driver, as whole pages.

use a650_pm4::compute;
use a650_pm4::n2::{self, OUTPUT_OFFSET, OUTPUT_WORDS};
use a650_pm4::{Error, Stream, tables};

/// Default base; the fence, output, shader, descriptor and command pages follow it in this order.
pub const BASE: u64 = 0x20000;
pub const PAGE_BYTES: usize = 4096;
pub const FILL: u8 = 0xa5;
pub const SEQNO: u32 = 42;

pub const fn page(base: u64, index: u64) -> u64 {
    base + index * PAGE_BYTES as u64
}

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
pub fn build(base: u64, inline: bool) -> Result<Job, Error> {
    let at = n2::Addresses { output: page(base, 1), shader: page(base, 2), descriptors: page(base, 3) };
    let shader = n2::CODE.iter().flat_map(|word| word.to_le_bytes()).collect();
    let descriptors = n2::descriptors(&at)?;
    let mut indirect_buffer = vec![0; 1024];
    let used = n2::commands(&at, &mut indirect_buffer)?;
    indirect_buffer.truncate(used);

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
        ring.dispatch(&n2::dispatch(at.shader, &[at.descriptors]))?;
    } else {
        ring.indirect_buffer(page(base, 4), indirect_buffer.len() as u32)?;
    }
    ring.write_regs(tables::reg::CP_SCRATCH + 2, &[SEQNO])?;
    ring.timestamp(page(base, 0) + 4, SEQNO, true)?;

    let output_before = vec![FILL; PAGE_BYTES];
    let mut output_expected = output_before.clone();
    for (j, word) in output_expected[OUTPUT_OFFSET..].chunks_exact_mut(4).take(OUTPUT_WORDS).enumerate() {
        word.copy_from_slice(&n2::expected(j).to_le_bytes());
    }
    Ok(Job { ring: ring.words().to_vec(), indirect_buffer, descriptors, shader, output_before, output_expected })
}
