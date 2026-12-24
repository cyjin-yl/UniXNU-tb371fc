// SPDX-License-Identifier: MIT
use a650_pm4::compute::{Dispatch, Feature, NO_REGISTER, Shader, StorageBuffer, write_descriptors};
use a650_pm4::{Error, Stream, n2, tables};

#[path = "../examples/n2_job/job.rs"]
mod job;

/// Printed by `mesa_compute.cpp` from Mesa's generated macros.
const MESA_VECTORS: &str = include_str!("mesa_compute.txt");

fn mesa(name: &str) -> Vec<u32> {
    let line = MESA_VECTORS.lines().find(|line| line.split(' ').next() == Some(name)).unwrap();
    line.split(' ').skip(1).map(|word| u32::from_str_radix(word, 16).unwrap()).collect()
}

/// A different value in every field; the same job as "dispatch-wide" in `mesa_compute.cpp`.
const WIDE: Dispatch = Dispatch {
    shader: Shader {
        address: 0x12_3456_7880,
        bytes: 127 * 128,
        local_size: [8, 4, 2],
        wave_threads: 64,
        full_registers: 48,
        half_registers: 5,
        branch_stack: 6,
        constant_vec4s: 0,
        private_bytes: 0,
        shared_bytes: 32 * 1024,
        workgroup_id: 196,
        local_id: 9,
    },
    groups: [3, 5, 7],
    sets: &[0x10_0000_0040, 0x1_ffff_ffff_ffc0],
};

#[test]
fn n2_job_matches_mesa() {
    let split = job::build(job::BASE, false).unwrap();
    assert_eq!(split.indirect_buffer, mesa("dispatch-n2"));
    assert_eq!(split.descriptors[..], mesa("descriptor-n2"));
    assert_eq!(split.ring, mesa("ring-n2"));
    // Inline: the same commands where the ring otherwise has the 4-dword jump.
    let inline = job::build(job::BASE, true).unwrap().ring;
    assert_eq!(inline, [&split.ring[..6], &split.indirect_buffer, &split.ring[10..]].concat());

    assert_eq!(split.shader.len(), 128);
    let (start, end) = (n2::OUTPUT_OFFSET, n2::OUTPUT_OFFSET + 4 * n2::OUTPUT_WORDS);
    assert_eq!(split.output_expected.len(), job::PAGE_BYTES);
    assert_eq!(split.output_expected[..start], split.output_before[..start]);
    assert_eq!(split.output_expected[end..], split.output_before[end..]);
    assert_eq!(split.output_expected[start..start + 8], [7, 0, 0, 0, 10, 0, 0, 0]);
    assert_eq!(split.output_expected[end - 4..end], [0x84, 1, 0, 0]); // 388
}

/// Another base changes the addresses the job names and nothing else.
#[test]
fn n2_job_moves_to_another_window() {
    const WINDOW: u64 = 0x6000_0000;
    let (low, high) = (job::build(job::BASE, false).unwrap(), job::build(WINDOW, false).unwrap());
    let moved = |low: &[u32], high: &[u32]| {
        assert_eq!(low.len(), high.len());
        let changed: Vec<u32> = low.iter().zip(high).filter(|(a, b)| a != b).map(|(a, b)| b - a).collect();
        assert!(changed.iter().all(|&by| by == (WINDOW - job::BASE) as u32));
        changed.len()
    };
    assert_eq!(moved(&low.ring, &high.ring), 2); // the jump and the fence
    assert_eq!(moved(&low.descriptors, &high.descriptors), 1);
    assert!(moved(&low.indirect_buffer, &high.indirect_buffer) >= 3); // code twice, descriptor set twice
    assert_eq!((low.shader, low.output_expected), (high.shader, high.output_expected));
}

#[test]
fn every_field_matches_mesa() {
    let mut words = vec![0; WIDE.dwords()];
    let mut stream = Stream::new(&mut words);
    stream.dispatch(&WIDE).unwrap();
    assert_eq!(stream.words(), mesa("dispatch-wide"));
    let bytes = 1 << 27;
    let buffer = StorageBuffer { address: 0x12_3456_783c, bytes, used_bytes: bytes };
    assert_eq!(buffer.descriptor().unwrap()[..], mesa("descriptor-wide"));
}

#[test]
fn refused_dispatches_leave_the_stream_unchanged() {
    let shader = |change: fn(&mut Shader)| {
        let mut dispatch = WIDE;
        change(&mut dispatch.shader);
        dispatch
    };
    let cases = [
        (shader(|s| s.address = 0), Error::Address),
        (shader(|s| s.address += 32), Error::Address),
        (shader(|s| s.address = (1 << 49) - 128), Error::Address),
        (shader(|s| s.bytes = 0), Error::ShaderSize),
        (shader(|s| s.bytes = 100), Error::ShaderSize),
        (shader(|s| s.bytes = 128 * 128), Error::ShaderSize),
        (shader(|s| s.wave_threads = 128), Error::Unsupported(Feature::WaveSize)),
        (shader(|s| s.constant_vec4s = 4), Error::Unsupported(Feature::Constants)),
        (shader(|s| s.private_bytes = 4), Error::Unsupported(Feature::PrivateMemory)),
        (shader(|s| s.local_size = [0, 1, 1]), Error::LocalSize),
        (shader(|s| s.local_size = [1025, 1, 1]), Error::LocalSize),
        (shader(|s| s.local_size = [64, 32, 1]), Error::LocalSize),
        (shader(|s| s.shared_bytes += 1), Error::SharedMemory),
        (shader(|s| s.full_registers = 49), Error::ShaderRegisters),
        (shader(|s| s.half_registers = 49), Error::ShaderRegisters),
        (shader(|s| s.branch_stack = 3), Error::ShaderRegisters),
        (shader(|s| s.workgroup_id = 0), Error::ShaderRegisters),
        (shader(|s| s.local_id = 192), Error::ShaderRegisters),
        (Dispatch { groups: [1, 0, 1], ..WIDE }, Error::Groups),
        (Dispatch { groups: [1 << 29, 1, 1], ..WIDE }, Error::Groups),
        (Dispatch { sets: &[], ..WIDE }, Error::DescriptorSets),
        (Dispatch { sets: &[64; 6], ..WIDE }, Error::DescriptorSets),
        (Dispatch { sets: &[64, 32], ..WIDE }, Error::Address),
    ];
    let mut words = [0; 100];
    let mut stream = Stream::new(&mut words);
    stream.op(tables::op::CP_NOP, &[1]).unwrap();
    for (dispatch, error) in cases {
        assert_eq!(stream.dispatch(&dispatch), Err(error), "{dispatch:?}");
        assert_eq!(stream.words(), &[0x7010_0001, 1]);
    }
    assert_eq!(stream.indirect_buffer(0x1000, 0), Err(Error::IndirectBufferSize));
    assert_eq!(stream.indirect_buffer(0x1000, 0x10_0000), Err(Error::IndirectBufferSize));
    assert_eq!(stream.indirect_buffer(0x1002, 1), Err(Error::Address));
    assert_eq!(stream.words(), &[0x7010_0001, 1]);
    // A shader that reads neither id, then no room for a second dispatch: the packets that would
    // still fit are taken back.
    stream.dispatch(&shader(|s| (s.workgroup_id, s.local_id) = (NO_REGISTER, NO_REGISTER))).unwrap();
    let before = stream.words().to_vec();
    assert_eq!(before.len(), 2 + WIDE.dwords());
    assert_eq!(stream.dispatch(&WIDE), Err(Error::Full));
    assert_eq!(stream.words(), before);
}

#[test]
fn refused_buffers_leave_the_table_unchanged() {
    let good = StorageBuffer { address: 0x21120, bytes: 512, used_bytes: 512 };
    let cases = [
        (StorageBuffer { bytes: 508, ..good }, Error::Bounds), // one word short
        (StorageBuffer { bytes: 0, used_bytes: 0, ..good }, Error::BufferSize),
        (StorageBuffer { bytes: 514, ..good }, Error::BufferSize),
        (StorageBuffer { bytes: (1 << 27) + 4, ..good }, Error::BufferSize),
        (StorageBuffer { address: 0x21122, ..good }, Error::Address),
        (StorageBuffer { address: 0, ..good }, Error::Address),
        (StorageBuffer { address: (1 << 49) - 256, ..good }, Error::Address),
    ];
    let mut table = [0xa5a5_a5a5; 40];
    for (buffer, error) in cases {
        assert_eq!(write_descriptors(&mut table, &[good, buffer]), Err(error), "{buffer:?}");
    }
    assert_eq!(write_descriptors(&mut table, &[good; 3]), Err(Error::Full));
    assert_eq!(table, [0xa5a5_a5a5; 40]);
    write_descriptors(&mut table, &[good, good]).unwrap();
    assert_eq!(table[..16], good.descriptor().unwrap());
    assert_eq!(table[16..32], good.descriptor().unwrap());
    assert_eq!(table[32..], [0xa5a5_a5a5; 8]);
}
