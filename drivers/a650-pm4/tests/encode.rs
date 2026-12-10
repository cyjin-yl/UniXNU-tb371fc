// SPDX-License-Identifier: MIT
use a650_pm4::{Error, Stream, pkt4, pkt7, tables};

/// Header words printed by Mesa 26.3.1's own `pm4_pkt4_hdr` / `pm4_pkt7_hdr`
/// (src/freedreno/common/freedreno_pm4.h); `mesa_pm4_headers.c` prints them.
const MESA_VECTORS: &str = include_str!("mesa_pm4_headers.txt");

#[test]
fn headers_match_mesa() {
    let mut checked = 0;
    for line in MESA_VECTORS.lines() {
        let f: Vec<u32> = line.split_whitespace().skip(1)
            .map(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).unwrap()).collect();
        let got = if line.starts_with('4') { pkt4(f[0], f[1]) } else { pkt7(f[0] as u8, f[1]) };
        assert_eq!(got, Ok(f[2]), "{line}");
        checked += 1;
    }
    assert_eq!(checked, 60);
}

#[test]
fn refused_packets_leave_the_stream_unchanged() {
    assert_eq!(pkt4(0x883, 0), Err(Error::Count));
    assert_eq!(pkt4(0x883, 0x7f), Err(Error::Count));
    assert_eq!(pkt4(0, 1), Err(Error::Register));
    assert_eq!(pkt4(0x40000, 1), Err(Error::Register));
    assert_eq!(pkt7(0x80, 0), Err(Error::Opcode));
    assert_eq!(pkt7(0x10, 0x4000), Err(Error::Count));
    let mut buffer = [0u32; 4];
    let mut stream = Stream::new(&mut buffer);
    stream.op(tables::op::CP_NOP, &[1, 2]).unwrap();
    assert_eq!(stream.timestamp(0x1000, 7, false), Err(Error::Full));
    assert_eq!(stream.words(), &[0x7010_0002, 1, 2]);
}

#[test]
fn timestamp_and_memory_write_follow_mesa_a6xx() {
    let mut buffer = [0u32; 16];
    let mut stream = Stream::new(&mut buffer);
    stream.mem_write(0x1_2345_6000, &[0xdead_beef]).unwrap();
    stream.timestamp(0x1_2345_6008, 42, true).unwrap();
    assert_eq!(stream.words(), &[
        // CP_MEM_WRITE, 3 dwords: address low, high, value (tu_cmd_buffer.cc's form)
        0x703d_8003, 0x2345_6000, 0x1, 0xdead_beef,
        // CP_EVENT_WRITE, 4 dwords: CACHE_FLUSH_TS | IRQ, address low, high, value
        0x7046_0004, 0x8000_0004, 0x2345_6008, 0x1, 42,
    ]);
}
