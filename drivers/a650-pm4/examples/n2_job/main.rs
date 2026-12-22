// SPDX-License-Identifier: MIT
//! Write the N2 compute job as raw little-endian files plus `job.json`, which gives every
//! object's GPU address, size and access. It encodes only: nothing here runs the job.
//!
//!     cargo run --example n2_job -- [--inline] [--base ADDRESS] NEW_DIRECTORY

mod job;

use std::error::Error;
use std::{fs, path::Path};

fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let inline = args.first().is_some_and(|arg| arg == "--inline");
    if inline {
        args.remove(0);
    }
    let mut base = job::BASE;
    if let Some(at) = args.iter().position(|arg| arg == "--base") {
        let value = args.get(at + 1).ok_or("--base needs a GPU address")?;
        base = u64::from_str_radix(value.trim_start_matches("0x"), 16)?;
        args.drain(at..at + 2);
    }
    let [directory] = args.as_slice() else {
        return Err("usage: n2_job [--inline] [--base ADDRESS] NEW_DIRECTORY".into());
    };
    let directory = Path::new(directory);
    let job = job::build(base, inline).map_err(|error| format!("job refused: {error:?}"))?;

    fs::create_dir(directory)?;
    let mut objects = Vec::new();
    let mut object = |file: &str, address: u64, access: &str, data: &[u8]| {
        objects.push(format!(
            "    {{\"file\": \"{file}\", \"gpu_address\": {address}, \"bytes\": {}, \"access\": \"{access}\"}}",
            data.len()
        ));
        fs::write(directory.join(file), data)
    };
    if !inline {
        object("ib.bin", job::page(base, 4), "user-read", &bytes(&job.indirect_buffer))?;
    }
    object("shader.bin", job::page(base, 2), "user-read", &job.shader)?;
    object("descriptors.bin", job::page(base, 3), "user-read", &bytes(&job.descriptors))?;
    object("output-before.bin", job::page(base, 1), "user-read-write", &job.output_before)?;
    fs::write(directory.join("ring.bin"), bytes(&job.ring))?;
    fs::write(directory.join("output-expected.bin"), &job.output_expected)?;
    // The ring has no fixed address, and CP_ME_INIT belongs to ring attach, not to a submission.
    fs::write(directory.join("job.json"), format!(
        "{{\n  \"objects\": [\n{}\n  ],\n  \
         \"ring\": {{\"file\": \"ring.bin\", \"dwords\": {}, \"inline\": {inline}, \"needs_cp_me_init_before\": true}},\n  \
         \"fence\": {{\"gpu_address\": {}, \"value\": {}, \"access\": \"cp-privileged-write\"}},\n  \
         \"expected\": {{\"file\": \"output-expected.bin\", \"gpu_address\": {}}}\n}}\n",
        objects.join(",\n"), job.ring.len(), job::page(base, 0) + 4, job::SEQNO, job::page(base, 1),
    ))?;
    Ok(())
}
