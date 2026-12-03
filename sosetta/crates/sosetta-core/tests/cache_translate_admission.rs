// SPDX-License-Identifier: BSD-2-Clause-Patent
//! The cache writer must use the reader/auditor's byte bounds and code proof.
//!
//! All inputs come from the authored public-source corpus. The signatures here
//! are constructed independently of the production signer, so malformed input
//! tests reach admission instead of failing on an unrelated page-hash mismatch.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use sosetta_core::cache::translate_cache_subcaches;
use sosetta_core::cache_audit::audit_cache;
use sosetta_core::dyld_cache::{Cache, CacheError};
use sosetta_core::json::Json;
use sosetta_core::macho::{verify_code_pages, CodeSigRange};
use sosetta_core::sha256::{hmac_sha256, sha256};

const NAME: &str = "dyld_shared_cache_arm64e";
const BASE: u64 = 0x180000000;
type Files = BTreeMap<String, Vec<u8>>;

fn list(value: &Json) -> &[Json] {
    match value { Json::List(items) => items, _ => panic!("expected list") }
}

fn text(value: &Json) -> &str {
    match value { Json::Str(text) => text, _ => panic!("expected string") }
}

fn number(value: &Json) -> usize {
    match value { Json::Int(number) => (*number).try_into().unwrap(), _ => panic!("expected integer") }
}

fn fixture(name: &str) -> Files {
    let corpus = Json::parse(include_str!("corpus/cache-fixtures.json")).unwrap();
    let Json::Object(files) = corpus.get("sets").unwrap().get(name).unwrap() else {
        panic!("missing fixture {name}")
    };
    files.iter().map(|(suffix, spec)| {
        let mut bytes = vec![0; number(spec.get("size").unwrap())];
        for chunk in list(spec.get("chunks").unwrap()) {
            let [offset, encoded] = list(chunk) else { panic!("bad chunk") };
            let (offset, encoded) = (number(offset), text(encoded));
            for at in (0..encoded.len()).step_by(2) {
                bytes[offset + at / 2] = u8::from_str_radix(&encoded[at..at + 2], 16).unwrap();
            }
        }
        (suffix.clone(), bytes)
    }).collect()
}

fn u32le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64le(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_be(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

fn sign(bytes: &mut Vec<u8>) {
    // Some audit fixtures keep synthetic slide-info in the placeholder
    // signature allocation. Append a real signature instead of destroying
    // that metadata while upgrading them to writer inputs.
    let offset = bytes.len().div_ceil(4096) * 4096;
    put64(bytes, 0x28, offset as u64);
    let slots = offset.div_ceil(4096);
    let directory_length = 64 + 32 * slots;
    let signature_length = 20 + directory_length;
    let allocation = (u64le(bytes, 0x30) as usize).max(signature_length.div_ceil(4096) * 4096);
    bytes.resize(bytes.len().max(offset + allocation), 0);
    put64(bytes, 0x30, allocation as u64);
    bytes[offset..offset + allocation].fill(0);
    for (at, value) in [(0, 0xFADE0CC0), (4, signature_length as u32), (8, 1), (12, 0), (16, 20)] {
        put_be(bytes, offset + at, value);
    }
    let directory = offset + 20;
    for (at, value) in [
        (0, 0xFADE0C02), (4, directory_length as u32), (8, 0x20100), (12, 2),
        (16, 64), (20, 48), (24, 0), (28, slots as u32), (32, offset as u32),
    ] {
        put_be(bytes, directory + at, value);
    }
    bytes[directory + 36..directory + 40].copy_from_slice(&[32, 2, 0, 12]);
    bytes[directory + 48..directory + 59].copy_from_slice(b"cache-test\0");
    for page in 0..slots {
        let digest = sha256(&bytes[page * 4096..((page + 1) * 4096).min(offset)]);
        let at = directory + 64 + page * 32;
        bytes[at..at + 32].copy_from_slice(&digest);
    }
    verify_code_pages(bytes, CodeSigRange { offset: offset as u64, size: allocation as u64 }).unwrap();
}

fn sign_all(files: &mut Files) {
    for bytes in files.values_mut() { sign(bytes); }
}

struct Disk(PathBuf);

impl Disk {
    fn new(files: &Files) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sosetta-cache-admission-{}-{nonce}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&path).unwrap();
        let disk = Self(path);
        for (suffix, bytes) in files { fs::write(disk.0.join(format!("{NAME}{suffix}")), bytes).unwrap(); }
        disk
    }

    fn main(&self) -> PathBuf { self.0.join(NAME) }
}

impl Drop for Disk {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn audit(files: &Files) -> Result<Json, CacheError> {
    let cache = Cache::load(NAME, |suffix| files.get(suffix).cloned()
        .ok_or_else(|| CacheError(format!("missing {suffix}"))))?;
    audit_cache(&cache, None, true)
}

fn reject_in_both(mut files: Files, label: &str) {
    sign_all(&mut files);
    assert!(audit(&files).is_err(), "auditor admitted {label}");
    let disk = Disk::new(&files);
    let result = std::panic::catch_unwind(|| translate_cache_subcaches(&disk.main(), None, &[], true, true));
    assert!(result.is_ok(), "writer panicked on {label}");
    assert!(result.unwrap().is_err(), "writer admitted {label}");
}

#[test]
fn image_paths_outside_the_old_header_window_are_bounded_and_readable() {
    let mut files = fixture("proof-1");
    let bytes = files.get_mut("").unwrap();
    let path_at = 4 * 1024 * 1024 + 64;
    bytes.resize(0x405000, 0);
    let path = b"/usr/lib/test0.dylib\0";
    bytes[path_at..path_at + path.len()].copy_from_slice(path);
    put32(bytes, 0x300 + 24, path_at as u32);
    put64(bytes, 0x28, 0x404000);
    sign_all(&mut files);
    assert!(audit(&files).is_ok());
    let disk = Disk::new(&files);
    let report = translate_cache_subcaches(&disk.main(), None, &[], true, true).unwrap();
    assert_eq!(report.selected_images, 1);
    assert_eq!(report.image_summaries[0].path, "/usr/lib/test0.dylib");

    for bad_path in [files[""].len() as u32, u32::MAX] {
        let mut broken = files.clone();
        put32(broken.get_mut("").unwrap(), 0x300 + 24, bad_path);
        reject_in_both(broken, "out-of-bounds image path");
    }
}

#[test]
fn mapping_and_image_identity_checks_are_shared_with_the_writer() {
    for (label, at, value, wide) in [
        ("overlapping file mappings", 0x220 + 16, 0x1000, true),
        ("overlapping virtual mappings", 0x220, BASE + 0x1000, true),
        ("protection exceeds maximum", 0x200 + 28, 7, false),
        ("duplicate image address", 0x800 + 32, BASE, true),
    ] {
        let mut files = fixture("rich");
        let bytes = files.get_mut("").unwrap();
        if wide { put64(bytes, at, value); } else { put32(bytes, at, value as u32); }
        reject_in_both(files, label);
    }
    let mut files = fixture("rich");
    let bytes = files.get_mut("").unwrap();
    let first_path = u32le(bytes, 0x800 + 24);
    put32(bytes, 0x800 + 32 + 24, first_path);
    reject_in_both(files, "duplicate image path");

    let mut files = fixture("split");
    files.get_mut(".01").unwrap()[0x58] ^= 1;
    reject_in_both(files, "subcache UUID mismatch");
}

#[test]
fn invalid_load_commands_and_function_start_extents_are_not_silently_truncated() {
    for (label, at, value) in [
        ("zero load command size", 0x1024, 0),
        ("load command exceeds declared command bytes", 0x1024, 0x1000),
        ("function starts cross the LINKEDIT mapping", 0x11f0 + 12, 0x2000),
    ] {
        let mut files = fixture("rich");
        put32(files.get_mut("").unwrap(), at, value);
        reject_in_both(files, label);
    }
    let mut files = fixture("rich");
    let bytes = files.get_mut("").unwrap();
    put32(bytes, 0x11f0 + 12, 1);
    bytes[0x8000] = 0x80;
    reject_in_both(files, "unterminated function-start ULEB128");
}

#[test]
fn a_missing_requested_image_cannot_turn_into_a_partial_success() {
    let mut files = fixture("rich");
    sign_all(&mut files);
    let disk = Disk::new(&files);
    let selected = vec!["/usr/lib/liblower.dylib".into(), "/usr/lib/absent.dylib".into()];
    let error = translate_cache_subcaches(&disk.main(), None, &selected, true, true).unwrap_err();
    assert!(error.to_string().contains("/usr/lib/absent.dylib"), "{error}");
}

fn counts(report: &Json) -> BTreeMap<String, usize> {
    list(report.get("images").unwrap()).iter().map(|image| {
        (text(image.get("path").unwrap()).to_owned(), number(image.get("proven_instructions").unwrap()))
    }).collect()
}

#[test]
fn writer_proof_matches_audited_roots_selectors_unwind_and_split_cache_reads() {
    for name in ["rich", "split", "objc-pool", "section-ends", "guard-table-unrooted"] {
        let mut files = fixture(name);
        sign_all(&mut files);
        let expected = counts(&audit(&files).unwrap());
        let disk = Disk::new(&files);
        let output = disk.0.join("translated");
        let report = translate_cache_subcaches(&disk.main(), Some(&output), &[], true, true).unwrap();
        let actual: BTreeMap<_, _> = report.image_summaries.iter()
            .map(|image| (image.path.clone(), image.proven_instructions)).collect();
        assert_eq!(actual, expected, "{name}: writer proof differs from audit");
        assert!(!report.os_boot_verified);
        for summary in &report.modified_subcaches {
            let result = fs::read(output.join(&summary.filename)).unwrap();
            let signature = CodeSigRange { offset: u64le(&result, 0x28), size: u64le(&result, 0x30) };
            assert_eq!(verify_code_pages(&result, signature).unwrap().cdhash, summary.new_cdhash);
        }
        if name == "section-ends" {
            assert_eq!(report.total_pauth_edits, 0, "unproven PAuth-shaped data was changed");
            assert_eq!(report.total_sosetta_inline + report.total_sosetta_islands, 0);
            assert_eq!(fs::read(output.join(NAME)).unwrap(), files[""]);
        }
    }
}

#[test]
fn embedded_header_location_does_not_choose_the_code_output_file() {
    let mut files = fixture("rich");
    let main = files.get_mut("").unwrap();
    let mut child = vec![0; 0x3000];
    child[..16].copy_from_slice(&main[..16]);
    child[0x58..0x68].fill(0xA5);
    put32(&mut child, 0x10, 0x200);
    put32(&mut child, 0x14, 1);
    put64(&mut child, 0x28, 0x2000);
    put64(&mut child, 0x30, 0x1000);
    let header_va = 0x190000000;
    put64(&mut child, 0x200, header_va);
    put64(&mut child, 0x208, 0x1000);
    put64(&mut child, 0x210, 0x1000);
    put32(&mut child, 0x218, 5);
    put32(&mut child, 0x21c, 5);
    let header_len = 32 + u32le(main, 0x1000 + 20) as usize;
    child[0x1000..0x1000 + header_len].copy_from_slice(&main[0x1000..0x1000 + header_len]);
    assert!(main[0x300..0x338].iter().all(|&byte| byte == 0));
    put32(main, 0x188, 0x300);
    put32(main, 0x18c, 1);
    main[0x300..0x310].copy_from_slice(&child[0x58..0x68]);
    main[0x318..0x321].copy_from_slice(b".headers\0");
    put64(main, 0x800, header_va);
    files.insert(".headers".into(), child);
    sign_all(&mut files);
    let expected = counts(&audit(&files).unwrap())["/usr/lib/liblower.dylib"];
    assert_eq!(expected, 52);
    let disk = Disk::new(&files);
    let report = translate_cache_subcaches(&disk.main(), None, &["/usr/lib/liblower.dylib".into()], true, true).unwrap();
    assert_eq!(report.image_summaries[0].proven_instructions, expected);
    assert_eq!(report.image_summaries[0].subcache_index, 0);
    assert_eq!(report.modified_subcaches.len(), 1);
    assert_eq!(report.modified_subcaches[0].filename, NAME);
    assert!(report.total_pauth_edits > 0);
}

#[test]
fn an_escaped_reservation_and_an_open_consumer_block_the_selected_domain() {
    let mut files = fixture("exhausted");
    sign_all(&mut files);
    let disk = Disk::new(&files);

    // liblower has no reservation escape and enough tail space for islands.
    // It must not be changed when another selected image can consume the
    // reservation that libescape lets leave its own code.
    let alone = translate_cache_subcaches(
        &disk.main(), None, &["/usr/lib/liblower.dylib".into()], true, true,
    ).unwrap();
    assert!(alone.total_sosetta_islands > 0);
    assert!(alone.exclusive_domain.islands_admitted);
    assert!(!alone.exclusive_domain.unaudited_images_qualified);

    let together = translate_cache_subcaches(&disk.main(), None, &[], true, true).unwrap();
    assert_eq!(together.exclusive_domain.images_with_escapes, 1);
    assert_eq!(together.exclusive_domain.images_with_open_store_exclusives, 1);
    assert!(!together.exclusive_domain.islands_admitted);
    assert_eq!(together.total_sosetta_islands, 0);
    assert_eq!(together.total_pool_used_bytes, 0);
    assert!(together.total_sosetta_inline > 0, "safe equal-width edits were lost");
    let lower = together.image_summaries.iter().find(|image| image.path == "/usr/lib/liblower.dylib").unwrap();
    assert!(lower.retained_by_reason["unresolved_exclusive_state_escape"] > 0);
}

fn fips_fixture() -> Files {
    let mut files = fixture("rich");
    let main = files.get_mut("").unwrap();
    let text_command = 0x1020;
    let old_size = u32le(main, text_command + 4) as usize;
    let commands_size = u32le(main, 0x1000 + 20) as usize;
    let section = text_command + old_size;
    main.copy_within(section..text_command + commands_size, section + 80);
    main[section..section + 80].fill(0);
    put32(main, text_command + 4, (old_size + 80) as u32);
    put32(main, text_command + 64, 5);
    put32(main, 0x1000 + 20, (commands_size + 80) as u32);
    main[section..section + 12].copy_from_slice(b"__fips_hmacs");
    main[section + 16..section + 22].copy_from_slice(b"__TEXT");
    put64(main, section + 32, BASE + 0xE00);
    put64(main, section + 40, 32);
    put32(main, section + 48, 0x1E00);
    let seal = hmac_sha256(&[0; 32], &main[0x1400..0x1470]);
    main[0x1E00..0x1E20].copy_from_slice(&seal);
    files
}

#[test]
fn a_valid_fips_seal_tracks_the_rewritten_text_before_pages_are_signed() {
    let mut files = fips_fixture();
    sign_all(&mut files);
    let disk = Disk::new(&files);
    let output = disk.0.join("translated");
    let report = translate_cache_subcaches(
        &disk.main(), Some(&output), &["/usr/lib/liblower.dylib".into()], true, true,
    ).unwrap();
    assert_eq!(report.total_fips_seals, 1);
    assert!(report.image_summaries[0].fips_hmac_resealed);
    let result = fs::read(output.join(NAME)).unwrap();
    assert_ne!(result[0x1400..0x1470], files[""][0x1400..0x1470]);
    assert_ne!(result[0x1E00..0x1E20], files[""][0x1E00..0x1E20]);
    assert_eq!(result[0x1E00..0x1E20], hmac_sha256(&[0; 32], &result[0x1400..0x1470]));
    let signature = CodeSigRange { offset: u64le(&result, 0x28), size: u64le(&result, 0x30) };
    verify_code_pages(&result, signature).unwrap();
}

#[test]
fn a_page_signed_but_invalid_fips_seal_is_rejected_before_output() {
    let mut files = fips_fixture();
    files.get_mut("").unwrap()[0x1E00] ^= 1;
    sign_all(&mut files);
    let disk = Disk::new(&files);
    let output = disk.0.join("translated");
    let error = translate_cache_subcaches(
        &disk.main(), Some(&output), &["/usr/lib/liblower.dylib".into()], true, true,
    ).unwrap_err();
    assert!(error.to_string().contains("original __fips_hmacs does not match __text"), "{error}");
    assert!(!output.exists());
}
