// SPDX-License-Identifier: BSD-2-Clause-Patent
//! The shared-cache audit against the Python reference.
//!
//! `tests/corpus/cache-*.json` hold synthetic split caches built with the
//! repository's fixture builders (tests/test_route_a_*.py) and a richer
//! authored builder, plus seeded byte mutants of them, with what
//! `python3 scripts/sosetta.py cache-audit` reported for each: the whole
//! report for every base case, its SHA-256 for every mutant, and null where
//! the reference refused the input. Reports are compared without `decoder`,
//! which names the Rust decision tables instead of llvm-mc. No Apple bytes.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use sosetta_core::cache_audit::audit_cache;
use sosetta_core::dyld_cache::{Cache, CacheError};
use sosetta_core::json::Json;
use sosetta_core::sha256::sha256_hex;

const NAME: &str = "dyld_shared_cache_arm64e";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn int(value: &Json) -> usize {
    match value {
        Json::Int(number) => usize::try_from(*number).unwrap(),
        other => panic!("not an integer: {other:?}"),
    }
}

fn list(value: Option<&Json>) -> &[Json] {
    match value {
        Some(Json::List(items)) => items,
        other => panic!("not a list: {other:?}"),
    }
}

fn text(value: Option<&Json>) -> &str {
    match value {
        Some(Json::Str(text)) => text,
        other => panic!("not a string: {other:?}"),
    }
}

/// A file set: suffix -> {size, chunks: [[offset, hex], ...]} (zero elsewhere).
fn file_set(spec: &Json) -> BTreeMap<String, Vec<u8>> {
    let Json::Object(files) = spec else { panic!("file set is not an object") };
    files.iter().map(|(suffix, file)| {
        let mut data = vec![0u8; int(file.get("size").unwrap())];
        for chunk in list(file.get("chunks")) {
            let [offset, bytes] = list(Some(chunk)) else { panic!("bad chunk") };
            let bytes = unhex(text(Some(bytes)));
            let offset = int(offset);
            data[offset..offset + bytes.len()].copy_from_slice(&bytes);
        }
        (suffix.clone(), data)
    }).collect()
}

fn audit(files: &BTreeMap<String, Vec<u8>>, images: Option<&[String]>, share_helpers: bool) -> Result<Json, CacheError> {
    let cache = Cache::load(NAME, |suffix| files.get(suffix).cloned()
        .ok_or_else(|| CacheError(format!("{NAME}{suffix}: no such file"))))?;
    let mut report = audit_cache(&cache, images, share_helpers)?;
    if let Json::Object(map) = &mut report {
        assert!(map.remove("decoder").is_some(), "the report names its decoder");
    }
    Ok(report)
}

/// The same audit with the files written to disk and opened (memory-mapped) by `Cache::open`.
fn audit_from_disk(files: &BTreeMap<String, Vec<u8>>, images: Option<&[String]>, share_helpers: bool,
                   directory: &Path) -> Result<Json, CacheError> {
    let _ = fs::remove_dir_all(directory);
    fs::create_dir_all(directory).unwrap();
    for (suffix, data) in files {
        fs::write(directory.join(format!("{NAME}{suffix}")), data).unwrap();
    }
    let mut report = audit_cache(&Cache::open(&directory.join(NAME))?, images, share_helpers)?;
    if let Json::Object(map) = &mut report {
        map.remove("decoder");
    }
    Ok(report)
}

#[test]
fn cache_audit_matches_the_python_reference() {
    let disk = std::env::temp_dir().join(format!("sosetta-cache-corpus-{}", std::process::id()));
    let mut from_disk = 0;
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut corpora: Vec<_> = fs::read_dir(&directory).unwrap().map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with("cache-")
            && path.extension().is_some_and(|extension| extension == "json"))
        .collect();
    corpora.sort();
    let (mut sets, mut cases) = (BTreeMap::new(), Vec::new());
    for path in &corpora {
        let corpus = Json::parse(&fs::read_to_string(path).unwrap()).unwrap();
        if let Some(Json::Object(found)) = corpus.get("sets") {
            for (name, spec) in found {
                sets.insert(name.clone(), file_set(spec));
            }
        }
        cases.extend(list(corpus.get("cases")).iter().cloned());
    }
    let (mut accepted, mut refused, mut failures) = (0, 0, Vec::new());
    for case in &cases {
        let name = text(case.get("name"));
        let mut files = sets[text(case.get("set"))].clone();
        for patch in list(case.get("patches")) {
            let [suffix, offset, bytes] = list(Some(patch)) else { panic!("bad patch in {name}") };
            let (data, offset, bytes) = (files.get_mut(text(Some(suffix))).unwrap(), int(offset), unhex(text(Some(bytes))));
            data[offset..offset + bytes.len()].copy_from_slice(&bytes);
        }
        let images: Option<Vec<String>> = match case.get("images") {
            Some(Json::List(paths)) => Some(paths.iter().map(|path| text(Some(path)).to_owned()).collect()),
            _ => None,
        };
        let share_helpers = case.get("share_helpers") == Some(&Json::Bool(true));
        let result = audit(&files, images.as_deref(), share_helpers);
        if list(case.get("patches")).is_empty() {
            // Base cases also go through the file-backed reader the CLI uses.
            let mapped = audit_from_disk(&files, images.as_deref(), share_helpers, &disk);
            assert_eq!(mapped.as_ref().ok(), result.as_ref().ok(), "{name}: mapped and in-memory audits differ");
            assert_eq!(mapped.is_err(), result.is_err(), "{name}: mapped and in-memory audits differ");
            from_disk += 1;
        }
        let agrees = match (case.get("expected"), case.get("report_sha256"), &result) {
            (Some(Json::Null), None, Err(_)) => {
                refused += 1;
                true
            }
            (Some(expected @ Json::Object(_)), None, Ok(report)) => {
                accepted += 1;
                report == expected
            }
            (None, Some(Json::Str(digest)), Ok(report)) => {
                accepted += 1;
                &sha256_hex(report.pretty().as_bytes()) == digest
            }
            _ => false,
        };
        if !agrees {
            failures.push(format!("{name}: {}", match &result {
                Ok(report) => report.compact().chars().take(400).collect::<String>(),
                Err(error) => format!("refused: {error}"),
            }));
        }
    }
    let _ = fs::remove_dir_all(&disk);
    assert!(from_disk >= 20, "only {from_disk} base cases were audited from disk");
    assert!(failures.is_empty(), "{} of {} cases differ from the reference:\n{}", failures.len(), cases.len(),
            failures.join("\n"));
    assert!(accepted >= 100 && refused >= 100, "the corpus lost its coverage: {accepted} accepted, {refused} refused");
}

#[test]
fn post_riir_cache_audit_harvests_multi_section_pools_and_classifies_runtime_tiers() {
    use sosetta_core::cache_audit::audit_cache_with_mode;
    use sosetta_core::stage2::PlanMode;

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/cache-fixtures.json");
    let corpus = Json::parse(&fs::read_to_string(&path).unwrap()).unwrap();
    let sets = match corpus.get("sets") {
        Some(Json::Object(found)) => found,
        _ => panic!("missing sets"),
    };
    let rich_files = file_set(&sets["rich"]);
    let cache = Cache::load(NAME, |suffix| {
        rich_files
            .get(suffix)
            .cloned()
            .ok_or_else(|| CacheError(format!("{NAME}{suffix}: no such file")))
    })
    .unwrap();

    let v1 = audit_cache(&cache, None, true).unwrap();
    let post = audit_cache_with_mode(&cache, None, true, PlanMode::PostRiir).unwrap();

    // Post-RIIR multi-section RX zero-slack harvester must find >= the v1 mapping-tail pool bytes:
    let v1_pool = int(v1.get("total_subcache_pool_bytes").unwrap());
    let post_pool = int(post.get("total_subcache_pool_bytes").unwrap());
    assert!(
        post_pool > v1_pool,
        "expected PostRiir multi-section subcache pool ({post_pool} B) > ReferenceV1 tail-only pool ({v1_pool} B)"
    );

    // Every retained site across all 5 images in `rich` must be accounted for in `retained_runtime_tiers`:
    let tiers = post.get("retained_runtime_tiers").expect("missing retained_runtime_tiers");
    let t2 = int(tiers.get("tier2_jit_eligible").unwrap());
    let t1 = int(tiers.get("tier1_emulate_only").unwrap());
    let ex = int(tiers.get("exclusive_blocked").unwrap());
    let un = int(tiers.get("architectural_unlowerable").unwrap());
    // In `rich`:
    // - liblower retains: red-zone stlur (1 -> tier1_emulate_only) + MTE irg (1) + PACGA (1) + SVE index (1) + HVC (1) = 4 architectural_unlowerable
    // - libexclusive + libescape retain exclusive-guarded sites -> exclusive_blocked >= 2
    assert_eq!(t2, 0);
    assert_eq!(t1, 1);
    assert!(ex >= 2, "expected exclusive_blocked >= 2, got {ex}");
    assert_eq!(un, 4);
    assert_eq!(t2 + t1 + ex + un, 1 + ex + 4);
}
