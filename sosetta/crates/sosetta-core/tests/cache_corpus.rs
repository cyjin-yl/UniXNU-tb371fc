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

fn corpus_files(set: &str) -> BTreeMap<String, Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/cache-fixtures.json");
    let corpus = Json::parse(&fs::read_to_string(&path).unwrap()).unwrap();
    let Some(Json::Object(sets)) = corpus.get("sets") else { panic!("missing sets") };
    file_set(&sets[set])
}

fn cache_of(files: &BTreeMap<String, Vec<u8>>) -> Cache {
    Cache::load(NAME, |suffix| files.get(suffix).cloned()
        .ok_or_else(|| CacheError(format!("{NAME}{suffix}: no such file")))).unwrap()
}

fn corpus_cache(set: &str) -> Cache {
    cache_of(&corpus_files(set))
}

fn member<'a>(value: &'a Json, path: &[&str]) -> &'a Json {
    path.iter().fold(value, |value, key| value.get(key).unwrap_or_else(|| panic!("no {key}")))
}

#[test]
fn post_riir_cache_audit_pools_no_byte_a_section_owns() {
    use sosetta_core::cache_audit::audit_cache_with_mode;
    use sosetta_core::dyld_cache::Image;
    use sosetta_core::stage2::PlanMode;

    let cache = corpus_cache("rich");
    let v1 = audit_cache(&cache, None, true).unwrap();
    let post = audit_cache_with_mode(&cache, None, true, PlanMode::PostRiir, sosetta_core::pacga::Policy::Reject).unwrap();
    assert!(int(member(&post, &["total_subcache_pool_bytes"])) > int(member(&v1, &["total_subcache_pool_bytes"])));

    // Every extra span lies in one image's segment and touches none of any image's sections:
    // in this set the image segments follow each other without padding.
    let images: Vec<Image> = cache.images.iter().map(|(address, path)| Image::parse(&cache, *address, path).unwrap()).collect();
    let (mut spans, mut extra) = (0, 0);
    let Json::Object(subcaches) = member(&post, &["subcaches"]) else { panic!("no subcaches") };
    for subcache in subcaches.values() {
        for span in list(subcache.get("spans")) {
            spans += 1;
            if span.get("section") == Some(&Json::Null) {
                continue; // the reference mapping-tail pool
            }
            extra += 1;
            let low = u64::from_str_radix(text(span.get("va")).trim_start_matches("0x"), 16).unwrap();
            let high = low + int(span.get("bytes").unwrap()) as u64;
            assert!(images.iter().any(|image| image.segments.iter()
                        .any(|(_, segment)| segment.vmaddr <= low && high <= segment.vmaddr + segment.vmsize)),
                    "span {low:#x}..{high:#x} is outside every image segment");
            for image in &images {
                for section in image.sections.iter().chain(&image.selector_sections) {
                    assert!(high <= section.addr || section.addr + section.size <= low,
                            "span {low:#x}..{high:#x} overlaps {}", section.name);
                }
            }
        }
    }
    assert!(extra >= 4 && spans > extra, "{extra} extra spans of {spans}");

    // libescape lets a reservation escape; no audited image has an open
    // store-exclusive, so the cache admits islands and libescape keeps its own.
    let domain = member(&post, &["exclusive_domain"]);
    assert_eq!(domain.compact(), r#"{"images_with_escapes": 1, "images_with_open_store_exclusives": 0, "islands_admitted": true, "islands_planned": true, "scope": "audited-images", "unaudited_images_qualified": false}"#);
    let escape = |report: &Json| list(report.get("images")).iter()
        .find(|image| text(image.get("path")) == "/usr/lib/libescape.dylib").unwrap().clone();
    assert_eq!(member(&escape(&v1), &["lowered", "by_rule"]).compact(), "{}");
    assert_eq!(member(&escape(&post), &["lowered", "by_rule"]).compact(), r#"{"ctz": 1, "fjcvtzs": 1}"#);
    // The default mode names the words it lowers, per image and for the cache;
    // the reference report keeps the layout of the Python record.
    assert!(member(&escape(&v1), &["lowered"]).get("unique_words").is_none() && v1.get("lowered_unique_words").is_none());
    let escape_post = escape(&post);
    let words = member(&escape_post, &["lowered", "unique_words"]);
    assert_eq!(list(words.get("FEAT_JSCVT")).len(), 1, "{}", words.compact());
    let cache_words = member(&post, &["lowered_unique_words"]);
    for (feature, image_words) in match words { Json::Object(map) => map, _ => panic!() } {
        for word in list(Some(image_words)) {
            assert!(list(cache_words.get(feature)).contains(word), "{feature} {}", word.compact());
        }
    }

    // liblower: red-zone stlur (tier 1), MTE irg, PACGA, an SVE word and hvc (unlowerable);
    // libexclusive: two sites inside its window; libescape: one.
    let tiers = member(&post, &["retained_runtime_tiers"]);
    assert_eq!(tiers.compact(), r#"{"architectural_unlowerable": 4, "exclusive_blocked": 3, "tier1_emulate_only": 1, "tier2_jit_eligible": 0}"#);
}

#[test]
fn post_riir_cache_audit_plans_no_island_when_an_escape_meets_an_open_store_exclusive() {
    use sosetta_core::cache_audit::audit_cache_with_mode;
    use sosetta_core::stage2::PlanMode;

    // In this set a declared root names libexclusive's store-exclusive, so it
    // may be entered with a reservation that libescape let go.
    let post = audit_cache_with_mode(&corpus_cache("exhausted"), None, true, PlanMode::PostRiir, sosetta_core::pacga::Policy::Reject).unwrap();
    let domain = member(&post, &["exclusive_domain"]);
    assert_eq!((domain.get("images_with_escapes"), domain.get("images_with_open_store_exclusives")),
               (Some(&Json::Int(1)), Some(&Json::Int(1))));
    assert_eq!((domain.get("islands_admitted"), domain.get("islands_planned")), (Some(&Json::Bool(false)), Some(&Json::Bool(false))));
    let Json::Object(subcaches) = member(&post, &["subcaches"]) else { panic!("no subcaches") };
    assert!(subcaches.values().all(|subcache| subcache.get("islands") == Some(&Json::Int(0))));
    let open = list(post.get("images")).iter()
        .find(|image| text(image.get("path")) == "/usr/lib/libexclusive.dylib").unwrap();
    assert_eq!(member(open, &["exclusive_state", "open_store_exclusive_records"]).compact(),
               r#"[{"at": "0x18000140c", "reason": "reachable from an entry without a load-exclusive", "va": "0x18000140c"}]"#);
}

#[test]
fn post_riir_cache_audit_accounts_for_every_edge_out_of_an_image() {
    use sosetta_core::cache_audit::audit_cache_with_mode;
    use sosetta_core::stage2::PlanMode;
    let post = |set: &str| audit_cache_with_mode(&corpus_cache(set), None, true, PlanMode::PostRiir, sosetta_core::pacga::Policy::Reject).unwrap();
    let proven = |report: &Json| list(report.get("images")).iter().map(|image| int(member(image, &["proven_instructions"]))).collect::<Vec<_>>();

    // test1 calls a function of test0 that test0's own proof holds: the edge closes.
    let closed = post("objc-cross-owner");
    assert_eq!(member(&closed, &["code_closure"]).get("edges_by_target").unwrap().compact(), r#"{"proven_code": 1}"#);
    assert_eq!(member(&closed, &["code_closure", "closed"]), &Json::Bool(true));

    // test0's only root branches into test1, which has no root there. The
    // reference audit, which knows no code outside the image, rejects the
    // root; with the cache's code ranges it is accepted, and the report says
    // that the address it relies on is proven by nobody.
    let reference = audit_cache(&corpus_cache("driver-chain"), None, true).unwrap();
    assert!(reference.get("code_closure").is_none());
    assert_eq!(proven(&reference), [0, 0, 0]);
    let open = post("driver-chain");
    assert_eq!(proven(&open), [1, 0, 0]);
    let closure = member(&open, &["code_closure"]);
    assert_eq!((closure.get("open_edges"), closure.get("closed")), (Some(&Json::Int(1)), Some(&Json::Bool(false))));
    assert_eq!(member(closure, &["open_edge_records"]).compact(),
               r#"[{"from": "/usr/lib/test0.dylib", "kind": "not_proven_by_its_image", "owner": "/usr/lib/test1.dylib", "target": "0x180001100"}]"#);
}

/// All spans of a cache's files, as `subcache_pools` returns them.
fn spans(cache: &Cache) -> Vec<(String, u64, u64)> {
    sosetta_core::cache_audit::subcache_pools(cache).unwrap().into_iter().flatten()
        .filter_map(|(pool, label)| label.map(|label| (label, pool.vmaddr, pool.size))).collect()
}

#[test]
fn padding_between_image_segments_is_a_pool_only_when_images_bound_it_and_it_is_zero() {
    // liblower's __TEXT is 0x180000000+0x1000 and its last section ends at 0xd64.
    // A real cache ends a segment with its last section and pads to the next
    // image; shrink the segment to 0xe00 to leave such padding before libexclusive.
    let mut files = corpus_files("rich");
    let before = spans(&cache_of(&files));
    let command: Vec<u8> = [b"__TEXT\0\0\0\0\0\0\0\0\0\0".as_slice(), &0x1_8000_0000u64.to_le_bytes(), &0x1000u64.to_le_bytes()].concat();
    let main = files.get_mut("").unwrap();
    let at = main.windows(command.len()).position(|window| window == command).expect("liblower's segment command");
    assert_eq!(main.windows(command.len()).filter(|window| *window == command).count(), 1);
    main[at + 24..at + 32].copy_from_slice(&0xE00u64.to_le_bytes());
    let padded = spans(&cache_of(&files));
    let added: Vec<_> = padded.iter().filter(|span| !before.contains(span)).collect();
    // 16 guard bytes after the segment, then up to the next image.
    assert_eq!(added, [&("after /usr/lib/liblower.dylib".to_owned(), 0x1_8000_0E10, 0x1F0)]);
    assert_eq!(padded.len(), before.len() + 1);

    // One non-zero byte in the padding: it may be something of the cache's own, so none of it is taken.
    let (file, offset, _) = cache_of(&files).locate(0x1_8000_0F00).unwrap();
    assert_eq!(file, 0);
    files.get_mut("").unwrap()[offset as usize] = 1;
    assert_eq!(spans(&cache_of(&files)), before);
}

#[test]
fn cache_audit_counts_pacga_as_lowered_under_the_qarma5_policy() {
    use sosetta_core::cache_audit::audit_cache_with_mode;
    use sosetta_core::pacga::Policy;
    use sosetta_core::stage2::PlanMode;

    let cache = corpus_cache("rich");
    let image = |report: &Json| list(report.get("images")).iter()
        .find(|image| text(image.get("path")) == "/usr/lib/liblower.dylib").unwrap().clone();
    let reject = audit_cache_with_mode(&cache, None, true, PlanMode::ReferenceV1, Policy::Reject).unwrap();
    let qarma = audit_cache_with_mode(&cache, None, true, PlanMode::ReferenceV1, Policy::Qarma5Svc).unwrap();
    assert_eq!(reject, audit_cache(&cache, None, true).unwrap());
    assert_eq!((text(reject.get("pacga_policy")), text(qarma.get("pacga_policy"))), ("reject", "qarma5-svc-v1"));
    // liblower's one PACGA is retained under reject and becomes its SVC, an equal-width edit, under the ABI.
    let (before, after) = (image(&reject), image(&qarma));
    assert_eq!(int(member(&after, &["equal_width_edits"])), int(member(&before, &["equal_width_edits"])) + 1);
    let pauth = |image: &Json| list(image.get("retained")).iter().any(|group| text(group.get("feature")) == "FEAT_PAuth");
    assert!(pauth(&before) && !pauth(&after));
}
