// SPDX-License-Identifier: BSD-2-Clause-Patent
//! The shared-cache audit against the Python reference.
//!
//! `tests/corpus/cache-*.json` hold synthetic split caches built with the
//! repository's fixture builders (tests/test_route_a_*.py) and a richer
//! authored builder, plus seeded byte mutants of them, with what
//! `python3 scripts/sosetta.py cache-audit` reported for each: the whole
//! report for every base case, its SHA-256 for every mutant, and null where
//! the reference refused the input. Reports are compared without `decoder`,
//! which names the Rust decision tables instead of llvm-mc. Four frozen
//! mutants have explicit, byte-bound stricter-admission exceptions below:
//! malformed DICE and malformed unselected-image metadata needed to establish
//! shared tail-pool ownership. The historical corpus is unchanged. No Apple bytes.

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
    let (mut accepted, mut refused, mut tightened, mut failures) = (0, 0, 0, Vec::new());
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
        // Explicit security tightenings, never regenerated reference answers.
        // Pool ownership now examines unselected images too: their malformed
        // metadata cannot establish the absence of declared data in zero tails.
        let stricter = match name {
            "rich-selected~2" => Some(("rich", true,
                r#"["/usr/lib/libtable.dylib", "/usr/lib/liblower.dylib", "/usr/lib/liblower.dylib"]"#,
                r#"[["", 8533, "d5"], ["", 15648, "00100000"]]"#,
                "8d0c43b8014ab841fc7773521f8d9e57bd836b1011cdbb731de79994b1d2105e",
                "/usr/lib/libexclusive.dylib: bad command size")),
            "split-unshared~2" => Some(("split", false,
                r#"["/usr/lib/libescape.dylib", "/usr/lib/liblower.dylib"]"#,
                r#"[[".01", 4424, "00100000"], [".01", 12744, "2b757372"], ["", 9209, "67"]]"#,
                "dfffdd3676612018bb772bcadf377d1cc9fbdf0f786ec2c585e04a9fd077ed4a",
                "/usr/lib/libexclusive.dylib: bad section table")),
            "split-unshared~3" => Some(("split", false,
                r#"["/usr/lib/libescape.dylib", "/usr/lib/liblower.dylib"]"#,
                r#"[[".01", 4320, "ffffffff"], ["", 5124, "08000000"], [".01", 8556, "f403cabd"]]"#,
                "e6df0ac290d896d4b224e4af41d337afd5f05d992b9e6588d793cb8cdee560c9",
                "/usr/lib/libexclusive.dylib: section leaves its segment")),
            "no-pool~9" => Some(("no-pool", true, "null",
                r#"[["", 12320, "29000000"], ["", 15664, "5c"], ["", 4151, "20"]]"#,
                "413e38e70e9da12cb8180bc71022be5efbbd1b69f60c59a011c9047424482f69",
                "/usr/lib/libescape.dylib: invalid or duplicate data-in-code command")),
            _ => None,
        };
        let agrees = if let Some((set, share, image_spec, patches, old_digest, reason)) = stricter {
            assert_eq!(text(case.get("set")), set);
            assert_eq!(share_helpers, share);
            assert_eq!(case.get("images"), Some(&Json::parse(image_spec).unwrap()));
            assert_eq!(case.get("patches"), Some(&Json::parse(patches).unwrap()));
            assert_eq!(text(case.get("report_sha256")), old_digest);
            assert!(case.get("expected").is_none());
            if name == "no-pool~9" {
                // LC_SEGMENT_64 became LC_DATA_IN_CODE but kept size 232.
                assert_eq!(&files[""][0x3020..0x3028], &[0x29, 0, 0, 0, 0xE8, 0, 0, 0]);
            }
            let correct_rejection = matches!(&result, Err(error) if error.0 == reason);
            refused += usize::from(correct_rejection);
            tightened += usize::from(correct_rejection);
            correct_rejection
        } else { match (case.get("expected"), case.get("report_sha256"), &result) {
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
        }};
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
    assert_eq!(tightened, 4, "the byte-bound stricter-admission cases lost coverage");
    assert!(accepted >= 100 && refused >= 100, "the corpus lost its coverage: {accepted} accepted, {refused} refused");
}

fn corpus_cache(set: &str) -> Cache {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/cache-fixtures.json");
    let corpus = Json::parse(&fs::read_to_string(&path).unwrap()).unwrap();
    let Some(Json::Object(sets)) = corpus.get("sets") else { panic!("missing sets") };
    let files = file_set(&sets[set]);
    Cache::load(NAME, |suffix| files.get(suffix).cloned()
        .ok_or_else(|| CacheError(format!("{NAME}{suffix}: no such file")))).unwrap()
}

fn member<'a>(value: &'a Json, path: &[&str]) -> &'a Json {
    path.iter().fold(value, |value, key| value.get(key).unwrap_or_else(|| panic!("no {key}")))
}

#[test]
fn post_riir_cache_audit_pools_only_bytes_an_image_segment_owns_and_no_section_does() {
    use sosetta_core::cache_audit::audit_cache_with_mode;
    use sosetta_core::dyld_cache::Image;
    use sosetta_core::stage2::PlanMode;

    let cache = corpus_cache("rich");
    let v1 = audit_cache(&cache, None, true).unwrap();
    let post = audit_cache_with_mode(&cache, None, true, PlanMode::PostRiir).unwrap();
    assert!(int(member(&post, &["total_subcache_pool_bytes"])) > int(member(&v1, &["total_subcache_pool_bytes"])));

    // Every extra span lies in one image's segment and touches none of any image's sections.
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
    let post = audit_cache_with_mode(&corpus_cache("exhausted"), None, true, PlanMode::PostRiir).unwrap();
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
