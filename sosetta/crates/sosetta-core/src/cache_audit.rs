// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Whole-ISA Sosetta audit and subcache island-pool planning for dyld shared caches.
//!
//! Ported from the retired Python `scripts/sosetta/cache.py` (`subcache_pool`, `audit_image`,
//! `audit_cache`), which remains the reference; the report is
//! `sosetta-cache-audit-v1` and differs from the reference only in `decoder`,
//! which names the decision tables instead of llvm-mc.
//!
//! For each audited image it runs the same code proof, post-PAuth word
//! reconstruction, allow-list classification, exclusive-sequence check and
//! island-pool allocation used for standalone thin binaries, placing islands
//! in the trailing zero slack of each subcache's executable mapping. One
//! allocator serves every audited image whose code lives in the same subcache.
//!
//! Reports contain only counts, feature/rule summaries and aggregate pool
//! metrics; no instruction bytes or payloads are emitted.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::dyld_cache::{Cache, CacheError, FileResolver, Image};
use crate::image::Section;
use crate::islands::{self, Allocator, LiveExclusive, Pool};
use crate::json::Json;
use crate::pauth;
use crate::proof::{self, Grade, Insns, Roots};
use crate::rules::{self, LoweringKind, FRAME};
use crate::stage2;
use crate::verdict::{self, Status, Verdict};

pub const SCHEMA: &str = "sosetta-cache-audit-v1";
const VM_PROT_WRITE: u32 = 2;
const VM_PROT_EXECUTE: u32 = 4;

type Checked<T> = Result<T, CacheError>;

/// Trailing zero slack at the end of a subcache file's executable mapping.
pub fn subcache_pool(cache: &Cache, file: usize) -> Option<Pool> {
    let cache_file = &cache.files[file];
    let executable: Vec<_> = cache_file.mappings.iter()
        .filter(|mapping| mapping.initprot & VM_PROT_EXECUTE != 0 && mapping.initprot & VM_PROT_WRITE == 0)
        .collect();
    let [mapping] = executable[..] else { return None };
    let (signature, signature_size) = (u128::from(cache_file.signature.0), u128::from(cache_file.signature.1));
    let (offset, size) = (u128::from(mapping.fileoff), u128::from(mapping.size));
    if signature < offset + size && offset < signature + signature_size {
        return None;
    }
    let view = &cache_file.data[mapping.fileoff as usize..(offset + size) as usize];
    let used = view.iter().rposition(|&byte| byte != 0).map_or(0, |last| last as u64 + 1);
    let start = (used + islands::GUARD_BYTES + islands::ALIGN - 1) / islands::ALIGN * islands::ALIGN;
    if start >= mapping.size {
        return None;
    }
    let pool_size = (mapping.size - start) / 4 * 4;
    if pool_size == 0 {
        return None;
    }
    Some(Pool { segment: cache_file.name.clone(), vmaddr: mapping.address + start, fileoff: mapping.fileoff + start, size: pool_size })
}

fn kind_name(kind: LoweringKind) -> &'static str {
    match kind {
        LoweringKind::Inline => "inline",
        LoweringKind::Island => "island",
    }
}

/// One proven word as the equal-width stage leaves it.
struct Site {
    va: u64,
    word: u32,
    blocker: Option<String>,
}

#[derive(Default)]
struct Group {
    sites: usize,
    instructions: BTreeMap<String, usize>,
    reasons: BTreeMap<String, usize>,
}

/// `audit_image`: prove, classify and plan Sosetta lowerings for one cached
/// image. Without an allocator the image gets its own over its subcache's pool.
pub fn audit_image(cache: &Cache, image_path: &str, share_helpers: bool, slide_targets: Option<&[u64]>,
                   allocator: Option<&mut Allocator>) -> Checked<Json> {
    let Some(&(address, _)) = cache.images.iter().find(|(_, path)| path == image_path) else {
        return Err(CacheError(format!("image not found in shared cache: {image_path}")));
    };
    let image = Image::parse(cache, address, image_path)?;
    let sections = image.instruction_sections()?;
    if sections.is_empty() {
        return Ok(Json::object()
            .with("path", image_path).with("subcache", Json::Null).with("proven_instructions", 0)
            .with("equal_width_edits", 0).with("census", Json::object()).with("native_requires", Json::object())
            .with("lowerable", Json::object()).with("retained", Json::List(vec![]))
            .with("island_pool_used_bytes", 0).with("island_pool_unshared_bytes", 0)
            .with("shared_helpers", 0).with("native_on_target", true));
    }
    let file = sections[0].file;
    let data = &cache.files[file].data;
    let (strong, weak, starts) = image.roots()?;
    let ordered = vec![(Grade::Landing, image.landing_pads()?), (Grade::Stub, image.stub_entries()?)];
    let spans: Vec<Section> = sections.iter().map(|code| Section {
        name: code.section.name.clone(), segment: code.section.segment.clone(), addr: code.section.addr,
        size: code.section.size, offset: code.offset, flags: code.section.flags, align: 0, reloff: 0, nreloc: 0,
    }).collect();
    let insns = Insns::new(data, &spans.iter().collect::<Vec<_>>());
    let mut pointers = BTreeSet::new();
    if let Some(targets) = slide_targets.filter(|targets| !targets.is_empty()) {
        for code in &sections {
            let (low, high) = (code.section.addr, u128::from(code.section.addr) + u128::from(code.section.size));
            let first = targets.partition_point(|&target| target < low);
            let last = targets.partition_point(|&target| u128::from(target) < high);
            pointers.extend(targets[first..last].iter().filter(|&&target| target & 3 == 0));
        }
    }
    // Code other proofs own: here the image's own sections (`Coverage`), so a
    // transfer into the middle of a word ends its path instead of failing it.
    let mut external: Vec<(u64, u64)> = sections.iter()
        .map(|code| (code.section.addr, code.section.addr.saturating_add(code.section.size))).collect();
    external.sort_unstable();
    let roots = Roots { strong, weak, starts, pointers, ordered, guard_entries: BTreeSet::new(), external };
    let proof = proof::prove_roots(insns, &FileResolver { cache, file }, &roots, true)?;

    let (mut sites, mut section_words, mut equal_width) = (Vec::new(), 0i128, 0usize);
    for code in &sections {
        let base = u128::from(code.section.addr);
        for va in (base..base + u128::from(code.section.size)).step_by(4) {
            section_words += 1;
            let va = va as u64;
            let Some(index) = proof.insns.index(va).filter(|&index| proof.code[index].is_some()) else { continue };
            let (mut word, mut blocker) = (proof.insns.word(index), None);
            match pauth::lower(word) {
                Ok(Some((_, replacement))) => {
                    word = replacement;
                    equal_width += 1;
                }
                Ok(None) => {}
                Err(failure) => blocker = Some(failure.reason.to_owned()),
            }
            sites.push(Site { va, word, blocker });
        }
    }
    let mut verdicts: HashMap<u32, Verdict> = HashMap::new();
    for site in &sites {
        verdicts.entry(site.word).or_insert_with(|| verdict::classify(site.word));
    }
    let mut word_counts: HashMap<u32, usize> = HashMap::new();
    if share_helpers {
        for site in &sites {
            *word_counts.entry(site.word).or_insert(0) += 1;
        }
    }
    let mut own;
    let allocator = match allocator {
        Some(allocator) => allocator,
        None => {
            own = Allocator::new(subcache_pool(cache, file));
            &mut own
        }
    };
    let (used_before, helpers_before) = (allocator.used, allocator.helpers.len());

    let mut census: BTreeMap<&str, usize> = BTreeMap::new();
    let mut requires: BTreeMap<&str, usize> = BTreeMap::new();
    let mut lowered_by_rule: BTreeMap<&str, usize> = BTreeMap::new();
    let mut strategies: BTreeMap<String, usize> = BTreeMap::new();
    let mut retained_groups: BTreeMap<String, Group> = BTreeMap::new();
    let mut emitted: BTreeSet<u32> = BTreeSet::new();
    let mut unshared_bytes = 0u64;
    let mut live: Option<LiveExclusive> = None;
    let mut max_branch_distance = 0u64;
    let mut unique_lowered_words: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();

    for site in &sites {
        let verdict = &verdicts[&site.word];
        *census.entry(verdict.status.name()).or_insert(0) += 1;
        if verdict.status == Status::Native {
            if let Some(requirement) = verdict.requires {
                *requires.entry(requirement).or_insert(0) += 1;
            }
            continue;
        }
        let feature = verdict.feature.map_or_else(|| verdict.status.name().to_uppercase(), str::to_owned);
        let foreign = verdict.status == Status::Foreign;
        let (mut lowering, mut reason) = match if foreign { rules::lower_sm8250(site.word) } else { Ok(None) } {
            Ok(lowering) => (lowering, site.blocker.clone().unwrap_or_else(|| {
                if foreign { "no_lowering_rule".into() } else { verdict.status.name().into() }
            })),
            Err(rejected) => (None, rejected.as_str().to_owned()),
        };
        let (mut used_shared, mut placed) = (false, None);
        if let Some(found) = lowering.as_ref().filter(|lowering| lowering.kind == LoweringKind::Island) {
            // `islands.live_exclusive`: all proven code once any escape exists.
            let exclusive = live.get_or_insert_with(|| islands::exclusive_live(&proof));
            if !exclusive.escapes.is_empty() || exclusive.live.contains(&site.va) {
                (lowering, reason) = (None, "inside_exclusive_sequence".into());
            } else {
                let body = found.words().map_err(|why| CacheError(why.as_str().to_owned()))?;
                unshared_bytes += 4 * (body.len() as u64 + 1);
                let helper = if share_helpers && word_counts[&site.word] >= 2 {
                    rules::shared_helper_slice(site.word, found).map_err(|why| CacheError(why.as_str().to_owned()))?.map(<[u32]>::to_vec)
                } else {
                    None
                };
                let result = match &helper {
                    Some(body) => allocator.place_shared(site.va, site.word, body, FRAME).map(|island| (island, true)),
                    None => allocator.place(site.va, body).map(|island| (island, false)),
                };
                match result {
                    Ok((island, shared)) => (placed, used_shared) = (Some(island), shared),
                    Err(failure) => (lowering, reason) = (None, failure.as_str().into()),
                }
            }
        }
        let Some(lowering) = lowering else {
            let group = retained_groups.entry(feature).or_default();
            group.sites += 1;
            *group.instructions.entry(verdict.name.clone()).or_insert(0) += 1;
            *group.reasons.entry(reason).or_insert(0) += 1;
            continue;
        };
        *lowered_by_rule.entry(lowering.rule).or_insert(0) += 1;
        let strategy = if used_shared { format!("{}:shared_helper", lowering.strategy) } else { lowering.strategy.to_owned() };
        *strategies.entry(format!("{}:{}:{strategy}", lowering.rule, kind_name(lowering.kind))).or_insert(0) += 1;
        unique_lowered_words.entry(lowering.feature).or_default().insert(site.word);
        match placed {
            None => {
                emitted.insert(lowering.words().map_err(|why| CacheError(why.as_str().to_owned()))?[0]);
            }
            Some(island) => {
                emitted.insert(island.site_word);
                emitted.extend(&island.words);
                max_branch_distance = max_branch_distance.max(island.island_va.abs_diff(site.va));
            }
        }
    }
    for helper in allocator.helpers.values() {
        emitted.extend(&helper.words);
    }
    let bad: Vec<String> = emitted.iter().map(|&word| (word, verdict::classify(word)))
        .filter(|(_, verdict)| verdict.status != Status::Native)
        .take(4).map(|(word, verdict)| format!("{word:#010x} {}", verdict.name)).collect();
    if !bad.is_empty() {
        return Err(CacheError(format!("cache lowering emitted non-native word(s): {}", bad.join(", "))));
    }

    let native = retained_groups.is_empty();
    let retained = Json::List(retained_groups.into_iter().map(|(feature, group)| Json::object()
        .with("feature", feature).with("sites", group.sites)
        .with("instructions", Json::from(group.instructions)).with("reasons", Json::from(group.reasons))
        .with("instructions_unchanged", true).with("executes_on_target", false)).collect());
    let pool_bytes = allocator.pool.as_ref().map_or(0, |pool| pool.size);
    Ok(Json::object()
        .with("path", image_path)
        .with("subcache", cache.files[file].name.clone())
        .with("subcache_pool_bytes", pool_bytes)
        .with("proven_instructions", proof.proven())
        .with("unproven_words", section_words - proof.proven() as i128)
        .with("equal_width_edits", equal_width)
        .with("census", Json::from(census))
        .with("native_requires", Json::from(requires))
        .with("lowered", Json::object()
            .with("by_rule", Json::from(lowered_by_rule))
            .with("strategies", Json::from(strategies))
            .with("unique_words_by_feature", Json::from(unique_lowered_words.into_iter()
                .map(|(feature, words)| (feature, words.len())).collect::<BTreeMap<_, _>>())))
        .with("retained", retained)
        .with("island_pool_used_bytes", allocator.used - used_before)
        .with("island_pool_unshared_bytes", unshared_bytes)
        .with("shared_helpers_added", allocator.helpers.len() - helpers_before)
        .with("max_branch_distance_bytes", max_branch_distance)
        .with("native_on_target", native))
}

/// `audit_cache`: audit selected (or all) images of a split dyld shared cache
/// with one island pool per subcache. Every image is parsed and its code
/// sections located before any is audited.
pub fn audit_cache(cache: &Cache, image_paths: Option<&[String]>, share_helpers: bool) -> Checked<Json> {
    let selected: Vec<String> = match image_paths {
        Some(paths) => paths.to_vec(),
        None => cache.images.iter().map(|(_, path)| path.clone()).collect(),
    };
    let slide_targets = cache.slide_targets()?;
    let mut inventory: BTreeMap<&str, u64> = BTreeMap::new();
    for (file, cache_file) in cache.files.iter().enumerate() {
        inventory.insert(&cache_file.name, subcache_pool(cache, file).map_or(0, |pool| pool.size));
    }
    let by_path: HashMap<&str, u64> = cache.images.iter().map(|(address, path)| (path.as_str(), *address)).collect();
    // Subcache file -> paths, in order of first appearance.
    let mut groups: Vec<(usize, Vec<&str>)> = Vec::new();
    let mut records: HashMap<&str, Json> = HashMap::new();
    for path in &selected {
        let Some(&address) = by_path.get(path.as_str()) else {
            return Err(CacheError(format!("image not found in shared cache: {path}")));
        };
        let sections = Image::parse(cache, address, path)?.instruction_sections()?;
        match sections.first() {
            None => {
                records.insert(path, audit_image(cache, path, share_helpers, Some(&slide_targets), None)?);
            }
            Some(code) => match groups.iter_mut().find(|(file, _)| *file == code.file) {
                Some((_, paths)) => paths.push(path),
                None => groups.push((code.file, vec![path])),
            },
        }
    }
    let mut touched: BTreeMap<String, Json> = BTreeMap::new();
    for (file, paths) in &groups {
        let pool = subcache_pool(cache, *file);
        let mut allocator = Allocator::new(pool.clone());
        for path in paths {
            records.insert(path, audit_image(cache, path, share_helpers, Some(&slide_targets), Some(&mut allocator))?);
        }
        touched.insert(cache.files[*file].name.clone(), Json::object()
            .with("pool_bytes", pool.as_ref().map_or(0, |pool| pool.size))
            .with("used_bytes", allocator.used)
            .with("remaining_bytes", pool.as_ref().map_or(0, |pool| pool.size - allocator.used))
            .with("shared_helpers", allocator.helpers.len())
            .with("islands", allocator.islands));
    }
    let images: Vec<Json> = selected.iter().map(|path| records[path.as_str()].clone()).collect();
    Ok(Json::object()
        .with("schema", SCHEMA)
        .with("sosetta_schema", stage2::SCHEMA)
        .with("target", stage2::target_summary())
        .with("decoder", stage2::decoder_identity())
        .with("pacga_policy", "reject")
        .with("share_helpers", share_helpers)
        .with("cache_files", cache.files.len())
        .with("cache_total_images", cache.images.len())
        .with("audited_images", images.len())
        .with("total_subcache_pool_bytes", inventory.values().sum::<u64>())
        .with("subcaches", Json::Object(touched))
        .with("images", Json::List(images))
        .with("image_written", false)
        .with("os_boot_verified", false))
}
