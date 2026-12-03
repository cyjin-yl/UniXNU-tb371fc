// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Whole-ISA Sosetta audit and subcache island-pool planning for dyld shared caches.
//!
//! Supports both `PlanMode::ReferenceV1` (the retired Python planner with
//! stricter shared pool ownership) and `PlanMode::PostRiir` (Call-Graph SCC
//! `exclusive_analysis`, multiple owned RX zero-slack spans, and four-way
//! `RuntimeTier` overflow classification).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::dyld_cache::{self, Cache, CacheError, FileResolver, Image};
use crate::image::Section;
use crate::islands::{self, Allocator, ConsumerClosure, LiveExclusive, Pool};
use crate::json::{hex, Json};
use crate::pauth;
use crate::proof::{self, Grade, Insns, Proof, Roots};
use crate::rules::{self, LoweringKind, FRAME};
use crate::runtime_tier::{self, RuntimeTier};
use crate::pacga::Policy;
use crate::stage2::{self, PlanMode};
use crate::verdict::{self, Status, Verdict};

pub const SCHEMA: &str = "sosetta-cache-audit-v1";
const VM_PROT_WRITE: u32 = 2;
const VM_PROT_EXECUTE: u32 = 4;

type Checked<T> = Result<T, CacheError>;

/// Trailing zero slack at the end of a subcache file's executable mapping (primary span).
pub fn subcache_pool(cache: &Cache, file: usize) -> Checked<Option<Pool>> {
    let cache_file = &cache.files[file];
    let executable: Vec<_> = cache_file.mappings.iter()
        .filter(|mapping| mapping.initprot & VM_PROT_EXECUTE != 0)
        .collect();
    let [mapping] = executable[..] else { return Ok(None) };
    if (mapping.initprot | mapping.maxprot) & VM_PROT_WRITE != 0 {
        return Ok(None);
    }
    let (signature, signature_size) = (u128::from(cache_file.signature.0), u128::from(cache_file.signature.1));
    let (offset, size) = (u128::from(mapping.fileoff), u128::from(mapping.size));
    if signature < offset + size && offset < signature + signature_size {
        return Ok(None);
    }
    let view = &cache_file.data[mapping.fileoff as usize..(offset + size) as usize];
    let nonzero_end = view.iter().rposition(|&byte| byte != 0).map_or(0, |last| last as u64 + 1);
    // Zero bytes are owned just as nonzero bytes are. This includes segments,
    // sections, headers and known cache metadata, not only declared DICE, and
    // includes images outside the caller's selection.
    let region = cache.regions.binary_search_by_key(&mapping.address, |region| region.address)
        .expect("a cache mapping has a region");
    let protected_end = cache.pool_protection()?.region_ends[region].saturating_sub(mapping.fileoff);
    let used = u128::from(nonzero_end.max(protected_end));
    let start = (used + u128::from(islands::GUARD_BYTES)).div_ceil(u128::from(islands::ALIGN)) * u128::from(islands::ALIGN);
    if start >= u128::from(mapping.size) {
        return Ok(None);
    }
    let start = start as u64;
    let pool_size = (mapping.size - start) / 4 * 4;
    if pool_size == 0 {
        return Ok(None);
    }
    Ok(Some(Pool { segment: cache_file.name.clone(), vmaddr: mapping.address + start, fileoff: mapping.fileoff + start, size: pool_size }))
}

/// The island pools of every cache file, in one pass over the images.
///
/// For each file with exactly one non-writable executable mapping below its
/// code signature, in this order:
/// 1. the primary mapping-tail pool (`subcache_pool`), after every image-owned
///    byte and every known cache metadata range;
/// 2. all-zero gaps between the end of a regular executable code section and
///    the next section of its segment, provided no other image, any section,
///    header or known cache metadata owns the gap.
///
/// What makes a byte padding is who owns it. A section owns its bytes, zero or
/// not: a zero-valued literal or table tail reads the same as padding and
/// nothing here tracks what code reads. A segment owns its bytes outside its
/// sections, of which only (2) is taken. Outside images a cache has tables and
/// stub islands of its own, some with zero-valued entries. Being zero and
/// bounded by two images does not establish ownership, so inter-image gaps
/// are left alone. The distinct tail policy is shared with the writer.
pub fn subcache_pools(cache: &Cache) -> Checked<Vec<Vec<(Pool, Option<String>)>>> {
    // The one executable mapping of each file that may hold pools.
    let mappings: Vec<Option<&dyld_cache::Mapping>> = cache.files.iter().map(|cache_file| {
        let executable: Vec<_> = cache_file.mappings.iter()
            .filter(|mapping| mapping.initprot & VM_PROT_EXECUTE != 0)
            .collect();
        let [mapping] = executable[..] else { return None };
        if (mapping.initprot | mapping.maxprot) & VM_PROT_WRITE != 0 { return None; }
        let (signature, signature_size) = (u128::from(cache_file.signature.0), u128::from(cache_file.signature.1));
        let (offset, size) = (u128::from(mapping.fileoff), u128::from(mapping.size));
        (!(signature < offset + size && offset < signature + signature_size)).then_some(mapping)
    }).collect();
    let mut by_address: Vec<(u64, usize)> = mappings.iter().enumerate()
        .filter_map(|(file, mapping)| mapping.map(|mapping| (mapping.address, file))).collect();
    by_address.sort_unstable();
    // Every mapping intersection, including when a segment starts before a
    // mapping or reaches another file. Looking only at its start loses owners.
    let place = |address: u64, size: u64| -> Vec<(usize, u64, u64)> {
        let (low, high) = (u128::from(address), u128::from(address) + u128::from(size));
        by_address.iter().filter_map(|&(_, file)| {
            let mapping = mappings[file]?;
            let start = low.max(u128::from(mapping.address));
            let end = high.min(u128::from(mapping.address) + u128::from(mapping.size));
            (start < end).then(|| (file,
                mapping.fileoff + (start - u128::from(mapping.address)) as u64,
                mapping.fileoff + (end - u128::from(mapping.address)) as u64))
        }).collect()
    };

    // Per file: what images own, and the gaps after their regular code sections.
    let mut owned: Vec<Vec<(u64, u64, usize, usize)>> = vec![Vec::new(); cache.files.len()];
    let mut protected = cache.pool_protection()?.metadata.clone();
    let mut after_code: Vec<Vec<(u64, u64, usize, usize, String)>> = vec![Vec::new(); cache.files.len()];
    for (owner, (address, path)) in cache.images.iter().enumerate() {
        let image = Image::parse(cache, *address, path)?;
        let commands = u32::from_le_bytes(cache.read(i128::from(*address) + 20, 4)?.try_into().unwrap());
        for (file, low, high) in place(*address, 32 + u64::from(commands)) {
            protected[file].push((low, high));
        }
        for (segment_index, (_, segment)) in image.segments.iter().enumerate() {
            for (file, low, high) in place(segment.vmaddr, segment.vmsize) {
                owned[file].push((low, high, owner, segment_index));
            }
        }
        let fips = image.sections.iter().any(|section| section.name == "__fips_hmacs");
        let mut sections: Vec<&dyld_cache::Section> = image.sections.iter().chain(&image.selector_sections).collect();
        sections.sort_by_key(|section| section.addr);
        for (index, section) in sections.iter().enumerate() {
            // A section the builder moved out of its segment is still the image's.
            for (file, low, high) in place(section.addr, section.size) {
                protected[file].push((low, high));
            }
            let regular_code = section.flags & dyld_cache::INSTRUCTIONS != 0
                && section.flags & 0xFF == 0
                && !islands::is_excluded_slack_section_name(&section.name)
                && !(fips && section.name == "__text");
            let Some((segment_index, (_, segment))) = image.segments.iter().enumerate()
                .find(|(_, (name, _))| regular_code && *name == section.segment) else { continue };
            let segment_end = u128::from(segment.vmaddr) + u128::from(segment.vmsize);
            let section_end = u128::from(section.addr) + u128::from(section.size);
            let next = sections.get(index + 1).map_or(segment_end, |next| u128::from(next.addr).min(segment_end));
            if section_end < next {
                for (file, low, high) in place(section_end as u64, (next - section_end) as u64) {
                    after_code[file].push((low, high, owner, segment_index, format!("{path}:{}", section.name)));
                }
            }
        }
    }

    let mut pools = Vec::with_capacity(cache.files.len());
    for (file, cache_file) in cache.files.iter().enumerate() {
        let mut out: Vec<(Pool, Option<String>)> = Vec::new();
        let Some(mapping) = mappings[file] else {
            pools.push(out);
            continue;
        };
        let primary = subcache_pool(cache, file)?;
        let limit = primary.as_ref().map_or(mapping.fileoff + mapping.size, |pool| pool.fileoff)
            .min(cache_file.signature.0);
        out.extend(primary.map(|pool| (pool, None)));

        let mut candidates = std::mem::take(&mut after_code[file]);
        candidates.sort_unstable();
        let mut taken = 0u64;
        for (low, high, owner, segment, label) in candidates {
            let (low, high) = (low.max(taken), high.min(limit));
            if low >= high || protected[file].iter().any(|&(start, end)| start < high && low < end)
                || owned[file].iter().any(|&(start, end, other, other_segment)|
                    (other != owner || other_segment != segment) && start < high && low < end) {
                continue;
            }
            if cache_file.data[low as usize..high as usize].iter().any(|&byte| byte != 0) {
                continue;
            }
            let start = (low + islands::GUARD_BYTES).div_ceil(islands::ALIGN) * islands::ALIGN;
            let end = high & !3;
            if start >= end {
                continue;
            }
            taken = high;
            out.push((Pool {
                segment: cache_file.name.clone(),
                vmaddr: mapping.address + (start - mapping.fileoff),
                fileoff: start,
                size: end - start,
            }, Some(label)));
        }
        pools.push(out);
    }
    Ok(pools)
}

fn kind_name(kind: LoweringKind) -> &'static str {
    match kind {
        LoweringKind::Inline => "inline",
        LoweringKind::Island => "island",
    }
}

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
    runtime_tiers: BTreeMap<&'static str, usize>,
}

/// The common code-admission path for cache auditing and writing. Both callers
/// use the same cache snapshot, instruction sections, roots and slide targets.
pub(crate) fn build_image_proof<'c>(
    cache: &'c Cache,
    image_path: &str,
    slide_targets: Option<&[u64]>,
) -> Checked<Option<(usize, Vec<dyld_cache::CodeSection>, Proof<'c>)>> {
    let Some(&(address, _)) = cache.images.iter().find(|(_, path)| path == image_path) else {
        return Err(CacheError(format!("image not found in shared cache: {image_path}")));
    };
    let image = Image::parse(cache, address, image_path)?;
    let sections = image.instruction_sections()?;
    if sections.is_empty() {
        return Ok(None);
    }
    let file = sections[0].file;
    let data = &cache.files[file].data;
    let (strong, weak, starts) = image.roots()?;
    let ordered = vec![(Grade::Landing, image.landing_pads()?), (Grade::Stub, image.stub_entries()?)];
    // Any byte declared as data excludes its whole A64 word before decoders,
    // jump-table recognition or root derivation see the instruction spans.
    // Adjacent non-overlapping byte entries may round to the same word.
    let mut excluded: Vec<(u128, u128)> = Vec::new();
    for entry in &image.data_in_code {
        let low = u128::from(entry.addr) & !3;
        let high = (u128::from(entry.addr) + u128::from(entry.size) + 3) & !3;
        match excluded.last_mut() {
            Some(previous) if low <= previous.1 => previous.1 = previous.1.max(high),
            _ => excluded.push((low, high)),
        }
    }
    let is_data = |address: u64| {
        let address = u128::from(address);
        let position = excluded.partition_point(|&(low, _)| low <= address);
        position > 0 && address < excluded[position - 1].1
    };
    if let Some(&address) = strong.iter().chain(&weak).chain(&starts)
        .chain(ordered.iter().flat_map(|(_, entries)| entries)).find(|&&address| is_data(address))
    {
        return Err(CacheError(format!("{image_path}: declared code root {address:#x} overlaps data-in-code")));
    }
    let mut spans = Vec::new();
    for code in &sections {
        let (low, high) = (u128::from(code.section.addr), u128::from(code.section.addr) + u128::from(code.section.size));
        let mut cursor = low;
        let mut push = |start: u128, end: u128| {
            if start < end {
                spans.push(Section {
                    name: code.section.name.clone(), segment: code.section.segment.clone(), addr: start as u64,
                    size: (end - start) as u64, offset: code.offset + (start - low) as u64,
                    flags: code.section.flags, align: 0, reloff: 0, nreloc: 0,
                });
            }
        };
        for &(start, end) in &excluded {
            if end <= cursor || start >= high {
                continue;
            }
            push(cursor, start.max(low));
            cursor = cursor.max(end.min(high));
        }
        push(cursor, high);
    }
    let insns = Insns::new(data, &spans.iter().collect::<Vec<_>>()).with_section_ends(sections.iter()
        .map(|code| u128::from(code.section.addr) + u128::from(code.section.size)));
    let mut pointers = BTreeSet::new();
    if let Some(targets) = slide_targets.filter(|targets| !targets.is_empty()) {
        for code in &sections {
            let (low, high) = (code.section.addr, u128::from(code.section.addr) + u128::from(code.section.size));
            let first = targets.partition_point(|&target| target < low);
            let last = targets.partition_point(|&target| u128::from(target) < high);
            pointers.extend(targets[first..last].iter().filter(|&&target| target & 3 == 0 && !is_data(target)));
        }
    }
    // Code other proofs own: the same candidate spans (`Coverage`). A DICE
    // hole must not be mistaken for code owned by another proof.
    let mut external: Vec<(u64, u64)> = spans.iter()
        .map(|span| (span.addr, span.addr.saturating_add(span.size))).collect();
    external.sort_unstable();
    let roots = Roots { strong, weak, starts, pointers, ordered, guard_entries: BTreeSet::new(), external };
    let proof = proof::prove_roots(insns, &FileResolver { cache, file }, &roots, true)?;
    Ok(Some((file, sections, proof)))
}

/// `audit_image` in `ReferenceV1` mode.
pub fn audit_image(cache: &Cache, image_path: &str, share_helpers: bool, slide_targets: Option<&[u64]>,
                   allocator: Option<&mut Allocator>) -> Checked<Json> {
    audit_image_with_mode(cache, image_path, share_helpers, slide_targets, allocator, PlanMode::ReferenceV1, false, Policy::Reject)
}

/// `audit_image_with_mode`: prove, classify and plan lowerings for one cached image.
///
/// `block_islands` plans a `PostRiir` image without islands, for a cache whose
/// reservation domain does not admit them.
pub fn audit_image_with_mode(
    cache: &Cache,
    image_path: &str,
    share_helpers: bool,
    slide_targets: Option<&[u64]>,
    allocator: Option<&mut Allocator>,
    mode: PlanMode,
    block_islands: bool,
    policy: Policy,
) -> Checked<Json> {
    let Some((file, sections, proof)) = build_image_proof(cache, image_path, slide_targets)? else {
        let mut empty = Json::object()
            .with("path", image_path).with("subcache", Json::Null).with("proven_instructions", 0)
            .with("equal_width_edits", 0).with("census", Json::object()).with("native_requires", Json::object())
            .with("lowerable", Json::object()).with("retained", Json::List(vec![]))
            .with("island_pool_used_bytes", 0).with("island_pool_unshared_bytes", 0)
            .with("shared_helpers", 0).with("native_on_target", true);
        if mode == PlanMode::PostRiir {
            let tiers: BTreeMap<String, usize> = RuntimeTier::ALL.iter().map(|t| (t.as_str().to_owned(), 0)).collect();
            empty.set("retained_runtime_tiers", Json::from(tiers));
            empty.set("exclusive_state", exclusive_state(&[], &ConsumerClosure::default()));
        }
        return Ok(empty);
    };
    let (sections, proof) = (sections.as_slice(), &proof);

    let (mut sites, mut section_words, mut equal_width) = (Vec::new(), 0i128, 0usize);
    // PAC-shaped words the equal-width stage would leave alone: entries of
    // decoded jump tables, which are data, and words no proof reached, which
    // are data or code and so stand between this image and a full rewrite.
    let (mut table_candidates, mut unproven_candidates) = (0usize, 0usize);
    for code in sections {
        let base = u128::from(code.section.addr);
        for va in (base..base + u128::from(code.section.size)).step_by(4) {
            section_words += 1;
            let va = va as u64;
            let Some(index) = proof.insns.index(va).filter(|&index| proof.code[index].is_some()) else {
                if proof.insns.index(va).is_some_and(|index| pauth::is_candidate(proof.insns.word(index))) {
                    *(if proof.data_words.contains(&va) { &mut table_candidates } else { &mut unproven_candidates }) += 1;
                }
                continue;
            };
            let (mut word, mut blocker) = (proof.insns.word(index), None);
            match pauth::lower_with(word, policy) {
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
            own = match mode {
                PlanMode::ReferenceV1 => Allocator::new(subcache_pool(cache, file)?),
                PlanMode::PostRiir => Allocator::with_spans(subcache_pools(cache)?.swap_remove(file)),
            };
            &mut own
        }
    };
    let (used_before, helpers_before) = (allocator.used, allocator.all_helpers.len());

    let mut census: BTreeMap<&str, usize> = BTreeMap::new();
    let mut requires: BTreeMap<&str, usize> = BTreeMap::new();
    let mut lowered_by_rule: BTreeMap<&str, usize> = BTreeMap::new();
    let mut strategies: BTreeMap<String, usize> = BTreeMap::new();
    let mut retained_groups: BTreeMap<String, Group> = BTreeMap::new();
    let mut tier_totals: BTreeMap<&'static str, usize> = RuntimeTier::ALL.iter().map(|t| (t.as_str(), 0)).collect();
    let mut emitted: BTreeSet<u32> = BTreeSet::new();
    let mut unshared_bytes = 0u64;
    // The reference reads the reservation state only when a site needs it; the
    // cache-wide domain of a `PostRiir` report needs it from every image.
    let mut live: Option<LiveExclusive> = (mode == PlanMode::PostRiir).then(|| islands::exclusive_live(proof));
    let mut closure: Option<ConsumerClosure> = (mode == PlanMode::PostRiir).then(|| islands::proof_consumer_closure(proof));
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
            let blocked: Option<&'static str> = match mode {
                PlanMode::ReferenceV1 => {
                    let exclusive = live.get_or_insert_with(|| islands::exclusive_live(proof));
                    if !exclusive.escapes.is_empty() || exclusive.live.contains(&site.va) {
                        Some("inside_exclusive_sequence")
                    } else {
                        None
                    }
                }
                // The image's own store-exclusives decide here; whether another
                // image of the cache could consume an escaped reservation is the
                // cache-wide `exclusive_domain` of the report.
                PlanMode::PostRiir => {
                    let exclusive = live.get_or_insert_with(|| islands::exclusive_live(proof));
                    let closure = closure.get_or_insert_with(|| islands::proof_consumer_closure(proof));
                    islands::island_block(&exclusive.live, !exclusive.escapes.is_empty(), closure, site.va)
                        .or(block_islands.then_some("unresolved_exclusive_state_escape"))
                }
            };
            if let Some(why) = blocked {
                (lowering, reason) = (None, why.into());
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
            let tier = runtime_tier::classify_retained(site.word, &reason);
            *tier_totals.entry(tier.as_str()).or_insert(0) += 1;
            let group = retained_groups.entry(feature).or_default();
            group.sites += 1;
            *group.instructions.entry(verdict.name.clone()).or_insert(0) += 1;
            *group.reasons.entry(reason).or_insert(0) += 1;
            *group.runtime_tiers.entry(tier.as_str()).or_insert(0) += 1;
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
    for helper in &allocator.all_helpers {
        emitted.extend(&helper.words);
    }
    let bad: Vec<String> = emitted.iter().map(|&word| (word, verdict::classify(word)))
        .filter(|(_, verdict)| verdict.status != Status::Native)
        .take(4).map(|(word, verdict)| format!("{word:#010x} {}", verdict.name)).collect();
    if !bad.is_empty() {
        return Err(CacheError(format!("cache lowering emitted non-native word(s): {}", bad.join(", "))));
    }

    let native = retained_groups.is_empty();
    let retained = Json::List(retained_groups.into_iter().map(|(feature, group)| {
        let mut item = Json::object()
            .with("feature", feature).with("sites", group.sites)
            .with("instructions", Json::from(group.instructions)).with("reasons", Json::from(group.reasons))
            .with("instructions_unchanged", true).with("executes_on_target", false);
        if mode == PlanMode::PostRiir {
            item.set("runtime_tiers", Json::from(group.runtime_tiers.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<BTreeMap<_, _>>()));
        }
        item
    }).collect());
    let pool_bytes = match mode {
        PlanMode::ReferenceV1 => allocator.pool.as_ref().map_or(0, |pool| pool.size),
        PlanMode::PostRiir => allocator.total_pool_bytes(),
    };
    let mut rec = Json::object()
        .with("path", image_path)
        .with("subcache", cache.files[file].name.clone())
        .with("subcache_pool_bytes", pool_bytes)
        .with("proven_instructions", proof.proven())
        .with("unproven_words", section_words - proof.proven() as i128)
        .with("equal_width_edits", equal_width)
        .with("census", Json::from(census))
        .with("native_requires", Json::from(requires))
        .with("lowered", {
            let mut lowered = Json::object()
                .with("by_rule", Json::from(lowered_by_rule))
                .with("strategies", Json::from(strategies))
                .with("unique_words_by_feature", Json::from(unique_lowered_words.iter()
                    .map(|(feature, words)| (*feature, words.len())).collect::<BTreeMap<_, _>>()));
            if mode == PlanMode::PostRiir {
                // The words themselves, so that exactly the encodings a real
                // cache uses can be executed on the target (replay.py --words).
                lowered.set("unique_words", Json::from(unique_lowered_words.into_iter()
                    .map(|(feature, words)| (feature, Json::List(words.into_iter().map(|word| Json::from(format!("{word:#010x}"))).collect())))
                    .collect::<BTreeMap<_, _>>()));
            }
            lowered
        })
        .with("retained", retained)
        .with("island_pool_used_bytes", allocator.used - used_before)
        .with("island_pool_unshared_bytes", unshared_bytes)
        .with("shared_helpers_added", allocator.all_helpers.len() - helpers_before)
        .with("max_branch_distance_bytes", max_branch_distance)
        .with("native_on_target", native);
    if mode == PlanMode::PostRiir {
        rec.set("retained_runtime_tiers", Json::from(tier_totals.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<BTreeMap<_, _>>()));
        if let (Some(live), Some(closure)) = (&live, &closure) {
            rec.set("exclusive_state", exclusive_state(&live.escapes, closure));
        }
        rec.set("pac_candidates_not_proven_code", Json::object()
            .with("jump_table_entries", table_candidates)
            .with("unproven", unproven_candidates));
    }
    Ok(rec)
}

/// What one image contributes to the cache-wide reservation domain. The
/// first escapes and open store-exclusives are named so a report can be followed up.
fn exclusive_state(escapes: &[islands::LiveEscape], closure: &ConsumerClosure) -> Json {
    Json::object()
        .with("escapes", escapes.len())
        .with("escape_records", Json::List(escapes.iter().take(16).map(|escape| {
            let mut record = Json::object().with("va", hex(escape.va)).with("reason", escape.reason);
            if let Some(target) = escape.target {
                record.set("target", hex(target));
            }
            record
        }).collect()))
        .with("store_exclusives", closure.consumers)
        .with("open_store_exclusives", closure.open.len())
        .with("open_store_exclusive_records", Json::List(closure.open.iter().take(16).map(|open| Json::object()
            .with("va", hex(open.va)).with("at", hex(open.at)).with("reason", open.reason)).collect()))
        .with("store_exclusives_closed", closure.closed())
}

/// `audit_cache` in `ReferenceV1` mode, with the writer's conservative pool ownership.
pub fn audit_cache(cache: &Cache, image_paths: Option<&[String]>, share_helpers: bool) -> Checked<Json> {
    audit_cache_with_mode(cache, image_paths, share_helpers, PlanMode::ReferenceV1, Policy::Reject)
}

/// `audit_cache_with_mode`: audit selected (or all) images of a split dyld shared cache.
///
/// A `PostRiir` plan whose islands the cache-wide reservation domain does not
/// admit is planned again without islands, so the report never counts islands
/// that could not be written.
///
/// `policy` is the PACGA policy of the equal-width stage, as the reference
/// audit takes it: `qarma5-svc-v1` counts PACGA as lowered to its SVC. The
/// audit binds no runtime kernel; that is the translator's admission.
pub fn audit_cache_with_mode(
    cache: &Cache,
    image_paths: Option<&[String]>,
    share_helpers: bool,
    mode: PlanMode,
    policy: Policy,
) -> Checked<Json> {
    let report = audit_cache_pass(cache, image_paths, share_helpers, mode, false, policy)?;
    let refused = report.get("exclusive_domain").and_then(|domain| domain.get("islands_admitted")) == Some(&Json::Bool(false));
    if refused { audit_cache_pass(cache, image_paths, share_helpers, mode, true, policy) } else { Ok(report) }
}

fn audit_cache_pass(
    cache: &Cache,
    image_paths: Option<&[String]>,
    share_helpers: bool,
    mode: PlanMode,
    block_islands: bool,
    policy: Policy,
) -> Checked<Json> {
    let selected: Vec<String> = match image_paths {
        Some(paths) => paths.to_vec(),
        None => cache.images.iter().map(|(_, path)| path.clone()).collect(),
    };
    let slide_targets = cache.slide_targets()?;

    let by_path: HashMap<&str, u64> = cache.images.iter().map(|(address, path)| (path.as_str(), *address)).collect();
    let mut groups: Vec<(usize, Vec<&str>)> = Vec::new();
    let mut records: HashMap<&str, Json> = HashMap::new();
    for path in &selected {
        let Some(&address) = by_path.get(path.as_str()) else {
            return Err(CacheError(format!("image not found in shared cache: {path}")));
        };
        let sections = Image::parse(cache, address, path)?.instruction_sections()?;
        match sections.first() {
            None => {
                records.insert(path, audit_image_with_mode(cache, path, share_helpers, Some(&slide_targets), None, mode, block_islands, policy)?);
            }
            Some(code) => match groups.iter_mut().find(|(file, _)| *file == code.file) {
                Some((_, paths)) => paths.push(path),
                None => groups.push((code.file, vec![path])),
            },
        }
    }

    let mut spans = match mode {
        PlanMode::ReferenceV1 => Vec::new(),
        PlanMode::PostRiir => subcache_pools(cache)?,
    };
    let mut inventory: BTreeMap<&str, u64> = BTreeMap::new();
    for (file, cache_file) in cache.files.iter().enumerate() {
        let bytes = match mode {
            PlanMode::ReferenceV1 => subcache_pool(cache, file)?.map_or(0, |pool| pool.size),
            PlanMode::PostRiir => spans[file].iter().map(|(pool, _)| pool.size).sum(),
        };
        inventory.insert(&cache_file.name, bytes);
    }

    let mut touched: BTreeMap<String, Json> = BTreeMap::new();
    let mut aggregate_tiers: BTreeMap<String, usize> = RuntimeTier::ALL.iter().map(|t| (t.as_str().to_owned(), 0)).collect();

    for (file, paths) in &groups {
        let mut allocator = match mode {
            PlanMode::ReferenceV1 => Allocator::new(subcache_pool(cache, *file)?),
            PlanMode::PostRiir => Allocator::with_spans(std::mem::take(&mut spans[*file])),
        };
        let pool_size = match mode {
            PlanMode::ReferenceV1 => allocator.pool.as_ref().map_or(0, |pool| pool.size),
            PlanMode::PostRiir => allocator.total_pool_bytes(),
        };
        for path in paths {
            let record = audit_image_with_mode(cache, path, share_helpers, Some(&slide_targets), Some(&mut allocator), mode, block_islands, policy)?;
            if let Some(Json::Object(tiers)) = record.get("retained_runtime_tiers") {
                for (tier, count) in tiers {
                    if let Json::Int(count) = count {
                        *aggregate_tiers.entry(tier.clone()).or_insert(0) += *count as usize;
                    }
                }
            }
            records.insert(path, record);
        }
        let mut entry = Json::object()
            .with("pool_bytes", pool_size)
            .with("used_bytes", allocator.used)
            .with("remaining_bytes", pool_size - allocator.used);
        if mode == PlanMode::PostRiir {
            entry.set("span_count", allocator.spans.len());
            entry.set("spans", Json::List(allocator.spans.iter().map(|span| Json::object()
                .with("section", span.section.clone())
                .with("va", hex(span.pool.vmaddr))
                .with("fileoff", span.pool.fileoff)
                .with("bytes", span.pool.size)
                .with("used_bytes", span.used)).collect()));
        }
        let helpers = match mode {
            PlanMode::ReferenceV1 => allocator.helpers.len(),
            PlanMode::PostRiir => allocator.all_helpers.len(),
        };
        touched.insert(cache.files[*file].name.clone(), entry.with("shared_helpers", helpers).with("islands", allocator.islands));
    }

    let images: Vec<Json> = selected.iter().map(|path| records[path.as_str()].clone()).collect();
    let mut root = Json::object()
        .with("schema", SCHEMA)
        .with("sosetta_schema", stage2::SCHEMA)
        .with("target", stage2::target_summary())
        .with("decoder", stage2::decoder_identity())
        .with("pacga_policy", policy.name())
        .with("share_helpers", share_helpers)
        .with("cache_files", cache.files.len())
        .with("cache_total_images", cache.images.len())
        .with("audited_images", images.len())
        .with("total_subcache_pool_bytes", inventory.values().sum::<u64>())
        .with("subcaches", Json::Object(touched))
        .with("images", Json::List(images))
        .with("image_written", false)
        .with("os_boot_verified", false);
    if mode == PlanMode::PostRiir {
        root.set("analysis_mode", "post-riir-closed-consumers-multispan-v1");
        root.set("retained_runtime_tiers", Json::from(aggregate_tiers));
        // Images of a cache share one address space and call each other. Each
        // image's plan lets its own escapes through once its own
        // store-exclusives are closed; that only holds for the cache when no
        // audited image has an open store-exclusive to consume them.
        let count = |wanted: fn(&Json) -> bool| selected.iter()
            .filter(|path| records[path.as_str()].get("exclusive_state").is_some_and(wanted)).count();
        let escaping = count(|state| !matches!(state.get("escapes"), Some(Json::Int(0))));
        let open = count(|state| state.get("store_exclusives_closed") != Some(&Json::Bool(true)));
        let unproven: i128 = selected.iter().filter_map(|path| {
            match records[path.as_str()].get("pac_candidates_not_proven_code").and_then(|counts| counts.get("unproven")) {
                Some(Json::Int(count)) => Some(*count),
                _ => None,
            }
        }).sum();
        root.set("unproven_pac_candidates", unproven);
        let mut unique: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for path in &selected {
            if let Some(Json::Object(by_feature)) = records[path.as_str()].get("lowered").and_then(|lowered| lowered.get("unique_words")) {
                for (feature, words) in by_feature {
                    if let Json::List(words) = words {
                        unique.entry(feature.clone()).or_default().extend(words.iter().filter_map(|word| match word {
                            Json::Str(word) => Some(word.clone()),
                            _ => None,
                        }));
                    }
                }
            }
        }
        root.set("lowered_unique_words", Json::from(unique.into_iter()
            .map(|(feature, words)| (feature, Json::List(words.into_iter().map(Json::from).collect()))).collect::<BTreeMap<_, _>>()));
        root.set("exclusive_domain", Json::object()
            .with("scope", "audited-images")
            .with("images_with_escapes", escaping)
            .with("images_with_open_store_exclusives", open)
            .with("islands_admitted", escaping == 0 || open == 0)
            .with("islands_planned", !block_islands)
            .with("unaudited_images_qualified", false));
    }
    Ok(root)
}
