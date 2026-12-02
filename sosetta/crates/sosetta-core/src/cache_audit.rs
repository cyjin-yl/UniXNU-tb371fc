// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Whole-ISA Sosetta audit and subcache island-pool planning for dyld shared caches.
//!
//! Supports both `PlanMode::ReferenceV1` (exact byte-for-byte parity with the
//! retired Python `cache-audit` corpus) and `PlanMode::PostRiir` (Call-Graph SCC
//! `exclusive_analysis`, Multi-Section / Inter-Image RX Zero-Slack Pool harvesting,
//! and four-way `RuntimeTier` overflow classification).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::dyld_cache::{self, Cache, CacheError, FileResolver, Image};
use crate::image::Section;
use crate::islands::{self, Allocator, CallGraphExclusive, LiveExclusive, Pool};
use crate::json::{hex, Json};
use crate::pauth;
use crate::proof::{self, Grade, Insns, Proof, Roots};
use crate::rules::{self, LoweringKind, FRAME};
use crate::runtime_tier::{self, RuntimeTier};
use crate::stage2::{self, PlanMode};
use crate::verdict::{self, Status, Verdict};

pub const SCHEMA: &str = "sosetta-cache-audit-v1";
const VM_PROT_WRITE: u32 = 2;
const VM_PROT_EXECUTE: u32 = 4;

type Checked<T> = Result<T, CacheError>;

/// Trailing zero slack at the end of a subcache file's executable mapping (primary span).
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

/// Multi-section & inter-image RX zero-slack pool harvester for a subcache file.
///
/// Scans the single non-writable `VM_PROT_EXECUTE` mapping of `cache.files[file]`
/// (strictly below `CodeDirectory` `signature.0`) and harvests:
/// 1. The primary mapping-tail pool (`subcache_pool`, placed first), plus
/// 2. Proven-unreachable aligned trailing zero slack inside regular executable code sections
///    (`S_REGULAR` + `INSTRUCTIONS`, excluding `__unwind_info`, `__eh_frame`, stubs, selector
///    pools, data sections, and `__fips_hmacs`-sealed `__text` sections) and all-zero page-alignment
///    gaps between images/sections in the RX mapping after excluding every cache header, load command,
///    and non-code section across all images in `cache.images`.
pub fn subcache_multi_pools(
    cache: &Cache,
    file: usize,
    proofs_in_file: &HashMap<String, Proof<'_>>,
) -> Checked<Vec<(Pool, Option<String>)>> {
    let mut out: Vec<(Pool, Option<String>)> = Vec::new();
    let cache_file = &cache.files[file];
    let executable: Vec<_> = cache_file
        .mappings
        .iter()
        .filter(|m| m.initprot & VM_PROT_EXECUTE != 0 && m.initprot & VM_PROT_WRITE == 0 && m.maxprot & VM_PROT_WRITE == 0)
        .collect();
    let [mapping] = executable[..] else { return Ok(out) };

    let (sig_off, sig_sz) = (u128::from(cache_file.signature.0), u128::from(cache_file.signature.1));
    let (map_off, map_sz) = (u128::from(mapping.fileoff), u128::from(mapping.size));
    if sig_off < map_off + map_sz && map_off < sig_off + sig_sz {
        return Ok(out);
    }
    let map_va_lo = mapping.address;
    let map_va_hi = mapping.address.saturating_add(mapping.size);

    let primary = subcache_pool(cache, file);
    let primary_foff = primary.as_ref().map(|p| p.fileoff);
    if let Some(p) = primary {
        out.push((p, None));
    }

    let in_rx = |va: u64, sz: u64| -> Option<(u64, u64)> {
        let hi = va.saturating_add(sz);
        if hi <= map_va_lo || va >= map_va_hi {
            return None;
        }
        let clo = va.max(map_va_lo);
        let chi = hi.min(map_va_hi);
        let f0 = mapping.fileoff + (clo - map_va_lo);
        let f1 = mapping.fileoff + (chi - map_va_lo);
        (f0 < f1).then_some((f0, f1))
    };

    // Occupied fileoff intervals inside `[mapping.fileoff, mapping.fileoff + mapping.size)`.
    let mut occupied: Vec<(u64, u64)> = Vec::new();
    // Candidate regular executable sections `(sec_foff_lo, sec_foff_hi, label)` whose trailing zero slack can be harvested.
    let mut exec_candidates: Vec<(u64, u64, String)> = Vec::new();

    // Protect any slide-info ranges in this file.
    for slid in &cache_file.slid {
        if slid.info_size > 0 {
            occupied.push((slid.info_offset, slid.info_offset.saturating_add(slid.info_size)));
        }
    }

    let mut min_img_foff_in_file: Option<u64> = None;

    for &(img_addr, ref img_path) in &cache.images {
        let parsed = Image::parse(cache, img_addr, img_path)?;
        if let Some((h0, _)) = in_rx(img_addr, 32) {
            min_img_foff_in_file = Some(min_img_foff_in_file.map_or(h0, |cur| cur.min(h0)));
        }
        let has_fips = parsed.sections.iter().any(|s| s.name == "__fips_hmacs");
        let maybe_proof = proofs_in_file.get(img_path.as_str());

        // Collect harvestable unreachable zero-tails + inter-section RX alignment zero gaps
        // `[used_end, window_end)` immediately following regular executable code sections of this image,
        // while protecting headers/load-commands, non-code/unwind/stub sections, jump tables, and nonzero bytes!
        let mut all_secs: Vec<&dyld_cache::Section> = parsed.sections.iter().chain(&parsed.selector_sections).collect();
        all_secs.sort_by_key(|sc| sc.addr);
        let mut open_exec_tails: Vec<(u64, u64)> = Vec::new();
        for (s_idx, sec) in all_secs.iter().enumerate() {
            let Some((s0, s1)) = in_rx(sec.addr, sec.size) else { continue };
            let is_regular_exec = (sec.flags & dyld_cache::INSTRUCTIONS) != 0
                && (sec.flags & 0xFF) == 0
                && !islands::is_excluded_slack_section_name(&sec.name)
                && !(has_fips && sec.name == "__text")
                && (sec.addr & 3) == 0
                && (s0 & 3) == 0;
            if !is_regular_exec {
                occupied.push((s0, s1));
                continue;
            }
            // Bound window at the start of the next section in the same segment (or segment end).
            let seg_hi_va = parsed
                .segment(&sec.segment)
                .map_or(sec.addr.saturating_add(sec.size), |g| g.vmaddr.saturating_add(g.vmsize));
            let next_va = all_secs
                .get(s_idx + 1)
                .map_or(seg_hi_va, |nxt| nxt.addr.min(seg_hi_va))
                .max(sec.addr.saturating_add(sec.size));
            let w1 = in_rx(sec.addr, next_va.saturating_sub(sec.addr)).map_or(s1, |(_, hi)| hi);

            let mut used_end = s0;
            let data_slice = &cache_file.data[s0 as usize..w1 as usize];
            if let Some(last_nz) = data_slice.iter().rposition(|&b| b != 0) {
                used_end = used_end.max(s0 + last_nz as u64 + 1);
            }
            if let Some(pr) = maybe_proof {
                let win_va_hi = sec.addr.saturating_add(w1 - s0);
                for (idx, va) in pr.insns.iter() {
                    if va >= sec.addr && va < win_va_hi && pr.code[idx].is_some() {
                        let f_end = s0 + (va - sec.addr) + 4;
                        used_end = used_end.max(f_end.min(w1));
                    }
                }
                for t in &pr.tables {
                    let tbytes = (t.targets.len() as u64).saturating_mul(4);
                    let thi = t.table.saturating_add(tbytes);
                    if t.table < win_va_hi && thi > sec.addr {
                        let f_end = s0 + (thi.min(win_va_hi) - sec.addr);
                        used_end = used_end.max(f_end.min(w1));
                    }
                }
            }
            if used_end < w1 {
                open_exec_tails.push((used_end, w1));
            }
            exec_candidates.push((s0, w1, format!("{}:{}", img_path, sec.name)));
        }

        // Protect each segment `[seg.vmaddr, seg.vmaddr + seg.vmsize)` minus the proven `open_exec_tails`!
        open_exec_tails.sort_unstable();
        for (_, seg) in &parsed.segments {
            let Some((g0, g1)) = in_rx(seg.vmaddr, seg.vmsize) else { continue };
            let mut cur = g0;
            for &(t0, t1) in &open_exec_tails {
                if t1 <= cur || t0 >= g1 {
                    continue;
                }
                let hole_lo = t0.max(cur);
                let hole_hi = t1.min(g1);
                if cur < hole_lo {
                    occupied.push((cur, hole_lo));
                }
                cur = hole_hi;
            }
            if cur < g1 {
                occupied.push((cur, g1));
            }
        }
    }

    if file == 0 && mapping.fileoff == 0 {
        let hdr_guard_end = min_img_foff_in_file.unwrap_or(mapping.fileoff + mapping.size);
        occupied.push((0, hdr_guard_end));
    }

    // Merge occupied intervals so we can find all-zero unoccupied gaps inside `[mapping.fileoff, map_end_limit)`.
    let map_end_limit = primary_foff
        .unwrap_or(mapping.fileoff + mapping.size)
        .min(mapping.fileoff + mapping.size)
        .min(cache_file.signature.0);
    occupied.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (lo, hi) in occupied {
        let lo = lo.max(mapping.fileoff);
        let hi = hi.min(map_end_limit);
        if lo >= hi {
            continue;
        }
        match merged.last_mut() {
            Some(prev) if lo <= prev.1 => prev.1 = prev.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }

    let mut cursor = mapping.fileoff;
    for (occ_lo, occ_hi) in merged.into_iter().chain(std::iter::once((map_end_limit, map_end_limit))) {
        if cursor < occ_lo {
            // Unoccupied interval `[cursor, occ_lo)` inside the signed RX mapping!
            // Verify all non-zero bytes in `[cursor, occ_lo)` are also excluded (belt-and-suspenders!).
            let raw = &cache_file.data[cursor as usize..occ_lo as usize];
            let nz_prefix = raw.iter().rposition(|&b| b != 0).map_or(0, |i| i as u64 + 1);
            let start = ((cursor + nz_prefix + islands::GUARD_BYTES) + islands::ALIGN - 1) & !(islands::ALIGN - 1);
            let end = occ_lo & !3;
            if start < end && (end - start) >= 4 && cache_file.data[start as usize..end as usize].iter().all(|&b| b == 0) {
                let vmaddr = mapping.address + (start - mapping.fileoff);
                if (vmaddr & 3) == 0 {
                    let label = exec_candidates
                        .iter()
                        .find(|&&(c0, c1, _)| start >= c0 && start < c1)
                        .map(|(_, _, name)| name.clone())
                        .unwrap_or_else(|| "rx_inter_section_slack".to_owned());
                    out.push((
                        Pool {
                            segment: cache_file.name.clone(),
                            vmaddr,
                            fileoff: start,
                            size: end - start,
                        },
                        Some(label),
                    ));
                }
            }
        }
        cursor = cursor.max(occ_hi);
    }

    Ok(out)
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

fn build_image_proof<'c>(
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
    let mut external: Vec<(u64, u64)> = sections.iter()
        .map(|code| (code.section.addr, code.section.addr.saturating_add(code.section.size))).collect();
    external.sort_unstable();
    let roots = Roots { strong, weak, starts, pointers, ordered, guard_entries: BTreeSet::new(), external };
    let proof = proof::prove_roots(insns, &FileResolver { cache, file }, &roots, true)?;
    Ok(Some((file, sections, proof)))
}

/// `audit_image` in `ReferenceV1` mode.
pub fn audit_image(cache: &Cache, image_path: &str, share_helpers: bool, slide_targets: Option<&[u64]>,
                   allocator: Option<&mut Allocator>) -> Checked<Json> {
    audit_image_with_mode(cache, image_path, share_helpers, slide_targets, allocator, PlanMode::ReferenceV1, None)
}

/// `audit_image_with_mode`: prove (or reuse precomputed proof), classify and plan lowerings for one cached image.
pub fn audit_image_with_mode(
    cache: &Cache,
    image_path: &str,
    share_helpers: bool,
    slide_targets: Option<&[u64]>,
    allocator: Option<&mut Allocator>,
    mode: PlanMode,
    precomputed: Option<(usize, &[dyld_cache::CodeSection], &Proof<'_>)>,
) -> Checked<Json> {
    let owned_proof;
    let (file, sections, proof) = match precomputed {
        Some((f, secs, pr)) => (f, secs, pr),
        None => match build_image_proof(cache, image_path, slide_targets)? {
            None => {
                let mut empty = Json::object()
                    .with("path", image_path).with("subcache", Json::Null).with("proven_instructions", 0)
                    .with("equal_width_edits", 0).with("census", Json::object()).with("native_requires", Json::object())
                    .with("lowerable", Json::object()).with("retained", Json::List(vec![]))
                    .with("island_pool_used_bytes", 0).with("island_pool_unshared_bytes", 0)
                    .with("shared_helpers", 0).with("native_on_target", true);
                if mode == PlanMode::PostRiir {
                    let tiers: BTreeMap<String, usize> = RuntimeTier::ALL.iter().map(|t| (t.as_str().to_owned(), 0)).collect();
                    empty.set("retained_runtime_tiers", Json::from(tiers));
                }
                return Ok(empty);
            }
            Some(built) => {
                owned_proof = built;
                (owned_proof.0, owned_proof.1.as_slice(), &owned_proof.2)
            }
        },
    };

    let (mut sites, mut section_words, mut equal_width) = (Vec::new(), 0i128, 0usize);
    for code in sections {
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
            own = match mode {
                PlanMode::ReferenceV1 => Allocator::new(subcache_pool(cache, file)),
                PlanMode::PostRiir => Allocator::with_spans(subcache_multi_pools(cache, file, &HashMap::new())?),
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
    let mut live_v1: Option<LiveExclusive> = None;
    let mut live_cg: Option<CallGraphExclusive> = None;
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
                    let exclusive = live_v1.get_or_insert_with(|| islands::exclusive_live(proof));
                    if !exclusive.escapes.is_empty() || exclusive.live.contains(&site.va) {
                        Some("inside_exclusive_sequence")
                    } else {
                        None
                    }
                }
                PlanMode::PostRiir => {
                    let cg = live_cg.get_or_insert_with(|| islands::exclusive_callgraph(proof));
                    cg.site_block(site.va).map(|b| b.reason_str())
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
        .with("lowered", Json::object()
            .with("by_rule", Json::from(lowered_by_rule))
            .with("strategies", Json::from(strategies))
            .with("unique_words_by_feature", Json::from(unique_lowered_words.into_iter()
                .map(|(feature, words)| (feature, words.len())).collect::<BTreeMap<_, _>>())))
        .with("retained", retained)
        .with("island_pool_used_bytes", allocator.used - used_before)
        .with("island_pool_unshared_bytes", unshared_bytes)
        .with("shared_helpers_added", allocator.all_helpers.len() - helpers_before)
        .with("max_branch_distance_bytes", max_branch_distance)
        .with("native_on_target", native);
    if mode == PlanMode::PostRiir {
        rec.set("retained_runtime_tiers", Json::from(tier_totals.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<BTreeMap<_, _>>()));
    }
    Ok(rec)
}

/// `audit_cache` in `ReferenceV1` mode (preserving exact frozen `cache_corpus.rs` parity).
pub fn audit_cache(cache: &Cache, image_paths: Option<&[String]>, share_helpers: bool) -> Checked<Json> {
    audit_cache_with_mode(cache, image_paths, share_helpers, PlanMode::ReferenceV1)
}

/// `audit_cache_with_mode`: audit selected (or all) images of a split dyld shared cache.
pub fn audit_cache_with_mode(
    cache: &Cache,
    image_paths: Option<&[String]>,
    share_helpers: bool,
    mode: PlanMode,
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
                records.insert(path, audit_image_with_mode(cache, path, share_helpers, Some(&slide_targets), None, mode, None)?);
            }
            Some(code) => match groups.iter_mut().find(|(file, _)| *file == code.file) {
                Some((_, paths)) => paths.push(path),
                None => groups.push((code.file, vec![path])),
            },
        }
    }

    let mut inventory: BTreeMap<&str, u64> = BTreeMap::new();
    for (file, cache_file) in cache.files.iter().enumerate() {
        let bytes = match mode {
            PlanMode::ReferenceV1 => subcache_pool(cache, file).map_or(0, |pool| pool.size),
            PlanMode::PostRiir => subcache_multi_pools(cache, file, &HashMap::new())?
                .into_iter()
                .map(|(p, _)| p.size)
                .sum(),
        };
        inventory.insert(&cache_file.name, bytes);
    }

    let mut touched: BTreeMap<String, Json> = BTreeMap::new();
    let mut aggregate_tiers: BTreeMap<String, usize> = RuntimeTier::ALL.iter().map(|t| (t.as_str().to_owned(), 0)).collect();

    for (file, paths) in &groups {
        let mut allocator = match mode {
            PlanMode::ReferenceV1 => Allocator::new(subcache_pool(cache, *file)),
            PlanMode::PostRiir => {
                let mut pre_proofs: HashMap<String, Proof<'_>> = HashMap::new();
                let mut secs_map: HashMap<String, Vec<dyld_cache::CodeSection>> = HashMap::new();
                for &p in paths {
                    if !pre_proofs.contains_key(p) {
                        if let Some((_, secs, pr)) = build_image_proof(cache, p, Some(&slide_targets))? {
                            secs_map.insert(p.to_owned(), secs);
                            pre_proofs.insert(p.to_owned(), pr);
                        }
                    }
                }
                let spans = subcache_multi_pools(cache, *file, &pre_proofs)?;
                let mut alloc = Allocator::with_spans(spans);
                inventory.insert(&cache.files[*file].name, alloc.total_pool_bytes());
                for &p in paths {
                    let pre = pre_proofs.get(p).and_then(|pr| secs_map.get(p).map(|sc| (*file, sc.as_slice(), pr)));
                    let img_json = audit_image_with_mode(cache, p, share_helpers, Some(&slide_targets), Some(&mut alloc), mode, pre)?;
                    if let Some(Json::Object(tm)) = img_json.get("retained_runtime_tiers") {
                        for (k, v) in tm {
                            if let Json::Int(n) = v {
                                *aggregate_tiers.entry(k.clone()).or_insert(0) += *n as usize;
                            }
                        }
                    }
                    records.insert(p, img_json);
                }
                let pool_total = alloc.total_pool_bytes();
                let spans_json = Json::List(alloc.spans.iter().map(|s| Json::object()
                    .with("section", s.section.clone())
                    .with("va", hex(s.pool.vmaddr))
                    .with("fileoff", s.pool.fileoff)
                    .with("bytes", s.pool.size)
                    .with("used_bytes", s.used)).collect());
                touched.insert(cache.files[*file].name.clone(), Json::object()
                    .with("pool_bytes", pool_total)
                    .with("used_bytes", alloc.used)
                    .with("remaining_bytes", pool_total.saturating_sub(alloc.used))
                    .with("span_count", alloc.spans.len())
                    .with("spans", spans_json)
                    .with("shared_helpers", alloc.all_helpers.len())
                    .with("islands", alloc.islands));
                continue;
            }
        };

        // ReferenceV1 branch:
        let pool_size = allocator.pool.as_ref().map_or(0, |pool| pool.size);
        for path in paths {
            records.insert(path, audit_image_with_mode(cache, path, share_helpers, Some(&slide_targets), Some(&mut allocator), mode, None)?);
        }
        touched.insert(cache.files[*file].name.clone(), Json::object()
            .with("pool_bytes", pool_size)
            .with("used_bytes", allocator.used)
            .with("remaining_bytes", pool_size - allocator.used)
            .with("shared_helpers", allocator.helpers.len())
            .with("islands", allocator.islands));
    }

    let images: Vec<Json> = selected.iter().map(|path| records[path.as_str()].clone()).collect();
    let mut root = Json::object()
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
        .with("os_boot_verified", false);
    if mode == PlanMode::PostRiir {
        root.set("analysis_mode", "post-riir-callgraph-multislack-v1");
        root.set("retained_runtime_tiers", Json::from(aggregate_tiers));
    }
    Ok(root)
}
