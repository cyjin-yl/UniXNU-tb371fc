// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Island pool allocation (single-pool & multi-section zero-slack pools, direct
//! islands + 4-word shared-helper trampolines) and inter-procedural call-graph
//! (Tarjan SCC + IFDS/CFL summary) exclusive-reservation analysis.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use crate::decode::{decode_exclusive, decode_flow, ExclusiveOp, Flow};
use crate::encode;

pub const GUARD_BYTES: u64 = 16;
pub const ALIGN: u64 = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    pub segment: String,
    pub vmaddr: u64,
    pub fileoff: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSpan {
    pub pool: Pool,
    pub section: Option<String>,
    pub used: u64,
}

#[derive(Debug, Clone)]
pub struct SharedHelper {
    pub word: u32,
    pub helper_va: u64,
    pub helper_fileoff: u64,
    pub words: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct PlacedIsland {
    pub island_va: u64,
    pub island_fileoff: u64,
    pub helper_va: Option<u64>,
    pub site_word: u32,
    pub words: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IslandError {
    NoIslandPool,
    PoolExhausted,
    OutOfBranchRange,
}

impl IslandError {
    pub const fn as_str(self) -> &'static str {
        match self {
            IslandError::NoIslandPool => "no_island_pool",
            IslandError::PoolExhausted => "island_pool_exhausted",
            IslandError::OutOfBranchRange => "island_out_of_branch_range",
        }
    }
}

pub struct Allocator {
    /// First pool span (kept for single-pool v1 callers).
    pub pool: Option<Pool>,
    /// All disjoint 4-byte-aligned executable zero-slack spans in priority order.
    pub spans: Vec<PoolSpan>,
    /// Total bytes consumed across all spans.
    pub used: u64,
    /// Primary helper entry per instruction word (first emitted copy).
    pub helpers: BTreeMap<u32, SharedHelper>,
    /// Every emitted helper copy in creation order (including range-replicated copies across >128 MiB spans).
    pub all_helpers: Vec<SharedHelper>,
    /// Islands and trampolines placed so far.
    pub islands: usize,
}

impl Allocator {
    pub fn new(pool: Option<Pool>) -> Self {
        let spans = match &pool {
            Some(p) if p.size >= 4 && (p.vmaddr & 3) == 0 && (p.fileoff & 3) == 0 => {
                vec![PoolSpan { pool: p.clone(), section: None, used: 0 }]
            }
            _ => Vec::new(),
        };
        Self {
            pool,
            spans,
            used: 0,
            helpers: BTreeMap::new(),
            all_helpers: Vec::new(),
            islands: 0,
        }
    }

    /// Construct a multi-section zero-slack allocator from prioritized `(Pool, optional_section_name)` spans.
    /// Enforces 4-byte alignment and non-overlapping file/VM intervals.
    pub fn with_spans(raw_spans: Vec<(Pool, Option<String>)>) -> Self {
        let mut spans: Vec<PoolSpan> = Vec::new();
        for (mut p, section) in raw_spans {
            if (p.vmaddr & 3) != (p.fileoff & 3) {
                continue;
            }
            let misalign = (4 - (p.vmaddr & 3)) & 3;
            if p.size < misalign + 4 {
                continue;
            }
            p.vmaddr += misalign;
            p.fileoff += misalign;
            p.size = (p.size - misalign) & !3;
            if p.size == 0 {
                continue;
            }
            let overlaps = spans.iter().any(|existing| {
                let (a0, a1) = (u128::from(existing.pool.fileoff), u128::from(existing.pool.fileoff) + u128::from(existing.pool.size));
                let (b0, b1) = (u128::from(p.fileoff), u128::from(p.fileoff) + u128::from(p.size));
                let (va0, va1) = (u128::from(existing.pool.vmaddr), u128::from(existing.pool.vmaddr) + u128::from(existing.pool.size));
                let (vb0, vb1) = (u128::from(p.vmaddr), u128::from(p.vmaddr) + u128::from(p.size));
                (b0 < a1 && a0 < b1) || (vb0 < va1 && va0 < vb1)
            });
            if !overlaps {
                spans.push(PoolSpan { pool: p, section, used: 0 });
            }
        }
        let first = spans.first().map(|s| s.pool.clone());
        Self {
            pool: first,
            spans,
            used: 0,
            helpers: BTreeMap::new(),
            all_helpers: Vec::new(),
            islands: 0,
        }
    }

    pub fn total_pool_bytes(&self) -> u64 {
        self.spans.iter().map(|s| s.pool.size).sum()
    }

    pub fn place(&mut self, site_va: u64, body: &[u32]) -> Result<PlacedIsland, IslandError> {
        if self.spans.is_empty() {
            return Err(IslandError::NoIslandPool);
        }
        if (site_va & 3) != 0 {
            return Err(IslandError::OutOfBranchRange);
        }
        let size = 4u64 * (body.len() as u64 + 1);
        let mut any_capacity = false;
        for span in &mut self.spans {
            if span.used + size > span.pool.size {
                continue;
            }
            any_capacity = true;
            let island_va = span.pool.vmaddr + span.used;
            let island_fileoff = span.pool.fileoff + span.used;
            if (island_va & 3) != 0 || (island_fileoff & 3) != 0 {
                continue;
            }
            let Ok(enter) = encode::branch(site_va, island_va) else { continue };
            let Ok(leave) = encode::branch(island_va + 4 * body.len() as u64, site_va + 4) else { continue };
            let mut words = Vec::with_capacity(body.len() + 1);
            words.extend_from_slice(body);
            words.push(leave);
            span.used += size;
            self.used += size;
            self.islands += 1;
            return Ok(PlacedIsland {
                island_va,
                island_fileoff,
                helper_va: None,
                site_word: enter,
                words,
            });
        }
        Err(if any_capacity { IslandError::OutOfBranchRange } else { IslandError::PoolExhausted })
    }

    pub fn place_shared(
        &mut self,
        site_va: u64,
        key: u32,
        helper_body: &[u32],
        frame: u32,
    ) -> Result<PlacedIsland, IslandError> {
        if self.spans.is_empty() {
            return Err(IslandError::NoIslandPool);
        }
        if (site_va & 3) != 0 {
            return Err(IslandError::OutOfBranchRange);
        }
        let tramp_size = 16u64;
        let mut any_capacity = false;

        // Pass 1: reuse an already-emitted helper for `key` if reachable within ±128 MiB from a span with 16 B free.
        let existing_vas: Vec<u64> = self
            .all_helpers
            .iter()
            .filter(|h| h.word == key)
            .map(|h| h.helper_va)
            .collect();
        if !existing_vas.is_empty() {
            for span in &mut self.spans {
                if span.used + tramp_size > span.pool.size {
                    continue;
                }
                any_capacity = true;
                let tramp_va = span.pool.vmaddr + span.used;
                let tramp_off = span.pool.fileoff + span.used;
                if (tramp_va & 3) != 0 || (tramp_off & 3) != 0 {
                    continue;
                }
                let Ok(enter) = encode::branch(site_va, tramp_va) else { continue };
                let Ok(leave) = encode::branch(tramp_va + 12, site_va + 4) else { continue };
                for &hva in &existing_vas {
                    if let Ok(call) = encode::branch_link(tramp_va + 4, hva) {
                        let tramp = vec![
                            encode::str_sp_pre(30, -(frame as i32)).unwrap(),
                            call,
                            encode::ldr_sp_post(30, frame as i32).unwrap(),
                            leave,
                        ];
                        span.used += tramp_size;
                        self.used += tramp_size;
                        self.islands += 1;
                        return Ok(PlacedIsland {
                            island_va: tramp_va,
                            island_fileoff: tramp_off,
                            helper_va: Some(hva),
                            site_word: enter,
                            words: tramp,
                        });
                    }
                }
            }
        }

        // Pass 2: emit a fresh helper + 16-byte trampoline in a span with `helper_size + 16` bytes within ±128 MiB.
        let helper_size = 4u64 * (helper_body.len() as u64 + 1);
        let total_size = helper_size + tramp_size;
        for span in &mut self.spans {
            if span.used + total_size > span.pool.size {
                continue;
            }
            any_capacity = true;
            let helper_va = span.pool.vmaddr + span.used;
            let helper_off = span.pool.fileoff + span.used;
            let tramp_va = helper_va + helper_size;
            let tramp_off = helper_off + helper_size;
            if (helper_va & 3) != 0 || (helper_off & 3) != 0 {
                continue;
            }
            let Ok(enter) = encode::branch(site_va, tramp_va) else { continue };
            let Ok(call) = encode::branch_link(tramp_va + 4, helper_va) else { continue };
            let Ok(leave) = encode::branch(tramp_va + 12, site_va + 4) else { continue };
            let tramp = vec![
                encode::str_sp_pre(30, -(frame as i32)).unwrap(),
                call,
                encode::ldr_sp_post(30, frame as i32).unwrap(),
                leave,
            ];
            let mut hwords = Vec::with_capacity(helper_body.len() + 1);
            hwords.extend_from_slice(helper_body);
            hwords.push(encode::RET);
            let helper = SharedHelper {
                word: key,
                helper_va,
                helper_fileoff: helper_off,
                words: hwords,
            };
            self.helpers.entry(key).or_insert_with(|| helper.clone());
            self.all_helpers.push(helper);
            span.used += total_size;
            self.used += total_size;
            self.islands += 1;
            return Ok(PlacedIsland {
                island_va: tramp_va,
                island_fileoff: tramp_off,
                helper_va: Some(helper_va),
                site_word: enter,
                words: tramp,
            });
        }

        Err(if any_capacity { IslandError::OutOfBranchRange } else { IslandError::PoolExhausted })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusiveEscape {
    pub va: u64,
    pub reason: &'static str,
    pub target: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ExclusiveState {
    pub live: HashSet<u64>,
    pub escapes: Vec<ExclusiveEscape>,
}

/// Find trailing zero slack inside a region `[seg_off, seg_off + seg_size)` after `used_end`.
pub fn find_trailing_zero_pool(
    segment: &str,
    seg_vmaddr: u64,
    seg_fileoff: u64,
    seg_filesize: u64,
    used_end_fileoff: u64,
    data: &[u8],
) -> Option<Pool> {
    let seg_end = seg_fileoff.checked_add(seg_filesize)?;
    let start = (used_end_fileoff.checked_add(GUARD_BYTES)? + ALIGN - 1) & !(ALIGN - 1);
    if start >= seg_end || seg_end as usize > data.len() {
        return None;
    }
    let slice = &data[start as usize..seg_end as usize];
    if slice.iter().any(|&b| b != 0) {
        return None;
    }
    let size = (seg_end - start) & !3;
    if size == 0 {
        return None;
    }
    Some(Pool {
        segment: segment.to_owned(),
        vmaddr: seg_vmaddr + (start - seg_fileoff),
        fileoff: start,
        size,
    })
}

/// Local reservation reachability + unresolved-transfer escape tracking
/// (matching PR #62's whole-image `exclusive_analysis`).
pub fn exclusive_analysis(proven: &HashMap<u64, u32>) -> ExclusiveState {
    let mut work: Vec<(u64, u64)> = Vec::new();
    for (&pc, &word) in proven {
        if decode_exclusive(word) == ExclusiveOp::LoadExclusive {
            work.push((pc.wrapping_add(4), pc));
        }
    }
    let mut live: HashSet<u64> = HashSet::new();
    let mut escaped: BTreeSet<(u64, &'static str, Option<u64>)> = BTreeSet::new();

    while let Some((pc, source)) = work.pop() {
        let Some(&word) = proven.get(&pc) else {
            escaped.insert((source, "unsupported exclusive-state escape: leaves proven instruction domain", Some(pc)));
            continue;
        };
        if !live.insert(pc) {
            continue;
        }
        if decode_exclusive(word) == ExclusiveOp::EndExclusive {
            continue;
        }
        match decode_flow(word, pc) {
            Flow::DirectCall(target) => {
                work.push((target, pc));
                work.push((pc.wrapping_add(4), pc));
            }
            Flow::IndirectCall => {
                escaped.insert((pc, "unsupported exclusive-state escape: unresolved call with live reservation", None));
                work.push((pc.wrapping_add(4), pc));
            }
            Flow::ReturnOrStop => {
                escaped.insert((pc, "unsupported exclusive-state escape: return with live reservation", None));
            }
            Flow::IndirectBranch => {
                escaped.insert((pc, "unsupported exclusive-state escape: unknown indirect branch with live reservation", None));
            }
            Flow::DirectBranch(target) => {
                work.push((target, pc));
            }
            Flow::CondBranch(target) => {
                work.push((target, pc));
                work.push((pc.wrapping_add(4), pc));
            }
            Flow::Fallthrough => {
                work.push((pc.wrapping_add(4), pc));
            }
        }
    }

    let escapes = escaped
        .into_iter()
        .map(|(va, reason, target)| ExclusiveEscape { va, reason, target })
        .collect();
    ExclusiveState { live, escapes }
}

/// `islands.find_pool`: the zero slack ending the one executable segment that
/// holds instruction sections.
pub fn find_pool(image: &crate::image::Image, data: &[u8]) -> Option<Pool> {
    let executable: Vec<&crate::image::Segment> = image.segments.iter()
        .filter(|segment| segment.initprot & 4 != 0 && segment.filesize != 0
                && segment.sections.iter().any(|section| section.flags & crate::image::INSTRUCTIONS != 0 && section.size != 0))
        .collect();
    let [segment] = executable[..] else { return None };
    if segment.initprot & 2 != 0 || segment.flags != 0 {
        return None;
    }
    let used = segment.sections.iter().map(|section| u128::from(section.addr) + u128::from(section.size)).max()?;
    let file_end = u128::from(segment.vmaddr) + u128::from(segment.filesize);
    let start = (used + GUARD_BYTES as u128).div_ceil(ALIGN as u128) * ALIGN as u128;
    if start >= file_end {
        return None;
    }
    let tail = u128::from(segment.fileoff) + used.checked_sub(u128::from(segment.vmaddr))?;
    let end = u128::from(segment.fileoff) + u128::from(segment.filesize);
    if data.get(tail as usize..end as usize).is_none_or(|bytes| bytes.iter().any(|&byte| byte != 0)) {
        return None;
    }
    for region in [image.code_signature, image.chained_fixups].into_iter().flatten() {
        if u128::from(region.offset) < end && u128::from(segment.fileoff) < u128::from(region.offset) + u128::from(region.size) {
            return None;
        }
    }
    let size = (file_end - start) / 4 * 4;
    if size == 0 {
        return None;
    }
    Some(Pool {
        segment: segment.name.clone(),
        vmaddr: start as u64,
        fileoff: (u128::from(segment.fileoff) + start - u128::from(segment.vmaddr)) as u64,
        size: size as u64,
    })
}

/// Whether a section name is non-code metadata, unwind/LSDA, stub stride table, or FIPS seal.
#[inline]
pub fn is_excluded_slack_section_name(name: &str) -> bool {
    matches!(
        name,
        "__unwind_info"
            | "__eh_frame"
            | "__gcc_except_tab"
            | "__const"
            | "__cstring"
            | "__objc_methname"
            | "__objc_classname"
            | "__objc_methtype"
            | "__stubs"
            | "__auth_stubs"
            | "__objc_stubs"
            | "__selector_stubs"
            | "__fips_hmacs"
    )
}

/// Multi-section zero-slack pool harvester for a standalone Mach-O image.
///
/// Harvests:
/// 1. The primary segment-tail pool (`find_pool`, placed first so existing layouts keep identical VAs
///    until the tail slack fills or falls outside `±128 MiB`), followed by
/// 2. Proven-unreachable aligned trailing zero slack inside regular executable code sections
///    (`S_REGULAR` + `S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS`, strictly excluding
///    `__unwind_info`, `__eh_frame`, stub tables, data sections, `LC_DATA_IN_CODE`, and decoded
///    jump tables) plus contiguous all-zero inter-section padding inside the same non-writable
///    `VM_PROT_EXECUTE` segment within `CodeDirectory` `code_limit`.
pub fn find_multi_section_pools(
    image: &crate::image::Image,
    proof: &crate::proof::Proof,
    data: &[u8],
) -> Vec<(Pool, Option<String>)> {
    let mut out: Vec<(Pool, Option<String>)> = Vec::new();
    let executable: Vec<&crate::image::Segment> = image
        .segments
        .iter()
        .filter(|segment| {
            segment.initprot & 4 != 0
                && segment.initprot & 2 == 0
                && segment.flags == 0
                && segment.filesize != 0
                && segment
                    .sections
                    .iter()
                    .any(|s| s.flags & crate::image::INSTRUCTIONS != 0 && s.size != 0)
        })
        .collect();
    let [segment] = executable[..] else { return out };

    let seg_end_fileoff = match segment.fileoff.checked_add(segment.filesize) {
        Some(end) if (end as usize) <= data.len() => end,
        _ => return out,
    };
    for region in [image.code_signature, image.chained_fixups].into_iter().flatten() {
        if u128::from(region.offset) < u128::from(seg_end_fileoff)
            && u128::from(segment.fileoff) < u128::from(region.offset) + u128::from(region.size)
        {
            return out;
        }
    }
    let code_limit = image.code_signature.map_or(data.len() as u64, |r| r.offset);
    if seg_end_fileoff > code_limit {
        return out;
    }

    let primary = find_pool(image, data);
    let primary_start_fileoff = primary.as_ref().map(|p| p.fileoff);
    if let Some(p) = primary {
        out.push((p, None));
    }

    // Never harvest inside __text if image carries an un-resealed __fips_hmacs section.
    let has_fips_hmac = image
        .segments
        .iter()
        .flat_map(|s| &s.sections)
        .any(|s| s.name == "__fips_hmacs");

    let mut sections: Vec<&crate::image::Section> = segment.sections.iter().collect();
    sections.sort_by_key(|s| (s.offset, s.addr));

    // Pre-compute max proven instruction fileoff+4 per section and jump-table bounds.
    let mut table_va_ends: Vec<(u64, u64)> = Vec::new();
    for t in &proof.tables {
        let bytes = (t.targets.len() as u64).saturating_mul(4);
        if bytes > 0 {
            table_va_ends.push((t.table, t.table.saturating_add(bytes)));
        }
    }

    for (idx, sec) in sections.iter().enumerate() {
        let is_regular_code = (sec.flags & crate::image::INSTRUCTIONS) != 0
            && !sec.zero_fill()
            && (sec.flags & 0xFF) == 0
            && sec.size >= 4
            && (sec.addr & 3) == 0
            && (sec.offset & 3) == 0
            && !is_excluded_slack_section_name(&sec.name)
            && !(has_fips_hmac && sec.name == "__text");
        if !is_regular_code {
            continue;
        }

        // Candidate window starts at `sec.offset` and ends at the next section's start (or segment tail / primary pool start).
        let mut window_end_fileoff = sections
            .get(idx + 1)
            .map_or(seg_end_fileoff, |next| next.offset.min(seg_end_fileoff));
        if let Some(pstart) = primary_start_fileoff {
            if window_end_fileoff > pstart && sec.offset < pstart {
                // Stop before primary pool (subtracting GUARD_BYTES is unneeded since primary already starts after last section + GUARD_BYTES).
                window_end_fileoff = window_end_fileoff.min(pstart);
            }
        }
        window_end_fileoff = window_end_fileoff.min(code_limit);
        if window_end_fileoff <= sec.offset {
            continue;
        }

        // Determine the highest used file offset inside `[sec.offset, window_end_fileoff)`:
        let mut used_fileoff = sec.offset;

        // 1. Proven reachable instructions inside `sec`
        let sec_va_end = sec.addr.saturating_add(sec.size);
        for (insn_idx, va) in proof.insns.iter() {
            if va >= sec.addr && va < sec_va_end && proof.code[insn_idx].is_some() {
                let foff_end = proof.insns.offset(insn_idx).saturating_add(4);
                if foff_end > used_fileoff {
                    used_fileoff = foff_end;
                }
            }
        }

        // 2. LC_DATA_IN_CODE entries overlapping `[sec.offset, window_end_fileoff)`
        for &(doff, dlen, _) in &image.data_in_code {
            let dend = doff.saturating_add(dlen);
            if doff < window_end_fileoff && dend > sec.offset && dend > used_fileoff {
                used_fileoff = dend.min(window_end_fileoff);
            }
        }

        // 3. Decoded jump tables overlapping `[sec.addr, sec.addr + (window_end_fileoff - sec.offset))`
        let window_va_end = sec.addr.saturating_add(window_end_fileoff - sec.offset);
        for &(tlo, thi) in &table_va_ends {
            if tlo < window_va_end && thi > sec.addr {
                let toff_end = sec.offset.saturating_add(thi.min(window_va_end) - sec.addr);
                if toff_end > used_fileoff {
                    used_fileoff = toff_end;
                }
            }
        }

        // 4. Last non-zero byte inside `data[sec.offset..window_end_fileoff]`
        let slice = &data[sec.offset as usize..window_end_fileoff as usize];
        if let Some(last_nz) = slice.iter().rposition(|&b| b != 0) {
            let nz_end = sec.offset + last_nz as u64 + 1;
            if nz_end > used_fileoff {
                used_fileoff = nz_end;
            }
        }

        let start = ((used_fileoff + GUARD_BYTES) + ALIGN - 1) & !(ALIGN - 1);
        let end = window_end_fileoff & !3;
        if start >= end || (end - start) < 4 {
            continue;
        }
        if data[start as usize..end as usize].iter().any(|&b| b != 0) {
            continue;
        }
        let vmaddr = segment.vmaddr + (start - segment.fileoff);
        if (vmaddr & 3) != 0 {
            continue;
        }
        out.push((
            Pool {
                segment: segment.name.clone(),
                vmaddr,
                fileoff: start,
                size: end - start,
            },
            Some(sec.name.clone()),
        ));
    }

    out
}

/// An unresolved transfer with a live reservation, as `islands.exclusive_analysis` reports it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LiveEscape {
    pub va: u64,
    pub reason: &'static str,
    pub target: Option<i128>,
}

/// Addresses inside a load-exclusive/store-exclusive interval, and the escapes.
#[derive(Debug, Clone)]
pub struct LiveExclusive {
    pub live: HashSet<u64>,
    pub escapes: Vec<LiveEscape>,
}

/// `islands.exclusive_analysis` over a proof (reference whole-image mode).
pub fn exclusive_live(proof: &crate::proof::Proof) -> LiveExclusive {
    use crate::a64::{branch_target, Exclusive, Flow};
    let insns = &proof.insns;
    let jumps: HashMap<u64, &Vec<i128>> = proof.tables.iter().map(|table| (table.dispatch, &table.targets)).collect();
    let mut work: Vec<(i128, u64)> = insns.iter()
        .filter(|&(index, _)| proof.code[index].is_some() && insns.seen(index).exclusive() == Exclusive::Load)
        .map(|(_, pc)| (i128::from(pc) + 4, pc))
        .collect();
    let (mut live, mut escaped) = (HashSet::new(), BTreeSet::new());
    while let Some((pc, source)) = work.pop() {
        let index = u64::try_from(pc).ok().and_then(|pc| insns.index(pc)).filter(|&index| proof.code[index].is_some());
        let Some(index) = index else {
            escaped.insert(LiveEscape { va: source, reason: "leaves proven instruction domain", target: Some(pc) });
            continue;
        };
        let address = pc as u64;
        if !live.insert(address) {
            continue;
        }
        let (word, seen) = (insns.word(index), insns.seen(index));
        if seen.exclusive() == Exclusive::End {
            continue;
        }
        let flow = seen.flow();
        match flow {
            Flow::Call => {
                work.push((branch_target(word, address, flow).into(), address));
                work.push((pc + 4, address));
            }
            Flow::IndirectCall => {
                escaped.insert(LiveEscape { va: address, reason: "unresolved call with live reservation", target: None });
                work.push((pc + 4, address));
            }
            Flow::Stop | Flow::Udf => {
                escaped.insert(LiveEscape { va: address, reason: "return with live reservation", target: None });
            }
            Flow::Indirect => match jumps.get(&address) {
                Some(targets) => work.extend(targets.iter().map(|&target| (target, address))),
                None => {
                    escaped.insert(LiveEscape { va: address, reason: "unknown indirect branch with live reservation", target: None });
                }
            },
            Flow::Branch => work.push((branch_target(word, address, flow).into(), address)),
            Flow::Conditional | Flow::CompareBranch => {
                work.push((branch_target(word, address, flow).into(), address));
                work.push((pc + 4, address));
            }
            _ => work.push((pc + 4, address)),
        }
    }
    let mut escapes: Vec<LiveEscape> = escaped.into_iter().collect();
    escapes.sort_by(|a, b| (a.va, a.reason, a.target.unwrap_or(-1)).cmp(&(b.va, b.reason, b.target.unwrap_or(-1))));
    LiveExclusive { live, escapes }
}

/* =========================================================================
 * Fine-Grained Call-Graph (Tarjan SCC + CFL/IFDS Summary) Exclusive Analysis
 * ========================================================================= */

#[derive(Debug, Clone)]
pub struct CallGraphExclusive {
    /// Instructions directly inside an active `LDXR..STXR/CLREX` interval (local, post-call continuation, or incoming).
    pub live: HashSet<u64>,
    /// Functions that execute a direct call or inter-function tail jump while holding a live reservation `(a)`.
    pub calls_under_live_exclusive: BTreeSet<u64>,
    /// Transitive closure (over direct call graph / SCCs) of callees reachable while a caller holds a live reservation `(a)`.
    pub reachable_under_live_exclusive: BTreeSet<u64>,
    /// Functions with at least one path from a locally established (or callee-returned) reservation to `RET` without `STXR/CLREX` `(b)`.
    pub may_return_live_exclusive: BTreeSet<u64>,
    /// Subset of `RET` instructions whose open reservation came solely from a locally-paired LL/SC early-abort path with zero caller `STXR` consumers.
    pub abandoned_early_exit_returns: BTreeSet<u64>,
    /// Diagnostic escape records (live returns, indirect calls/branches, or leaving proven domain).
    pub escapes: Vec<LiveEscape>,
    /// True iff an active exclusive interval encountered `BLR`, unknown `BR`, or left proven function-owned code `(c)`.
    pub whole_image_fallback: bool,
    pub fallback_reason: Option<&'static str>,
    /// Sorted half-open function atoms `(start_va, end_va)`.
    pub functions: Vec<(u64, u64)>,
    /// Number of Tarjan Strongly Connected Components in the direct call graph.
    pub scc_count: usize,
    /// Number of non-trivial (self-recursive or mutually recursive) SCCs in the direct call graph.
    pub recursive_scc_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteExclusiveBlock {
    InsideLiveInterval,
    ReachableUnderLiveExclusive,
    WholeImageFallback,
}

impl SiteExclusiveBlock {
    pub const fn reason_str(self) -> &'static str {
        match self {
            SiteExclusiveBlock::InsideLiveInterval => "inside_exclusive_sequence",
            SiteExclusiveBlock::ReachableUnderLiveExclusive => "reachable_under_live_exclusive",
            SiteExclusiveBlock::WholeImageFallback => "unresolved_exclusive_state_escape",
        }
    }
}

impl CallGraphExclusive {
    /// Find the declared function atom owning `va`.
    #[inline]
    pub fn owner_of(&self, va: u64) -> Option<u64> {
        let pos = self.functions.partition_point(|&(start, _)| start <= va);
        if pos == 0 {
            return None;
        }
        let (start, end) = self.functions[pos - 1];
        (va < end).then_some(start)
    }

    /// Precise site-level island blocking decision:
    /// - If `whole_image_fallback` is set (`BLR`/`BR` or unowned transfer inside an active reservation),
    ///   conservatively blocks every island in the image.
    /// - Otherwise blocks ONLY sites inside `live` or owned by a function in `reachable_under_live_exclusive`.
    #[inline]
    pub fn site_block(&self, site_va: u64) -> Option<SiteExclusiveBlock> {
        if self.live.contains(&site_va) {
            return Some(SiteExclusiveBlock::InsideLiveInterval);
        }
        if self.whole_image_fallback {
            return Some(SiteExclusiveBlock::WholeImageFallback);
        }
        if let Some(func) = self.owner_of(site_va) {
            if self.reachable_under_live_exclusive.contains(&func) {
                return Some(SiteExclusiveBlock::ReachableUnderLiveExclusive);
            }
        }
        None
    }

    #[inline]
    pub fn is_blocked(&self, site_va: u64) -> bool {
        self.site_block(site_va).is_some()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CgExcl { None, Load, Store, Clear }
impl CgExcl {
    #[inline] const fn is_end(self) -> bool { matches!(self, CgExcl::Store | CgExcl::Clear) }
    #[inline] const fn from_end_word(w: u32) -> Self {
        if (w & 0x3FE0_7C00) == 0x0800_7C00 || (w & 0xBFE0_0000) == 0x8820_0000 {
            CgExcl::Store
        } else {
            CgExcl::Clear
        }
    }
}

#[derive(Clone)]
enum CgFlow {
    Fallthrough, DirectCall(i128), IndirectCall, Stop,
    DirectBranch(i128), CondBranch(i128), JumpTable(Vec<i128>), UnknownIndirectBranch,
}
struct CgInsn { excl: CgExcl, flow: CgFlow }

fn tarjan_sccs(nodes: &[u64], edges: &BTreeMap<u64, BTreeSet<u64>>) -> (usize, usize) {
    struct Env<'a> {
        edges: &'a BTreeMap<u64, BTreeSet<u64>>, index: usize,
        indices: HashMap<u64, usize>, lowlink: HashMap<u64, usize>,
        stack: Vec<u64>, on_stack: HashSet<u64>, scc_count: usize, recursive_count: usize,
    }
    fn strong(v: u64, env: &mut Env<'_>) {
        let idx = env.index; env.index += 1;
        env.indices.insert(v, idx); env.lowlink.insert(v, idx);
        env.stack.push(v); env.on_stack.insert(v);
        if let Some(succs) = env.edges.get(&v) {
            for &w in succs {
                if !env.indices.contains_key(&w) {
                    strong(w, env);
                    let lw = env.lowlink[&w];
                    let lv = env.lowlink.get_mut(&v).unwrap();
                    if lw < *lv { *lv = lw; }
                } else if env.on_stack.contains(&w) {
                    let iw = env.indices[&w];
                    let lv = env.lowlink.get_mut(&v).unwrap();
                    if iw < *lv { *lv = iw; }
                }
            }
        }
        if env.lowlink[&v] == env.indices[&v] {
            let mut m = Vec::new();
            while let Some(w) = env.stack.pop() {
                env.on_stack.remove(&w); m.push(w);
                if w == v { break; }
            }
            env.scc_count += 1;
            if m.len() > 1 || env.edges.get(&v).is_some_and(|s| s.contains(&v)) { env.recursive_count += 1; }
        }
    }
    let mut env = Env {
        edges, index: 0, indices: HashMap::with_capacity(nodes.len()),
        lowlink: HashMap::with_capacity(nodes.len()), stack: Vec::new(),
        on_stack: HashSet::new(), scc_count: 0, recursive_count: 0,
    };
    for &n in nodes { if !env.indices.contains_key(&n) { strong(n, &mut env); } }
    (env.scc_count, env.recursive_count)
}

fn run_callgraph_exclusive(insns: &HashMap<u64, CgInsn>, functions: Vec<(u64, u64)>) -> CallGraphExclusive {
    let owner_of = |va: u64| -> Option<u64> {
        let pos = functions.partition_point(|&(s, _)| s <= va);
        if pos == 0 { return None; }
        let (s, e) = functions[pos - 1];
        (va < e).then_some(s)
    };
    let fn_nodes: Vec<u64> = functions.iter().map(|&(s, _)| s).collect();
    let fn_set: HashSet<u64> = fn_nodes.iter().copied().collect();
    let mut direct_edges: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut load_pcs: Vec<u64> = Vec::new();
    for (&pc, insn) in insns {
        if insn.excl == CgExcl::Load { load_pcs.push(pc); }
        let Some(src_fn) = owner_of(pc) else { continue };
        let mut add = |t: i128| {
            if let Some(dst_fn) = u64::try_from(t).ok().filter(|a| insns.contains_key(a)).and_then(owner_of) {
                if matches!(insn.flow, CgFlow::DirectCall(_)) || dst_fn != src_fn {
                    direct_edges.entry(src_fn).or_default().insert(dst_fn);
                }
            }
        };
        match &insn.flow {
            CgFlow::DirectCall(t) | CgFlow::DirectBranch(t) => add(*t),
            CgFlow::CondBranch(t) => { add(*t); add(i128::from(pc) + 4); }
            CgFlow::JumpTable(ts) => { for &t in ts { add(t); } }
            CgFlow::Fallthrough | CgFlow::IndirectCall => add(i128::from(pc) + 4),
            CgFlow::Stop | CgFlow::UnknownIndirectBranch => {}
        }
    }
    load_pcs.sort_unstable();
    let (scc_count, recursive_scc_count) = tarjan_sccs(&fn_nodes, &direct_edges);
    if load_pcs.is_empty() {
        return CallGraphExclusive {
            live: HashSet::new(), calls_under_live_exclusive: BTreeSet::new(),
            reachable_under_live_exclusive: BTreeSet::new(), may_return_live_exclusive: BTreeSet::new(),
            abandoned_early_exit_returns: BTreeSet::new(), escapes: Vec::new(),
            whole_image_fallback: false, fallback_reason: None, functions, scc_count, recursive_scc_count,
        };
    }
    if functions.is_empty() || load_pcs.iter().any(|&pc| owner_of(pc).is_none()) {
        let mut work: Vec<(i128, u64)> = load_pcs.iter().map(|&pc| (i128::from(pc) + 4, pc)).collect();
        let (mut live, mut escaped) = (HashSet::new(), BTreeSet::new());
        while let Some((pc, source)) = work.pop() {
            let Some((addr, insn)) = u64::try_from(pc).ok().and_then(|a| insns.get(&a).map(|i| (a, i))) else {
                escaped.insert(LiveEscape { va: source, reason: "leaves proven instruction domain", target: Some(pc) });
                continue;
            };
            if !live.insert(addr) || insn.excl.is_end() { continue; }
            match &insn.flow {
                CgFlow::DirectCall(t) => { work.push((*t, addr)); work.push((pc + 4, addr)); }
                CgFlow::IndirectCall => {
                    escaped.insert(LiveEscape { va: addr, reason: "unresolved call with live reservation", target: None });
                    work.push((pc + 4, addr));
                }
                CgFlow::Stop => { escaped.insert(LiveEscape { va: addr, reason: "return with live reservation", target: None }); }
                CgFlow::UnknownIndirectBranch => { escaped.insert(LiveEscape { va: addr, reason: "unknown indirect branch with live reservation", target: None }); }
                CgFlow::JumpTable(ts) => work.extend(ts.iter().map(|&t| (t, addr))),
                CgFlow::DirectBranch(t) => work.push((*t, addr)),
                CgFlow::CondBranch(t) => { work.push((*t, addr)); work.push((pc + 4, addr)); }
                CgFlow::Fallthrough => work.push((pc + 4, addr)),
            }
        }
        let mut escapes: Vec<LiveEscape> = escaped.into_iter().collect();
        escapes.sort_by(|a, b| (a.va, a.reason, a.target.unwrap_or(-1)).cmp(&(b.va, b.reason, b.target.unwrap_or(-1))));
        let fb = !escapes.is_empty();
        return CallGraphExclusive {
            live, calls_under_live_exclusive: BTreeSet::new(), reachable_under_live_exclusive: BTreeSet::new(),
            may_return_live_exclusive: BTreeSet::new(), abandoned_early_exit_returns: BTreeSet::new(), escapes,
            whole_image_fallback: fb,
            fallback_reason: fb.then_some(if functions.is_empty() { "missing_function_starts" } else { "load_outside_declared_function" }),
            functions, scc_count, recursive_scc_count,
        };
    }

    let mut loads_by_fn: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut calls_by_fn: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for &pc in &load_pcs { if let Some(f) = owner_of(pc) { loads_by_fn.entry(f).or_default().push(pc); } }
    for (&pc, insn) in insns {
        if let CgFlow::DirectCall(t) = insn.flow {
            if let (Some(c), Some( target_fn )) = (owner_of(pc), u64::try_from(t).ok().filter(|a| insns.contains_key(a)).and_then(owner_of)) {
                calls_by_fn.entry(c).or_default().push((pc, target_fn));
            }
        }
    }

    // Pre-analysis A: Locally-paired LL/SC loads (`LDXR` reaching local `StoreExclusive` inside same function without indirect escape).
    let mut locally_paired_loads: HashSet<u64> = HashSet::new();
    for &ld_pc in &load_pcs {
        let Some(f) = owner_of(ld_pc) else { continue };
        let (mut work, mut visited, mut saw_store, mut clean) = (vec![i128::from(ld_pc) + 4], HashSet::new(), false, true);
        while let Some(pc) = work.pop() {
            let Some((addr, insn)) = u64::try_from(pc).ok().and_then(|a| insns.get(&a).map(|i| (a, i))) else { clean = false; continue; };
            if owner_of(addr) != Some(f) { clean = false; continue; }
            if !visited.insert(addr) { continue; }
            match insn.excl {
                CgExcl::Store => { saw_store = true; continue; }
                CgExcl::Clear | CgExcl::Load => continue,
                CgExcl::None => {}
            }
            match &insn.flow {
                CgFlow::Stop => {}
                CgFlow::DirectCall(t) => {
                    if u64::try_from(*t).ok().filter(|a| insns.contains_key(a)).and_then(owner_of).is_none() { clean = false; }
                    work.push(pc + 4);
                }
                CgFlow::IndirectCall | CgFlow::UnknownIndirectBranch => clean = false,
                CgFlow::DirectBranch(t) => work.push(*t),
                CgFlow::CondBranch(t) => { work.push(*t); work.push(pc + 4); }
                CgFlow::JumpTable(ts) => work.extend(ts.iter().copied()),
                CgFlow::Fallthrough => work.push(pc + 4),
            }
        }
        if saw_store && clean { locally_paired_loads.insert(ld_pc); }
    }

    // Pre-analysis B: O(V + E) backward reachability to any unpaired `StoreExclusive`.
    let (mut rev_edges, mut reaches_stxr, mut bwd_work, mut ind_pcs, mut any_store) =
        (HashMap::<u64, Vec<u64>>::new(), HashSet::<u64>::new(), Vec::new(), Vec::new(), false);
    for (&pc, insn) in insns {
        match insn.excl {
            CgExcl::Store => { any_store = true; if reaches_stxr.insert(pc) { bwd_work.push(pc); } continue; }
            CgExcl::Load | CgExcl::Clear => continue,
            CgExcl::None => {}
        }
        if matches!(insn.flow, CgFlow::IndirectCall | CgFlow::UnknownIndirectBranch) { ind_pcs.push(pc); }
        let mut add_fwd = |t: i128| {
            if let Some(tva) = u64::try_from(t).ok().filter(|a| insns.contains_key(a) && owner_of(*a).is_some()) {
                rev_edges.entry(tva).or_default().push(pc);
            }
        };
        match &insn.flow {
            CgFlow::Stop | CgFlow::UnknownIndirectBranch => {}
            CgFlow::Fallthrough | CgFlow::IndirectCall => add_fwd(i128::from(pc) + 4),
            CgFlow::DirectBranch(t) => add_fwd(*t),
            CgFlow::CondBranch(t) | CgFlow::DirectCall(t) => { add_fwd(*t); add_fwd(i128::from(pc) + 4); }
            CgFlow::JumpTable(ts) => { for &t in ts { add_fwd(t); } }
        }
    }
    let mut had_entry_unpaired = false;
    if any_store {
        while let Some(v) = bwd_work.pop() {
            if !had_entry_unpaired && fn_set.contains(&v) {
                had_entry_unpaired = true;
                for &ipc in &ind_pcs { if reaches_stxr.insert(ipc) { bwd_work.push(ipc); } }
            }
            if let Some(preds) = rev_edges.get(&v) {
                for &p in preds { if reaches_stxr.insert(p) { bwd_work.push(p); } }
            }
        }
    }
    let post_call_reaches_stxr = |call_pc: u64| -> bool {
        let Ok(ret_pc) = u64::try_from(i128::from(call_pc) + 4) else { return true; };
        !insns.contains_key(&ret_pc) || owner_of(ret_pc).is_none() || reaches_stxr.contains(&ret_pc)
    };
    let all_local_paired = |f: u64| -> bool {
        loads_by_fn.get(&f).is_some_and(|lds| !lds.is_empty() && lds.iter().all(|pc| locally_paired_loads.contains(pc)))
    };

    let (mut may_return_live, mut unpaired_ret_fns, mut abandoned_exits) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let (mut calls_under_live, mut reachable_under_live, mut preserves_in) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let (mut live_all, mut escaped, mut whole_image_fallback, mut fallback_reason) =
        (HashSet::new(), BTreeSet::new(), false, None::<&'static str>);
    let set_fb = |flag: &mut bool, slot: &mut Option<&'static str>, why: &'static str| {
        *flag = true; if slot.is_none() { *slot = Some(why); }
    };

    loop {
        let prev = (may_return_live.len(), unpaired_ret_fns.len(), abandoned_exits.len(),
                    calls_under_live.len(), reachable_under_live.len(), preserves_in.len(), whole_image_fallback);
        live_all.clear(); abandoned_exits.clear();
        let seeds_caller = |cp: u64, ce: u64, unp: &BTreeSet<u64>, mr: &BTreeSet<u64>| {
            mr.contains(&ce) && (unp.contains(&ce) || post_call_reaches_stxr(cp))
        };
        let mut active_fns: BTreeSet<u64> = loads_by_fn.keys().copied().collect();
        for (&caller, cs) in &calls_by_fn {
            if cs.iter().any(|&(cp, ce)| seeds_caller(cp, ce, &unpaired_ret_fns, &may_return_live)) {
                active_fns.insert(caller);
            }
        }
        for f in active_fns {
            let mut work: Vec<(i128, u64, bool)> = Vec::new();
            if let Some(lds) = loads_by_fn.get(&f) {
                for &ld in lds { work.push((i128::from(ld) + 4, ld, !locally_paired_loads.contains(&ld))); }
            }
            if let Some(cs) = calls_by_fn.get(&f) {
                for &(cp, ce) in cs {
                    if seeds_caller(cp, ce, &unpaired_ret_fns, &may_return_live) { work.push((i128::from(cp) + 4, cp, true)); }
                }
            }
            let mut visited: HashSet<(u64, bool)> = HashSet::new();
            while let Some((pc, source, unp)) = work.pop() {
                let Some((addr, insn)) = u64::try_from(pc).ok().and_then(|a| insns.get(&a).map(|i| (a, i))) else {
                    escaped.insert(LiveEscape { va: source, reason: "leaves proven instruction domain", target: Some(pc) });
                    set_fb(&mut whole_image_fallback, &mut fallback_reason, "leaves_proven_instruction_domain"); continue;
                };
                let Some(cur_owner) = owner_of(addr) else {
                    escaped.insert(LiveEscape { va: source, reason: "leaves proven instruction domain", target: Some(pc) });
                    set_fb(&mut whole_image_fallback, &mut fallback_reason, "leaves_declared_function_domain"); continue;
                };
                if cur_owner != f {
                    calls_under_live.insert(f); reachable_under_live.insert(cur_owner);
                    if addr != cur_owner { set_fb(&mut whole_image_fallback, &mut fallback_reason, "mid_function_tail_transfer_under_live_exclusive"); }
                    else if preserves_in.contains(&cur_owner) { may_return_live.insert(f); unpaired_ret_fns.insert(f); }
                    continue;
                }
                if !visited.insert((addr, unp)) { continue; }
                live_all.insert(addr);
                if insn.excl.is_end() { continue; }
                match &insn.flow {
                    CgFlow::DirectCall(t) => {
                        if let Some((tva, cfn)) = u64::try_from(*t).ok().filter(|a| insns.contains_key(a)).and_then(|a| owner_of(a).map(|o| (a, o))) {
                            calls_under_live.insert(f); reachable_under_live.insert(cfn);
                            if tva != cfn && !fn_set.contains(&tva) { set_fb(&mut whole_image_fallback, &mut fallback_reason, "mid_function_call_under_live_exclusive"); }
                        } else {
                            escaped.insert(LiveEscape { va: addr, reason: "leaves proven instruction domain", target: Some(*t) });
                            set_fb(&mut whole_image_fallback, &mut fallback_reason, "direct_call_outside_proven_code");
                        }
                        work.push((pc + 4, addr, unp));
                    }
                    CgFlow::IndirectCall => {
                        escaped.insert(LiveEscape { va: addr, reason: "unresolved call with live reservation", target: None });
                        set_fb(&mut whole_image_fallback, &mut fallback_reason, "indirect_call_under_live_exclusive");
                        work.push((pc + 4, addr, unp));
                    }
                    CgFlow::Stop => {
                        may_return_live.insert(f);
                        let caller_consumes = calls_by_fn.values().flatten().any(|&(cp, ce)| ce == f && post_call_reaches_stxr(cp));
                        if !unp && all_local_paired(f) && !caller_consumes {
                            abandoned_exits.insert(addr);
                        } else {
                            unpaired_ret_fns.insert(f);
                            escaped.insert(LiveEscape { va: addr, reason: "return with live reservation", target: None });
                        }
                    }
                    CgFlow::UnknownIndirectBranch => {
                        escaped.insert(LiveEscape { va: addr, reason: "unknown indirect branch with live reservation", target: None });
                        set_fb(&mut whole_image_fallback, &mut fallback_reason, "indirect_branch_under_live_exclusive");
                    }
                    CgFlow::JumpTable(ts) => { for &t in ts { work.push((t, addr, unp)); } }
                    CgFlow::DirectBranch(t) => work.push((*t, addr, unp)),
                    CgFlow::CondBranch(t) => { work.push((*t, addr, unp)); work.push((pc + 4, addr, unp)); }
                    CgFlow::Fallthrough => work.push((pc + 4, addr, unp)),
                }
            }
        }
        let cur_reach: Vec<u64> = reachable_under_live.iter().copied().collect();
        for g in cur_reach {
            let (mut work, mut visited) = (vec![(i128::from(g), g)], HashSet::new());
            while let Some((pc, source)) = work.pop() {
                let Some((addr, insn)) = u64::try_from(pc).ok().and_then(|a| insns.get(&a).map(|i| (a, i))) else {
                    escaped.insert(LiveEscape { va: source, reason: "leaves proven instruction domain", target: Some(pc) });
                    set_fb(&mut whole_image_fallback, &mut fallback_reason, "leaves_proven_instruction_domain"); continue;
                };
                let Some(cur_owner) = owner_of(addr) else {
                    escaped.insert(LiveEscape { va: source, reason: "leaves proven instruction domain", target: Some(pc) });
                    set_fb(&mut whole_image_fallback, &mut fallback_reason, "leaves_declared_function_domain"); continue;
                };
                if cur_owner != g {
                    calls_under_live.insert(g); reachable_under_live.insert(cur_owner);
                    if addr != cur_owner { set_fb(&mut whole_image_fallback, &mut fallback_reason, "mid_function_tail_transfer_under_live_exclusive"); }
                    else if preserves_in.contains(&cur_owner) { preserves_in.insert(g); }
                    continue;
                }
                if !visited.insert(addr) { continue; }
                live_all.insert(addr);
                if insn.excl.is_end() { continue; }
                match &insn.flow {
                    CgFlow::DirectCall(t) => {
                        if let Some((tva, cfn)) = u64::try_from(*t).ok().filter(|a| insns.contains_key(a)).and_then(|a| owner_of(a).map(|o| (a, o))) {
                            calls_under_live.insert(g); reachable_under_live.insert(cfn);
                            if tva != cfn && !fn_set.contains(&tva) { set_fb(&mut whole_image_fallback, &mut fallback_reason, "mid_function_call_under_live_exclusive"); }
                        } else {
                            escaped.insert(LiveEscape { va: addr, reason: "leaves proven instruction domain", target: Some(*t) });
                            set_fb(&mut whole_image_fallback, &mut fallback_reason, "direct_call_outside_proven_code");
                        }
                        work.push((pc + 4, addr));
                    }
                    CgFlow::IndirectCall => {
                        escaped.insert(LiveEscape { va: addr, reason: "unresolved call with live reservation", target: None });
                        set_fb(&mut whole_image_fallback, &mut fallback_reason, "indirect_call_under_live_exclusive");
                        work.push((pc + 4, addr));
                    }
                    CgFlow::Stop => { preserves_in.insert(g); }
                    CgFlow::UnknownIndirectBranch => {
                        escaped.insert(LiveEscape { va: addr, reason: "unknown indirect branch with live reservation", target: None });
                        set_fb(&mut whole_image_fallback, &mut fallback_reason, "indirect_branch_under_live_exclusive");
                    }
                    CgFlow::JumpTable(ts) => { for &t in ts { work.push((t, addr)); } }
                    CgFlow::DirectBranch(t) => work.push((*t, addr)),
                    CgFlow::CondBranch(t) => { work.push((*t, addr)); work.push((pc + 4, addr)); }
                    CgFlow::Fallthrough => work.push((pc + 4, addr)),
                }
            }
        }
        let next = (may_return_live.len(), unpaired_ret_fns.len(), abandoned_exits.len(),
                    calls_under_live.len(), reachable_under_live.len(), preserves_in.len(), whole_image_fallback);
        if next == prev { break; }
    }
    let mut escapes: Vec<LiveEscape> = escaped.into_iter().collect();
    escapes.sort_by(|a, b| (a.va, a.reason, a.target.unwrap_or(-1)).cmp(&(b.va, b.reason, b.target.unwrap_or(-1))));
    CallGraphExclusive {
        live: live_all, calls_under_live_exclusive: calls_under_live,
        reachable_under_live_exclusive: reachable_under_live, may_return_live_exclusive: may_return_live,
        abandoned_early_exit_returns: abandoned_exits, escapes, whole_image_fallback, fallback_reason,
        functions, scc_count, recursive_scc_count,
    }
}

pub fn build_function_bounds(starts: &BTreeSet<u64>, section_spans: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let starts_vec: Vec<u64> = starts.iter().copied().collect();
    let mut bounds = Vec::with_capacity(starts_vec.len());
    for (i, &start) in starts_vec.iter().enumerate() {
        let Some(&(_, sec_end)) = section_spans.iter().find(|&&(lo, hi)| start >= lo && start < hi) else { continue };
        let end = starts_vec.get(i + 1).copied().unwrap_or(sec_end).min(sec_end);
        if start < end { bounds.push((start, end)); }
    }
    bounds
}

pub fn exclusive_callgraph(proof: &crate::proof::Proof) -> CallGraphExclusive {
    use crate::a64::{branch_target, Exclusive, Flow as AFlow};
    let insns_ref = &proof.insns;
    let jumps: HashMap<u64, &Vec<i128>> = proof.tables.iter().map(|t| (t.dispatch, &t.targets)).collect();
    let mut map: HashMap<u64, CgInsn> = HashMap::new();
    for (idx, pc) in insns_ref.iter() {
        if proof.code[idx].is_none() { continue; }
        let (word, seen) = (insns_ref.word(idx), insns_ref.seen(idx));
        let excl = match seen.exclusive() {
            Exclusive::Load => CgExcl::Load,
            Exclusive::End => CgExcl::from_end_word(word),
            Exclusive::None => CgExcl::None,
        };
        let f = seen.flow();
        let flow = match f {
            AFlow::Call => CgFlow::DirectCall(branch_target(word, pc, f).into()),
            AFlow::IndirectCall => CgFlow::IndirectCall,
            AFlow::Stop | AFlow::Udf => CgFlow::Stop,
            AFlow::Indirect => jumps.get(&pc).map_or(CgFlow::UnknownIndirectBranch, |ts| CgFlow::JumpTable((*ts).clone())),
            AFlow::Branch => CgFlow::DirectBranch(branch_target(word, pc, f).into()),
            AFlow::Conditional | AFlow::CompareBranch => CgFlow::CondBranch(branch_target(word, pc, f).into()),
            _ => CgFlow::Fallthrough,
        };
        map.insert(pc, CgInsn { excl, flow });
    }
    let functions = build_function_bounds(&proof.starts, &insns_ref.section_ranges());
    run_callgraph_exclusive(&map, functions)
}

pub fn exclusive_analysis_callgraph(proven: &HashMap<u64, u32>, fn_starts: &[u64], sec_ranges: &[(u64, u64)]) -> CallGraphExclusive {
    let mut map: HashMap<u64, CgInsn> = HashMap::with_capacity(proven.len());
    for (&pc, &word) in proven {
        let excl = match decode_exclusive(word) {
            ExclusiveOp::LoadExclusive => CgExcl::Load,
            ExclusiveOp::EndExclusive => CgExcl::from_end_word(word),
            ExclusiveOp::None => CgExcl::None,
        };
        let flow = match decode_flow(word, pc) {
            Flow::DirectCall(t) => CgFlow::DirectCall(i128::from(t)),
            Flow::IndirectCall => CgFlow::IndirectCall,
            Flow::ReturnOrStop => CgFlow::Stop,
            Flow::IndirectBranch => CgFlow::UnknownIndirectBranch,
            Flow::DirectBranch(t) => CgFlow::DirectBranch(i128::from(t)),
            Flow::CondBranch(t) => CgFlow::CondBranch(i128::from(t)),
            Flow::Fallthrough => CgFlow::Fallthrough,
        };
        map.insert(pc, CgInsn { excl, flow });
    }
    let starts_set: BTreeSet<u64> = fn_starts.iter().copied().collect();
    let spans: Vec<(u64, u64)> = sec_ranges.iter().map(|&(lo, sz)| (lo, lo.saturating_add(sz))).collect();
    run_callgraph_exclusive(&map, build_function_bounds(&starts_set, &spans))
}

#[cfg(test)]
mod callgraph_and_slack_tests {
    use super::*;

    const RET: u32 = 0xD65F_03C0;
    const CLREX: u32 = 0xD503_3F5F;
    const LDXR_X0_X1: u32 = 0xC85F_7C20;
    const STXR_W2_X0_X1: u32 = 0xC802_7C20;
    const CBNZ_W0_PLUS8: u32 = 0x3500_0040; // cbnz w0, pc+8
    const BLR_X8: u32 = 0xD63F_0100;
    const BR_X8: u32 = 0xD61F_0100;
    const SB: u32 = 0xD503_30FF;
    const CNTVCTSS_X8: u32 = 0xD53B_E0C8;
    const FJCVTZS_W0_D0: u32 = 0x1E7E_0000;

    fn place_fn(map: &mut HashMap<u64, u32>, base: u64, words: &[u32]) {
        for (i, &w) in words.iter().enumerate() {
            map.insert(base + 4 * i as u64, w);
        }
    }

    #[test]
    fn exception_insns_svc_brk_and_stlr_do_not_act_as_unpaired_stxr_consumers() {
        // Real dyld _getpid (0xcd00..0xcd4c) contains `svc #0x80` (0xd4001001) before
        // `0xcd40: ldxr w10, [x9]; cbnz w10, 0xcd4c; stxr wzr, w0, [x9] (0x881f7d20); ret`,
        // while callers/other functions execute `svc #0x80`, `brk #1` (0xd4200020), and `stlr` (0xc89ffd28).
        // Exception instructions are `Exclusive::End` (`CgExcl::Clear`), NEVER unpaired `STXR` consumers!
        let mut map = HashMap::new();
        // 0x1000 (_getpid): svc #0x80; ldxr w10, [x9]; cbnz w10, 0x1010; stxr wzr, w0, [x9]; ret
        place_fn(&mut map, 0x1000, &[0xD400_1001, 0x885F_7D2A, 0x3500_004A, 0x881F_7D20, RET]);
        // 0x1100 (caller with BLR + SVC + STLR + BRK): bl 0x1000; blr x8; stlr x8, [x9]; svc #0x80; brk #1
        let bl_getpid = encode::branch_link(0x1100, 0x1000).unwrap();
        place_fn(&mut map, 0x1100, &[bl_getpid, BLR_X8, 0xC89F_FD28, 0xD400_1001, 0xD420_0020]);
        // 0x1200 (unrelated function with SB and CNTVCTSS_EL0):
        place_fn(&mut map, 0x1200, &[SB, CNTVCTSS_X8, RET]);

        let cg = exclusive_analysis_callgraph(&map, &[0x1000, 0x1100, 0x1200], &[(0x1000, 0x1000)]);
        assert!(!cg.whole_image_fallback, "SVC/BRK/STLR must not trigger fallback: {:?}", cg.fallback_reason);
        assert!(cg.abandoned_early_exit_returns.contains(&0x1010));
        assert!(cg.escapes.is_empty());
        assert_eq!(cg.site_block(0x1200), None);
        assert_eq!(cg.site_block(0x1204), None);
    }

    #[test]
    fn dyld_style_early_return_helper_does_not_block_callers_with_blr_or_unrelated_sb_ecv() {
        // Exact model of dyld __TEXT,__text+0xcd40..0xcd4c (_getpid cache init):
        // fn_atomic (0x1000): ldxr x0, [x1]; cbnz w0, 0x100c; stxr w2, x0, [x1]; ret
        // fn_caller (0x1100): bl 0x1000; blr x8; sb; ret  (no unpaired STXR in caller!)
        // fn_sb     (0x1200): sb; ret
        // fn_ecv    (0x1300): mrs x8, cntvctss_el0; bl 0x1200; ret
        let mut map = HashMap::new();
        place_fn(&mut map, 0x1000, &[LDXR_X0_X1, CBNZ_W0_PLUS8, STXR_W2_X0_X1, RET]);
        let bl_atomic = encode::branch_link(0x1100, 0x1000).unwrap();
        place_fn(&mut map, 0x1100, &[bl_atomic, BLR_X8, SB, RET]);
        place_fn(&mut map, 0x1200, &[SB, RET]);
        let bl_sb = encode::branch_link(0x1304, 0x1200).unwrap();
        place_fn(&mut map, 0x1300, &[CNTVCTSS_X8, bl_sb, RET]);

        let cg = exclusive_analysis_callgraph(
            &map,
            &[0x1000, 0x1100, 0x1200, 0x1300],
            &[(0x1000, 0x1000)],
        );
        assert!(!cg.whole_image_fallback, "unexpected whole-image fallback: {:?}", cg.fallback_reason);
        assert!(cg.may_return_live_exclusive.contains(&0x1000));
        assert!(cg.abandoned_early_exit_returns.contains(&0x100c));
        assert!(!cg.may_return_live_exclusive.contains(&0x1100));
        // Inside fn_atomic diamond (0x1004) IS blocked:
        assert_eq!(cg.site_block(0x1004), Some(SiteExclusiveBlock::InsideLiveInterval));
        // Caller's post-call SB (0x1108) and unrelated SB/ECV (0x1200, 0x1300) are ALL unblocked!
        assert_eq!(cg.site_block(0x1108), None);
        assert_eq!(cg.site_block(0x1200), None);
        assert_eq!(cg.site_block(0x1300), None);
    }

    #[test]
    fn paired_early_return_helper_consumed_by_caller_unpaired_stxr_still_blocks_caller() {
        // Even if fn_tricky (0x1000) has a local stxr on one branch, if fn_caller (0x1100)
        // actually executes an unpaired STXR after `bl fn_tricky`, backward STXR reachability
        // detects the live continuation and blocks `0x1104`!
        let mut map = HashMap::new();
        place_fn(&mut map, 0x1000, &[LDXR_X0_X1, CBNZ_W0_PLUS8, STXR_W2_X0_X1, RET]);
        let bl_tricky = encode::branch_link(0x1100, 0x1000).unwrap();
        place_fn(&mut map, 0x1100, &[bl_tricky, FJCVTZS_W0_D0, STXR_W2_X0_X1, SB, RET]);
        place_fn(&mut map, 0x1200, &[CNTVCTSS_X8, RET]);

        let cg = exclusive_analysis_callgraph(
            &map,
            &[0x1000, 0x1100, 0x1200],
            &[(0x1000, 0x1000)],
        );
        assert!(!cg.whole_image_fallback);
        assert!(cg.abandoned_early_exit_returns.is_empty());
        assert_eq!(cg.site_block(0x1104), Some(SiteExclusiveBlock::InsideLiveInterval));
        assert_eq!(cg.site_block(0x110c), None); // after STXR
        assert_eq!(cg.site_block(0x1200), None); // unrelated function
    }

    #[test]
    fn ldxr_bl_helper_stxr_blocks_direct_and_mutually_recursive_scc_callees_only() {
        let mut map = HashMap::new();
        let bl_a_from_caller = encode::branch_link(0x2004, 0x2100).unwrap();
        place_fn(&mut map, 0x2000, &[LDXR_X0_X1, bl_a_from_caller, STXR_W2_X0_X1, SB, RET]);
        let bl_b = encode::branch_link(0x2108, 0x2200).unwrap();
        place_fn(&mut map, 0x2100, &[CBNZ_W0_PLUS8, RET, bl_b, RET]);
        let bl_a_from_b = encode::branch_link(0x2204, 0x2100).unwrap();
        place_fn(&mut map, 0x2200, &[FJCVTZS_W0_D0, bl_a_from_b, RET]);
        place_fn(&mut map, 0x2300, &[CNTVCTSS_X8, RET]);

        let cg = exclusive_analysis_callgraph(
            &map,
            &[0x2000, 0x2100, 0x2200, 0x2300],
            &[(0x2000, 0x1000)],
        );
        assert!(!cg.whole_image_fallback);
        assert_eq!(cg.recursive_scc_count, 1);
        assert!(cg.calls_under_live_exclusive.contains(&0x2000));
        assert!(cg.reachable_under_live_exclusive.contains(&0x2100));
        assert!(cg.reachable_under_live_exclusive.contains(&0x2200));
        assert!(!cg.may_return_live_exclusive.contains(&0x2100));
        assert!(cg.is_blocked(0x2200));
        assert!(!cg.is_blocked(0x200c));
        assert!(!cg.is_blocked(0x2300));
    }

    #[test]
    fn callee_returning_live_reservation_blocks_caller_until_stxr_or_clrex() {
        let mut map = HashMap::new();
        place_fn(&mut map, 0x3000, &[LDXR_X0_X1, RET]);
        let bl_acq = encode::branch_link(0x3100, 0x3000).unwrap();
        place_fn(&mut map, 0x3100, &[bl_acq, FJCVTZS_W0_D0, CLREX, SB, RET]);

        let cg = exclusive_analysis_callgraph(&map, &[0x3000, 0x3100], &[(0x3000, 0x1000)]);
        assert!(!cg.whole_image_fallback);
        assert!(cg.may_return_live_exclusive.contains(&0x3000));
        assert!(!cg.may_return_live_exclusive.contains(&0x3100));
        assert_eq!(cg.site_block(0x3104), Some(SiteExclusiveBlock::InsideLiveInterval));
        assert_eq!(cg.site_block(0x310c), None);
    }

    #[test]
    fn indirect_blr_or_br_under_live_exclusive_falls_back_to_whole_image_block() {
        let mut map = HashMap::new();
        place_fn(&mut map, 0x4000, &[LDXR_X0_X1, BLR_X8, STXR_W2_X0_X1, RET]);
        place_fn(&mut map, 0x4100, &[SB, RET]);
        let cg = exclusive_analysis_callgraph(&map, &[0x4000, 0x4100], &[(0x4000, 0x1000)]);
        assert!(cg.whole_image_fallback);
        assert_eq!(cg.fallback_reason, Some("indirect_call_under_live_exclusive"));
        assert_eq!(cg.site_block(0x4100), Some(SiteExclusiveBlock::WholeImageFallback));

        let mut map2 = HashMap::new();
        let bl_h = encode::branch_link(0x5004, 0x5100).unwrap();
        place_fn(&mut map2, 0x5000, &[LDXR_X0_X1, bl_h, STXR_W2_X0_X1, RET]);
        place_fn(&mut map2, 0x5100, &[BR_X8]);
        place_fn(&mut map2, 0x5200, &[SB, RET]);
        let cg2 = exclusive_analysis_callgraph(&map2, &[0x5000, 0x5100, 0x5200], &[(0x5000, 0x1000)]);
        assert!(cg2.whole_image_fallback);
        assert_eq!(cg2.fallback_reason, Some("indirect_branch_under_live_exclusive"));
        assert_eq!(cg2.site_block(0x5200), Some(SiteExclusiveBlock::WholeImageFallback));
    }

    #[test]
    fn multi_span_allocator_spills_across_sections_and_enforces_128mib_branch_reachability() {
        let mut alloc = Allocator::with_spans(vec![
            (Pool { segment: "__TEXT".into(), vmaddr: 0x1_0000_2000, fileoff: 0x2000, size: 16 }, None),
            (Pool { segment: "__TEXT".into(), vmaddr: 0x1_2000_0000, fileoff: 0x3000, size: 64 }, Some("__far".into())),
            (Pool { segment: "__TEXT".into(), vmaddr: 0x1_0100_0000, fileoff: 0x4000, size: 64 }, Some("__text_cold".into())),
        ]);
        let body = [encode::DSB_SY, encode::ISB];
        let first = alloc.place(0x1_0000_0100, &body).unwrap();
        assert_eq!(first.island_va, 0x1_0000_2000);
        let second = alloc.place(0x1_0000_0104, &body).unwrap();
        assert_eq!(second.island_va, 0x1_0100_0000);
        assert_eq!(alloc.spans[0].used, 12);
        assert_eq!(alloc.spans[1].used, 0);
        assert_eq!(alloc.spans[2].used, 12);

        let third = alloc.place(0x1_2000_0100, &body).unwrap();
        assert_eq!(third.island_va, 0x1_2000_0000);

        assert_eq!(alloc.place(0x1_8000_0000, &body).unwrap_err(), IslandError::OutOfBranchRange);
    }
}
