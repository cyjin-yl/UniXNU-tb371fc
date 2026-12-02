// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Island pool allocation (direct + 4-word shared-helper trampolines) and
//! inter-procedural exclusive-state escape analysis.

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
    pub pool: Option<Pool>,
    pub used: u64,
    pub helpers: BTreeMap<u32, SharedHelper>,
    /// Islands and trampolines placed so far (the reference keeps their records).
    pub islands: usize,
}

impl Allocator {
    pub fn new(pool: Option<Pool>) -> Self {
        Self { pool, used: 0, helpers: BTreeMap::new(), islands: 0 }
    }

    pub fn place(&mut self, site_va: u64, body: &[u32]) -> Result<PlacedIsland, IslandError> {
        let pool = self.pool.as_ref().ok_or(IslandError::NoIslandPool)?;
        let size = 4u64 * (body.len() as u64 + 1);
        if self.used + size > pool.size {
            return Err(IslandError::PoolExhausted);
        }
        let island_va = pool.vmaddr + self.used;
        let island_fileoff = pool.fileoff + self.used;
        let enter = encode::branch(site_va, island_va).map_err(|_| IslandError::OutOfBranchRange)?;
        let leave = encode::branch(island_va + 4 * body.len() as u64, site_va + 4)
            .map_err(|_| IslandError::OutOfBranchRange)?;
        let mut words = Vec::with_capacity(body.len() + 1);
        words.extend_from_slice(body);
        words.push(leave);
        self.used += size;
        self.islands += 1;
        Ok(PlacedIsland { island_va, island_fileoff, helper_va: None, site_word: enter, words })
    }

    pub fn place_shared(
        &mut self,
        site_va: u64,
        key: u32,
        helper_body: &[u32],
        frame: u32,
    ) -> Result<PlacedIsland, IslandError> {
        let pool = self.pool.as_ref().ok_or(IslandError::NoIslandPool)?;
        let new_helper = !self.helpers.contains_key(&key);
        let helper_size = if new_helper { 4u64 * (helper_body.len() as u64 + 1) } else { 0 };
        let tramp_size = 16u64;
        if self.used + helper_size + tramp_size > pool.size {
            return Err(IslandError::PoolExhausted);
        }
        let (helper_va, helper_off, tramp_va, tramp_off) = if new_helper {
            let hva = pool.vmaddr + self.used;
            let hoff = pool.fileoff + self.used;
            (hva, hoff, hva + helper_size, hoff + helper_size)
        } else {
            let hva = self.helpers[&key].helper_va;
            (hva, 0, pool.vmaddr + self.used, pool.fileoff + self.used)
        };
        let enter = encode::branch(site_va, tramp_va).map_err(|_| IslandError::OutOfBranchRange)?;
        let call = encode::branch_link(tramp_va + 4, helper_va).map_err(|_| IslandError::OutOfBranchRange)?;
        let leave = encode::branch(tramp_va + 12, site_va + 4).map_err(|_| IslandError::OutOfBranchRange)?;
        let tramp = vec![
            encode::str_sp_pre(30, -(frame as i32)).unwrap(),
            call,
            encode::ldr_sp_post(30, frame as i32).unwrap(),
            leave,
        ];
        if new_helper {
            let mut hwords = Vec::with_capacity(helper_body.len() + 1);
            hwords.extend_from_slice(helper_body);
            hwords.push(encode::RET);
            self.helpers.insert(key, SharedHelper {
                word: key,
                helper_va,
                helper_fileoff: helper_off,
                words: hwords,
            });
        }
        self.used += helper_size + tramp_size;
        self.islands += 1;
        Ok(PlacedIsland {
            island_va: tramp_va,
            island_fileoff: tramp_off,
            helper_va: Some(helper_va),
            site_word: enter,
            words: tramp,
        })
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
    Some(Pool {
        segment: segment.to_owned(),
        vmaddr: seg_vmaddr + (start - seg_fileoff),
        fileoff: start,
        size: seg_end - start,
    })
}

/// Local reservation reachability + unresolved-transfer escape tracking
/// (matching PR #62's `exclusive_analysis`).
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
///
/// None when the image has no usable slack: the segment must be the only such
/// segment, not writable, without segment flags, zero in the input from the end
/// of its last section to its file end, and clear of the signature and the
/// chained fixups. The pool starts sixteen bytes after the last section,
/// sixteen-byte aligned, and ends at the segment's file end.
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
    // Sections lie inside the segment, so these offsets are inside the file.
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
    Some(Pool {
        segment: segment.name.clone(),
        vmaddr: start as u64,
        fileoff: (u128::from(segment.fileoff) + start - u128::from(segment.vmaddr)) as u64,
        size: size as u64,
    })
}

/// An unresolved transfer with a live reservation, as `islands.exclusive_analysis` reports it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LiveEscape {
    pub va: u64,
    pub reason: &'static str,
    pub target: Option<i128>,
}

/// Addresses inside a load-exclusive/store-exclusive interval, and the escapes.
pub struct LiveExclusive {
    pub live: HashSet<u64>,
    pub escapes: Vec<LiveEscape>,
}

/// `islands.exclusive_analysis` over a proof: local reservation reachability and
/// unresolved transfers, kept separate.
///
/// An island adds two taken branches and, for bodies that spill, memory
/// accesses; inside an exclusive sequence either may keep the store from ever
/// succeeding (Arm DDI 0487, B2.9.5), so such sites are not moved. Direct
/// callees are followed as well as the return continuation: a call does not
/// clear the reservation. Returns, unknown computed transfers and edges out of
/// proven code are escapes; any escape keeps islands out of the whole image.
/// The scan adds no code roots, and it reads the words as the proof decoded
/// them, before the PAuth lowering.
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
    // The reference orders escapes by address, reason, then target with "none" first.
    let mut escapes: Vec<LiveEscape> = escaped.into_iter().collect();
    escapes.sort_by(|a, b| (a.va, a.reason, a.target.unwrap_or(-1)).cmp(&(b.va, b.reason, b.target.unwrap_or(-1))));
    LiveExclusive { live, escapes }
}
