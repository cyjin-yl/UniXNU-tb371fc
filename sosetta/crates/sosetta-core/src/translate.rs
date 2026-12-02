// SPDX-License-Identifier: BSD-2-Clause-Patent
//! End-to-end single-file Mach-O CFG proof, Stage 1 PAuth equal-width lowering,
//! Stage 2 Sosetta inline/island/shared-helper translation, and independent
//! 4 KiB / 16 KiB signature verification.

use std::collections::{BTreeMap, HashMap, HashSet};
use crate::decode::{classify_sm8250, lower_pauth_plain, VerdictKind};
use crate::islands::{exclusive_analysis, find_trailing_zero_pool, Allocator, ExclusiveState, Pool, SharedHelper};
use crate::macho::{
    parse_unwind_roots, prove_cfg, read_u32_le, resign_code_pages, stage_adhoc_signature,
    validated_code_directory, verify_code_pages, MachO, MachOError, VerifiedSignature,
    OBJC_STUB_STRIDE, S_SYMBOL_STUBS,
};
use crate::rules::{lower_sm8250, shared_helper_slice, LoweringKind, FRAME};
use crate::sha256::sha256_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainedPolicy {
    Report,
    Reject,
}

#[derive(Debug, Clone)]
pub struct TranslateOptions {
    pub plain_pointers: bool,
    pub share_helpers: bool,
    pub strip_cms_to_adhoc: bool,
    pub retained: RetainedPolicy,
}

impl Default for TranslateOptions {
    fn default() -> Self {
        Self {
            plain_pointers: true,
            share_helpers: false,
            strip_cms_to_adhoc: false,
            retained: RetainedPolicy::Report,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InlineEdit {
    pub va: u64,
    pub fileoff: u64,
    pub original: u32,
    pub replacement: u32,
    pub rule: &'static str,
    pub feature: &'static str,
    pub strategy: &'static str,
}

#[derive(Debug, Clone)]
pub struct IslandEdit {
    pub va: u64,
    pub fileoff: u64,
    pub original: u32,
    pub island_va: u64,
    pub island_fileoff: u64,
    pub helper_va: Option<u64>,
    pub site_word: u32,
    pub words: Vec<u32>,
    pub rule: &'static str,
    pub feature: &'static str,
    pub strategy: String,
    pub stack_bytes: u32,
}

#[derive(Debug, Clone)]
pub struct RetainedSite {
    pub va: u64,
    pub fileoff: u64,
    pub word: u32,
    pub name: &'static str,
    pub feature: &'static str,
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
pub struct TranslationPlan {
    pub proven_instructions: usize,
    pub pauth_edits: Vec<(u64, u64, u32, u32)>, // (va, fileoff, orig, repl)
    pub inline: Vec<InlineEdit>,
    pub islands: Vec<IslandEdit>,
    pub helpers: Vec<SharedHelper>,
    pub retained: Vec<RetainedSite>,
    pub native_requires: BTreeMap<String, usize>,
    pub pool: Option<Pool>,
    pub pool_used: u64,
    pub exclusive_state: ExclusiveState,
    pub by_rule: BTreeMap<String, usize>,
}

#[derive(Debug, Clone)]
pub struct TranslationReport {
    pub input_sha256: String,
    pub output_sha256: String,
    pub input_bytes: usize,
    pub cms_stripped_bytes: usize,
    pub signature: VerifiedSignature,
    pub plan: TranslationPlan,
    pub native_on_target: bool,
    pub os_boot_verified: bool,
}

/// Prove reachable instruction VAs from `__unwind_info` strong starts, `LC_MAIN`, structured stubs,
/// jump tables, materialized pointers, and strict-validated `LC_FUNCTION_STARTS` atoms.
pub fn prove_code_words(image: &MachO, data: &[u8]) -> HashMap<u64, (u64, u32)> {
    let mut excluded: HashSet<u64> = HashSet::new();
    for &(off, len) in &image.data_in_code {
        let mut p = off & !3;
        let end = (off + len + 3) & !3;
        while p < end {
            excluded.insert(p);
            p += 4;
        }
    }

    let inst_secs: Vec<_> = image
        .sections
        .iter()
        .filter(|s| s.is_instruction_section() && s.size >= 4 && (s.addr & 3) == 0)
        .collect();
    let sec_ranges: Vec<(u64, u64)> = inst_secs.iter().map(|s| (s.addr, s.size)).collect();

    let read_va = |va: u64, len: usize| -> Option<Vec<u8>> {
        let off = image.va_to_off(va)? as usize;
        data.get(off..off.checked_add(len)?).map(|s| s.to_vec())
    };

    let mut strong_set: HashSet<u64> = HashSet::new();
    let mut ordered: Vec<u64> = Vec::new();
    if let Some(text_va) = image.text_vmaddr() {
        if let Some(entry) = image.entry_offset {
            strong_set.insert(text_va.wrapping_add(entry));
        }
        if let Some(uw) = image.sections.iter().find(|s| s.name == "__unwind_info") {
            let uoff = uw.offset as usize;
            let usz = uw.size as usize;
            if let Some(blob) = data.get(uoff..uoff.saturating_add(usz)) {
                let (uw_starts, pads) = parse_unwind_roots(blob, text_va, read_va);
                for &st in &image.function_starts {
                    if uw_starts.contains(&st) {
                        strong_set.insert(st);
                    }
                }
                ordered.extend(pads);
            }
        }
    }

    for s in &inst_secs {
        if (s.flags & 0xFF) == S_SYMBOL_STUBS && s.reserved2 >= 4 && (s.reserved2 & 3) == 0 {
            let step = s.reserved2 as u64;
            let mut a = s.addr;
            while a + step <= s.addr + s.size {
                ordered.push(a);
                a += step;
            }
        } else if s.name == "__objc_stubs" && (s.size % OBJC_STUB_STRIDE) == 0 {
            let mut a = s.addr;
            while a + OBJC_STUB_STRIDE <= s.addr + s.size {
                ordered.push(a);
                a += OBJC_STUB_STRIDE;
            }
        }
    }

    let strong_roots: Vec<u64> = strong_set.iter().copied().collect();
    let weak_roots: Vec<u64> = image
        .function_starts
        .iter()
        .copied()
        .filter(|a| !strong_set.contains(a))
        .collect();

    let read_word = |va: u64| -> Option<(u64, u32)> {
        if (va & 3) != 0 {
            return None;
        }
        for s in &inst_secs {
            if va >= s.addr && va + 4 <= s.addr + s.size {
                let off = s.offset as u64 + (va - s.addr);
                if excluded.contains(&off) {
                    return None;
                }
                let w = read_u32_le(data, off as usize).ok()?;
                return Some((off, w));
            }
        }
        None
    };

    let read_i32s = |va: u64, count: usize| -> Option<Vec<i32>> {
        let bytes = read_va(va, count.checked_mul(4)?)?;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let b: [u8; 4] = bytes[4 * i..4 * i + 4].try_into().ok()?;
            out.push(i32::from_le_bytes(b));
        }
        Some(out)
    };

    prove_cfg(
        &sec_ranges,
        &strong_roots,
        &ordered,
        &weak_roots,
        &image.function_starts,
        &[],
        read_word,
        read_i32s,
        |_| false,
    )
}

pub fn find_macho_pool(image: &MachO, data: &[u8]) -> Option<Pool> {
    let text = image.segments.iter().find(|s| (s.maxprot & 4) != 0 && s.filesize > 0)?;
    let used_end = image
        .sections
        .iter()
        .filter(|s| s.segment == text.name && s.size > 0)
        .map(|s| s.offset as u64 + s.size)
        .max()
        .unwrap_or(text.fileoff);
    find_trailing_zero_pool(&text.name, text.vmaddr, text.fileoff, text.filesize, used_end, data)
}

pub fn plan_macho(data: &[u8], share_helpers: bool) -> Result<TranslationPlan, MachOError> {
    let image = MachO::parse(data)?;
    if !image.is_arm64e() {
        return Err(MachOError("Sosetta expects a thin arm64e userland image".into()));
    }
    let proven_map = prove_code_words(&image, data);
    let mut sites: Vec<(u64, u64, u32)> = proven_map
        .iter()
        .map(|(&va, &(off, w))| (va, off, w))
        .collect();
    sites.sort_unstable_by_key(|&(va, _, _)| va);

    // Stage 1: Equal-width plain-pointer PAuth lowering
    let mut pauth_edits = Vec::new();
    let mut post_pauth: HashMap<u64, u32> = HashMap::with_capacity(sites.len());
    let mut stage2_sites: Vec<(u64, u64, u32, Option<&'static str>)> = Vec::with_capacity(sites.len());
    for &(va, off, orig) in &sites {
        match lower_pauth_plain(orig) {
            Ok(Some(repl)) => {
                pauth_edits.push((va, off, orig, repl));
                post_pauth.insert(va, repl);
                stage2_sites.push((va, off, repl, None));
            }
            Ok(None) => {
                post_pauth.insert(va, orig);
                stage2_sites.push((va, off, orig, None));
            }
            Err(reason) => {
                post_pauth.insert(va, orig);
                stage2_sites.push((va, off, orig, Some(reason)));
            }
        }
    }

    let exclusive = exclusive_analysis(&post_pauth);
    let mut word_counts: HashMap<u32, usize> = HashMap::new();
    if share_helpers {
        for &(_, _, w, _) in &stage2_sites {
            *word_counts.entry(w).or_insert(0) += 1;
        }
    }

    let mut allocator = Allocator::new(find_macho_pool(&image, data));
    let mut inline = Vec::new();
    let mut islands_placed = Vec::new();
    let mut retained = Vec::new();
    let mut native_requires: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();

    for (va, off, word, pauth_blocker) in stage2_sites {
        let verdict = classify_sm8250(word);
        if verdict.status == VerdictKind::Native {
            if let Some(req) = verdict.requires {
                *native_requires.entry(req.to_owned()).or_insert(0) += 1;
            }
            continue;
        }
        let feature = verdict.feature.unwrap_or("UNATTRIBUTED");
        if verdict.status != VerdictKind::Foreign {
            retained.push(RetainedSite {
                va, fileoff: off, word, name: verdict.name, feature,
                reason: pauth_blocker.unwrap_or("non_foreign_not_native"),
            });
            continue;
        }
        match lower_sm8250(word) {
            Ok(Some(lowering)) => {
                if lowering.kind == LoweringKind::Inline {
                    let repl = lowering.words()[0];
                    let ev = classify_sm8250(repl);
                    if ev.status != VerdictKind::Native {
                        return Err(MachOError(format!("inline lowering emitted non-native {repl:#010x}")));
                    }
                    if let Some(req) = ev.requires {
                        *native_requires.entry(req.to_owned()).or_insert(0) += 1;
                    }
                    *by_rule.entry(lowering.rule.to_owned()).or_insert(0) += 1;
                    inline.push(InlineEdit {
                        va, fileoff: off, original: word, replacement: repl,
                        rule: lowering.rule, feature: lowering.feature, strategy: lowering.strategy,
                    });
                } else if exclusive.live.contains(&va) {
                    retained.push(RetainedSite {
                        va, fileoff: off, word, name: verdict.name, feature,
                        reason: "inside_exclusive_sequence",
                    });
                } else if !exclusive.escapes.is_empty() {
                    retained.push(RetainedSite {
                        va, fileoff: off, word, name: verdict.name, feature,
                        reason: "unresolved_exclusive_state_escape",
                    });
                } else {
                    let helper_opt = if share_helpers && word_counts.get(&word).copied().unwrap_or(0) >= 2 {
                        shared_helper_slice(word, &lowering)
                    } else {
                        None
                    };
                    let placed_res = if let Some(hbody) = helper_opt {
                        allocator.place_shared(va, word, hbody, FRAME).map(|p| (p, true))
                    } else {
                        allocator.place(va, lowering.words()).map(|p| (p, false))
                    };
                    match placed_res {
                        Ok((placed, used_shared)) => {
                            for &ew in &placed.words {
                                let ev = classify_sm8250(ew);
                                if ev.status != VerdictKind::Native {
                                    return Err(MachOError(format!("island emitted non-native {ew:#010x}")));
                                }
                                if let Some(req) = ev.requires {
                                    *native_requires.entry(req.to_owned()).or_insert(0) += 1;
                                }
                            }
                            *by_rule.entry(lowering.rule.to_owned()).or_insert(0) += 1;
                            islands_placed.push(IslandEdit {
                                va, fileoff: off, original: word,
                                island_va: placed.island_va, island_fileoff: placed.island_fileoff,
                                helper_va: placed.helper_va, site_word: placed.site_word,
                                words: placed.words, rule: lowering.rule, feature: lowering.feature,
                                strategy: if used_shared {
                                    format!("{}:shared_helper", lowering.strategy)
                                } else {
                                    lowering.strategy.to_owned()
                                },
                                stack_bytes: if used_shared { FRAME } else { lowering.stack_bytes },
                            });
                        }
                        Err(e) => {
                            retained.push(RetainedSite {
                                va, fileoff: off, word, name: verdict.name, feature,
                                reason: e.as_str(),
                            });
                        }
                    }
                }
            }
            Ok(None) => {
                retained.push(RetainedSite {
                    va, fileoff: off, word, name: verdict.name, feature,
                    reason: pauth_blocker.unwrap_or("no_lowering_rule"),
                });
            }
            Err(rej) => {
                retained.push(RetainedSite {
                    va, fileoff: off, word, name: verdict.name, feature,
                    reason: rej.as_str(),
                });
            }
        }
    }

    let helpers: Vec<SharedHelper> = allocator.helpers.into_values().collect();
    for h in &helpers {
        for &ew in &h.words {
            let ev = classify_sm8250(ew);
            if ev.status != VerdictKind::Native {
                return Err(MachOError(format!("helper emitted non-native {ew:#010x}")));
            }
            if let Some(req) = ev.requires {
                *native_requires.entry(req.to_owned()).or_insert(0) += 1;
            }
        }
    }

    Ok(TranslationPlan {
        proven_instructions: sites.len(),
        pauth_edits,
        inline,
        islands: islands_placed,
        helpers,
        retained,
        native_requires,
        pool: allocator.pool,
        pool_used: allocator.used,
        exclusive_state: exclusive,
        by_rule,
    })
}

pub fn translate_macho(data: &[u8], opts: &TranslateOptions) -> Result<(Vec<u8>, TranslationReport), MachOError> {
    if !opts.plain_pointers {
        return Err(MachOError("plain-pointer ABI must be explicitly selected".into()));
    }
    let input_sha256 = sha256_hex(data);
    let (working, cms_stripped_bytes) = if opts.strip_cms_to_adhoc {
        stage_adhoc_signature(data)?
    } else {
        (data.to_vec(), 0)
    };
    let image = MachO::parse(&working)?;
    let sig = image.code_signature.ok_or_else(|| MachOError("rewrite requires embedded CodeDirectory".into()))?;
    verify_code_pages(&working, sig)?;
    let cd = validated_code_directory(&working, sig, true)?;

    let plan = plan_macho(&working, opts.share_helpers)?;
    if opts.retained == RetainedPolicy::Reject && !plan.retained.is_empty() {
        return Err(MachOError(format!("image retains {} foreign instructions", plan.retained.len())));
    }

    let mut out = working.clone();
    // Flip cpu_subtype from arm64e (0x8000_0002 / 2) to ordinary arm64 (0)
    out[8..12].copy_from_slice(&0u32.to_le_bytes());

    let put_word = |buf: &mut [u8], off: u64, expected: u32, word: u32| -> Result<(), MachOError> {
        let i = off as usize;
        if read_u32_le(buf, i)? != expected {
            return Err(MachOError(format!("stale edit at fileoff {off:#x}")));
        }
        buf[i..i + 4].copy_from_slice(&word.to_le_bytes());
        Ok(())
    };

    for &(_, off, orig, repl) in &plan.pauth_edits {
        put_word(&mut out, off, orig, repl)?;
    }
    for edit in &plan.inline {
        put_word(&mut out, edit.fileoff, edit.original, edit.replacement)?;
    }
    for helper in &plan.helpers {
        for (idx, &w) in helper.words.iter().enumerate() {
            put_word(&mut out, helper.helper_fileoff + 4 * idx as u64, 0, w)?;
        }
    }
    for edit in &plan.islands {
        put_word(&mut out, edit.fileoff, edit.original, edit.site_word)?;
        for (idx, &w) in edit.words.iter().enumerate() {
            put_word(&mut out, edit.island_fileoff + 4 * idx as u64, 0, w)?;
        }
    }

    resign_code_pages(&mut out, &cd)?;
    if out.len() != working.len() {
        return Err(MachOError("translation changed file size".into()));
    }
    let verified = verify_code_pages(&out, sig)?;
    let output_sha256 = sha256_hex(&out);
    let native_on_target = plan.retained.is_empty();

    Ok((out, TranslationReport {
        input_sha256,
        output_sha256,
        input_bytes: data.len(),
        cms_stripped_bytes,
        signature: verified,
        plan,
        native_on_target,
        os_boot_verified: false,
    }))
}
