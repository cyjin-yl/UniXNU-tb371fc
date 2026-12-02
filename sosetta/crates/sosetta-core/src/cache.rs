// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Split `dyld_shared_cache_arm64e` parser, subcache trailing-zero pool finder,
//! CFG auditor, and complete offline subcache writer + `corecrypto` FIPS-HMAC
//! resealer + CodeDirectory re-signer + independent every-page verifier.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use crate::decode::{classify_sm8250, lower_pauth_plain, VerdictKind};
use crate::islands::{exclusive_analysis_callgraph, find_trailing_zero_pool, is_excluded_slack_section_name, Allocator, Pool, ALIGN, GUARD_BYTES};
use crate::runtime_tier::{classify_retained, RuntimeTier};
use crate::macho::{
    parse_unwind_roots, prove_cfg, read_u32_le, read_u64_le, resign_code_pages,
    validated_code_directory, verify_code_pages, CodeSigRange, MachOError,
    OBJC_STUB_STRIDE, S_SYMBOL_STUBS,
};
use crate::rules::{lower_sm8250, shared_helper_slice, LoweringKind, FRAME};
use crate::sha256::{hmac_sha256, sha256_hex};

const HEADER_MAPPINGS: usize = 0x10;
const HEADER_SIGNATURE: usize = 0x28;
const HEADER_UUID: usize = 0x58;
const HEADER_SUBCACHES: usize = 0x188;
const HEADER_IMAGES: usize = 0x1C0;
const SUBCACHE_ENTRY: usize = 56;
const VM_PROT_EXECUTE: u32 = 4;
const LC_SEGMENT_64: u32 = 0x19;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;
const S_ATTR_INSTRUCTIONS: u32 = 0x8000_0400;

#[derive(Debug, Clone)]
pub struct CacheMapping {
    pub address: u64,
    pub size: u64,
    pub fileoff: u64,
    pub maxprot: u32,
    pub initprot: u32,
}

#[derive(Debug, Clone)]
pub struct CacheFileMeta {
    pub path: PathBuf,
    pub suffix: String,
    pub file_len: u64,
    pub mappings: Vec<CacheMapping>,
    pub signature: CodeSigRange,
}

#[derive(Debug, Clone)]
pub struct CacheImageEntry {
    pub address: u64,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct SplitCache {
    pub files: Vec<CacheFileMeta>,
    pub regions: Vec<(u64, u64, usize, u64, u32)>, // (va, size, file_idx, fileoff, maxprot)
    pub images: Vec<CacheImageEntry>,
}

impl SplitCache {
    fn parse_header_meta(path: &Path, suffix: String) -> Result<(CacheFileMeta, Vec<u8>), MachOError> {
        let meta = fs::metadata(path).map_err(|e| MachOError(format!("{}: {e}", path.display())))?;
        let file_len = meta.len();
        if file_len < (HEADER_IMAGES + 8) as u64 {
            return Err(MachOError(format!("{}: truncated cache header", path.display())));
        }
        // Read first 4 MiB header window (enough for mappings, subcaches, images, path strings)
        let mut f = fs::File::open(path).map_err(|e| MachOError(format!("{}: {e}", path.display())))?;
        use std::io::Read;
        let head_len = (file_len as usize).min(4 * 1024 * 1024);
        let mut head = vec![0u8; head_len];
        f.read_exact(&mut head).map_err(|e| MachOError(format!("{}: {e}", path.display())))?;

        let magic = &head[..16];
        let trimmed_end = magic.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        if !magic.starts_with(b"dyld_v1") || !magic[..trimmed_end].ends_with(b"arm64e") {
            return Err(MachOError(format!("{}: not an arm64e dyld cache file", path.display())));
        }
        let map_off = read_u32_le(&head, HEADER_MAPPINGS)? as usize;
        let map_cnt = read_u32_le(&head, HEADER_MAPPINGS + 4)? as usize;
        if map_off < HEADER_IMAGES + 8 || map_cnt == 0 || map_off + 32 * map_cnt > head.len() {
            return Err(MachOError("invalid cache mapping table".into()));
        }
        let mut mappings = Vec::with_capacity(map_cnt);
        for i in 0..map_cnt {
            let b = map_off + 32 * i;
            let address = read_u64_le(&head, b)?;
            let size = read_u64_le(&head, b + 8)?;
            let fileoff = read_u64_le(&head, b + 16)?;
            let maxprot = read_u32_le(&head, b + 24)?;
            let initprot = read_u32_le(&head, b + 28)?;
            mappings.push(CacheMapping { address, size, fileoff, maxprot, initprot });
        }
        let sig_off = read_u64_le(&head, HEADER_SIGNATURE)?;
        let sig_sz = read_u64_le(&head, HEADER_SIGNATURE + 8)?;
        if sig_off == 0 || sig_sz == 0 || sig_off + sig_sz > file_len {
            return Err(MachOError(format!("{}: invalid code signature range", path.display())));
        }
        Ok((CacheFileMeta {
            path: path.to_path_buf(),
            suffix,
            file_len,
            mappings,
            signature: CodeSigRange { offset: sig_off, size: sig_sz },
        }, head))
    }

    pub fn open(main_path: &Path) -> Result<Self, MachOError> {
        let (main_meta, main_head) = Self::parse_header_meta(main_path, String::new())?;
        let mut files = vec![main_meta];

        let sc_off = read_u32_le(&main_head, HEADER_SUBCACHES)? as usize;
        let sc_cnt = read_u32_le(&main_head, HEADER_SUBCACHES + 4)? as usize;
        if sc_off + SUBCACHE_ENTRY * sc_cnt > main_head.len() {
            return Err(MachOError("subcache table exceeds header".into()));
        }
        for i in 0..sc_cnt {
            let entry = sc_off + SUBCACHE_ENTRY * i;
            let expected_uuid = &main_head[entry..entry + 16];
            let raw_suf = &main_head[entry + 24..entry + 56];
            let nul = raw_suf.iter().position(|&b| b == 0)
                .ok_or_else(|| MachOError("unterminated subcache suffix".into()))?;
            let suffix = core::str::from_utf8(&raw_suf[..nul])
                .map_err(|_| MachOError("non-UTF8 subcache suffix".into()))?
                .to_owned();
            if !suffix.starts_with('.') || suffix.contains('/') || suffix.contains('\\') {
                return Err(MachOError(format!("invalid subcache suffix: {suffix}")));
            }
            let child_path = PathBuf::from(format!("{}{}", main_path.display(), suffix));
            let (child_meta, child_head) = Self::parse_header_meta(&child_path, suffix)?;
            if &child_head[HEADER_UUID..HEADER_UUID + 16] != expected_uuid {
                return Err(MachOError(format!("{}: subcache UUID mismatch", child_path.display())));
            }
            files.push(child_meta);
        }

        let mut regions = Vec::new();
        for (idx, f) in files.iter().enumerate() {
            for m in &f.mappings {
                regions.push((m.address, m.size, idx, m.fileoff, m.maxprot));
            }
        }
        regions.sort_unstable_by_key(|r| r.0);

        let img_off = read_u32_le(&main_head, HEADER_IMAGES)? as usize;
        let img_cnt = read_u32_le(&main_head, HEADER_IMAGES + 4)? as usize;
        if img_off + 32 * img_cnt > main_head.len() {
            return Err(MachOError("image table exceeds header".into()));
        }
        let mut images = Vec::with_capacity(img_cnt);
        for i in 0..img_cnt {
            let b = img_off + 32 * i;
            let address = read_u64_le(&main_head, b)?;
            let path_off = read_u32_le(&main_head, b + 24)? as usize;
            let nul = main_head[path_off..].iter().position(|&c| c == 0)
                .ok_or_else(|| MachOError("unterminated image path".into()))?;
            let path = String::from_utf8_lossy(&main_head[path_off..path_off + nul]).into_owned();
            images.push(CacheImageEntry { address, path });
        }

        Ok(Self { files, regions, images })
    }

    pub fn locate(&self, va: u64) -> Option<(usize, u64, u64)> {
        let pos = self.regions.partition_point(|r| r.0 <= va);
        if pos == 0 {
            return None;
        }
        let (start, size, idx, foff, _) = self.regions[pos - 1];
        if va < start + size {
            let delta = va - start;
            Some((idx, foff + delta, size - delta))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImagePlanSummary {
    pub path: String,
    pub subcache_index: usize,
    pub proven_instructions: usize,
    pub pauth_edits: usize,
    pub inline_lowered: usize,
    pub islands_lowered: usize,
    pub by_rule: BTreeMap<String, usize>,
    pub retained_by_feature: BTreeMap<String, usize>,
    pub retained_runtime_tiers: BTreeMap<String, usize>,
    pub fips_hmac_resealed: bool,
}

#[derive(Debug, Clone)]
pub struct SubcacheTranslateSummary {
    pub index: usize,
    pub filename: String,
    pub pool_bytes: u64,
    pub pool_used_bytes: u64,
    pub pool_span_count: usize,
    pub pauth_edits: usize,
    pub sosetta_inline: usize,
    pub sosetta_islands: usize,
    pub shared_helpers: usize,
    pub fips_seals_updated: usize,
    pub pages_verified: usize,
    pub page_shift: u8,
    pub original_cdhash: String,
    pub new_cdhash: String,
    pub output_sha256: String,
    pub verified: bool,
}

#[derive(Debug, Clone)]
pub struct CacheTranslateReport {
    pub subcache_count: usize,
    pub total_images: usize,
    pub selected_images: usize,
    pub modified_subcaches: Vec<SubcacheTranslateSummary>,
    pub image_summaries: Vec<ImagePlanSummary>,
    pub total_sosetta_islands: usize,
    pub total_sosetta_inline: usize,
    pub total_pauth_edits: usize,
    pub total_pool_used_bytes: u64,
    pub total_fips_seals: usize,
    pub retained_runtime_tiers: BTreeMap<String, usize>,
    pub share_helpers: bool,
    pub apply_pauth: bool,
    pub os_boot_verified: bool,
}

struct ImageSection {
    name: String,
    segment: String,
    addr: u64,
    size: u64,
    _fileoff: u64,
    flags: u32,
    reserved2: u32,
}

struct ParsedCacheImage {
    text_vmaddr: u64,
    sections: Vec<ImageSection>,
    fn_starts: Vec<u64>,
    dice: Vec<(u64, u64)>,
}

fn parse_embedded_image(
    cache: &SplitCache,
    file_bytes: &HashMap<usize, Vec<u8>>,
    hdr_va: u64,
) -> Result<ParsedCacheImage, MachOError> {
    let (idx, off, _) = cache.locate(hdr_va)
        .ok_or_else(|| MachOError(format!("image header VA {hdr_va:#x} unmapped")))?;
    let data = &file_bytes[&idx];
    let base = off as usize;
    if read_u32_le(data, base)? != 0xFEED_FACF {
        return Err(MachOError(format!("bad Mach-O magic at {hdr_va:#x}")));
    }
    let ncmds = read_u32_le(data, base + 16)? as usize;
    let sizeofcmds = read_u32_le(data, base + 20)? as usize;
    let mut text_vmaddr = hdr_va;
    let mut text_fileoff = 0u64;
    let mut sections = Vec::new();
    let mut fn_starts_linkedit: Option<(u32, u32)> = None;
    let mut dice_linkedit: Option<(u32, u32)> = None;
    let mut linkedit_seg: Option<(u64, u64)> = None; // (vmaddr, fileoff)

    let mut cur = base + 32;
    let end = cur + sizeofcmds;
    for _ in 0..ncmds {
        let cmd = read_u32_le(data, cur)?;
        let cmdsize = read_u32_le(data, cur + 4)? as usize;
        match cmd {
            LC_SEGMENT_64 => {
                let segname_b = &data[cur + 8..cur + 24];
                let seg_end = segname_b.iter().position(|&b| b == 0).unwrap_or(16);
                let segname = String::from_utf8_lossy(&segname_b[..seg_end]).into_owned();
                let vmaddr = read_u64_le(data, cur + 24)?;
                let fileoff = read_u64_le(data, cur + 40)?;
                let nsects = read_u32_le(data, cur + 64)? as usize;
                if segname == "__TEXT" {
                    text_vmaddr = vmaddr;
                    text_fileoff = fileoff;
                } else if segname == "__LINKEDIT" {
                    linkedit_seg = Some((vmaddr, fileoff));
                }
                for i in 0..nsects {
                    let sb = cur + 72 + i * 80;
                    let sn = &data[sb..sb + 16];
                    let sn_e = sn.iter().position(|&b| b == 0).unwrap_or(16);
                    let sname = String::from_utf8_lossy(&sn[..sn_e]).into_owned();
                    let gn = &data[sb + 16..sb + 32];
                    let gn_e = gn.iter().position(|&b| b == 0).unwrap_or(16);
                    let gname = String::from_utf8_lossy(&gn[..gn_e]).into_owned();
                    let addr = read_u64_le(data, sb + 32)?;
                    let size = read_u64_le(data, sb + 40)?;
                    let foff = read_u32_le(data, sb + 48)? as u64;
                    let flags = read_u32_le(data, sb + 64)?;
                    let reserved2 = read_u32_le(data, sb + 72)?;
                    sections.push(ImageSection { name: sname, segment: gname, addr, size, _fileoff: foff, flags, reserved2 });
                }
            }
            LC_FUNCTION_STARTS => {
                fn_starts_linkedit = Some((read_u32_le(data, cur + 8)?, read_u32_le(data, cur + 12)?));
            }
            LC_DATA_IN_CODE => {
                dice_linkedit = Some((read_u32_le(data, cur + 8)?, read_u32_le(data, cur + 12)?));
            }
            _ => {}
        }
        cur += cmdsize;
        if cur > end { break; }
    }

    let mut fn_starts = Vec::new();
    if let (Some((le_va, le_foff)), Some((dataoff, datasize))) = (linkedit_seg, fn_starts_linkedit) {
        let va = le_va.wrapping_add((dataoff as u64).wrapping_sub(le_foff));
        if let Some((fidx, foff, room)) = cache.locate(va) {
            if let Some(fbuf) = file_bytes.get(&fidx) {
                let start = foff as usize;
                let limit = start + (datasize as usize).min(room as usize);
                let mut pos = start;
                let mut addr = text_vmaddr;
                while pos < limit && pos < fbuf.len() {
                    let mut val = 0u64;
                    let mut shift = 0u32;
                    loop {
                        if pos >= limit || pos >= fbuf.len() { break; }
                        let b = fbuf[pos];
                        pos += 1;
                        val |= ((b & 0x7F) as u64) << shift;
                        if (b & 0x80) == 0 { break; }
                        shift += 7;
                        if shift >= 64 { break; }
                    }
                    if val == 0 { break; }
                    addr = addr.wrapping_add(val);
                    fn_starts.push(addr);
                }
            }
        }
    }

    let mut dice = Vec::new();
    if let (Some((le_va, le_foff)), Some((dataoff, datasize))) = (linkedit_seg, dice_linkedit) {
        let va = le_va.wrapping_add((dataoff as u64).wrapping_sub(le_foff));
        if let Some((fidx, foff, room)) = cache.locate(va) {
            if let Some(fbuf) = file_bytes.get(&fidx) {
                let start = foff as usize;
                let limit = start + (datasize as usize).min(room as usize);
                let mut pos = start;
                while pos + 8 <= limit && pos + 8 <= fbuf.len() {
                    let off_rel = read_u32_le(fbuf, pos)? as u64;
                    let len = u16::from_le_bytes([fbuf[pos + 4], fbuf[pos + 5]]) as u64;
                    dice.push((text_vmaddr.wrapping_add(off_rel.wrapping_sub(text_fileoff)), len));
                    pos += 8;
                }
            }
        }
    }

    Ok(ParsedCacheImage { text_vmaddr, sections, fn_starts, dice })
}

/// Find the trailing zero slack inside a subcache's executable mapping (after its last nonzero word).
pub fn find_subcache_pool(meta: &CacheFileMeta, bytes: &[u8]) -> Option<Pool> {
    let exec = meta.mappings.iter().find(|m| (m.maxprot & VM_PROT_EXECUTE) != 0 && m.size > 0)?;
    let start = exec.fileoff as usize;
    let end = (exec.fileoff + exec.size) as usize;
    if end > bytes.len() {
        return None;
    }
    // Scan backwards from end for last nonzero byte
    let mut last_nz = start;
    let mut p = end;
    while p > start {
        p -= 1;
        if bytes[p] != 0 {
            last_nz = p + 1;
            break;
        }
    }
    let used_end = ((last_nz as u64) + 3) & !3;
    find_trailing_zero_pool(
        if meta.suffix.is_empty() { "main" } else { &meta.suffix },
        exec.address, exec.fileoff, exec.size, used_end, bytes,
    )
}

/// Harvest primary mapping-tail slack plus proven-unreachable executable section tails and
/// inter-image RX alignment zero gaps inside a subcache's signed non-writable `VM_PROT_EXECUTE` mapping.
pub fn find_subcache_multi_pools(
    cache: &SplitCache,
    file_bytes: &HashMap<usize, Vec<u8>>,
    sc_idx: usize,
) -> Vec<(Pool, Option<String>)> {
    let meta = &cache.files[sc_idx];
    let Some(bytes) = file_bytes.get(&sc_idx) else { return Vec::new() };
    let mut out: Vec<(Pool, Option<String>)> = Vec::new();
    let Some(exec) = meta
        .mappings
        .iter()
        .find(|m| (m.initprot & VM_PROT_EXECUTE) != 0 && (m.initprot & 2) == 0 && (m.maxprot & 2) == 0 && m.size > 0)
    else {
        return out;
    };
    if exec.fileoff.saturating_add(exec.size) > meta.signature.offset
        || (exec.fileoff.saturating_add(exec.size) as usize) > bytes.len()
    {
        return out;
    }
    let primary = find_subcache_pool(meta, bytes);
    let primary_foff = primary.as_ref().map(|p| p.fileoff);
    if let Some(p) = primary {
        out.push((p, None));
    }

    let map_va_lo = exec.address;
    let map_va_hi = exec.address.saturating_add(exec.size);
    let in_rx = |va: u64, sz: u64| -> Option<(u64, u64)> {
        let hi = va.saturating_add(sz);
        if hi <= map_va_lo || va >= map_va_hi {
            return None;
        }
        let clo = va.max(map_va_lo);
        let chi = hi.min(map_va_hi);
        let f0 = exec.fileoff + (clo - map_va_lo);
        let f1 = exec.fileoff + (chi - map_va_lo);
        (f0 < f1).then_some((f0, f1))
    };

    let mut occupied: Vec<(u64, u64)> = Vec::new();
    let mut exec_labels: Vec<(u64, u64, String)> = Vec::new();
    let mut min_img_foff: Option<u64> = None;

    for img in &cache.images {
        let Some((idx, hdr_foff, _)) = cache.locate(img.address) else { continue };
        if idx != sc_idx {
            // Even if header is in another subcache, check if any section maps here? Split caches keep __TEXT in one subcache.
            continue;
        }
        min_img_foff = Some(min_img_foff.map_or(hdr_foff, |c| c.min(hdr_foff)));
        let Ok(parsed) = parse_embedded_image(cache, file_bytes, img.address) else { continue };
        // Protect Mach-O header + load commands
        if let Ok(sizeofcmds) = read_u32_le(bytes, hdr_foff as usize + 20) {
            if let Some(span) = in_rx(img.address, 32 + sizeofcmds as u64) {
                occupied.push(span);
            }
        }
        let has_fips = parsed.sections.iter().any(|s| s.name == "__fips_hmacs");
        for sec in &parsed.sections {
            let Some((s0, s1)) = in_rx(sec.addr, sec.size) else { continue };
            let is_regular_exec = (sec.flags & S_ATTR_INSTRUCTIONS) != 0
                && (sec.flags & 0xFF) == 0
                && !is_excluded_slack_section_name(&sec.name)
                && !(has_fips && sec.name == "__text")
                && (sec.addr & 3) == 0
                && (s0 & 3) == 0;
            if !is_regular_exec {
                occupied.push((s0, s1));
                continue;
            }
            let slice = &bytes[s0 as usize..s1 as usize];
            let mut used_end = s0 + slice.iter().rposition(|&b| b != 0).map_or(0, |i| i as u64 + 1);
            for &(dva, dlen) in &parsed.dice {
                let dhi = dva.saturating_add(dlen);
                if dva < sec.addr.saturating_add(sec.size) && dhi > sec.addr {
                    let df = s0 + (dhi.min(sec.addr.saturating_add(sec.size)) - sec.addr);
                    used_end = used_end.max(df);
                }
            }
            if used_end > s0 {
                occupied.push((s0, used_end));
            }
            exec_labels.push((s0, s1, format!("{}:{}", img.path, sec.name)));
        }
    }

    if sc_idx == 0 && exec.fileoff == 0 {
        occupied.push((0, min_img_foff.unwrap_or(exec.fileoff + exec.size)));
    }

    let limit = primary_foff
        .unwrap_or(exec.fileoff + exec.size)
        .min(exec.fileoff + exec.size)
        .min(meta.signature.offset);
    occupied.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (lo, hi) in occupied {
        let lo = lo.max(exec.fileoff);
        let hi = hi.min(limit);
        if lo >= hi {
            continue;
        }
        match merged.last_mut() {
            Some(prev) if lo <= prev.1 => prev.1 = prev.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }

    let seg_label = if meta.suffix.is_empty() { "main" } else { &meta.suffix };
    let mut cursor = exec.fileoff;
    for (occ_lo, occ_hi) in merged.into_iter().chain(std::iter::once((limit, limit))) {
        if cursor < occ_lo {
            let raw = &bytes[cursor as usize..occ_lo as usize];
            let nz_prefix = raw.iter().rposition(|&b| b != 0).map_or(0, |i| i as u64 + 1);
            let start = ((cursor + nz_prefix + GUARD_BYTES) + ALIGN - 1) & !(ALIGN - 1);
            let end = occ_lo & !3;
            if start < end && (end - start) >= 4 && bytes[start as usize..end as usize].iter().all(|&b| b == 0) {
                let vmaddr = exec.address + (start - exec.fileoff);
                if (vmaddr & 3) == 0 {
                    let sec_lbl = exec_labels
                        .iter()
                        .find(|&&(c0, c1, _)| start >= c0 && start < c1)
                        .map(|(_, _, n)| n.clone())
                        .unwrap_or_else(|| "rx_inter_section_slack".to_owned());
                    out.push((
                        Pool {
                            segment: seg_label.to_owned(),
                            vmaddr,
                            fileoff: start,
                            size: end - start,
                        },
                        Some(sec_lbl),
                    ));
                }
            }
        }
        cursor = cursor.max(occ_hi);
    }

    out
}

/// Offline split-cache Sosetta translator: writes modified subcaches to `output_dir`,
/// applies Sosetta inline/island/shared-helper edits (and optional Stage 1 PAuth),
/// reseals `corecrypto` `__fips_hmacs` (HMAC-SHA256 with 32-byte zero key),
/// recomputes every edited subcache's CodeDirectory page hashes, and independently
/// verifies EVERY code page and new cdhash!
pub fn translate_cache_subcaches(
    main_cache: &Path,
    output_dir: Option<&Path>,
    image_filters: &[String],
    share_helpers: bool,
    apply_pauth: bool,
) -> Result<CacheTranslateReport, MachOError> {
    let cache = SplitCache::open(main_cache)?;
    let selected: Vec<&CacheImageEntry> = if image_filters.is_empty() {
        cache.images.iter().collect()
    } else {
        let want: BTreeSet<&str> = image_filters.iter().map(|s| s.as_str()).collect();
        cache.images.iter().filter(|img| want.contains(img.path.as_str())).collect()
    };
    if selected.is_empty() {
        return Err(MachOError("no matching images in dyld shared cache".into()));
    }

    // Group selected images by the subcache index holding their __TEXT header
    let mut by_subcache: BTreeMap<usize, Vec<&CacheImageEntry>> = BTreeMap::new();
    let mut needed_files: BTreeSet<usize> = BTreeSet::new();
    for img in &selected {
        let (idx, _, _) = cache.locate(img.address)
            .ok_or_else(|| MachOError(format!("unmapped image {}", img.path)))?;
        by_subcache.entry(idx).or_default().push(img);
        needed_files.insert(idx);
    }
    // Main file (index 0) and any __LINKEDIT subcache may hold LC_FUNCTION_STARTS
    needed_files.insert(0);
    for (idx, f) in cache.files.iter().enumerate() {
        if f.mappings.iter().any(|m| (m.maxprot & VM_PROT_EXECUTE) == 0) {
            needed_files.insert(idx);
        }
    }

    // Load only the needed subcaches for headers + selected executable subcaches
    let mut file_bytes: HashMap<usize, Vec<u8>> = HashMap::new();
    for &idx in &needed_files {
        // Load __LINKEDIT/header files only if <= 128 MiB OR directly targeted
        let is_target = by_subcache.contains_key(&idx);
        let is_linkedit = cache.files[idx].mappings.iter().any(|m| m.maxprot == 1);
        if is_target || idx == 0 || is_linkedit {
            let data = fs::read(&cache.files[idx].path)
                .map_err(|e| MachOError(format!("{}: {e}", cache.files[idx].path.display())))?;
            file_bytes.insert(idx, data);
        }
    }

    if let Some(dir) = output_dir {
        fs::create_dir_all(dir).map_err(|e| MachOError(format!("create {}: {e}", dir.display())))?;
    }

    let mut image_summaries = Vec::new();
    let mut modified_subcaches = Vec::new();
    let mut total_islands = 0usize;
    let mut total_inline = 0usize;
    let mut total_pauth = 0usize;
    let mut total_pool_used = 0u64;
    let mut total_fips = 0usize;
    let mut total_tiers: BTreeMap<String, usize> = RuntimeTier::ALL.iter().map(|t| (t.as_str().to_owned(), 0)).collect();

    for (&sc_idx, imgs) in &by_subcache {
        let meta = &cache.files[sc_idx];
        let orig_bytes = &file_bytes[&sc_idx];
        // Verify original subcache signature before modifying a single byte!
        let orig_sig = verify_code_pages(orig_bytes, meta.signature)?;
        let cd = validated_code_directory(orig_bytes, meta.signature, true)?;
        let multi_spans = find_subcache_multi_pools(&cache, &file_bytes, sc_idx);
        let mut allocator = Allocator::with_spans(multi_spans);
        let pool_total = allocator.total_pool_bytes();
        let pool_span_count = allocator.spans.len();

        let mut out_bytes = orig_bytes.clone();
        let mut sc_pauth = 0usize;
        let mut sc_inline = 0usize;
        let mut sc_islands = 0usize;
        let mut sc_fips = 0usize;

        // Pre-identify valid corecrypto __fips_hmacs seals in this subcache on ORIGINAL bytes
        struct FipsSeal {
            path: String,
            field_off: usize,
            text_off: usize,
            text_size: usize,
        }
        let mut fips_seals: Vec<FipsSeal> = Vec::new();
        let zero_key = [0u8; 32];

        // Parse every selected image in this subcache
        let mut parsed_imgs = Vec::new();
        for img in imgs {
            let parsed = parse_embedded_image(&cache, &file_bytes, img.address)?;
            // Check corecrypto __fips_hmacs contract (exact match with rewrite-zeta-dyld-cache.py)
            if let Some(hmac_sec) = parsed.sections.iter().find(|s| s.name == "__fips_hmacs" && s.size == 32) {
                if let Some(text_sec) = parsed.sections.iter().find(|s| {
                    s.name == "__text" && (s.segment == "__TEXT" || s.segment == "__TEXT_EXEC")
                }) {
                    if let (Some((ti, toff, troom)), Some((fi, foff, _))) =
                        (cache.locate(text_sec.addr), cache.locate(hmac_sec.addr))
                    {
                        if ti == sc_idx && fi == sc_idx && troom >= text_sec.size {
                            let ts = text_sec.size as usize;
                            let to = toff as usize;
                            let fo = foff as usize;
                            if !(to <= fo && fo < to + ts) {
                                let expect = hmac_sha256(&zero_key, &orig_bytes[to..to + ts]);
                                if orig_bytes[fo..fo + 32] == expect {
                                    fips_seals.push(FipsSeal {
                                        path: img.path.clone(),
                                        field_off: fo,
                                        text_off: to,
                                        text_size: ts,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            parsed_imgs.push((*img, parsed));
        }

        // Count instruction words across all images in this subcache for shared helpers
        let mut proven_per_img = Vec::new();
        let mut global_word_counts: HashMap<u32, usize> = HashMap::new();

        let cache_exec_ranges: Vec<(u64, u64)> = cache
            .regions
            .iter()
            .filter(|r| (r.4 & VM_PROT_EXECUTE) != 0)
            .map(|r| (r.0, r.0.wrapping_add(r.1)))
            .collect();

        for &(img, ref parsed) in &parsed_imgs {
            let mut excluded_va: BTreeSet<u64> = BTreeSet::new();
            for &(dva, dlen) in &parsed.dice {
                let mut p = dva & !3;
                let end = (dva + dlen + 3) & !3;
                while p < end {
                    excluded_va.insert(p);
                    p += 4;
                }
            }
            let inst_secs: Vec<(u64, u64, u64)> = parsed
                .sections
                .iter()
                .filter(|s| (s.flags & S_ATTR_INSTRUCTIONS) != 0 && s.size >= 4 && (s.addr & 3) == 0)
                .filter_map(|s| {
                    let (i, foff, room) = cache.locate(s.addr)?;
                    if i == sc_idx && room >= s.size {
                        Some((s.addr, s.size, foff))
                    } else {
                        None
                    }
                })
                .collect();
            let sec_ranges: Vec<(u64, u64)> = inst_secs.iter().map(|&(a, sz, _)| (a, sz)).collect();

            let read_cache_va = |va: u64, len: usize| -> Option<Vec<u8>> {
                let (fi, foff, room) = cache.locate(va)?;
                if (room as usize) < len {
                    return None;
                }
                let fbuf = file_bytes.get(&fi)?;
                let st = foff as usize;
                fbuf.get(st..st.checked_add(len)?).map(|s| s.to_vec())
            };

            let mut strong_set: std::collections::HashSet<u64> = std::collections::HashSet::new();
            let mut ordered: Vec<u64> = Vec::new();
            if let Some(uw) = parsed.sections.iter().find(|s| s.name == "__unwind_info" && s.size >= 28) {
                if let Some(blob) = read_cache_va(uw.addr, uw.size as usize) {
                    let (uw_starts, pads) = parse_unwind_roots(&blob, parsed.text_vmaddr, read_cache_va);
                    for &st in &parsed.fn_starts {
                        if uw_starts.contains(&st) {
                            strong_set.insert(st);
                        }
                    }
                    ordered.extend(pads);
                }
            }
            for s in &parsed.sections {
                if (s.flags & S_ATTR_INSTRUCTIONS) == 0 || s.size < 4 {
                    continue;
                }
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
            let weak_roots: Vec<u64> = parsed
                .fn_starts
                .iter()
                .copied()
                .filter(|a| !strong_set.contains(a))
                .collect();

            let read_word = |va: u64| -> Option<(u64, u32)> {
                if (va & 3) != 0 || excluded_va.contains(&va) {
                    return None;
                }
                for &(addr, sz, foff) in &inst_secs {
                    if va >= addr && va + 4 <= addr + sz {
                        let off = foff + (va - addr);
                        let w = read_u32_le(orig_bytes, off as usize).ok()?;
                        return Some((off, w));
                    }
                }
                None
            };

            let read_i32s = |va: u64, count: usize| -> Option<Vec<i32>> {
                let bytes = read_cache_va(va, count.checked_mul(4)?)?;
                let mut out = Vec::with_capacity(count);
                for i in 0..count {
                    let b: [u8; 4] = bytes[4 * i..4 * i + 4].try_into().ok()?;
                    out.push(i32::from_le_bytes(b));
                }
                Some(out)
            };

            let is_ext_exec = |va: u64| -> bool {
                (va & 3) == 0
                    && !sec_ranges.iter().any(|&(a, sz)| va >= a && va + 4 <= a + sz)
                    && cache_exec_ranges.iter().any(|&(lo, hi)| va >= lo && va < hi)
            };

            let proven = prove_cfg(
                &sec_ranges,
                &strong_roots,
                &ordered,
                &weak_roots,
                &parsed.fn_starts,
                &[],
                read_word,
                read_i32s,
                is_ext_exec,
            );
            if share_helpers {
                for &(_, w) in proven.values() {
                    let post = if apply_pauth {
                        lower_pauth_plain(w).ok().flatten().unwrap_or(w)
                    } else {
                        w
                    };
                    *global_word_counts.entry(post).or_insert(0) += 1;
                }
            }
            proven_per_img.push((img, proven, parsed.fn_starts.clone(), sec_ranges));
        }

        // Plan & apply edits for each image in this subcache
        let mut resealed_paths: BTreeSet<String> = BTreeSet::new();
        for (img, proven, fn_starts, sec_ranges) in proven_per_img {
            let mut sites: Vec<(u64, u64, u32)> = proven.iter().map(|(&va, &(off, w))| (va, off, w)).collect();
            sites.sort_unstable_by_key(|&(va, _, _)| va);

            let mut orig_map: HashMap<u64, u32> = HashMap::with_capacity(sites.len());
            let mut post_map: HashMap<u64, u32> = HashMap::with_capacity(sites.len());
            let mut img_pauth = 0usize;
            for &(va, off, orig) in &sites {
                orig_map.insert(va, orig);
                let w = if apply_pauth {
                    match lower_pauth_plain(orig) {
                        Ok(Some(repl)) => {
                            out_bytes[off as usize..off as usize + 4].copy_from_slice(&repl.to_le_bytes());
                            img_pauth += 1;
                            repl
                        }
                        _ => orig,
                    }
                } else {
                    orig
                };
                post_map.insert(va, w);
            }
            sc_pauth += img_pauth;

            let exclusive = exclusive_analysis_callgraph(&orig_map, &fn_starts, &sec_ranges);
            let mut img_inline = 0usize;
            let mut img_islands = 0usize;
            let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
            let mut retained: BTreeMap<String, usize> = BTreeMap::new();
            let mut img_tiers: BTreeMap<String, usize> = RuntimeTier::ALL.iter().map(|t| (t.as_str().to_owned(), 0)).collect();
            let mut record_retained = |feat: &str, word: u32, reason: &str| {
                *retained.entry(feat.to_owned()).or_insert(0) += 1;
                let tier = classify_retained(word, reason).as_str();
                *img_tiers.entry(tier.to_owned()).or_insert(0) += 1;
                *total_tiers.entry(tier.to_owned()).or_insert(0) += 1;
            };

            for &(va, off, _) in &sites {
                let word = post_map[&va];
                let verdict = classify_sm8250(word);
                if verdict.status == VerdictKind::Native {
                    continue;
                }
                let feat = verdict.feature.unwrap_or("UNATTRIBUTED");
                if verdict.status != VerdictKind::Foreign {
                    let why = match verdict.status {
                        VerdictKind::Privileged => "privileged",
                        VerdictKind::Unknown => "unknown",
                        _ => "no_lowering_rule",
                    };
                    record_retained(feat, word, why);
                    continue;
                }
                match lower_sm8250(word) {
                    Ok(Some(lowering)) => {
                        let body = lowering.words().map_err(|why| MachOError(why.as_str().to_owned()))?;
                        if lowering.kind == LoweringKind::Inline {
                            let repl = *body.first().ok_or_else(|| MachOError("empty inline lowering".into()))?;
                            out_bytes[off as usize..off as usize + 4].copy_from_slice(&repl.to_le_bytes());
                            img_inline += 1;
                            *by_rule.entry(lowering.rule.to_owned()).or_insert(0) += 1;
                        } else if let Some(blk) = exclusive.site_block(va) {
                            record_retained(feat, word, blk.reason_str());
                        } else {
                            let helper_opt = if share_helpers && global_word_counts.get(&word).copied().unwrap_or(0) >= 2 {
                                shared_helper_slice(word, &lowering).map_err(|why| MachOError(why.as_str().to_owned()))?
                            } else {
                                None
                            };
                            let placed_res = if let Some(hbody) = helper_opt {
                                allocator.place_shared(va, word, hbody, FRAME)
                            } else {
                                allocator.place(va, body)
                            };
                            match placed_res {
                                Ok(placed) => {
                                    out_bytes[off as usize..off as usize + 4]
                                        .copy_from_slice(&placed.site_word.to_le_bytes());
                                    for (i, &iw) in placed.words.iter().enumerate() {
                                        let ioff = (placed.island_fileoff + 4 * i as u64) as usize;
                                        if read_u32_le(&out_bytes, ioff)? != 0 {
                                            return Err(MachOError(format!("non-zero island slot at {ioff:#x}")));
                                        }
                                        out_bytes[ioff..ioff + 4].copy_from_slice(&iw.to_le_bytes());
                                    }
                                    img_islands += 1;
                                    *by_rule.entry(lowering.rule.to_owned()).or_insert(0) += 1;
                                }
                                Err(err) => {
                                    record_retained(feat, word, err.as_str());
                                }
                            }
                        }
                    }
                    Ok(None) => record_retained(feat, word, "no_lowering_rule"),
                    Err(rej) => record_retained(feat, word, rej.as_str()),
                }
            }
            sc_inline += img_inline;
            sc_islands += img_islands;

            image_summaries.push(ImagePlanSummary {
                path: img.path.clone(),
                subcache_index: sc_idx,
                proven_instructions: sites.len(),
                pauth_edits: img_pauth,
                inline_lowered: img_inline,
                islands_lowered: img_islands,
                by_rule,
                retained_by_feature: retained,
                retained_runtime_tiers: img_tiers,
                fips_hmac_resealed: false,
            });
        }

        // Write shared helpers across all spans into the zero-slack pools
        let shared_helpers_cnt = allocator.all_helpers.len();
        for helper in &allocator.all_helpers {
            for (i, &hw) in helper.words.iter().enumerate() {
                let hoff = (helper.helper_fileoff + 4 * i as u64) as usize;
                if read_u32_le(&out_bytes, hoff)? != 0 {
                    return Err(MachOError(format!("non-zero helper slot at {hoff:#x}")));
                }
                out_bytes[hoff..hoff + 4].copy_from_slice(&hw.to_le_bytes());
            }
        }

        // Reseal corecrypto __fips_hmacs (HMAC-SHA256 with 32-byte zero key over modified __text)
        for seal in &fips_seals {
            let new_mac = hmac_sha256(&zero_key, &out_bytes[seal.text_off..seal.text_off + seal.text_size]);
            if out_bytes[seal.field_off..seal.field_off + 32] != new_mac {
                out_bytes[seal.field_off..seal.field_off + 32].copy_from_slice(&new_mac);
                sc_fips += 1;
                resealed_paths.insert(seal.path.clone());
            }
        }
        for sum in &mut image_summaries {
            if sum.subcache_index == sc_idx && resealed_paths.contains(&sum.path) {
                sum.fips_hmac_resealed = true;
            }
        }

        // Recompute every CodeDirectory code-page hash and independently verify!
        resign_code_pages(&mut out_bytes, &cd)?;
        let new_sig = verify_code_pages(&out_bytes, meta.signature)?;
        let out_sha = sha256_hex(&out_bytes);

        if let Some(dir) = output_dir {
            let fname = meta.path.file_name()
                .ok_or_else(|| MachOError("missing subcache filename".into()))?;
            let dest = dir.join(fname);
            if dest.exists() {
                return Err(MachOError(format!("refusing to overwrite {}", dest.display())));
            }
            fs::write(&dest, &out_bytes)
                .map_err(|e| MachOError(format!("write {}: {e}", dest.display())))?;
        }

        total_islands += sc_islands;
        total_inline += sc_inline;
        total_pauth += sc_pauth;
        total_pool_used += allocator.used;
        total_fips += sc_fips;

        modified_subcaches.push(SubcacheTranslateSummary {
            index: sc_idx,
            filename: meta.path.file_name().unwrap().to_string_lossy().into_owned(),
            pool_bytes: pool_total,
            pool_used_bytes: allocator.used,
            pool_span_count,
            pauth_edits: sc_pauth,
            sosetta_inline: sc_inline,
            sosetta_islands: sc_islands,
            shared_helpers: shared_helpers_cnt,
            fips_seals_updated: sc_fips,
            pages_verified: new_sig.code_pages_verified,
            page_shift: new_sig.code_page_shift,
            original_cdhash: orig_sig.cdhash,
            new_cdhash: new_sig.cdhash,
            output_sha256: out_sha,
            verified: true,
        });
    }

    Ok(CacheTranslateReport {
        subcache_count: cache.files.len(),
        total_images: cache.images.len(),
        selected_images: selected.len(),
        modified_subcaches,
        image_summaries,
        total_sosetta_islands: total_islands,
        total_sosetta_inline: total_inline,
        total_pauth_edits: total_pauth,
        total_pool_used_bytes: total_pool_used,
        total_fips_seals: total_fips,
        retained_runtime_tiers: total_tiers,
        share_helpers,
        apply_pauth,
        os_boot_verified: false,
    })
}
