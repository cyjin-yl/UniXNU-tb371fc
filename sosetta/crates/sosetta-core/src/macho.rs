// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Strict bounded Mach-O 64-bit & Universal (Fat) parser, 4 KiB & 16 KiB
//! SHA-256 CodeDirectory verifier/re-signer, and CMS-to-ad-hoc stager.

use std::fmt;
use crate::sha256::{cdhash_hex, sha256};

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const CPU_SUBTYPE_ARM64E: u32 = 2;

const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;
const LC_MAIN: u32 = 0x8000_0028;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
const CSMAGIC_BLOBWRAPPER: u32 = 0xFADE_0B01;

const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachOError(pub String);

impl fmt::Display for MachOError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for MachOError {}

fn err(msg: impl Into<String>) -> MachOError {
    MachOError(msg.into())
}

#[inline]
pub fn read_u32_le(data: &[u8], off: usize) -> Result<u32, MachOError> {
    let b: [u8; 4] = data.get(off..off + 4).ok_or_else(|| err("truncated u32"))?.try_into().unwrap();
    Ok(u32::from_le_bytes(b))
}

#[inline]
pub fn read_u64_le(data: &[u8], off: usize) -> Result<u64, MachOError> {
    let b: [u8; 8] = data.get(off..off + 8).ok_or_else(|| err("truncated u64"))?.try_into().unwrap();
    Ok(u64::from_le_bytes(b))
}

#[inline]
pub fn read_u32_be(data: &[u8], off: usize) -> Result<u32, MachOError> {
    let b: [u8; 4] = data.get(off..off + 4).ok_or_else(|| err("truncated be u32"))?.try_into().unwrap();
    Ok(u32::from_be_bytes(b))
}

#[inline]
pub fn read_u64_be(data: &[u8], off: usize) -> Result<u64, MachOError> {
    let b: [u8; 8] = data.get(off..off + 8).ok_or_else(|| err("truncated be u64"))?.try_into().unwrap();
    Ok(u64::from_be_bytes(b))
}

fn cstr16(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[derive(Debug, Clone)]
pub struct UniversalSlice {
    pub offset: u64,
    pub bytes: u64,
    pub cpu_subtype: u32,
}

/// Extract the unique `arm64e` slice from a big-endian Fat Mach-O, or return `data` unchanged if thin.
pub fn thin_arm64e(data: &[u8]) -> Result<(&[u8], Option<UniversalSlice>), MachOError> {
    if data.len() < 8 {
        return Ok((data, None));
    }
    let magic = read_u32_be(data, 0)?;
    if magic != FAT_MAGIC && magic != FAT_MAGIC_64 {
        return Ok((data, None));
    }
    let wide = magic == FAT_MAGIC_64;
    let count = read_u32_be(data, 4)? as usize;
    let stride = if wide { 32 } else { 20 };
    if count == 0 || count > 64 || 8 + count * stride > data.len() {
        return Err(err("malformed universal header"));
    }
    let mut found = Vec::new();
    for i in 0..count {
        let base = 8 + i * stride;
        let cpu = read_u32_be(data, base)?;
        let subtype = read_u32_be(data, base + 4)?;
        let (off, len) = if wide {
            (read_u64_be(data, base + 8)?, read_u64_be(data, base + 16)?)
        } else {
            (read_u32_be(data, base + 8)? as u64, read_u32_be(data, base + 12)? as u64)
        };
        if cpu == CPU_TYPE_ARM64 && (subtype & 0x00FF_FFFF) == CPU_SUBTYPE_ARM64E {
            if off.checked_add(len).map_or(true, |e| e as usize > data.len()) || (off & 3) != 0 {
                return Err(err("universal slice leaves the file"));
            }
            found.push(UniversalSlice { offset: off, bytes: len, cpu_subtype: subtype });
        }
    }
    if found.len() != 1 {
        return Err(err("universal file does not hold exactly one arm64e slice"));
    }
    let s = found.pop().unwrap();
    Ok((&data[s.offset as usize..(s.offset + s.bytes) as usize], Some(s)))
}

#[derive(Debug, Clone)]
pub struct Segment64 {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
}

#[derive(Debug, Clone)]
pub struct Section64 {
    pub name: String,
    pub segment: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
    pub reserved2: u32,
}

impl Section64 {
    pub fn is_instruction_section(&self) -> bool {
        (self.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CodeSigRange {
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct MachO {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub segments: Vec<Segment64>,
    pub sections: Vec<Section64>,
    pub entry_offset: Option<u64>,
    pub function_starts: Vec<u64>,
    pub data_in_code: Vec<(u64, u64)>, // (fileoff, len)
    pub code_signature: Option<CodeSigRange>,
}

impl MachO {
    pub fn is_arm64e(&self) -> bool {
        self.cputype == CPU_TYPE_ARM64 && (self.cpusubtype & 0x00FF_FFFF) == CPU_SUBTYPE_ARM64E
    }

    pub fn text_vmaddr(&self) -> Option<u64> {
        self.segments.iter().find(|s| s.name == "__TEXT").map(|s| s.vmaddr)
    }

    pub fn va_to_off(&self, va: u64) -> Option<u64> {
        for seg in &self.segments {
            if va >= seg.vmaddr && va < seg.vmaddr.saturating_add(seg.filesize) {
                return Some(seg.fileoff + (va - seg.vmaddr));
            }
        }
        None
    }

    pub fn parse(data: &[u8]) -> Result<Self, MachOError> {
        if data.len() < 32 {
            return Err(err("truncated Mach-O header"));
        }
        if read_u32_le(data, 0)? != MH_MAGIC_64 {
            return Err(err("not a 64-bit little-endian Mach-O"));
        }
        let cputype = read_u32_le(data, 4)?;
        let cpusubtype = read_u32_le(data, 8)?;
        let filetype = read_u32_le(data, 12)?;
        let ncmds = read_u32_le(data, 16)? as usize;
        let sizeofcmds = read_u32_le(data, 20)? as usize;
        if 32usize.checked_add(sizeofcmds).map_or(true, |e| e > data.len()) {
            return Err(err("load commands leave file"));
        }

        let mut segments = Vec::new();
        let mut sections = Vec::new();
        let mut entry_offset = None;
        let mut fn_starts_range: Option<(usize, usize)> = None;
        let mut dice_range: Option<(usize, usize)> = None;
        let mut code_signature = None;

        let mut cursor = 32usize;
        let end = 32 + sizeofcmds;
        for _ in 0..ncmds {
            if cursor + 8 > end {
                return Err(err("truncated load command"));
            }
            let cmd = read_u32_le(data, cursor)?;
            let cmdsize = read_u32_le(data, cursor + 4)? as usize;
            if cmdsize < 8 || cursor + cmdsize > end {
                return Err(err("invalid load command size"));
            }
            match cmd {
                LC_SEGMENT_64 => {
                    if cmdsize < 72 {
                        return Err(err("truncated LC_SEGMENT_64"));
                    }
                    let name = cstr16(&data[cursor + 8..cursor + 24]);
                    let vmaddr = read_u64_le(data, cursor + 24)?;
                    let vmsize = read_u64_le(data, cursor + 32)?;
                    let fileoff = read_u64_le(data, cursor + 40)?;
                    let filesize = read_u64_le(data, cursor + 48)?;
                    let maxprot = read_u32_le(data, cursor + 56)?;
                    let initprot = read_u32_le(data, cursor + 60)?;
                    let nsects = read_u32_le(data, cursor + 64)? as usize;
                    if fileoff.checked_add(filesize).map_or(true, |e| e as usize > data.len()) {
                        return Err(err("segment leaves file"));
                    }
                    if 72 + nsects * 80 > cmdsize {
                        return Err(err("sections leave LC_SEGMENT_64"));
                    }
                    for i in 0..nsects {
                        let sbase = cursor + 72 + i * 80;
                        let sname = cstr16(&data[sbase..sbase + 16]);
                        let segname = cstr16(&data[sbase + 16..sbase + 32]);
                        let addr = read_u64_le(data, sbase + 32)?;
                        let size = read_u64_le(data, sbase + 40)?;
                        let offset = read_u32_le(data, sbase + 48)?;
                        let flags = read_u32_le(data, sbase + 64)?;
                        let reserved2 = read_u32_le(data, sbase + 72)?;
                        if size > 0 && (offset as u64).checked_add(size).map_or(true, |e| e as usize > data.len()) {
                            return Err(err("section leaves file"));
                        }
                        sections.push(Section64 { name: sname, segment: segname, addr, size, offset, flags, reserved2 });
                    }
                    segments.push(Segment64 { name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot });
                }
                LC_MAIN => {
                    if cmdsize >= 24 {
                        entry_offset = Some(read_u64_le(data, cursor + 8)?);
                    }
                }
                LC_FUNCTION_STARTS => {
                    if cmdsize >= 16 {
                        let off = read_u32_le(data, cursor + 8)? as usize;
                        let sz = read_u32_le(data, cursor + 12)? as usize;
                        if off.checked_add(sz).map_or(true, |e| e > data.len()) {
                            return Err(err("LC_FUNCTION_STARTS leaves file"));
                        }
                        fn_starts_range = Some((off, sz));
                    }
                }
                LC_DATA_IN_CODE => {
                    if cmdsize >= 16 {
                        let off = read_u32_le(data, cursor + 8)? as usize;
                        let sz = read_u32_le(data, cursor + 12)? as usize;
                        if off.checked_add(sz).map_or(true, |e| e > data.len()) {
                            return Err(err("LC_DATA_IN_CODE leaves file"));
                        }
                        dice_range = Some((off, sz));
                    }
                }
                LC_CODE_SIGNATURE => {
                    if cmdsize >= 16 {
                        let off = read_u32_le(data, cursor + 8)? as u64;
                        let sz = read_u32_le(data, cursor + 12)? as u64;
                        if off.checked_add(sz).map_or(true, |e| e as usize > data.len()) {
                            return Err(err("LC_CODE_SIGNATURE leaves file"));
                        }
                        code_signature = Some(CodeSigRange { offset: off, size: sz });
                    }
                }
                _ => {}
            }
            cursor += cmdsize;
        }

        let mut function_starts = Vec::new();
        if let (Some(base), Some((off, sz))) = (segments.iter().find(|s| s.name == "__TEXT").map(|s| s.vmaddr), fn_starts_range) {
            let mut pos = off;
            let limit = off + sz;
            let mut cur = base;
            while pos < limit {
                let mut val = 0u64;
                let mut shift = 0u32;
                loop {
                    if pos >= limit { break; }
                    let byte = data[pos];
                    pos += 1;
                    val |= ((byte & 0x7F) as u64) << shift;
                    if (byte & 0x80) == 0 { break; }
                    shift += 7;
                    if shift >= 64 { break; }
                }
                if val == 0 { break; }
                cur = cur.wrapping_add(val);
                function_starts.push(cur);
            }
        }

        let mut data_in_code = Vec::new();
        if let Some((off, sz)) = dice_range {
            let mut pos = off;
            while pos + 8 <= off + sz {
                let d_off = read_u32_le(data, pos)? as u64;
                let d_len = u16::from_le_bytes([data[pos + 4], data[pos + 5]]) as u64;
                data_in_code.push((d_off, d_len));
                pos += 8;
            }
        }

        Ok(Self {
            cputype,
            cpusubtype,
            filetype,
            segments,
            sections,
            entry_offset,
            function_starts,
            data_in_code,
            code_signature,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CodeDirectory {
    pub at: usize,
    pub length: usize,
    pub version: u32,
    pub flags: u32,
    pub hash_offset: usize,
    pub special_slots: usize,
    pub code_slots: usize,
    pub code_limit: u64,
    pub page_shift: u8,
    pub identifier: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedSignature {
    pub code_pages_verified: usize,
    pub code_page_shift: u8,
    pub code_directory_version: u32,
    pub effective_code_limit: u64,
    pub cdhash: String,
}

pub fn validated_code_directory(
    data: &[u8],
    sig: CodeSigRange,
    require_ad_hoc: bool,
) -> Result<CodeDirectory, MachOError> {
    let offset = sig.offset as usize;
    let size = sig.size as usize;
    if size < 12 || offset.checked_add(size).map_or(true, |e| e > data.len()) {
        return Err(err("signature range is invalid"));
    }
    let magic = read_u32_be(data, offset)?;
    let sb_len = read_u32_be(data, offset + 4)? as usize;
    let count = read_u32_be(data, offset + 8)? as usize;
    if magic != CSMAGIC_EMBEDDED_SIGNATURE || 12 + count * 8 > sb_len || sb_len > size {
        return Err(err("invalid embedded signature"));
    }
    let mut found: Vec<(u32, usize, usize)> = Vec::new();
    let mut slot_types: Vec<u32> = Vec::with_capacity(count);
    let mut cms_blob: Option<(u32, usize)> = None;
    for slot in 0..count {
        let slot_type = read_u32_be(data, offset + 12 + 8 * slot)?;
        let rel = read_u32_be(data, offset + 16 + 8 * slot)? as usize;
        if slot_types.contains(&slot_type) {
            return Err(err("duplicate embedded signature slot"));
        }
        slot_types.push(slot_type);
        if rel < 12 + count * 8 || rel + 8 > sb_len {
            return Err(err("signature slot leaves superblob"));
        }
        let kind = read_u32_be(data, offset + rel)?;
        let blen = read_u32_be(data, offset + rel + 4)? as usize;
        if blen < 8 || rel + blen > sb_len {
            return Err(err("signature blob is truncated"));
        }
        if slot_type == 0x10000 {
            cms_blob = Some((kind, blen));
        }
        if kind == CSMAGIC_CODEDIRECTORY {
            found.push((slot_type, offset + rel, blen));
        }
    }
    let [(0, base, length)] = found[..] else {
        return Err(err("expected exactly one primary CodeDirectory"));
    };
    if slot_types.iter().any(|slot| (0x1000..0x1005).contains(slot)) {
        return Err(err("alternate CodeDirectories are unsupported"));
    }
    if length < 44 {
        return Err(err("CodeDirectory header is truncated"));
    }
    let version = read_u32_be(data, base + 8)?;
    let flags = read_u32_be(data, base + 12)?;
    let hash_offset = read_u32_be(data, base + 16)? as usize;
    let ident_offset = read_u32_be(data, base + 20)? as usize;
    let special_slots = read_u32_be(data, base + 24)? as usize;
    let code_slots = read_u32_be(data, base + 28)? as usize;
    let limit32 = read_u32_be(data, base + 32)? as u64;

    if !(0x20001..=0x20600).contains(&version) {
        return Err(err(format!("unsupported CodeDirectory version {version:#x}")));
    }
    let header_size = match version {
        v if v >= 0x20600 => 108,
        v if v >= 0x20500 => 96,
        v if v >= 0x20400 => 88,
        v if v >= 0x20300 => 64,
        v if v >= 0x20200 => 52,
        v if v >= 0x20100 => 48,
        _ => 44,
    };
    if length < header_size {
        return Err(err("versioned CodeDirectory header is truncated"));
    }
    if read_u32_be(data, base + 40)? != 0 {
        return Err(err("nonzero CodeDirectory spare2"));
    }
    if version >= 0x20100 && read_u32_be(data, base + 44)? != 0 {
        return Err(err("CodeDirectory scatter signatures are unsupported"));
    }
    let team_offset = if version >= 0x20200 { read_u32_be(data, base + 48)? as usize } else { 0 };
    let limit64 = if version >= 0x20300 {
        if read_u32_be(data, base + 52)? != 0 {
            return Err(err("nonzero CodeDirectory spare3"));
        }
        let l64 = read_u64_be(data, base + 56)?;
        if l64 != 0 && limit32 != l64.min(0xFFFF_FFFF) {
            return Err(err("CodeDirectory codeLimit and codeLimit64 disagree"));
        }
        l64
    } else {
        0
    };
    if version >= 0x20500 && read_u32_be(data, base + 92)? != 0 {
        return Err(err("pre-encryption CodeDirectory hashes are unsupported"));
    }
    if version >= 0x20600 && data[base + 96..base + 108].iter().any(|&byte| byte != 0) {
        return Err(err("linked CodeDirectory signatures are unsupported"));
    }
    let code_limit = if limit64 != 0 { limit64 } else { limit32 };
    let hash_size = data[base + 36];
    let hash_type = data[base + 37];
    let page_shift = data[base + 39];
    if hash_size != 32 || hash_type != 2 || (page_shift != 12 && page_shift != 14) {
        return Err(err("unsupported code-page signature layout"));
    }
    let page = 1u64 << page_shift;
    if code_limit != sig.offset || code_slots as u64 != (code_limit + page - 1) / page {
        return Err(err("CodeDirectory does not cover every code byte"));
    }
    // Python computes hashes_start = hash_offset - special * 32 and may go negative.
    let hashes_start = hash_offset as i128 - special_slots as i128 * 32;
    let hashes_end = hash_offset as i128 + code_slots as i128 * 32;
    if hashes_start < header_size as i128 || hashes_end > length as i128 {
        return Err(err("code-page hashes leave CodeDirectory"));
    }
    let string_at = |relative: usize, label: &str| -> Result<String, MachOError> {
        if !(header_size <= relative && relative < length) {
            return Err(err(format!("CodeDirectory {label} offset is outside its payload")));
        }
        let end = data[base + relative..base + length].iter().position(|&b| b == 0)
            .ok_or_else(|| err(format!("CodeDirectory {label} is unterminated")))? + relative;
        if (relative as i128) < hashes_end && hashes_start < end as i128 + 1 {
            return Err(err(format!("CodeDirectory {label} overlaps hash slots")));
        }
        String::from_utf8(data[base + relative..base + end].to_vec())
            .map_err(|_| err(format!("CodeDirectory {label} is not UTF-8")))
    };
    let identifier = string_at(ident_offset, "identifier")?;
    if team_offset != 0 {
        string_at(team_offset, "team identifier")?;
    }

    if require_ad_hoc {
        if (flags & 2) == 0 {
            return Err(err("not an ad-hoc CodeDirectory"));
        }
        if let Some((kind, blen)) = cms_blob {
            if kind != CSMAGIC_BLOBWRAPPER || blen != 8 {
                return Err(err("CMS-signed image; only ad-hoc images are supported"));
            }
        }
    }

    Ok(CodeDirectory {
        at: base,
        length,
        version,
        flags,
        hash_offset,
        special_slots,
        code_slots,
        code_limit,
        page_shift,
        identifier,
    })
}

pub fn verify_code_pages(data: &[u8], sig: CodeSigRange) -> Result<VerifiedSignature, MachOError> {
    let cd = validated_code_directory(data, sig, false)?;
    let page = 1usize << cd.page_shift;
    let limit = cd.code_limit as usize;
    for i in 0..cd.code_slots {
        let start = i * page;
        let end = (start + page).min(limit);
        let expected = sha256(&data[start..end]);
        let slot = cd.at + cd.hash_offset + i * 32;
        if data[slot..slot + 32] != expected {
            return Err(err(format!("code-page hash mismatch at page {i}")));
        }
    }
    Ok(VerifiedSignature {
        code_pages_verified: cd.code_slots,
        code_page_shift: cd.page_shift,
        code_directory_version: cd.version,
        effective_code_limit: cd.code_limit,
        cdhash: cdhash_hex(&data[cd.at..cd.at + cd.length]),
    })
}

pub fn resign_code_pages(data: &mut [u8], cd: &CodeDirectory) -> Result<(), MachOError> {
    if cd.page_shift != 12 && cd.page_shift != 14 {
        return Err(err("unsupported code-page signature layout"));
    }
    let page = 1usize << cd.page_shift;
    let limit = cd.code_limit as usize;
    for i in 0..cd.code_slots {
        let start = i * page;
        let end = (start + page).min(limit);
        let digest = sha256(&data[start..end]);
        let slot = cd.at + cd.hash_offset + i * 32;
        data[slot..slot + 32].copy_from_slice(&digest);
    }
    Ok(())
}

/// Convert a validated CMS-signed Mach-O into an equal-length ad-hoc staged image.
pub fn stage_adhoc_signature(data: &[u8]) -> Result<(Vec<u8>, usize), MachOError> {
    let image = MachO::parse(data)?;
    let sig = image.code_signature.ok_or_else(|| err("image lacks an embedded code signature"))?;
    let cd = validated_code_directory(data, sig, false)?;
    verify_code_pages(data, sig)?;

    let mut out = data.to_vec();
    let offset = sig.offset as usize;
    let count = read_u32_be(&out, offset + 8)? as usize;
    let mut stripped = 0usize;
    for slot in 0..count {
        let slot_type = read_u32_be(&out, offset + 12 + 8 * slot)?;
        let rel = read_u32_be(&out, offset + 16 + 8 * slot)? as usize;
        if slot_type == 0x10000 {
            let kind = read_u32_be(&out, offset + rel)?;
            let blen = read_u32_be(&out, offset + rel + 4)? as usize;
            if kind != CSMAGIC_BLOBWRAPPER {
                return Err(err("unexpected magic in CMS signature slot"));
            }
            if blen > 8 {
                out[offset + rel + 4..offset + rel + 8].copy_from_slice(&8u32.to_be_bytes());
                out[offset + rel + 8..offset + rel + blen].fill(0);
                stripped = blen - 8;
            }
        }
    }
    let new_flags = cd.flags | 2;
    out[cd.at + 12..cd.at + 16].copy_from_slice(&new_flags.to_be_bytes());
    validated_code_directory(&out, sig, true)?;
    Ok((out, stripped))
}

/* =========================================================================
 * Structured CFG Code Proof (__unwind_info + Atom Boundaries + Jump Tables)
 * ========================================================================= */

use std::collections::{BTreeSet, HashMap, HashSet};
use crate::decode::{classify_sm8250, decode_flow, Flow, VerdictKind};

pub const S_SYMBOL_STUBS: u32 = 8;
pub const OBJC_STUB_STRIDE: u64 = 32;

/// Extract unwind-covered function VAs (nonzero compact unwind encoding) and LSDA landing pads
/// from a `__TEXT,__unwind_info` blob, matching `scripts/route_a_zeta/zeta_userland_code.py`.
pub fn parse_unwind_roots<F>(blob: &[u8], text_vmaddr: u64, read_va: F) -> (HashSet<u64>, BTreeSet<u64>)
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    let mut strong = HashSet::new();
    let mut pads = BTreeSet::new();
    if blob.len() < 28 {
        return (strong, pads);
    }
    let Ok(version) = read_u32_le(blob, 0) else { return (strong, pads) };
    if version != 1 {
        return (strong, pads);
    }
    let common_off = read_u32_le(blob, 4).unwrap_or(0) as usize;
    let common_cnt = read_u32_le(blob, 8).unwrap_or(0) as usize;
    let index_off = read_u32_le(blob, 20).unwrap_or(0) as usize;
    let index_cnt = read_u32_le(blob, 24).unwrap_or(0) as usize;
    if index_cnt < 2 || index_off.saturating_add(12 * index_cnt) > blob.len() {
        return (strong, pads);
    }

    for i in 0..(index_cnt - 1) {
        let base = index_off + 12 * i;
        let Ok(fn_off) = read_u32_le(blob, base) else { continue };
        let Ok(second) = read_u32_le(blob, base + 4) else { continue };
        let sec = second as usize;
        if sec == 0 || sec + 8 > blob.len() {
            continue;
        }
        let Ok(kind) = read_u32_le(blob, sec) else { continue };
        if kind == 2 {
            let entries_off = u16::from_le_bytes([blob[sec + 4], blob[sec + 5]]) as usize;
            let count = u16::from_le_bytes([blob[sec + 6], blob[sec + 7]]) as usize;
            for j in 0..count {
                let at = sec.saturating_add(entries_off).saturating_add(8 * j);
                if at + 8 > blob.len() { break; }
                let off = read_u32_le(blob, at).unwrap_or(0) as u64;
                let enc = read_u32_le(blob, at + 4).unwrap_or(0);
                if enc != 0 {
                    strong.insert(text_vmaddr.wrapping_add(off));
                }
            }
        } else if kind == 3 && sec + 12 <= blob.len() {
            let entries_off = u16::from_le_bytes([blob[sec + 4], blob[sec + 5]]) as usize;
            let count = u16::from_le_bytes([blob[sec + 6], blob[sec + 7]]) as usize;
            let local_off = u16::from_le_bytes([blob[sec + 8], blob[sec + 9]]) as usize;
            let local_cnt = u16::from_le_bytes([blob[sec + 10], blob[sec + 11]]) as usize;
            for j in 0..count {
                let at = sec.saturating_add(entries_off).saturating_add(4 * j);
                if at + 4 > blob.len() { break; }
                let entry = read_u32_le(blob, at).unwrap_or(0);
                let enc_idx = (entry >> 24) as usize;
                let enc = if enc_idx < common_cnt {
                    let co = common_off.saturating_add(4 * enc_idx);
                    if co + 4 <= blob.len() { read_u32_le(blob, co).unwrap_or(0) } else { 0 }
                } else {
                    let li = enc_idx - common_cnt;
                    if li < local_cnt {
                        let lo = sec.saturating_add(local_off).saturating_add(4 * li);
                        if lo + 4 <= blob.len() { read_u32_le(blob, lo).unwrap_or(0) } else { 0 }
                    } else {
                        0
                    }
                };
                if enc != 0 {
                    strong.insert(text_vmaddr.wrapping_add(fn_off as u64).wrapping_add((entry & 0x00FF_FFFF) as u64));
                }
            }
        }
    }

    // Parse Itanium C++ ABI LSDA landing pads when present
    let first_lsda = read_u32_le(blob, index_off + 8).unwrap_or(0) as usize;
    let last_lsda = read_u32_le(blob, index_off + 12 * (index_cnt - 1) + 8).unwrap_or(0) as usize;
    if first_lsda > 0 && last_lsda > first_lsda && last_lsda <= blob.len() {
        let mut at = first_lsda;
        while at + 8 <= last_lsda {
            let fn_off = read_u32_le(blob, at).unwrap_or(0) as u64;
            let lsda_off = read_u32_le(blob, at + 4).unwrap_or(0) as u64;
            at += 8;
            if lsda_off == 0 { continue; }
            let fn_va = text_vmaddr.wrapping_add(fn_off);
            let lsda_va = text_vmaddr.wrapping_add(lsda_off);
            if let Some(hdr) = read_va(lsda_va, 32) {
                if hdr.is_empty() || hdr[0] != 0xFF { continue; }
                let mut cur = 1usize;
                if cur >= hdr.len() { continue; }
                if hdr[cur] != 0xFF {
                    let Some((_, next)) = uleb128_slice(&hdr, cur + 1) else { continue };
                    cur = next;
                } else {
                    cur += 1;
                }
                if cur >= hdr.len() { continue; }
                let cs_enc = hdr[cur];
                let Some((cs_len, table_start)) = uleb128_slice(&hdr, cur + 1) else { continue };
                let total = table_start.saturating_add(cs_len as usize);
                if total > 262_144 { continue; }
                let Some(tbl) = read_va(lsda_va, total) else { continue };
                let mut p = table_start;
                while p < tbl.len() {
                    let Some((_, p1)) = read_cs_val(&tbl, p, cs_enc) else { break };
                    let Some((_, p2)) = read_cs_val(&tbl, p1, cs_enc) else { break };
                    let Some((pad, p3)) = read_cs_val(&tbl, p2, cs_enc) else { break };
                    let Some((_, p4)) = uleb128_slice(&tbl, p3) else { break };
                    p = p4;
                    if pad != 0 {
                        pads.insert(fn_va.wrapping_add(pad as u64));
                    }
                }
            }
        }
    }

    (strong, pads)
}

fn uleb128_slice(buf: &[u8], mut at: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let &b = buf.get(at)?;
        at += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((val, at));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn read_cs_val(buf: &[u8], at: usize, enc: u8) -> Option<(i64, usize)> {
    match enc {
        0x01 => uleb128_slice(buf, at).map(|(v, n)| (v as i64, n)),
        0x03 => {
            let b: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
            Some((u32::from_le_bytes(b) as i64, at + 4))
        }
        0x0B => {
            let b: [u8; 4] = buf.get(at..at + 4)?.try_into().ok()?;
            Some((i32::from_le_bytes(b) as i64, at + 4))
        }
        _ => None,
    }
}

#[inline]
fn decode_adr_imm(word: u32, pc: u64, page: bool) -> u64 {
    let immlo = ((word >> 29) & 3) as i64;
    let immhi = ((word >> 5) & 0x7FFFF) as i64;
    let raw21 = (immhi << 2) | immlo;
    let signed21 = if (raw21 & 0x10_0000) != 0 { raw21 - 0x20_0000 } else { raw21 };
    if page {
        (pc & !0xFFFu64).wrapping_add((signed21 << 12) as u64)
    } else {
        pc.wrapping_add(signed21 as u64)
    }
}

#[inline]
fn is_call_word(word: u32) -> bool {
    (word & 0xFC00_0000) == 0x9400_0000
        || (word & 0xFFFF_FC1F) == 0xD63F_0000
        || (word & 0xFFFF_F81F) == 0xD63F_081F
        || (word & 0xFFFF_F800) == 0xD73F_0800
}

#[inline]
fn is_add_sp_imm(word: u32) -> bool {
    (word & 0xFF80_03FF) == 0x9100_03FF
}

#[inline]
fn is_terminator_word(word: u32, pc: u64) -> bool {
    matches!(
        decode_flow(word, pc),
        Flow::DirectBranch(_) | Flow::IndirectBranch | Flow::ReturnOrStop
    )
}

#[inline]
fn is_unmodeled_tme(word: u32) -> bool {
    (word & 0xFFFF_FE1F) == 0xD523_3060
        || word == 0xD503_307F
        || (word & 0xFFE0_001F) == 0xD460_0000
}

fn decode_hardened_jump_table<W, R>(
    pc: u64,
    in_inst_secs: &dyn Fn(u64) -> bool,
    read_word: &W,
    read_i32s: &R,
) -> Option<(u64, usize, Vec<u64>)>
where
    W: Fn(u64) -> Option<(u64, u32)>,
    R: Fn(u64, usize) -> Option<Vec<i32>>,
{
    if pc < 24 { return None; }
    let (_, w0) = read_word(pc - 20)?;
    let (_, w1) = read_word(pc - 16)?;
    let (_, w2) = read_word(pc - 12)?;
    let (_, w3) = read_word(pc - 8)?;
    let (_, w4) = read_word(pc - 4)?;
    let (_, w5) = read_word(pc)?;
    if w5 != 0xD61F_0200 // br x16
        || (w0 & 0x9F00_001F) != 0x9000_0011 // adrp x17, page
        || (w1 & 0xFF80_03FF) != 0x9100_0231 // add x17, x17, #imm
        || w2 != 0xB890_7A30                 // ldrsw x16, [x17, x16, lsl #2]
        || (w3 & 0x9F00_001F) != 0x1000_0011 // adr x17, anchor
        || w4 != 0x8B10_0230                 // add x16, x17, x16
    {
        return None;
    }
    let page = decode_adr_imm(w0, pc - 20, true);
    let sh = ((w1 >> 22) & 1) * 12;
    let low = (((w1 >> 10) & 0xFFF) as u64) << sh;
    let anchor = decode_adr_imm(w3, pc - 8, false);

    // Scan up to 8 instructions before pc - 20 for csel/csneg x16, x16, xzr, ls
    let mut limit: Option<usize> = None;
    for step in 1..=8u64 {
        let at = match (pc - 20).checked_sub(4 * step) {
            Some(a) => a,
            None => break,
        };
        let Some((_, wa)) = read_word(at) else { break };
        if wa == 0x9A9F_9210 || wa == 0xDA9F_9610 {
            for bstep in 1..=6u64 {
                let before = match at.checked_sub(4 * bstep) {
                    Some(b) => b,
                    None => break,
                };
                let Some((_, wb)) = read_word(before) else { break };
                // cmp x16, #imm12{, lsl #12} (subs xzr, x16, #imm)
                if (wb & 0xFF80_03FF) == 0xF100_021F {
                    let csh = ((wb >> 22) & 1) * 12;
                    limit = Some((((wb >> 10) & 0xFFF) as usize) << csh);
                    break;
                }
                // cmp x16, xRm (shifted or extended)
                if (wb & 0xFFE0_FC1F) == 0xEB00_021F || (wb & 0xFFE0_FC1F) == 0xEB20_621F {
                    let rm = (wb >> 16) & 31;
                    if rm == 31 {
                        limit = Some(0);
                    } else {
                        for mstep in 1..=6u64 {
                            let Some(m_at) = before.checked_sub(4 * mstep) else { break };
                            let Some((_, wm)) = read_word(m_at) else { break };
                            // movz wRm/xRm, #imm16 (hw == 0)
                            if (wm & 0x7FE0_001F) == (0x5280_0000 | rm) {
                                limit = Some(((wm >> 5) & 0xFFFF) as usize);
                                break;
                            }
                        }
                    }
                    break;
                }
            }
            break;
        }
    }
    let lim = limit?;
    if lim > 65_535 {
        return None;
    }
    let count = lim + 1;
    let table_va = page.wrapping_add(low);
    if (table_va & 3) != 0 {
        return None;
    }
    let entries = read_i32s(table_va, count)?;
    let mut targets = Vec::with_capacity(entries.len());
    for e in entries {
        let t = anchor.wrapping_add((e as i64) as u64);
        if (t & 3) != 0 || !in_inst_secs(t) {
            return None;
        }
        targets.push(t);
    }
    targets.sort_unstable();
    targets.dedup();
    Some((table_va, count, targets))
}

/// Sound multi-grade CFG code proof matching `zeta_userland_code.py:prove_roots`.
pub fn prove_cfg<W, R, E>(
    inst_secs: &[(u64, u64)],
    strong_roots: &[u64],
    ordered_roots: &[u64],
    weak_roots: &[u64],
    all_starts: &[u64],
    pointer_seeds: &[u64],
    read_word: W,
    read_i32s: R,
    is_external_exec: E,
) -> HashMap<u64, (u64, u32)>
where
    W: Fn(u64) -> Option<(u64, u32)>,
    R: Fn(u64, usize) -> Option<Vec<i32>>,
    E: Fn(u64) -> bool,
{
    let in_inst_secs = |va: u64| -> bool {
        (va & 3) == 0 && inst_secs.iter().any(|&(a, sz)| va >= a && va + 4 <= a + sz)
    };
    let section_ends: HashSet<u64> = inst_secs.iter().map(|&(a, sz)| a.wrapping_add(sz)).collect();
    let boundaries: HashSet<u64> = all_starts.iter().copied().collect();

    let mut proven: HashMap<u64, (u64, u32)> = HashMap::new();
    let mut data_words: HashSet<u64> = HashSet::new();
    let mut self_anchors: HashSet<u64> = HashSet::new();

    let walk = |roots: &[u64],
                strict: bool,
                proven: &HashMap<u64, (u64, u32)>,
                data_words: &HashSet<u64>|
     -> Option<(Vec<(u64, u64, u32)>, Vec<(u64, usize)>, Vec<u64>)> {
        let mut found_map: HashMap<u64, (u64, u32)> = HashMap::new();
        let mut tables: Vec<(u64, usize)> = Vec::new();
        let mut anchors: Vec<u64> = Vec::new();
        let mut work: Vec<u64> = roots.to_vec();

        while let Some(mut pc) = work.pop() {
            let mut after_call = false;
            while !proven.contains_key(&pc) && !found_map.contains_key(&pc) {
                let Some((foff, word)) = read_word(pc) else {
                    if is_external_exec(pc) {
                        break;
                    }
                    if strict {
                        return None;
                    }
                    break;
                };
                if strict && (word & 0xFFFF_0000) == 0 && after_call {
                    // Clang's UDF trap emitted immediately after a noreturn call
                    break;
                }
                let verdict = classify_sm8250(word);
                let unmodeled = is_unmodeled_tme(word)
                    || verdict.status == VerdictKind::Unknown
                    || (strict && verdict.status == VerdictKind::Privileged);
                if unmodeled || data_words.contains(&pc) || (strict && (word & 0xFFFF_0000) == 0) {
                    if strict {
                        return None;
                    }
                    break;
                }
                after_call = is_call_word(word) || (after_call && is_add_sp_imm(word));
                found_map.insert(pc, (foff, word));

                match decode_flow(word, pc) {
                    Flow::DirectBranch(t) => {
                        work.push(t);
                        break;
                    }
                    Flow::DirectCall(t) | Flow::CondBranch(t) => {
                        work.push(t);
                    }
                    Flow::ReturnOrStop => {
                        break;
                    }
                    Flow::IndirectBranch => {
                        if word == 0xD61F_0200 {
                            if let Some((tva, cnt, targets)) =
                                decode_hardened_jump_table(pc, &in_inst_secs, &read_word, &read_i32s)
                            {
                                tables.push((tva, cnt));
                                anchors.push(pc - 8);
                                work.extend(targets);
                            }
                        }
                        break;
                    }
                    Flow::Fallthrough | Flow::IndirectCall => {}
                }

                pc = pc.wrapping_add(4);
                if after_call && section_ends.contains(&pc) {
                    break;
                }
                if boundaries.contains(&pc) {
                    if strict && !after_call && !proven.contains_key(&pc) && !found_map.contains_key(&pc) {
                        return None;
                    }
                    break;
                }
            }
        }

        let found_vec: Vec<(u64, u64, u32)> = found_map.into_iter().map(|(va, (o, w))| (va, o, w)).collect();
        Some((found_vec, tables, anchors))
    };

    // 1. Walk strong roots (unwind-covered starts + LC_MAIN)
    let valid_strong: Vec<u64> = strong_roots.iter().copied().filter(|&a| in_inst_secs(a)).collect();
    if !valid_strong.is_empty() {
        if let Some((found, tables, anchors)) = walk(&valid_strong, false, &proven, &data_words) {
            for (tva, cnt) in tables {
                for k in 0..cnt {
                    data_words.insert(tva.wrapping_add(4 * k as u64));
                }
            }
            for a in anchors {
                self_anchors.insert(a);
            }
            for (va, off, w) in found {
                if !data_words.contains(&va) {
                    proven.insert(va, (off, w));
                }
            }
        }
    }

    let mut tried: HashSet<u64> = HashSet::new();
    let mut rejected: Vec<u64> = Vec::new();

    let attempt = |root: u64,
                       proven: &mut HashMap<u64, (u64, u32)>,
                       data_words: &mut HashSet<u64>,
                       self_anchors: &mut HashSet<u64>,
                       tried: &mut HashSet<u64>,
                       rejected: &mut Vec<u64>|
     -> bool {
        tried.insert(root);
        let Some((found, tables, anchors)) = walk(&[root], true, proven, data_words) else {
            rejected.push(root);
            return false;
        };
        let found_vas: HashSet<u64> = found.iter().map(|&(va, _, _)| va).collect();
        for &(tva, cnt) in &tables {
            for k in 0..cnt {
                let dw = tva.wrapping_add(4 * k as u64);
                if proven.contains_key(&dw) || found_vas.contains(&dw) {
                    rejected.push(root);
                    return false;
                }
            }
        }
        for (tva, cnt) in tables {
            for k in 0..cnt {
                data_words.insert(tva.wrapping_add(4 * k as u64));
            }
        }
        for a in anchors {
            self_anchors.insert(a);
        }
        for (va, off, w) in found {
            proven.insert(va, (off, w));
        }
        true
    };

    // 2. Materialized ADR / ADRP+ADD & pointer seeds
    loop {
        let mut cands: BTreeSet<u64> = BTreeSet::new();
        for &p in pointer_seeds {
            if in_inst_secs(p) && !proven.contains_key(&p) && !data_words.contains(&p) && !tried.contains(&p) {
                cands.insert(p);
            }
        }
        for (&pc, &(_, w)) in &proven {
            if self_anchors.contains(&pc) {
                continue;
            }
            if (w & 0x9F00_0000) == 0x1000_0000 {
                let t = decode_adr_imm(w, pc, false);
                if in_inst_secs(t) && !proven.contains_key(&t) && !data_words.contains(&t) && !tried.contains(&t) {
                    cands.insert(t);
                }
            } else if (w & 0x9F00_0000) == 0x9000_0000 {
                let rd = w & 31;
                if rd != 31 {
                    if let Some(&(_, wn)) = proven.get(&pc.wrapping_add(4)) {
                        if (wn & 0xFF80_0000) == 0x9100_0000 && (wn & 31) == rd && ((wn >> 5) & 31) == rd {
                            let page = decode_adr_imm(w, pc, true);
                            let sh = ((wn >> 22) & 1) * 12;
                            let imm = (((wn >> 10) & 0xFFF) as u64) << sh;
                            let t = page.wrapping_add(imm);
                            if in_inst_secs(t) && !proven.contains_key(&t) && !data_words.contains(&t) && !tried.contains(&t) {
                                cands.insert(t);
                            }
                        }
                    }
                }
            }
        }
        if cands.is_empty() {
            break;
        }
        let mut any = false;
        for root in cands {
            if !proven.contains_key(&root) && !data_words.contains(&root) {
                if attempt(root, &mut proven, &mut data_words, &mut self_anchors, &mut tried, &mut rejected) {
                    any = true;
                }
            }
        }
        if !any {
            break;
        }
    }

    // 3. Ordered structured roots (LSDA landing pads + symbol/ObjC stubs)
    let mut ord_sorted = ordered_roots.to_vec();
    ord_sorted.sort_unstable();
    ord_sorted.dedup();
    for root in ord_sorted {
        if in_inst_secs(root) && !proven.contains_key(&root) && !data_words.contains(&root) && !tried.contains(&root) {
            attempt(root, &mut proven, &mut data_words, &mut self_anchors, &mut tried, &mut rejected);
        }
    }

    // 4. Weak roots (bare LC_FUNCTION_STARTS not covered by __unwind_info)
    let mut weak_sorted = weak_roots.to_vec();
    weak_sorted.sort_unstable();
    weak_sorted.dedup();
    for root in weak_sorted {
        if in_inst_secs(root) && !proven.contains_key(&root) && !data_words.contains(&root) && !tried.contains(&root) {
            attempt(root, &mut proven, &mut data_words, &mut self_anchors, &mut tried, &mut rejected);
        }
    }

    // 5. Retry tentative roots that hit an atom proven later
    loop {
        let retry = core::mem::take(&mut rejected);
        let mut progress = false;
        for root in retry {
            if proven.contains_key(&root) || data_words.contains(&root) {
                continue;
            }
            if attempt(root, &mut proven, &mut data_words, &mut self_anchors, &mut tried, &mut rejected) {
                progress = true;
            }
        }
        if !progress {
            break;
        }
    }

    // 6. Intra-atom post-terminator gaps (e.g. cold epilogues/error exits inside a proven atom)
    if !all_starts.is_empty() {
        let mut atoms = all_starts.to_vec();
        atoms.sort_unstable();
        atoms.dedup();
        let max_va = inst_secs.iter().map(|&(a, sz)| a + sz).max().unwrap_or(0);
        loop {
            let mut progress = false;
            for (idx, &start) in atoms.iter().enumerate() {
                if !proven.contains_key(&start) {
                    continue;
                }
                let end = if idx + 1 < atoms.len() { atoms[idx + 1] } else { max_va };
                let mut pc = start;
                while pc + 4 < end {
                    let after = pc + 4;
                    if let Some(&(_, w)) = proven.get(&pc) {
                        if is_terminator_word(w, pc)
                            && in_inst_secs(after)
                            && !proven.contains_key(&after)
                            && !data_words.contains(&after)
                            && !tried.contains(&after)
                            && attempt(after, &mut proven, &mut data_words, &mut self_anchors, &mut tried, &mut rejected)
                        {
                            progress = true;
                        }
                    }
                    pc += 4;
                }
            }
            if !progress {
                break;
            }
        }
    }

    // 7. Synthetic stripped fixture fallback (no LC_MAIN, no LC_FUNCTION_STARTS)
    if proven.is_empty() && strong_roots.is_empty() && weak_roots.is_empty() && !inst_secs.is_empty() {
        let root = inst_secs[0].0;
        attempt(root, &mut proven, &mut data_words, &mut self_anchors, &mut tried, &mut rejected);
    }

    proven
}
