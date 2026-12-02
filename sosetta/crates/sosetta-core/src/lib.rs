// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Sosetta core library (`#![no_std]` core + optional `std` Mach-O & shared-cache engine).

#![cfg_attr(not(feature = "std"), no_std)]

pub mod decode;
pub mod encode;
pub mod rules;
pub mod sha256;

#[cfg(feature = "std")]
pub mod a64;
#[cfg(feature = "std")]
pub mod cache;
#[cfg(feature = "std")]
pub mod cache_audit;
#[cfg(feature = "std")]
pub mod commpage;
#[cfg(feature = "std")]
pub mod dyld_cache;
#[cfg(feature = "std")]
pub mod entries;
#[cfg(feature = "std")]
pub mod image;
#[cfg(feature = "std")]
pub mod islands;
#[cfg(feature = "std")]
pub mod json;
#[cfg(feature = "std")]
pub mod macho;
#[cfg(feature = "std")]
pub mod pauth;
#[cfg(feature = "std")]
pub mod pacga;
#[cfg(feature = "std")]
pub mod proof;
#[cfg(feature = "std")]
pub mod roots;
#[cfg(feature = "std")]
pub mod stage1;
#[cfg(feature = "std")]
pub mod stage2;
#[cfg(feature = "std")]
pub mod system;
#[cfg(feature = "std")]
pub mod verdict;
#[cfg(feature = "std")]
pub mod tables;
#[cfg(feature = "std")]
pub mod target;
#[cfg(feature = "std")]
pub mod trust;

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::json::Json;
    use crate::decode::{classify_sm8250, VerdictKind};
    use crate::macho::{thin_arm64e, verify_code_pages, CodeSigRange};
    use crate::rules::{lower_sm8250, LoweringKind, RejectReason};
    use crate::sha256::sha256;
    use crate::stage2::{translate, RetainedPolicy};
    use crate::verdict::{classify, Status};

    fn signed_fixture(words: &[u32], page_shift: u8, pages: usize, cms: &[u8]) -> Vec<u8> {
        let base: u64 = 0x1_0000_0000;
        let text_off: usize = 0x400;
        let const_off: usize = 0x500;
        let page_size: usize = 1usize << page_shift;
        let sig_off: usize = page_size * pages;
        let ident = b"route-a.rust-synthetic\0";
        let version: u32 = 0x20400;
        let ident_off: usize = 88;
        let hash_off: usize = ((ident_off + ident.len() + 7) / 8) * 8;
        let mut cd = vec![0u8; hash_off + 32 * pages];
        let cd_flags: u32 = if cms.is_empty() { 2 } else { 0 };
        let cd_len = cd.len() as u32;
        cd[0..4].copy_from_slice(&0xFADE_0C02u32.to_be_bytes());
        cd[4..8].copy_from_slice(&cd_len.to_be_bytes());
        cd[8..12].copy_from_slice(&version.to_be_bytes());
        cd[12..16].copy_from_slice(&cd_flags.to_be_bytes());
        cd[16..20].copy_from_slice(&(hash_off as u32).to_be_bytes());
        cd[20..24].copy_from_slice(&(ident_off as u32).to_be_bytes());
        cd[28..32].copy_from_slice(&(pages as u32).to_be_bytes());
        cd[32..36].copy_from_slice(&(sig_off as u32).to_be_bytes());
        cd[36] = 32;
        cd[37] = 2;
        cd[39] = page_shift;
        cd[ident_off..ident_off + ident.len()].copy_from_slice(ident);

        let (sb_hdr_len, cms_blob) = if cms.is_empty() {
            (20usize, Vec::new())
        } else {
            let mut b = Vec::with_capacity(8 + cms.len());
            b.extend_from_slice(&0xFADE_0B01u32.to_be_bytes());
            b.extend_from_slice(&((8 + cms.len()) as u32).to_be_bytes());
            b.extend_from_slice(cms);
            (28usize, b)
        };
        let sig_size = sb_hdr_len + cd.len() + cms_blob.len();

        let make_sec = |name: &[u8], off: usize, sz: usize, flags: u32| -> Vec<u8> {
            let mut s = vec![0u8; 80];
            s[..name.len()].copy_from_slice(name);
            s[16..22].copy_from_slice(b"__TEXT");
            s[32..40].copy_from_slice(&(base + off as u64).to_le_bytes());
            s[40..48].copy_from_slice(&(sz as u64).to_le_bytes());
            s[48..52].copy_from_slice(&(off as u32).to_le_bytes());
            s[52..56].copy_from_slice(&2u32.to_le_bytes());
            s[64..68].copy_from_slice(&flags.to_le_bytes());
            s
        };

        let mut text_cmd = vec![0u8; 72];
        text_cmd[0..4].copy_from_slice(&0x19u32.to_le_bytes());
        text_cmd[4..8].copy_from_slice(&232u32.to_le_bytes());
        text_cmd[8..14].copy_from_slice(b"__TEXT");
        text_cmd[24..32].copy_from_slice(&base.to_le_bytes());
        text_cmd[32..40].copy_from_slice(&(sig_off as u64).to_le_bytes());
        text_cmd[48..56].copy_from_slice(&(sig_off as u64).to_le_bytes());
        text_cmd[56..60].copy_from_slice(&5u32.to_le_bytes());
        text_cmd[60..64].copy_from_slice(&5u32.to_le_bytes());
        text_cmd[64..68].copy_from_slice(&2u32.to_le_bytes());
        text_cmd.extend_from_slice(&make_sec(b"__text", text_off, words.len() * 4, 0x8000_0400));
        text_cmd.extend_from_slice(&make_sec(b"__const", const_off, 16, 0));

        let mut le_cmd = vec![0u8; 72];
        le_cmd[0..4].copy_from_slice(&0x19u32.to_le_bytes());
        le_cmd[4..8].copy_from_slice(&72u32.to_le_bytes());
        le_cmd[8..18].copy_from_slice(b"__LINKEDIT");
        le_cmd[24..32].copy_from_slice(&(base + sig_off as u64).to_le_bytes());
        le_cmd[32..40].copy_from_slice(&(page_size.max(0x1000) as u64).to_le_bytes());
        le_cmd[40..48].copy_from_slice(&(sig_off as u64).to_le_bytes());
        le_cmd[48..56].copy_from_slice(&(sig_size as u64).to_le_bytes());
        le_cmd[56..60].copy_from_slice(&1u32.to_le_bytes());
        le_cmd[60..64].copy_from_slice(&1u32.to_le_bytes());

        let mut main_cmd = vec![0u8; 24];
        main_cmd[0..4].copy_from_slice(&0x8000_0028u32.to_le_bytes());
        main_cmd[4..8].copy_from_slice(&24u32.to_le_bytes());
        main_cmd[8..16].copy_from_slice(&(text_off as u64).to_le_bytes());

        let mut cs_cmd = vec![0u8; 16];
        cs_cmd[0..4].copy_from_slice(&0x1Du32.to_le_bytes());
        cs_cmd[4..8].copy_from_slice(&16u32.to_le_bytes());
        cs_cmd[8..12].copy_from_slice(&(sig_off as u32).to_le_bytes());
        cs_cmd[12..16].copy_from_slice(&(sig_size as u32).to_le_bytes());

        let cmds = [text_cmd, le_cmd, main_cmd, cs_cmd];
        let sizeofcmds: usize = cmds.iter().map(|c| c.len()).sum();

        let mut data = vec![0u8; sig_off + sig_size];
        data[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        data[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
        data[8..12].copy_from_slice(&0x8000_0002u32.to_le_bytes());
        data[12..16].copy_from_slice(&2u32.to_le_bytes());
        data[16..20].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
        data[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
        let mut at = 32;
        for c in &cmds {
            data[at..at + c.len()].copy_from_slice(c);
            at += c.len();
        }
        for (i, &w) in words.iter().enumerate() {
            data[text_off + 4 * i..text_off + 4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        for p in 0..pages {
            let chunk = &data[p * page_size..((p + 1) * page_size).min(sig_off)];
            let d = sha256(chunk);
            cd[hash_off + 32 * p..hash_off + 32 * (p + 1)].copy_from_slice(&d);
        }
        let mut sb = Vec::with_capacity(sig_size);
        sb.extend_from_slice(&0xFADE_0CC0u32.to_be_bytes());
        sb.extend_from_slice(&(sig_size as u32).to_be_bytes());
        if cms.is_empty() {
            sb.extend_from_slice(&1u32.to_be_bytes());
            sb.extend_from_slice(&0u32.to_be_bytes());
            sb.extend_from_slice(&20u32.to_be_bytes());
            sb.extend_from_slice(&cd);
        } else {
            sb.extend_from_slice(&2u32.to_be_bytes());
            sb.extend_from_slice(&0u32.to_be_bytes());
            sb.extend_from_slice(&28u32.to_be_bytes());
            sb.extend_from_slice(&0x10000u32.to_be_bytes());
            sb.extend_from_slice(&((28 + cd.len()) as u32).to_be_bytes());
            sb.extend_from_slice(&cd);
            sb.extend_from_slice(&cms_blob);
        }
        data[sig_off..].copy_from_slice(&sb);
        data
    }

    fn field<'a>(report: &'a Json, path: &[&str]) -> &'a Json {
        path.iter().fold(report, |value, key| value.get(key).unwrap_or_else(|| panic!("no {key} in report")))
    }

    #[test]
    fn rules_and_classification_match_sm8250() {
        assert_eq!(classify(0xD503_30FF).feature, Some("FEAT_SB"));
        assert_eq!(classify(0xD53B_E0C8).feature, Some("FEAT_ECV"));
        assert_eq!(classify(0xDAC0_1820).feature, Some("FEAT_CSSC"));
        assert_eq!(classify(0x9AC0_1020).feature, Some("FEAT_MTE"));
        assert_eq!(classify(0xD400_0002).status, Status::Privileged);
        assert_eq!(lower_sm8250(0xD940_0041).unwrap().unwrap().kind, LoweringKind::Inline);
        assert_eq!(lower_sm8250(0x1E7E_00A3).unwrap().unwrap().words().unwrap().len(), 34);
        assert_eq!(lower_sm8250(0xD503_30FF).unwrap().unwrap().words().unwrap(), &[encode::DSB_SY, encode::ISB]);
        assert_eq!(lower_sm8250(0xD913_83E0).unwrap_err(), RejectReason::SpRelativeAccessBelowRedZone);
    }

    #[test]
    fn macos_16k_universal_cms_and_shared_helpers_translate_and_verify() {
        let mut words = vec![0xD503_233F, 0xD940_8041, 0xD503_30FF, 0xD53B_E0C8, 0xDAC0_1820];
        words.extend([0x1E7E_00A3; 30]); // 30x FJCVTZS share one helper: 132 + 30 * 16 bytes
        words.push(0xD65F_0BFF); // RETAA
        let thin = signed_fixture(&words, 14, 2, b"MACOSCMS12345678");
        let mut fat = Vec::new();
        for value in [0xCAFE_BABEu32, 1, 0x0100_000C, 0x8000_0002, 0x4000, thin.len() as u32, 14] {
            fat.extend_from_slice(&value.to_be_bytes());
        }
        fat.resize(0x4000, 0);
        fat.extend_from_slice(&thin);

        let (slice, meta) = thin_arm64e(&fat).unwrap();
        assert_eq!(meta.unwrap().offset, 0x4000);
        // Without CMS staging the CMS-signed image is refused.
        assert!(translate(slice, RetainedPolicy::Report, true, false, &Default::default()).is_err());

        let (out, report) = translate(slice, RetainedPolicy::Reject, true, true, &Default::default()).unwrap();
        assert_eq!(out.len(), thin.len());
        assert_eq!(field(&report, &["sosetta", "native_on_target"]), &Json::Bool(true));
        assert_eq!(field(&report, &["cms_staging", "stripped_cms_payload_bytes"]), &Json::Int(16));
        assert_eq!(field(&report, &["independent_signature", "code_page_shift"]), &Json::Int(14));
        assert_eq!(field(&report, &["independent_signature", "code_pages_verified"]), &Json::Int(2));
        assert_eq!(field(&report, &["instruction_edits"]), &Json::Int(1));
        let by_rule = field(&report, &["sosetta", "lowered", "by_rule"]);
        for (rule, count) in [("fjcvtzs", 30), ("sb", 1), ("cntvctss", 1), ("ctz", 1)] {
            assert_eq!(by_rule.get(rule), Some(&Json::Int(count)), "{rule}");
        }
        assert!(matches!(field(&report, &["sosetta", "lowered", "shared_helpers"]), Json::List(helpers) if helpers.len() == 1));
        assert_eq!(field(&report, &["sosetta", "native_requires", "CNTKCTL_EL1.EL0VCTEN"]), &Json::Int(1));
        let parsed = image::parse(&out).unwrap();
        assert_eq!(parsed.subtype_raw, 0);
        let region = parsed.code_signature.unwrap();
        let verified = verify_code_pages(&out, CodeSigRange { offset: region.offset, size: region.size }).unwrap();
        assert_eq!(&Json::Str(verified.cdhash), field(&report, &["cdhash"]));
    }

    #[test]
    fn exclusive_sequence_keeps_islands_out() {
        // LDXR x0, [x1]; LDAPUR x1, [x2, #8]; STXR w3, x0, [x1]; LDAPUR x1, [x2, #8]; RETAA
        let words = [0xC85F_7C20, 0xD940_8041, 0xC803_7C20, 0xD940_8041, 0xD65F_0BFF];
        let bin = signed_fixture(&words, 12, 1, &[]);
        let (_, report) = translate(&bin, RetainedPolicy::Report, false, false, &Default::default()).unwrap();
        assert!(matches!(field(&report, &["sosetta", "lowered", "islands"]), Json::List(islands) if islands.len() == 1));
        let retained = field(&report, &["sosetta", "retained"]);
        let Json::List(groups) = retained else { panic!("retained is not a list") };
        assert_eq!(groups.len(), 1);
        assert_eq!(field(&groups[0], &["reasons", "inside_exclusive_sequence"]), &Json::Int(1));
    }

    #[test]
    fn encoder_overflow_and_extended_classifier_guards() {
        assert_eq!(encode::ubfx(0, 0, 200, 100, 1), Err(encode::EncodeError::FieldOutOfRange));
        assert_eq!(encode::bfi(0, 0, 200, 100, 1), Err(encode::EncodeError::FieldOutOfRange));
        assert_eq!(encode::popcnt64(0xFFFF_FFFF_FFFF_FFFF), 64);

        assert_eq!(classify_sm8250(0x5400_0050).feature, Some("FEAT_HBC"));
        assert_eq!(classify_sm8250(0xCEC0_8420).feature, Some("FEAT_SM4"));
        assert_eq!(classify_sm8250(0xCE62_C820).feature, Some("FEAT_SM4"));
        assert_eq!(classify_sm8250(0xD460_00A0).feature, Some("FEAT_TME"));
        assert_eq!(classify_sm8250(0x4E22_EC20).feature, Some("FEAT_FHM"));
        assert_eq!(classify_sm8250(0x6E42_FC20).feature, Some("FEAT_BF16"));
        assert_eq!(classify_sm8250(0x4E82_A420).feature, Some("FEAT_I8MM"));
        assert_eq!(classify_sm8250(0xF83F_D100).feature, Some("FEAT_LS64"));
        assert_eq!(classify_sm8250(0x1901_0440).feature, Some("FEAT_MOPS"));
        assert_eq!(classify_sm8250(0x0200_1234).status, VerdictKind::Unknown);

        assert!(decode::is_exclusive_access_word(0xC87F_0020));
        assert!(decode::is_exclusive_access_word(0xC822_0020));
        assert!(decode::is_exclusive_access_word(0xD503_3F5F));
        assert!(!decode::is_exclusive_access_word(0xD400_0001));
    }
}
