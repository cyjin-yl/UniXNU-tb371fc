// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Single native Rust binary for Sosetta (Snapdragon Rosetta) static Mach-O /
//! dyld_shared_cache translation, verification, and AArch64 real-time runtime
//! benchmarking.

mod json;
mod rt_bench;

use sosetta_core::cache;
use sosetta_core::macho::{self, MachO};
use sosetta_core::sha256::sha256_hex;
use sosetta_core::translate::{self, RetainedPolicy, TranslateOptions, TranslationPlan};
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process;
use std::time::Instant;

fn usage() -> ! {
    eprintln!(
        "sosetta {} — Pure-Rust Snapdragon 870 ISA auditor, translator & real-time JIT verifier\n\
         \n\
         USAGE:\n\
           sosetta targets\n\
           sosetta audit --input <path> [--universal-slice] [--share-helpers] [--strict] [--json]\n\
           sosetta translate --input <path> --output <path> [--universal-slice]\n\
                             [--strip-cms-to-adhoc] [--share-helpers]\n\
                             [--retained report|reject] [--report <json>]\n\
           sosetta verify --original <path> --translated <path> [--universal-slice]\n\
                          [--strip-cms-to-adhoc] [--share-helpers]\n\
           sosetta cache-translate --cache <main-cache> [--output-dir <dir>]\n\
                                   [--image <install-name>]... [--share-helpers]\n\
                                   [--apply-pauth] [--report <json>]\n\
           sosetta rt-bench [--tier1-iters N] [--tier2-iters N]",
        env!("CARGO_PKG_VERSION")
    );
    process::exit(2);
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> String {
    *i += 1;
    if *i >= args.len() {
        eprintln!("missing value for {}", flag);
        process::exit(2);
    }
    args[*i].clone()
}

fn maybe_thin<'a>(raw: &'a [u8], universal_slice: bool) -> Result<&'a [u8], String> {
    if universal_slice {
        macho::thin_arm64e(raw).map(|(slice, _)| slice).map_err(|e| e.to_string())
    } else {
        Ok(raw)
    }
}

fn fmt_plan_json(
    plan: &TranslationPlan,
    input_sha: &str,
    output_sha: Option<&str>,
    cdhash: Option<&str>,
    page_size: Option<usize>,
    cms_stripped: usize,
    elapsed_ms: f64,
    verified: Option<bool>,
) -> String {
    let mut retained_by_feature: BTreeMap<String, usize> = BTreeMap::new();
    let mut retained_by_reason: BTreeMap<String, usize> = BTreeMap::new();
    for r in &plan.retained {
        *retained_by_feature.entry(r.feature.to_string()).or_insert(0) += 1;
        *retained_by_reason.entry(r.reason.to_string()).or_insert(0) += 1;
    }
    let pool_cap = plan.pool.as_ref().map_or(0, |p| p.size);

    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"target\": \"sm8250-kryo585\",");
    let _ = writeln!(out, "  \"engine\": \"sosetta-rust\",");
    let _ = writeln!(out, "  \"elapsed_ms\": {:.3},", elapsed_ms);
    let _ = writeln!(out, "  \"input_sha256\": {},", json::escape(input_sha));
    if let Some(os) = output_sha {
        let _ = writeln!(out, "  \"output_sha256\": {},", json::escape(os));
    }
    if let Some(cd) = cdhash {
        let _ = writeln!(out, "  \"cdhash\": {},", json::escape(cd));
    }
    if let Some(ps) = page_size {
        let _ = writeln!(out, "  \"page_size\": {},", ps);
    }
    if cms_stripped > 0 {
        let _ = writeln!(out, "  \"cms_stripped_bytes\": {},", cms_stripped);
    }
    if let Some(v) = verified {
        let _ = writeln!(out, "  \"code_pages_verified\": {},", v);
    }
    let _ = writeln!(out, "  \"proven_instructions\": {},", plan.proven_instructions);
    let _ = writeln!(out, "  \"pauth_lowered\": {},", plan.pauth_edits.len());
    let _ = writeln!(out, "  \"inline_lowered\": {},", plan.inline.len());
    let _ = writeln!(out, "  \"island_lowered\": {},", plan.islands.len());
    let _ = writeln!(out, "  \"shared_helpers\": {},", plan.helpers.len());
    let _ = writeln!(out, "  \"island_bytes_used\": {},", plan.pool_used);
    let _ = writeln!(out, "  \"island_pool_capacity\": {},", pool_cap);
    let _ = writeln!(out, "  \"retained_count\": {},", plan.retained.len());
    let _ = writeln!(out, "  \"by_rule\": {},", json::fmt_u64_map(&plan.by_rule));
    let _ = writeln!(out, "  \"retained_by_feature\": {},", json::fmt_u64_map(&retained_by_feature));
    let _ = writeln!(out, "  \"retained_by_reason\": {},", json::fmt_u64_map(&retained_by_reason));
    let _ = writeln!(out, "  \"exclusive_escape_count\": {}", plan.exclusive_state.escapes.len());
    let _ = write!(out, "}}");
    out
}

fn cmd_targets() {
    println!(
        "{{\n\
         \x20 \"target\": \"sm8250-kryo585\",\n\
         \x20 \"architecture\": \"ARMv8.2-A + FEAT_LRCPC + FEAT_FP16 + FEAT_LSE + FEAT_RDM + FEAT_DotProd\",\n\
         \x20 \"static_lowered_families\": [\"FEAT_PAuth\", \"FEAT_LRCPC2\", \"FEAT_JSCVT\", \"FEAT_FlagM\", \"FEAT_FlagM2\", \"FEAT_SHA3\", \"FEAT_SB\", \"FEAT_ECV\", \"FEAT_CSSC\"],\n\
         \x20 \"runtime_emulated_families\": [\"FEAT_LRCPC2\", \"FEAT_JSCVT\", \"FEAT_FlagM\", \"FEAT_FlagM2\", \"FEAT_SHA3\", \"FEAT_SHA512\", \"FEAT_FRINTTS\", \"FEAT_FCMA\", \"FEAT_SB\", \"FEAT_ECV\", \"FEAT_DIT\", \"FEAT_SSBS\", \"FEAT_CSSC\", \"FEAT_LSE2\"],\n\
         \x20 \"engine\": \"sosetta-rust\",\n\
         \x20 \"version\": {}\n\
         }}",
        json::escape(env!("CARGO_PKG_VERSION"))
    );
}

fn cmd_audit(args: &[String]) -> Result<(), String> {
    let mut input: Option<String> = None;
    let mut universal_slice = false;
    let mut share_helpers = false;
    let mut strict = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => input = Some(next_arg(args, &mut i, "--input")),
            "--universal-slice" => universal_slice = true,
            "--share-helpers" => share_helpers = true,
            "--strict" => strict = true,
            "--json" => {}
            other => return Err(format!("unknown audit argument: {}", other)),
        }
        i += 1;
    }
    let input = input.ok_or("audit requires --input <path>")?;
    let t0 = Instant::now();
    let raw = fs::read(&input).map_err(|e| format!("read {}: {}", input, e))?;
    let in_sha = sha256_hex(&raw);
    let data = maybe_thin(&raw, universal_slice)?;
    let plan = translate::plan_macho(&data, share_helpers).map_err(|e| e.to_string())?;
    if strict && !plan.retained.is_empty() {
        return Err(format!("strict audit rejected {} retained foreign instructions", plan.retained.len()));
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{}", fmt_plan_json(&plan, &in_sha, None, None, None, 0, ms, None));
    Ok(())
}

fn cmd_translate(args: &[String]) -> Result<(), String> {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut report: Option<String> = None;
    let mut universal_slice = false;
    let mut strip_cms_to_adhoc = false;
    let mut share_helpers = false;
    let mut retained = RetainedPolicy::Report;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => input = Some(next_arg(args, &mut i, "--input")),
            "--output" => output = Some(next_arg(args, &mut i, "--output")),
            "--report" => report = Some(next_arg(args, &mut i, "--report")),
            "--universal-slice" => universal_slice = true,
            "--strip-cms-to-adhoc" => strip_cms_to_adhoc = true,
            "--share-helpers" => share_helpers = true,
            "--retained" => {
                let v = next_arg(args, &mut i, "--retained");
                retained = match v.as_str() {
                    "report" => RetainedPolicy::Report,
                    "reject" => RetainedPolicy::Reject,
                    _ => return Err(format!("invalid --retained value: {}", v)),
                };
            }
            other => return Err(format!("unknown translate argument: {}", other)),
        }
        i += 1;
    }
    let input = input.ok_or("translate requires --input <path>")?;
    let output = output.ok_or("translate requires --output <path>")?;
    let t0 = Instant::now();
    let raw = fs::read(&input).map_err(|e| format!("read {}: {}", input, e))?;
    let data = maybe_thin(&raw, universal_slice)?;
    let opts = TranslateOptions {
        plain_pointers: true,
        share_helpers,
        strip_cms_to_adhoc,
        retained,
    };
    let (out_bytes, rep_obj) = translate::translate_macho(&data, &opts).map_err(|e| e.to_string())?;
    let parsed = MachO::parse(&out_bytes).map_err(|e| e.to_string())?;
    let sig = parsed.code_signature.ok_or("translated image missing signature")?;
    let verified = macho::verify_code_pages(&out_bytes, sig).map_err(|e| e.to_string())?;
    fs::write(&output, &out_bytes).map_err(|e| format!("write {}: {}", output, e))?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rep = fmt_plan_json(
        &rep_obj.plan,
        &rep_obj.input_sha256,
        Some(&rep_obj.output_sha256),
        Some(&verified.cdhash),
        Some(1usize << verified.code_page_shift),
        rep_obj.cms_stripped_bytes,
        ms,
        Some(true),
    );
    if let Some(rp) = report {
        fs::write(&rp, &rep).map_err(|e| format!("write {}: {}", rp, e))?;
    }
    println!("{}", rep);
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let mut original: Option<String> = None;
    let mut translated: Option<String> = None;
    let mut universal_slice = false;
    let mut strip_cms_to_adhoc = false;
    let mut share_helpers = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--original" => original = Some(next_arg(args, &mut i, "--original")),
            "--translated" => translated = Some(next_arg(args, &mut i, "--translated")),
            "--universal-slice" => universal_slice = true,
            "--strip-cms-to-adhoc" => strip_cms_to_adhoc = true,
            "--share-helpers" => share_helpers = true,
            other => return Err(format!("unknown verify argument: {}", other)),
        }
        i += 1;
    }
    let original = original.ok_or("verify requires --original <path>")?;
    let translated = translated.ok_or("verify requires --translated <path>")?;
    let orig_raw = fs::read(&original).map_err(|e| format!("read {}: {}", original, e))?;
    let got_bytes = fs::read(&translated).map_err(|e| format!("read {}: {}", translated, e))?;
    let orig_data = maybe_thin(&orig_raw, universal_slice)?;
    let opts = TranslateOptions {
        plain_pointers: true,
        share_helpers,
        strip_cms_to_adhoc,
        retained: RetainedPolicy::Report,
    };
    let (expected_bytes, _) = translate::translate_macho(&orig_data, &opts).map_err(|e| e.to_string())?;
    if expected_bytes != got_bytes {
        return Err("translated output does not match deterministic Sosetta lowering".to_string());
    }
    let parsed = MachO::parse(&got_bytes).map_err(|e| e.to_string())?;
    let sig = parsed.code_signature.ok_or("translated image missing signature")?;
    let verified = macho::verify_code_pages(&got_bytes, sig).map_err(|e| e.to_string())?;
    println!(
        "{{\"verified\": true, \"cdhash\": {}, \"pages_verified\": {}, \"page_size\": {}}}",
        json::escape(&verified.cdhash),
        verified.code_pages_verified,
        1usize << verified.code_page_shift
    );
    Ok(())
}

fn cmd_cache_translate(args: &[String]) -> Result<(), String> {
    let mut cache_path: Option<String> = None;
    let mut output_dir: Option<String> = None;
    let mut report: Option<String> = None;
    let mut images: Vec<String> = Vec::new();
    let mut share_helpers = true;
    let mut apply_pauth = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cache" => cache_path = Some(next_arg(args, &mut i, "--cache")),
            "--output-dir" => output_dir = Some(next_arg(args, &mut i, "--output-dir")),
            "--report" => report = Some(next_arg(args, &mut i, "--report")),
            "--image" => images.push(next_arg(args, &mut i, "--image")),
            "--share-helpers" => share_helpers = true,
            "--no-share-helpers" => share_helpers = false,
            "--apply-pauth" => apply_pauth = true,
            other => return Err(format!("unknown cache-translate argument: {}", other)),
        }
        i += 1;
    }
    let cache_path = cache_path.ok_or("cache-translate requires --cache <path>")?;
    let t0 = Instant::now();
    let r = cache::translate_cache_subcaches(
        Path::new(&cache_path),
        output_dir.as_deref().map(Path::new),
        &images,
        share_helpers,
        apply_pauth,
    )
    .map_err(|e| e.to_string())?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut retained_by_feature: BTreeMap<String, usize> = BTreeMap::new();
    for img in &r.image_summaries {
        for (k, &v) in &img.by_rule {
            *by_rule.entry(k.clone()).or_insert(0) += v;
        }
        for (k, &v) in &img.retained_by_feature {
            *retained_by_feature.entry(k.clone()).or_insert(0) += v;
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"engine\": \"sosetta-rust\",");
    let _ = writeln!(out, "  \"elapsed_ms\": {:.3},", ms);
    let _ = writeln!(out, "  \"subcache_count_total\": {},", r.subcache_count);
    let _ = writeln!(out, "  \"image_count_total\": {},", r.total_images);
    let _ = writeln!(out, "  \"images_processed\": {},", r.selected_images);
    let _ = writeln!(out, "  \"subcaches_modified\": {},", r.modified_subcaches.len());
    let _ = writeln!(out, "  \"share_helpers\": {},", r.share_helpers);
    let _ = writeln!(out, "  \"apply_pauth\": {},", r.apply_pauth);
    let _ = writeln!(out, "  \"total_pauth_edits\": {},", r.total_pauth_edits);
    let _ = writeln!(out, "  \"total_sosetta_inline\": {},", r.total_sosetta_inline);
    let _ = writeln!(out, "  \"total_sosetta_islands\": {},", r.total_sosetta_islands);
    let _ = writeln!(out, "  \"total_pool_used_bytes\": {},", r.total_pool_used_bytes);
    let _ = writeln!(out, "  \"total_fips_seals\": {},", r.total_fips_seals);
    let _ = writeln!(out, "  \"os_boot_verified\": {},", r.os_boot_verified);
    let _ = writeln!(out, "  \"by_rule\": {},", json::fmt_u64_map(&by_rule));
    let _ = writeln!(out, "  \"retained_by_feature\": {},", json::fmt_u64_map(&retained_by_feature));
    let _ = writeln!(out, "  \"images\": [");
    for (idx, img) in r.image_summaries.iter().enumerate() {
        let comma = if idx + 1 < r.image_summaries.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"path\": {}, \"subcache_index\": {}, \"proven_instructions\": {}, \"pauth_edits\": {}, \"inline_lowered\": {}, \"islands_lowered\": {}, \"fips_hmac_resealed\": {}, \"by_rule\": {}, \"retained_by_feature\": {}}}{}",
            json::escape(&img.path),
            img.subcache_index,
            img.proven_instructions,
            img.pauth_edits,
            img.inline_lowered,
            img.islands_lowered,
            img.fips_hmac_resealed,
            json::fmt_u64_map(&img.by_rule),
            json::fmt_u64_map(&img.retained_by_feature),
            comma
        );
    }
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, "  \"subcaches\": [");
    for (idx, sc) in r.modified_subcaches.iter().enumerate() {
        let comma = if idx + 1 < r.modified_subcaches.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"index\": {}, \"filename\": {}, \"pool_bytes\": {}, \"pool_used_bytes\": {}, \"pauth_edits\": {}, \"sosetta_inline\": {}, \"sosetta_islands\": {}, \"shared_helpers\": {}, \"fips_seals_updated\": {}, \"pages_verified\": {}, \"page_size\": {}, \"original_cdhash\": {}, \"new_cdhash\": {}, \"output_sha256\": {}, \"verified\": {}}}{}",
            sc.index,
            json::escape(&sc.filename),
            sc.pool_bytes,
            sc.pool_used_bytes,
            sc.pauth_edits,
            sc.sosetta_inline,
            sc.sosetta_islands,
            sc.shared_helpers,
            sc.fips_seals_updated,
            sc.pages_verified,
            1usize << sc.page_shift,
            json::escape(&sc.original_cdhash),
            json::escape(&sc.new_cdhash),
            json::escape(&sc.output_sha256),
            sc.verified,
            comma
        );
    }
    let _ = writeln!(out, "  ]");
    let _ = write!(out, "}}");

    if let Some(rp) = report {
        fs::write(&rp, &out).map_err(|e| format!("write {}: {}", rp, e))?;
    }
    println!("{}", out);
    Ok(())
}

fn cmd_rt_bench(args: &[String]) -> Result<(), String> {
    let mut t1 = 2000u64;
    let mut t2 = 200_000u64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tier1-iters" => {
                t1 = next_arg(args, &mut i, "--tier1-iters")
                    .parse()
                    .map_err(|_| "invalid --tier1-iters")?;
            }
            "--tier2-iters" => {
                t2 = next_arg(args, &mut i, "--tier2-iters")
                    .parse()
                    .map_err(|_| "invalid --tier2-iters")?;
            }
            other => return Err(format!("unknown rt-bench argument: {}", other)),
        }
        i += 1;
    }
    let out = rt_bench::run(t1, t2)?;
    println!("{}", out);
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }
    let res = match args[1].as_str() {
        "targets" => {
            cmd_targets();
            Ok(())
        }
        "audit" => cmd_audit(&args[2..]),
        "translate" => cmd_translate(&args[2..]),
        "verify" => cmd_verify(&args[2..]),
        "cache-translate" => cmd_cache_translate(&args[2..]),
        "rt-bench" => cmd_rt_bench(&args[2..]),
        "-h" | "--help" => usage(),
        other => Err(format!("unknown subcommand: {}", other)),
    };
    if let Err(err) = res {
        eprintln!("sosetta error: {}", err);
        process::exit(1);
    }
}
