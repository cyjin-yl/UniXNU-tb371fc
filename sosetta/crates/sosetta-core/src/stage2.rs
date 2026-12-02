// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Sosetta proper: translate one thin arm64e userland Mach-O for `sm8250-kryo585`.
//!
//! Ported from the retired Python `scripts/sosetta/translate.py`. Stage 1 is the equal-width
//! PAuth lowering with all of its Mach-O, code-proof and signature gates.
//! Stage 2 classifies every instruction the proof reached, as stage 1 leaves
//! it, lowers the foreign ones it has a rule for and records the rest. Its
//! output differs from the stage 1 output only in bytes it accounts for.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::commpage;
use crate::image::{self, Image};
use crate::islands::{self, Allocator, LiveExclusive, Pool};
use crate::json::{hex, Json};
use crate::macho::{resign_code_pages, stage_adhoc_signature, validated_code_directory, verify_code_pages, CodeSigRange};
use crate::pacga::Policy;
use crate::pauth;
use crate::proof::{self, Proof};
use crate::rules::{self, LoweringKind, FRAME};
use crate::sha256::{sha256, sha256_hex};
use crate::stage1::{self, Stage1Error};
use crate::tables;
use crate::verdict::{self, Status, Verdict};

pub const SCHEMA: &str = "sosetta-translation-v1";
/// Per-feature site records kept in a report.
const SITE_LIMIT: usize = 4096;

type Checked<T> = Result<T, Stage1Error>;

fn require(condition: bool, message: impl FnOnce() -> String) -> Checked<()> {
    if condition { Ok(()) } else { Err(Stage1Error(message())) }
}

fn error(message: impl std::fmt::Display) -> Stage1Error {
    Stage1Error(message.to_string())
}

fn word_text(word: u32) -> String {
    format!("{word:#010x}")
}

/// One audited site: (address, file offset, word after stage 1, stage-1 blocker).
struct Site {
    va: u64,
    fileoff: u64,
    word: u32,
    blocker: Option<String>,
}

struct Record {
    va: u64,
    fileoff: u64,
    word: u32,
    name: String,
    feature: String,
}

struct Inline {
    record: Record,
    replacement: u32,
    rule: &'static str,
    strategy: String,
}

struct Placed {
    record: Record,
    rule: &'static str,
    strategy: String,
    stack_bytes: u32,
    island_va: u64,
    island_fileoff: u64,
    helper_va: Option<u64>,
    site_word: u32,
    words: Vec<u32>,
}

struct Retained {
    record: Record,
    reason: String,
    function: Option<u64>,
}

/// Every decision for one image.
pub struct Plan {
    census: BTreeMap<&'static str, usize>,
    native_requires: BTreeMap<&'static str, usize>,
    inline: Vec<Inline>,
    islands: Vec<Placed>,
    helpers: Vec<islands::SharedHelper>,
    retained: Vec<Retained>,
    functions: BTreeMap<u64, Json>,
    pool: Option<Pool>,
    used: u64,
    exclusive: LiveExclusive,
    proof: Json,
}

impl Plan {
    pub fn retained_sites(&self) -> usize {
        self.retained.len()
    }
}

/// The words each proven instruction holds after stage 1, computed with the
/// stage's own per-instruction policy. When the stage's real output is given
/// the two must agree, so an audit and a translation see identical code.
fn proven_sites(proof: &Proof, image: &Image, stage1: Option<&[u8]>, policy: Policy)
                -> Checked<(Vec<Site>, usize, usize)> {
    let dice = stage1::data_in_code_words(image);
    let (mut sites, mut edits) = (Vec::new(), 0usize);
    for (index, va) in proof.insns.iter() {
        let fileoff = proof.insns.offset(index);
        if proof.code[index].is_none() || dice.contains(&fileoff) {
            continue;
        }
        let (mut word, mut blocker) = (proof.insns.word(index), None);
        match pauth::lower_with(word, policy) {
            Ok(Some((_, replacement))) => {
                word = replacement;
                edits += 1;
            }
            Ok(None) => {}
            Err(failure) => blocker = Some(failure.reason.to_owned()),
        }
        if let Some(stage1) = stage1 {
            let at = fileoff as usize;
            require(blocker.is_none() && stage1[at..at + 4] == word.to_le_bytes(),
                    || format!("equal-width stage output differs from its policy at {va:#x}"))?;
        }
        sites.push(Site { va, fileoff, word, blocker });
    }
    Ok((sites, proof.insns.len(), edits))
}

/// Function start, direct callers and capability tests for retained sites.
fn function_context(proof: &Proof, addresses: &[u64]) -> (HashMap<u64, u64>, BTreeMap<u64, Json>) {
    let starts: Vec<u64> = proof.starts.iter().copied().collect();
    let last = proof.insns.end();
    let mut wanted: HashMap<u64, (u64, u128)> = HashMap::new();
    for &address in addresses {
        let position = starts.partition_point(|&start| start <= address);
        if position > 0 {
            let end = starts.get(position).map_or(last, |&next| u128::from(next));
            wanted.insert(address, (starts[position - 1], end));
        }
    }
    let functions: BTreeSet<(u64, u128)> = wanted.values().copied().collect();
    let entries: BTreeSet<u64> = functions.iter().map(|&(start, _)| start).collect();
    let mut callers: HashMap<u64, usize> = HashMap::new();
    for (index, pc) in proof.insns.iter() {
        let seen = proof.insns.seen(index);
        if proof.code[index].is_some() && matches!(seen.flow(), crate::a64::Flow::Branch | crate::a64::Flow::Call) {
            let target = crate::a64::branch_target(proof.insns.word(index), pc, seen.flow());
            if entries.contains(&target) {
                *callers.entry(target).or_insert(0) += 1;
            }
        }
    }
    let mut details = BTreeMap::new();
    for &(start, end) in &functions {
        let bits = commpage::capability_tests(proof, start, u64::try_from(end).unwrap_or(u64::MAX));
        details.insert(start, Json::object()
            .with("function", hex(start))
            .with("direct_branches_to_entry", callers.get(&start).copied().unwrap_or(0))
            .with("capability_bits_tested", Json::List(bits.into_iter().map(|bit| Json::object()
                .with("bit", bit).with("name", commpage::bit_name(bit))).collect())));
    }
    (wanted.into_iter().map(|(address, (start, _))| (address, start)).collect(), details)
}

/// `plan`: classify proven code as stage 1 leaves it and decide every site.
///
/// Without `stage1` this is an audit: nothing is written and no signature is
/// needed, so it also covers images the stage-1 signer cannot yet handle.
pub fn plan(data: &[u8], stage1: Option<(&[u8], usize)>, share_helpers: bool, policy: Policy)
            -> Checked<(Plan, Image)> {
    crate::target::load(TARGET).map_err(error)?;
    let image = image::parse(data).map_err(error)?;
    require(image.blockers.is_empty(), || format!("blocked input: {}", image.blockers.join("; ")))?;
    require(image.is_arm64e(), || "Sosetta expects a thin arm64e userland image".into())?;
    let sections = proof::instruction_sections(&image).map_err(error)?;
    if sections.is_empty() {
        let plan = Plan {
            census: BTreeMap::new(), native_requires: BTreeMap::new(), inline: vec![], islands: vec![],
            helpers: vec![], retained: vec![], functions: BTreeMap::new(), pool: None, used: 0,
            exclusive: LiveExclusive { live: Default::default(), escapes: vec![] },
            proof: Json::object().with("proven_instructions", 0).with("audited_instructions", 0)
                .with("unproven_words", 0).with("equal_width_edits", 0),
        };
        return Ok((plan, image));
    }
    let proof = proof::prove(data, &image, &sections).map_err(error)?;
    if let Some((_, expected)) = stage1 {
        require(proof.proven() == expected, || "Sosetta and the equal-width stage proved different code".into())?;
    }
    let (sites, section_words, equal_width) = proven_sites(&proof, &image, stage1.map(|(bytes, _)| bytes), policy)?;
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
    let mut census: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut requires: BTreeMap<&'static str, usize> = BTreeMap::new();
    let (mut inline, mut placed, mut retained) = (Vec::new(), Vec::new(), Vec::new());
    let mut allocator = Allocator::new(islands::find_pool(&image, data));
    // Record live escapes even when this image needs no islands: another image
    // in a conversion domain may contain a callee that would otherwise move.
    let exclusive = islands::exclusive_live(&proof);
    for site in &sites {
        let verdict = &verdicts[&site.word];
        *census.entry(verdict.status.name()).or_insert(0) += 1;
        if verdict.status == Status::Native {
            if let Some(requirement) = verdict.requires {
                *requires.entry(requirement).or_insert(0) += 1;
            }
            continue;
        }
        let record = Record {
            va: site.va, fileoff: site.fileoff, word: site.word, name: verdict.name.clone(),
            feature: verdict.feature.map_or_else(|| verdict.status.name().to_uppercase(), str::to_owned),
        };
        let foreign = verdict.status == Status::Foreign;
        let (mut lowering, mut reason) = match if foreign { rules::lower_sm8250(site.word) } else { Ok(None) } {
            Ok(lowering) => (lowering, site.blocker.clone().unwrap_or_else(|| {
                if foreign { "no_lowering_rule".into() } else { verdict.status.name().into() }
            })),
            Err(rejected) => (None, rejected.as_str().to_owned()),
        };
        let mut island = None;
        if let Some(found) = lowering.as_ref().filter(|lowering| lowering.kind == LoweringKind::Island) {
            if exclusive.live.contains(&site.va) {
                (lowering, reason) = (None, "inside_exclusive_sequence".into());
            } else if !exclusive.escapes.is_empty() {
                (lowering, reason) = (None, "unresolved_exclusive_state_escape".into());
            } else {
                let helper = if share_helpers && word_counts.get(&site.word).copied().unwrap_or(0) >= 2 {
                    rules::shared_helper_slice(site.word, found).map_err(|why| error(why.as_str()))?.map(<[u32]>::to_vec)
                } else {
                    None
                };
                let result = match &helper {
                    Some(body) => allocator.place_shared(site.va, site.word, body, FRAME).map(|placed| (placed, true)),
                    None => allocator.place(site.va, found.words().map_err(|why| error(why.as_str()))?).map(|placed| (placed, false)),
                };
                match result {
                    Ok(done) => island = Some(done),
                    Err(failure) => (lowering, reason) = (None, failure.as_str().into()),
                }
            }
        }
        let Some(lowering) = lowering else {
            retained.push(Retained { record, reason, function: None });
            continue;
        };
        match island {
            None => inline.push(Inline {
                replacement: *lowering.words().map_err(|why| error(why.as_str()))?.first()
                    .ok_or_else(|| error("empty inline lowering"))?, rule: lowering.rule, strategy: lowering.strategy.to_owned(), record,
            }),
            Some((island, shared)) => placed.push(Placed {
                rule: lowering.rule,
                strategy: if shared { format!("{}:shared_helper", lowering.strategy) } else { lowering.strategy.to_owned() },
                stack_bytes: if shared { FRAME } else { lowering.stack_bytes },
                island_va: island.island_va, island_fileoff: island.island_fileoff, helper_va: island.helper_va,
                site_word: island.site_word, words: island.words, record,
            }),
        }
    }
    let mut helpers: Vec<islands::SharedHelper> = allocator.helpers.values().cloned().collect();
    helpers.sort_by_key(|helper| helper.helper_va);     // the reference lists them in order of creation
    let mut emitted: BTreeSet<u32> = inline.iter().map(|edit| edit.replacement).collect();
    for edit in &placed {
        emitted.insert(edit.site_word);
        emitted.extend(&edit.words);
    }
    for helper in &helpers {
        emitted.extend(&helper.words);
    }
    let emitted: HashMap<u32, Verdict> = emitted.into_iter().map(|word| (word, verdict::classify(word))).collect();
    let foreign: BTreeMap<u32, &str> = emitted.iter().filter(|(_, verdict)| verdict.status != Status::Native)
        .map(|(&word, verdict)| (word, verdict.name.as_str())).collect();
    require(foreign.is_empty(), || format!("a lowering emitted an instruction the target lacks: {}",
        foreign.iter().take(4).map(|(word, name)| format!("{word:#010x} {name}")).collect::<Vec<_>>().join(", ")))?;
    let mut count_requires = |word: &u32| {
        if let Some(requirement) = emitted[word].requires {
            *requires.entry(requirement).or_insert(0) += 1;
        }
    };
    inline.iter().for_each(|edit| count_requires(&edit.replacement));
    placed.iter().flat_map(|edit| &edit.words).for_each(&mut count_requires);
    helpers.iter().flat_map(|helper| &helper.words).for_each(&mut count_requires);
    let addresses: Vec<u64> = retained.iter().map(|site: &Retained| site.record.va).collect();
    let (owners, functions) = function_context(&proof, &addresses);
    for site in &mut retained {
        site.function = owners.get(&site.record.va).copied();
    }
    let proof_report = Json::object()
        .with("proven_instructions", proof.proven())
        .with("audited_instructions", sites.len())
        .with("unproven_words", section_words - proof.proven())
        .with("equal_width_edits", equal_width);
    let plan = Plan {
        census, native_requires: requires, inline, islands: placed, helpers, retained, functions,
        pool: allocator.pool.clone(), used: allocator.used, exclusive, proof: proof_report,
    };
    Ok((plan, image))
}

/// `apply`: write planned edits and islands, re-hash code pages and account for every byte.
pub fn apply(stage1: &[u8], plan: &Plan, image: &Image) -> Checked<Option<(Vec<u8>, crate::macho::VerifiedSignature)>> {
    if plan.inline.is_empty() && plan.islands.is_empty() {
        return Ok(None);
    }
    let mut out = stage1.to_vec();
    let mut owned: BTreeSet<usize> = BTreeSet::new();
    let mut put = |out: &mut Vec<u8>, offset: u64, word: u32, expected: u32| -> Checked<()> {
        let at = offset as usize;
        require(out[at..at + 4] == expected.to_le_bytes(), || "stale Sosetta edit".into())?;
        out[at..at + 4].copy_from_slice(&word.to_le_bytes());
        owned.extend(at..at + 4);
        Ok(())
    };
    for edit in &plan.inline {
        require(image.is_candidate(edit.record.fileoff, 4), || "edit outside validated code candidates".into())?;
        put(&mut out, edit.record.fileoff, edit.replacement, edit.record.word)?;
    }
    for helper in &plan.helpers {
        for (index, &word) in helper.words.iter().enumerate() {
            put(&mut out, helper.helper_fileoff + 4 * index as u64, word, 0)?;
        }
    }
    for edit in &plan.islands {
        require(image.is_candidate(edit.record.fileoff, 4), || "edit outside validated code candidates".into())?;
        put(&mut out, edit.record.fileoff, edit.site_word, edit.record.word)?;
        for (index, &word) in edit.words.iter().enumerate() {
            put(&mut out, edit.island_fileoff + 4 * index as u64, word, 0)?;
        }
    }
    let result = image::parse(&out).map_err(error)?;
    require(result.blockers.is_empty(), || "translated image has unexpected geometry".into())?;
    let region = result.code_signature.ok_or_else(|| error("translated image lost its signature"))?;
    let range = CodeSigRange { offset: region.offset, size: region.size };
    let directory = validated_code_directory(&out, range, true).map_err(error)?;
    require(owned.iter().all(|&offset| (offset as u64) < directory.code_limit), || "edit inside the signature".into())?;
    resign_code_pages(&mut out, &directory).map_err(error)?;
    let first = directory.at + directory.hash_offset;
    owned.extend(first..first + 32 * directory.code_slots);
    require(out.len() == stage1.len()
            && out.iter().zip(stage1).enumerate().all(|(at, (new, old))| new == old || owned.contains(&at)),
            || "Sosetta changed bytes it does not own".into())?;
    let verified = verify_code_pages(&out, range).map_err(error)?;
    let cdhash: String = sha256(&out[directory.at..directory.at + directory.length])[..20].iter()
        .map(|byte| format!("{byte:02x}")).collect();
    require(verified.cdhash == cdhash, || "independent CodeDirectory hash differs".into())?;
    Ok(Some((out, verified)))
}

fn retained_report(plan: &Plan) -> Json {
    struct Group<'a> {
        sites: usize,
        instructions: BTreeMap<&'a str, usize>,
        reasons: BTreeMap<&'a str, usize>,
        functions: BTreeSet<u64>,
        records: Vec<Json>,
    }
    let mut groups: BTreeMap<&str, Group> = BTreeMap::new();
    for site in &plan.retained {
        let group = groups.entry(site.record.feature.as_str()).or_insert_with(|| Group {
            sites: 0, instructions: BTreeMap::new(), reasons: BTreeMap::new(), functions: BTreeSet::new(), records: vec![],
        });
        group.sites += 1;
        *group.instructions.entry(site.record.name.as_str()).or_insert(0) += 1;
        *group.reasons.entry(site.reason.as_str()).or_insert(0) += 1;
        if let Some(function) = site.function {
            group.functions.insert(function);
        }
        if group.records.len() < SITE_LIMIT {
            group.records.push(Json::object()
                .with("va", hex(site.record.va)).with("fileoff", site.record.fileoff)
                .with("word", word_text(site.record.word)).with("name", site.record.name.clone())
                .with("reason", site.reason.clone()).with("function", site.function.map(hex)));
        }
    }
    Json::List(groups.into_iter().map(|(feature, group)| Json::object()
        .with("feature", feature)
        .with("sites", group.sites)
        .with("instructions", Json::from(group.instructions.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<BTreeMap<_, _>>()))
        .with("reasons", Json::from(group.reasons.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<BTreeMap<_, _>>()))
        .with("functions", Json::List(group.functions.iter().map(|start| plan.functions[start].clone()).collect()))
        .with("records_truncated", group.sites > group.records.len())
        .with("records", Json::List(group.records))
        .with("instructions_unchanged", true)
        .with("executes_on_target", false)
        .with("runtime_dispatch_verified", false)).collect())
}

fn edit_base(record: &Record, rule: &str, strategy: &str) -> Json {
    Json::object()
        .with("va", hex(record.va)).with("fileoff", record.fileoff).with("original", word_text(record.word))
        .with("name", record.name.clone()).with("feature", record.feature.clone())
        .with("rule", rule).with("strategy", strategy)
}

/// What the decision tables say about where they came from, in place of the
/// reference's llvm-mc identity.
pub(crate) fn decoder_identity() -> Json {
    let table = tables::walk_table();
    let target = tables::sm8250_table();
    Json::object()
        .with("kind", "decision tables derived from the pinned decoders by scripts/sosetta_tables")
        .with("decoders", Json::List(table.header("decoder").map(Json::from).collect()))
        .with("scanner_sha256", table.header("scanner-sha256").next())
        .with("walk_table_sha256", table.header("body-sha256").next())
        .with("target_table_sha256", target.header("body-sha256").next())
}

pub fn target_summary() -> Json {
    // plan() has already loaded the target, so this cannot fail here.
    crate::target::load(TARGET).map_or(Json::Null, |target| target.summary())
}

/// The one target whose decision tables this build carries.
pub const TARGET: &str = "sm8250-kryo585";

/// `describe`: the Sosetta section of a report. It holds no instruction bytes
/// of the input beyond individual retained or lowered words.
pub fn describe(plan: &Plan) -> Json {
    let retained = retained_report(plan);
    let inline = Json::List(plan.inline.iter().map(|edit| edit_base(&edit.record, edit.rule, &edit.strategy)
        .with("replacement", word_text(edit.replacement))).collect());
    let islands = Json::List(plan.islands.iter().map(|edit| {
        let mut entry = edit_base(&edit.record, edit.rule, &edit.strategy)
            .with("island_va", hex(edit.island_va)).with("island_fileoff", edit.island_fileoff)
            .with("site_word", word_text(edit.site_word)).with("stack_bytes", edit.stack_bytes)
            .with("words", Json::List(edit.words.iter().map(|&word| word_text(word).into()).collect()));
        if let Some(helper) = edit.helper_va {
            entry.set("helper_va", hex(helper));
        }
        entry
    }).collect());
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    for rule in plan.inline.iter().map(|edit| edit.rule).chain(plan.islands.iter().map(|edit| edit.rule)) {
        *by_rule.entry(rule.to_owned()).or_insert(0) += 1;
    }
    let mut lowered = Json::object().with("inline", inline).with("islands", islands).with("by_rule", Json::from(by_rule));
    if !plan.helpers.is_empty() {
        lowered.set("shared_helpers", Json::List(plan.helpers.iter().map(|helper| Json::object()
            .with("word", word_text(helper.word)).with("helper_va", hex(helper.helper_va))
            .with("helper_fileoff", helper.helper_fileoff)
            .with("words", Json::List(helper.words.iter().map(|&word| word_text(word).into()).collect()))).collect()));
    }
    let escapes = Json::List(plan.exclusive.escapes.iter().map(|escape| {
        let mut entry = Json::object().with("va", hex(escape.va))
            .with("reason", format!("unsupported exclusive-state escape: {}", escape.reason));
        if let Some(target) = escape.target {
            entry.set("target", hex(target));
        }
        entry
    }).collect());
    let unproven = plan.proof.get("unproven_words").cloned().unwrap_or(Json::Int(0));
    let to_map = |map: &BTreeMap<&'static str, usize>| Json::from(map.iter().map(|(k, v)| (k.to_string(), *v)).collect::<BTreeMap<_, _>>());
    Json::object()
        .with("schema", SCHEMA)
        .with("target", target_summary())
        .with("decoder", decoder_identity())
        .with("proof", plan.proof.clone())
        .with("census", to_map(&plan.census))
        .with("native_requires", to_map(&plan.native_requires))
        .with("lowered", lowered)
        .with("exclusive_state", Json::object()
            .with("scope", "local-load-exclusive-origins-in-supplied-proven-code")
            .with("live_instruction_count", plan.exclusive.live.len())
            .with("escapes", escapes)
            .with("unresolved_escape_blocks_islands", !plan.exclusive.escapes.is_empty())
            .with("external_entry_state_proven", false))
        .with("native_on_target", plan.retained.is_empty())
        .with("retained", retained)
        .with("island_pool", plan.pool.as_ref().map(|pool| Json::object()
            .with("segment", pool.segment.clone()).with("va", hex(pool.vmaddr))
            .with("fileoff", pool.fileoff).with("bytes", pool.size).with("used_bytes", plan.used)))
        .with("capability_source", Json::object()
            .with("repository", commpage::SOURCE_REPOSITORY).with("commit", commpage::SOURCE_COMMIT)
            .with("path", commpage::SOURCE_PATH).with("sha256", commpage::SOURCE_SHA256))
        .with("every_proven_instruction_classified", true)
        .with("unproven_words_not_audited", unproven)
        .with("physical_execution_verified", false)
}

/// `audit_userland`: classify an image as translation would leave it, without writing anything.
pub fn audit(data: &[u8], share_helpers: bool, policy: Policy) -> Checked<Json> {
    let (plan, _) = plan(data, None, share_helpers, policy)?;
    Ok(Json::object()
        .with("schema", "sosetta-audit-v1")
        .with("input_sha256", sha256_hex(data))
        .with("input_bytes", data.len())
        .with("pacga_policy", policy.name())
        .with("sosetta", describe(&plan))
        .with("image_written", false)
        .with("os_boot_verified", false))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainedPolicy {
    Report,
    Reject,
}

/// `translate_userland`: stage 1 followed by Sosetta; returns (image, report).
///
/// `Reject` refuses an image that keeps any instruction the target cannot
/// execute; `Report` records them and leaves them unchanged. With
/// `strip_cms_to_adhoc` a CMS-signed Mach-O is first staged as an
/// equal-length ad-hoc image.
pub fn translate(data: &[u8], retained: RetainedPolicy, share_helpers: bool, strip_cms_to_adhoc: bool,
                 options: &stage1::Options)
                 -> Checked<(Vec<u8>, Json)> {
    let original_sha256 = sha256_hex(data);
    let (working, staging) = if strip_cms_to_adhoc {
        let (staged, stripped) = stage_adhoc_signature(data).map_err(error)?;
        // stage_adhoc_signature has validated the signature; read its flags for the record.
        let original_flags = image::parse(data).ok().and_then(|parsed| parsed.code_signature)
            .and_then(|region| validated_code_directory(data, CodeSigRange { offset: region.offset, size: region.size }, false).ok())
            .map(|directory| directory.flags)
            .ok_or_else(|| error("image lacks an embedded code signature"))?;
        let report = Json::object()
            .with("cms_stripped_to_adhoc", stripped != 0 || original_flags & 2 == 0)
            .with("original_code_directory_flags", hex(original_flags))
            .with("staged_code_directory_flags", hex(original_flags | 2))
            .with("stripped_cms_payload_bytes", stripped)
            .with("cms_or_apple_trust_verified", false);
        (staged, Some(report))
    } else {
        (data.to_vec(), None)
    };
    let stage = stage1::rewrite_userland(&working, options)?;
    let proven = stage.lowered.proof.as_ref().map_or(0, Proof::proven);
    let (plan, image) = plan(&working, Some((&stage.output, proven)), share_helpers, options.policy())?;
    let edits = stage.report.get("instruction_edits").cloned();
    require(plan.proof.get("equal_width_edits") == edits.as_ref(),
            || "Sosetta and the equal-width stage count different edits".into())?;
    let section = describe(&plan);
    if retained == RetainedPolicy::Reject && !plan.retained.is_empty() {
        let mut groups: BTreeMap<&str, usize> = BTreeMap::new();
        for site in &plan.retained {
            *groups.entry(site.record.feature.as_str()).or_insert(0) += 1;
        }
        let summary: Vec<String> = groups.iter().map(|(feature, sites)| format!("{feature}:{sites}")).collect();
        return Err(error(format!("image retains instructions the target lacks: {}", summary.join(", "))));
    }
    let applied = apply(&stage.output, &plan, &image)?;
    let mut report = stage.report;
    report.set("equal_width_stage", Json::object()
        .with("output_sha256", report.get("output_sha256").cloned().unwrap_or(Json::Null))
        .with("cdhash", report.get("cdhash").cloned().unwrap_or(Json::Null)));
    if let Some(staging) = staging {
        report.set("original_input_sha256", original_sha256);
        report.set("cms_staging", staging);
    }
    let output = match applied {
        Some((output, verified)) => {
            report.set("cdhash", verified.cdhash.clone());
            report.set("independent_signature", stage1::signature_json(&verified));
            report.set("output_sha256", sha256_hex(&output));
            output
        }
        None => stage.output,
    };
    let mut requirements: Vec<Json> = match report.get("runtime_requirements") {
        Some(Json::List(items)) => items.iter()
            .filter(|item| !matches!(item, Json::Str(text) if text.starts_with("non-PAuth instructions")))
            .cloned().collect(),
        _ => vec![],
    };
    if !plan.retained.is_empty() {
        requirements.push("retained instructions listed under sosetta.retained are never executed on the target, \
                           or a matching runtime supplies their semantics".into());
    }
    if !plan.native_requires.is_empty() {
        requirements.push("the target kernel enables the EL0 controls listed under sosetta.native_requires".into());
    }
    report.set("target_isa_audited", true);
    report.set("sosetta", section);
    report.set("runtime_requirements", Json::List(requirements));
    Ok((output, report))
}
