# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic unit & benchmark tests for Track A: Compositor FC shader specialization."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HEADER_DIR = ROOT / "drivers/AdrenoMetal"
PATCH_PATH = ROOT / "scripts/route_a_native_metal/nativemetal-a650-macos.patch"

HARNESS = r"""
#include "FcSpecializationSccp.h"
#include <cassert>
#include <cstdio>

using namespace tb371fc_fc_spec;

// Build a synthetic QuartzCore-style compositor uber-shader:
// - Struct fc_fragment_shader_config with 16 feature flags (i8 fields at offsets 0..15)
//   initialized as an immutable Metal constant global (addrspace 2).
// - Function constant @fc_use_static_cfg selects between @fc_cfg and runtime %buf_arg.
// - Entry checks 4 top-level feature fields and calls a shared "noinline" effect helper 12 times,
//   passing %cfg_ptr; the helper branches on 12 distinct feature fields (each costing 320 work units).
//   Total unspecialized cost mirrors QuartzCore fixed_frag (~4,800+ work units across all branches).
static IrModule build_synthetic_compositor(bool use_static_cfg, uint16_t active_mask, bool mutable_global = false) {
    IrModule m;
    // Types: 0=void, 1=i1, 2=i8, 3=i32, 4=ptr, 5=struct{16 x i8}
    m.types.resize(6);
    m.types[0] = {TypeKind::Void, 0, 0, 0, {}};
    m.types[1] = {TypeKind::Int, 1, 0, 0, {}};
    m.types[2] = {TypeKind::Int, 8, 0, 0, {}};
    m.types[3] = {TypeKind::Int, 32, 0, 0, {}};
    m.types[4] = {TypeKind::Ptr, 0, 5, 0, {}};
    m.types[5] = {TypeKind::Struct, 0, 0, 0, std::vector<uint32_t>(16, 2)};

    // Global 100: FC bool @fc_use_static_cfg (fc_index=0)
    IrGlobal g_fc{100, 1, 2, true, true, 0, {}};
    m.globals[100] = g_fc;
    m.fc_values[0] = {static_cast<uint8_t>(use_static_cfg ? 1 : 0)};

    // Global 101: static-init constant config struct @fc_fragment_shader_config
    IrGlobal g_cfg{101, 5, mutable_global ? 0u : 2u, !mutable_global, false, 0, std::vector<uint8_t>(16, 0)};
    for (uint32_t f = 0; f < 16; ++f) {
        g_cfg.init_bytes[f] = static_cast<uint8_t>((active_mask >> f) & 1u);
    }
    m.globals[101] = g_cfg;

    // Function 0: helper(ptr %cfg, i32 %stage_slot) — 12 feature branches at fields 4..15
    IrFunction helper;
    helper.name = "compositor_stage_helper";
    helper.param_vids = {200, 201};
    helper.param_tids = {4, 3};
    uint32_t next_vid = 210;
    // Entry BB 0 sets up constants 0 (i32) and 0 (i8) and jumps to BB 1
    IrBlock h0;
    const uint32_t c_zero32 = next_vid++;
    const uint32_t c_zero8 = next_vid++;
    h0.insts.push_back({OpKind::ConstInt, c_zero32, 3, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
    h0.insts.push_back({OpKind::ConstInt, c_zero8, 2, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
    h0.insts.push_back({OpKind::BrUncond, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 1, 0});
    helper.blocks.push_back(h0);

    // 12 sequential feature checks: each check has (test_bb, body_bb) -> next test_bb
    for (uint32_t f = 4; f < 16; ++f) {
        const uint32_t test_bb = static_cast<uint32_t>(helper.blocks.size());
        const uint32_t body_bb = test_bb + 1;
        const uint32_t next_bb = test_bb + 2;
        IrBlock tb, bb;
        const uint32_t c_f = next_vid++;
        const uint32_t p_f = next_vid++;
        const uint32_t v_f = next_vid++;
        const uint32_t cmp = next_vid++;
        tb.insts.push_back({OpKind::ConstInt, c_f, 3, 0, f, false, {}, {}, UINT32_MAX, 0, 0});
        tb.insts.push_back({OpKind::Gep, p_f, 4, 5, 0, false, {200, c_zero32, c_f}, {}, UINT32_MAX, 0, 0});
        tb.insts.push_back({OpKind::Load, v_f, 2, 0, 0, false, {p_f}, {}, UINT32_MAX, 0, 0});
        tb.insts.push_back({OpKind::CmpNe, cmp, 1, 0, 0, false, {v_f, c_zero8}, {}, UINT32_MAX, 0, 0});
        tb.insts.push_back({OpKind::BrCond, 0, 0, 0, 0, false, {cmp}, {}, UINT32_MAX, body_bb, next_bb});
        bb.insts.push_back({OpKind::Work, next_vid++, 3, 0, 30, false, {}, {}, UINT32_MAX, 0, 0});
        bb.insts.push_back({OpKind::BrUncond, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, next_bb, 0});
        helper.blocks.push_back(tb);
        helper.blocks.push_back(bb);
    }
    IrBlock hend;
    hend.insts.push_back({OpKind::Work, next_vid++, 3, 0, 8, false, {}, {}, UINT32_MAX, 0, 0});
    hend.insts.push_back({OpKind::Ret, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
    helper.blocks.push_back(hend);

    // Function 1: entry fixed_frag(ptr %runtime_buf)
    IrFunction entry;
    entry.name = "fixed_frag";
    entry.param_vids = {300};
    entry.param_tids = {4};
    uint32_t evid = 310;
    IrBlock e0;
    const uint32_t ec0 = evid++, ec0_8 = evid++, e_fc = evid++, e_cfg = evid++;
    e0.insts.push_back({OpKind::ConstInt, ec0, 3, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
    e0.insts.push_back({OpKind::ConstInt, ec0_8, 2, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
    e0.insts.push_back({OpKind::Load, e_fc, 1, 0, 0, false, {100}, {}, UINT32_MAX, 0, 0});
    e0.insts.push_back({OpKind::SelectPtr, e_cfg, 4, 0, 0, false, {e_fc, 101, 300}, {}, UINT32_MAX, 0, 0});
    e0.insts.push_back({OpKind::BrUncond, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 1, 0});
    entry.blocks.push_back(e0);

    // Top-level checks on fields 0..3; field 0..3 guard 3 helper calls each (12 total calls)
    for (uint32_t f = 0; f < 4; ++f) {
        const uint32_t test_bb = static_cast<uint32_t>(entry.blocks.size());
        const uint32_t body_bb = test_bb + 1;
        const uint32_t next_bb = test_bb + 2;
        IrBlock tb, bb;
        const uint32_t cf = evid++, pf = evid++, vf = evid++, cmp = evid++;
        tb.insts.push_back({OpKind::ConstInt, cf, 3, 0, f, false, {}, {}, UINT32_MAX, 0, 0});
        tb.insts.push_back({OpKind::Gep, pf, 4, 5, 0, false, {e_cfg, ec0, cf}, {}, UINT32_MAX, 0, 0});
        tb.insts.push_back({OpKind::Load, vf, 2, 0, 0, false, {pf}, {}, UINT32_MAX, 0, 0});
        tb.insts.push_back({OpKind::CmpNe, cmp, 1, 0, 0, false, {vf, ec0_8}, {}, UINT32_MAX, 0, 0});
        tb.insts.push_back({OpKind::BrCond, 0, 0, 0, 0, false, {cmp}, {}, UINT32_MAX, body_bb, next_bb});
        bb.insts.push_back({OpKind::Work, evid++, 3, 0, 40, false, {}, {}, UINT32_MAX, 0, 0});
        for (int k = 0; k < 3; ++k) {
            const uint32_t ck = evid++;
            bb.insts.push_back({OpKind::ConstInt, ck, 3, 0, static_cast<uint64_t>(f * 3 + k), false, {}, {}, UINT32_MAX, 0, 0});
            bb.insts.push_back({OpKind::Call, evid++, 3, 0, 0, false, {e_cfg, ck}, {}, 0, 0, 0});
        }
        bb.insts.push_back({OpKind::BrUncond, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, next_bb, 0});
        entry.blocks.push_back(tb);
        entry.blocks.push_back(bb);
    }
    IrBlock eend;
    eend.insts.push_back({OpKind::Work, evid++, 3, 0, 24, false, {}, {}, UINT32_MAX, 0, 0});
    eend.insts.push_back({OpKind::Ret, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
    entry.blocks.push_back(eend);

    m.functions.push_back(helper);
    m.functions.push_back(entry);
    return m;
}

int main() {
    // 1. Typical desktop textured-quad specialization: only field 0 (base texture) and field 4 (sRGB) enabled
    const uint16_t simple_mask = (1u << 0) | (1u << 4);
    IrModule m = build_synthetic_compositor(true, simple_mask, false);

    SccpOptions legacy{false, false, false, false};
    SccpOptions upgraded{true, true, true, true};

    const SccpStats before = run_sccp_specialize(m, 1, legacy);
    const SccpStats after = run_sccp_specialize(m, 1, upgraded);
    assert(before.converged && after.converged);
    std::printf("BENCHMARK_SIMPLE total_work=%llu legacy_live=%llu upgraded_live=%llu legacy_bbs=%u upgraded_bbs=%u calls_before=%u calls_after=%u\n",
                (unsigned long long)before.total_work,
                (unsigned long long)before.live_work,
                (unsigned long long)after.live_work,
                before.live_bbs, after.live_bbs,
                before.inlined_calls_live, after.inlined_calls_live);
    // Legacy kept ALL 12 calls and ALL 12 branches inside each call (4600 work units).
    assert(before.inlined_calls_live == 12);
    assert(before.live_work == before.total_work);
    // Upgraded keeps ONLY 3 calls (field 0 active) and ONLY 1 branch (field 4) inside each call!
    assert(after.inlined_calls_live == 3);
    assert(after.live_work * 20 < before.live_work); // >95% work reduction!
    assert(after.live_bbs * 5 < before.live_bbs);    // >80% basic-block reduction!

    // 2. Soundness: when use_static_cfg=false (runtime buffer selected), NO dead branch may be pruned!
    IrModule m_dyn = build_synthetic_compositor(false, simple_mask, false);
    const SccpStats dyn_stats = run_sccp_specialize(m_dyn, 1, upgraded);
    assert(dyn_stats.converged);
    assert(dyn_stats.inlined_calls_live == 12);
    assert(dyn_stats.live_work == dyn_stats.total_work);

    // 3. Soundness: mutable non-constant global passed to Call MUST be conservatively treated as mutated
    IrModule m_mut = build_synthetic_compositor(true, simple_mask, true);
    const SccpStats mut_stats = run_sccp_specialize(m_mut, 1, upgraded);
    assert(mut_stats.converged);
    assert(mut_stats.live_work == mut_stats.total_work);

    // 4. Canonical air-cache.nmpack FC key normalization:
    //    - Named vs indexed for same declared FC produces identical fingerprint;
    //    - Extra undeclared indexed FC is ignored;
    //    - Indexed overrides named;
    //    - Distinct FC value produces distinct fingerprint.
    const std::vector<FcDecl> decls = {{0, "kUseStaticCfg", 53}, {7, "kBlendMode", 29}};
    const auto k_named = canonicalize_fc_bindings(decls, {
        {true, "kBlendMode", 0, 29, {3, 0, 0, 0}},
        {true, "kUseStaticCfg", 0, 53, {1}},
    });
    const auto k_indexed_with_extra = canonicalize_fc_bindings(decls, {
        {false, "", 0, 53, {1}},
        {false, "", 999, 29, {42, 0, 0, 0}}, // undeclared: must be dropped
        {false, "", 7, 29, {3, 0, 0, 0}},
    });
    assert(k_named == k_indexed_with_extra);
    assert(fnv1a_fc_fingerprint("fixed_frag", k_named) == fnv1a_fc_fingerprint("fixed_frag", k_indexed_with_extra));

    const auto k_override = canonicalize_fc_bindings(decls, {
        {true, "kBlendMode", 0, 29, {3, 0, 0, 0}},
        {false, "", 7, 29, {5, 0, 0, 0}}, // index overrides name
        {false, "", 0, 53, {1}},
    });
    assert(k_override.size() == 2 && k_override[1].data[0] == 5);
    assert(fnv1a_fc_fingerprint("fixed_frag", k_override) != fnv1a_fc_fingerprint("fixed_frag", k_named));

    // 5. Soundness regression (P1): runtime SelectPtr between a pointer-valued Load and @fc_cfg
    //    MUST treat the loaded pointer as Bottom (NOT Top), so meet(Bottom, Const) == Bottom and
    //    BOTH branches stay live!
    {
        IrModule mp;
        mp.types.resize(5);
        mp.types[0] = {TypeKind::Void, 0, 0, 0, {}};
        mp.types[1] = {TypeKind::Int, 1, 0, 0, {}};
        mp.types[2] = {TypeKind::Int, 8, 0, 0, {}};
        mp.types[3] = {TypeKind::Int, 32, 0, 0, {}};
        mp.types[4] = {TypeKind::Ptr, 0, 2, 0, {}};
        mp.globals[10] = IrGlobal{10, 2, 2, true, false, 0, {1}};

        IrFunction f;
        f.name = "ptr_load_select_soundness";
        f.param_vids = {20, 21}; // %runtime_cond (i1), %ptr_slot (ptr-to-ptr)
        f.param_tids = {1, 4};
        IrBlock b0, b1, b2;
        b0.insts.push_back({OpKind::ConstInt, 30, 2, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
        b0.insts.push_back({OpKind::Load, 31, 4, 0, 0, false, {21}, {}, UINT32_MAX, 0, 0});          // runtime ptr load!
        b0.insts.push_back({OpKind::SelectPtr, 32, 4, 0, 0, false, {20, 10, 31}, {}, UINT32_MAX, 0, 0});
        b0.insts.push_back({OpKind::Load, 33, 2, 0, 0, false, {32}, {}, UINT32_MAX, 0, 0});
        b0.insts.push_back({OpKind::CmpNe, 34, 1, 0, 0, false, {33, 30}, {}, UINT32_MAX, 0, 0});
        b0.insts.push_back({OpKind::BrCond, 0, 0, 0, 0, false, {34}, {}, UINT32_MAX, 1, 2});
        b1.insts.push_back({OpKind::Work, 35, 3, 0, 100, false, {}, {}, UINT32_MAX, 0, 0});
        b1.insts.push_back({OpKind::Ret, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
        b2.insts.push_back({OpKind::Work, 36, 3, 0, 200, false, {}, {}, UINT32_MAX, 0, 0});
        b2.insts.push_back({OpKind::Ret, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
        f.blocks = {b0, b1, b2};
        mp.functions.push_back(f);

        const SccpStats st = run_sccp_specialize(mp, 0, upgraded);
        assert(st.converged);
        assert(st.live_bbs == 3 && st.live_work == 300); // Both branches MUST stay live!
    }

    // 6. Soundness regression (P2): helper receives a pointer parameter aliasing a global and
    //    executes Store through a GEP derived from that parameter; subsequent Load in the helper
    //    MUST NOT fold from init_bytes, keeping both branches live!
    {
        IrModule mh;
        mh.types.resize(6);
        mh.types[0] = {TypeKind::Void, 0, 0, 0, {}};
        mh.types[1] = {TypeKind::Int, 1, 0, 0, {}};
        mh.types[2] = {TypeKind::Int, 8, 0, 0, {}};
        mh.types[3] = {TypeKind::Int, 32, 0, 0, {}};
        mh.types[4] = {TypeKind::Ptr, 0, 5, 0, {}};
        mh.types[5] = {TypeKind::Struct, 0, 0, 0, {2, 2}};
        mh.globals[10] = IrGlobal{10, 5, 2, true, false, 0, {0, 0}};

        IrFunction helper;
        helper.name = "helper_mutates_param";
        helper.param_vids = {50};
        helper.param_tids = {4};
        IrBlock hb0, hb1, hb2;
        hb0.insts.push_back({OpKind::ConstInt, 60, 3, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
        hb0.insts.push_back({OpKind::ConstInt, 61, 3, 0, 1, false, {}, {}, UINT32_MAX, 0, 0});
        hb0.insts.push_back({OpKind::ConstInt, 62, 2, 0, 1, false, {}, {}, UINT32_MAX, 0, 0});
        hb0.insts.push_back({OpKind::ConstInt, 63, 2, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
        hb0.insts.push_back({OpKind::Gep, 64, 4, 5, 0, false, {50, 60, 61}, {}, UINT32_MAX, 0, 0});
        hb0.insts.push_back({OpKind::Store, 0, 0, 0, 0, false, {64, 62}, {}, UINT32_MAX, 0, 0}); // mutates global via param GEP!
        hb0.insts.push_back({OpKind::Load, 65, 2, 0, 0, false, {64}, {}, UINT32_MAX, 0, 0});
        hb0.insts.push_back({OpKind::CmpNe, 66, 1, 0, 0, false, {65, 63}, {}, UINT32_MAX, 0, 0});
        hb0.insts.push_back({OpKind::BrCond, 0, 0, 0, 0, false, {66}, {}, UINT32_MAX, 1, 2});
        hb1.insts.push_back({OpKind::Work, 67, 3, 0, 50, false, {}, {}, UINT32_MAX, 0, 0});
        hb1.insts.push_back({OpKind::Ret, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
        hb2.insts.push_back({OpKind::Work, 68, 3, 0, 70, false, {}, {}, UINT32_MAX, 0, 0});
        hb2.insts.push_back({OpKind::Ret, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
        helper.blocks = {hb0, hb1, hb2};

        IrFunction caller;
        caller.name = "caller";
        IrBlock cb0;
        cb0.insts.push_back({OpKind::Call, 80, 0, 0, 0, false, {10}, {}, 0, 0, 0});
        cb0.insts.push_back({OpKind::Ret, 0, 0, 0, 0, false, {}, {}, UINT32_MAX, 0, 0});
        caller.blocks = {cb0};
        mh.functions = {helper, caller};

        const SccpStats st = run_sccp_specialize(mh, 1, upgraded);
        assert(st.converged);
        assert(st.live_work == 120); // Helper store invalidated folding; both helper branches stay live!
    }

    std::printf("PASS: all FC specialization SCCP & cache-key assertions succeeded\n");
    return 0;
}
"""


class NativeMetalFcSpecTests(unittest.TestCase):
    def test_sccp_pointer_lattice_and_cache_key_normalization(self):
        compiler = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
        if not compiler:
            self.skipTest("no C++ compiler")
        with tempfile.TemporaryDirectory() as tmp:
            src, exe = Path(tmp, "test_fc.cpp"), Path(tmp, "test_fc")
            src.write_text(HARNESS)
            subprocess.run(
                [compiler, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-I", str(HEADER_DIR), str(src), "-o", str(exe)],
                check=True,
            )
            res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            self.assertIn("BENCHMARK_SIMPLE", res.stdout)
            self.assertIn("PASS: all FC specialization SCCP & cache-key assertions succeeded", res.stdout)

    def test_nativemetal_patch_carries_fc_sccp_upgrade_and_revision_bump(self):
        text = PATCH_PATH.read_text()
        for expected_file in (
            "cpp/air-to-nir/src/air_to_nir.cpp",
            "cpp/air-to-nir/src/air_to_nir_cabi.cpp",
            "cpp/air-to-nir/src/ir3_pipeline.cpp",
            "cpp/pm4-a740/include/pm4_a740/nm_chip.hpp",
            "cpp/pm4-a740/include/pm4_a740/nm_pm4_a650_names.h",
            "objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm",
            "schema/include/native_metal/resource_contract.h",
            "schema/rust/src/resource.rs",
        ):
            self.assertIn(f"diff --git a/{expected_file} b/{expected_file}", text)
        self.assertIn("new file mode 100644\n", text)
        self.assertIn("+++ b/cpp/pm4-a740/include/pm4_a740/nm_chip.hpp", text)
        self.assertIn("+++ b/cpp/pm4-a740/include/pm4_a740/nm_pm4_a650_names.h", text)
        self.assertIn("struct SccpPtr", text)
        self.assertIn("sccp_step_gep", text)
        self.assertIn("orig_global_vid", text)
        self.assertIn("-sc2-fcspec+mesa-", text)
        self.assertIn("nmv2-air-cold-compile", text)
        self.assertIn("vit->second.is_ptr && vit->second.ptr.orig_global_vid != UINT32_MAX", text)
        self.assertIn("if (sccp_is_ptr_type(inst.type_id)) {\n+                                changed |= update_sccp_ptr", text)
        self.assertNotIn("-sc1+mesa-\";\n+", text)


if __name__ == "__main__":
    unittest.main()
