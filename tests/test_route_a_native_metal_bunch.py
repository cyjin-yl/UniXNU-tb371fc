# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Replay the macOS bundle's PM4 emitters from a local NativeMetal git checkout.

Use NATIVEMETAL_ROOT=/path/to/NativeMetal python3 -B tests/test_route_a_native_metal_bunch.py
on a little-endian Linux host with clang++ and C++20. The specified checkout is read only.
To measure CPU time, also set METAL_BENCH_BASE to a copy of the previous patch.
Extract it with git show d61a776:scripts/route_a_native_metal/nativemetal-a650-macos.patch.
"""
import hashlib
import os
from pathlib import Path
import shlex
import statistics
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / "scripts/route_a_native_metal/nativemetal-a650-macos.patch"
REV = "232a723ca2d573414436b9fa3dc5526e5d5bd999"
# Recorded with this harness, the revision above and the UniXNU patch at d61a776.
# Include statuses, word counts and complete packet streams, even on failure.
GOLDEN = {
    650: "c02e43bb3e6e19beb8390377bc76231ab43866c95e0907ba8c5a65ea704e3676",
    740: "3da7998be266e3654b138e4b6ecac5589b219bcb5d24c76381d10dac6f4abddc",
}

HARNESS = r"""
#include "pm4_a740/ib_writer.hpp"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iterator>
#include <random>
using namespace nm::pm4;
using Pair = std::pair<uint32_t, uint32_t>;

static void examples() {
    std::array<Pair, 8192> pairs;
    auto check = [&](size_t count, uint32_t limit, bool open = true,
                     bool ib2 = false, bool null = false) {
        IbLimits lim{};
        lim.max_dwords_per_ib = limit;
        lim.emit_ib1_preamble = false;
        lim.skip_reloc_tables = true;
        IbWriter w(lim);
        if (open) assert(w.ensure_budget(0, 0, 0, 0) == NM_EMIT_OK);
        if (ib2) {
            uint32_t word = 0, offset = 0;
            assert(w.append_ib2_block(&word, 1, &offset) == NM_EMIT_OK);
        }
        auto status = w.emit_context_reg_bunch(null ? nullptr : pairs.data(), count);
        SegmentedBatch out;
        assert(w.finish(out) == NM_EMIT_OK);
        assert(out.segments.size() == (open ? 1 : 0));
        if (open) assert(out.segments[0].word_count == out.words.size());
        const uint32_t header[] = {uint32_t(status), uint32_t(out.words.size())};
        std::fwrite(header, 4, 2, stdout);
        if (!out.words.empty()) std::fwrite(out.words.data(), 4, out.words.size(), stdout);
    };
    pairs.fill({0x8000, 0x1234});
    check(0, 16);
    check(1, 16, true, false, true);
    check(1, 16, false);
    for (size_t n : {4096, 4097, 8191, 8192}) check(n, 20000);
    pairs[0] = {NM_NO_REG, 42};
    check(1, 1, false);
    // Two PKT4s precede the A650 bunch, including on capacity failure.
    pairs[2] = {0x8400, 1};
    pairs[4] = {0x8401, 2};
    for (uint32_t limit : {1, 2, 3, 4, 8, 9, 10}) check(5, limit);
    for (uint32_t limit : {31, 32}) check(5, limit, true, true);
    pairs[1] = {0xc000, 3};
    check(5, 8); // Capacity has priority over the invalid context register.
    check(5, 9);
    pairs[4] = {0x10400, 4};
    check(5, 32);

    std::mt19937 gen(371);
    constexpr uint32_t special[] = {NM_NO_REG, 0x8400, 0x8000, 0xbbff, 0xc000,
                                    0x7bff, 0, 0x10400, 0xe00, 0xbeef};
    for (int trial = 0; trial < 4096; ++trial) {
        const size_t n = gen() % 65;
        for (size_t i = 0; i < n; ++i) {
            uint32_t reg = 0x8000u | (gen() & 0x3bffu);
            if (gen() % 8 == 0) reg = special[gen() % std::size(special)];
            pairs[i] = {reg, gen()};
        }
        const uint32_t limit = 16 + gen() % 160;
        check(n, limit, true, (gen() & 1) != 0);
    }
}

int main(int argc, char **argv) {
    const int batches = argc > 1 ? std::atoi(argv[1]) : 0;
    if (!batches) examples();
    IbLimits lim{};
    lim.max_dwords_per_ib = 32768;
    lim.emit_ib1_preamble = false;
    lim.skip_reloc_tables = true;
    PersistentComputeState cs{};
    cs.shader_va = 0x1000000;
    cs.full_regs = 8;
    cs.constlen_vec4s = 16;
    NmViewportScissorPayload vp{};
    vp.zfar = 1;
    vp.width = vp.scissor_w = 2944;
    vp.height = vp.scissor_h = 1840;
    std::array<Pair, 12> pairs{};
    for (unsigned i = 0; i < pairs.size(); ++i) pairs[i] = {0x8000u + i, i};
    SegmentedBatch out;
    for (int what = 0; what < 3; ++what) {
        auto emit = [&](IbWriter &w, int i) {
            if (!what) {
                return w.emit_context_reg_bunch(pairs.data(), pairs.size());
            }
            if (what == 1) {
                cs.full_regs = 8 + (i % 4);
                return w.emit_compute_pipeline_state(cs);
            }
            vp.scissor_x = (i % 4) * 64;
            vp.scissor_w = 2944 - vp.scissor_x;
            auto st = emit_viewport_scissor_state(w, vp);
            if (st != NM_EMIT_OK) return st;
            return emit_draw_primitives(w, NM_PRIM_TRIANGLE_LIST, i, 3, 1, 0);
        };
        constexpr int n = 256;
        auto batch = [&]() {
            IbWriter w(lim, std::move(out));
            w.reserve_words(lim.max_dwords_per_ib);
            assert(w.ensure_budget(0, 0, 0, 0) == NM_EMIT_OK);
            for (int i = 0; i < n; ++i) assert(emit(w, i) == NM_EMIT_OK);
            assert(w.finish(out) == NM_EMIT_OK);
            assert(out.segments.size() == 1);
            assert(out.words.size() == out.segments[0].word_count);
        };
        batch();
        if (batches == 0) {
            std::fwrite(out.words.data(), 4, out.words.size(), stdout);
        } else {
            auto start = std::clock();
            for (int j = 0; j < batches; ++j) batch();
            std::printf("%.3f ", 1e9 * (std::clock() - start) / CLOCKS_PER_SEC / (batches * n));
        }
    }
}
"""


def build(dest, patch, chip):
    dest.mkdir()
    archive = subprocess.check_output(["git", "-C", os.environ["NATIVEMETAL_ROOT"], "archive", REV])
    subprocess.run(["tar", "xf", "-"], cwd=dest, input=archive, check=True)
    # Keep patch paths rooted in this scratch tree even when TMPDIR is inside a git checkout.
    subprocess.run(["git", "init", "-q"], cwd=dest, check=True)
    subprocess.run(["git", "apply", patch], cwd=dest, check=True)
    (dest / "check.cpp").write_text(HARNESS)
    p = Path("cpp/pm4-a740")
    flags = ["-DNM_PM4_A6XX", "-include", "pm4_a740/nm_pm4_a650_names.h"] if chip == 650 else []
    exe = dest / "check"
    subprocess.run([
        *shlex.split(os.environ.get("CXX", "clang++")), "-std=c++20", "-O2", "-UNDEBUG",
        "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", *flags,
        f"-I{p}/include", "-Ischema/include", f"-I{p}/third_party/mesa-registers/generated",
        "check.cpp", p / "src/ib_writer.cpp", p / "src/sysmem_3d.cpp", "-o", exe,
    ], cwd=dest, check=True)
    return exe


def benchmark(before, after):
    samples = {before: [], after: []}
    for i in range(11):
        for exe in ((before, after) if i % 2 == 0 else (after, before)):
            samples[exe].append(list(map(float, subprocess.check_output([exe, "2048"]).split())))
    for name, old, new in zip(("12 pairs", "compute state", "viewport+draw"),
                              zip(*samples[before]), zip(*samples[after])):
        print(f"A650 {name} CPU ns/op, median of 11: "
              f"{statistics.median(old):.2f} -> {statistics.median(new):.2f}")


@unittest.skipUnless(os.environ.get("NATIVEMETAL_ROOT"), "requires the pinned NativeMetal checkout")
class NativeMetalContext(unittest.TestCase):
    def test_command_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for chip in (650, 740):
                with self.subTest(chip=chip):
                    current = build(work / str(chip), PATCH, chip)
                    output = subprocess.check_output([current])
                    self.assertEqual(hashlib.sha256(output).hexdigest(), GOLDEN[chip])
                    if chip == 650 and os.environ.get("METAL_BENCH_BASE"):
                        base = Path(os.environ["METAL_BENCH_BASE"]).resolve()
                        previous = build(work / "before", base, chip)
                        self.assertEqual(subprocess.check_output([previous]), output)
                        benchmark(previous, current)


if __name__ == "__main__":
    unittest.main()
