# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the guest's acceptance rules with authored host inputs, without Metal or hardware."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from test_route_a_native_adreno_fence import DRIVER, IOLIB, IOTYPES, PM4

ROOT = Path(__file__).resolve().parents[1]
HARNESS = r'''
#include "metal_fence_check.h"
#include "NativeAdrenoRing.h"
#include <cassert>
#include <cstring>
using namespace MetalFenceCheck;

int main(int argc, char **argv) {
    assert(argc == 2);
    const Copy &gpu = cases[0], &cpu = cases[2];
    Report submitted{true, false, 1, 1, 42, 0, 0, false, false, 0, 0, 0};
    Report good = submitted;
    good.onScheduled(true);
    good.onCompleted(true);
    auto reject = [&](Report r) { assert(r.failure(gpu, 41)); };
    assert(!good.failure(gpu, 41));
    Report r = good;
    if (!strcmp(argv[1], "poll")) {
        // Real A6xx ring producer and observer, in-memory MMIO and synthetic device writes.
        NativeAdrenoRing ring;
        uint32_t words[2048]{}, page[16]{}, wptr = 0;
        NativeAdrenoRingIo io{};
        io.cookie = &wptr;
        io.write32 = [](void *p, uint32_t reg, uint32_t val) {
            if (reg == 0x807) *static_cast<uint32_t *>(p) = val;
            return 0;
        };
        io.read32 = [](void *, uint32_t reg, uint32_t *val) {
            assert(reg == 0x806); *val = 0; return 0;
        };
        io.barrier = [](void *) { return 0; };
        NativeAdrenoRingCache cache{};
        cache.publish = [](void *, const volatile uint32_t *, size_t) { return 0; };
        cache.acquire = [](void *, volatile uint32_t *, size_t) { return 0; };
        assert(ring.setGeneration(6) == kIOReturnSuccess);
        assert(ring.attach(&io, &cache, words, sizeof words, 0x200000, page, sizeof page,
                           0x300000) == kIOReturnSuccess);
        const uint32_t nop[] = {0x70100001, 0};
        uint32_t fence = 0, observed = 0;
        assert(ring.submitFramed(nop, 2, &fence) == kIOReturnSuccess && fence == 1);
        assert(wptr && words[wptr - 1] == fence && words[wptr - 3] == 0x300004);
        r.fence = fence;
        page[0] = wptr; // RPTR advanced, timestamp still missing
        r.poll = ring.observeFence(fence, nullptr, 0, &observed);
        assert(r.poll == NativeAdrenoRingFenceTimeout && observed == 0 && r.failure(gpu, 0));
        page[1] = fence;
        assert(ring.wait(fence, nullptr, 0, &observed) == NativeAdrenoRingFenceComplete);
        r.poll = ring.observeFence(fence, nullptr, 0, &observed);
        assert(observed == fence && !r.failure(gpu, 0));
        page[1] = 0; // A second observer must re-read even after software retirement.
        r.poll = ring.observeFence(fence, nullptr, 0, &observed);
        assert(r.poll == NativeAdrenoRingFenceTimeout && observed == 0 && r.failure(gpu, 0));
        assert(ring.detach() == kIOReturnSuccess);
    } else if (!strcmp(argv[1], "fence")) {
        r.submissions = 0; reject(r);
        r = good; r.submissions = 2; reject(r);
        r = good; r.completions = 0; reject(r);
        r = good; r.poll = -1; reject(r);
        r = good; r.fence = 0; assert(r.failure(gpu, 0));
        r.fence = 41; reject(r);
        r.fence = 40; reject(r);
        r.fence = UINT64_C(0x10000002a); reject(r);
        r.fence = UINT32_MAX; assert(!r.failure(gpu, 41));
    } else if (!strcmp(argv[1], "callbacks")) {
        r = submitted; r.onCompleted(true); reject(r);
        r.onScheduled(true); reject(r);
        r = submitted; r.onScheduled(true); reject(r);
        r.onCompleted(false); reject(r);
        r = submitted; r.onScheduled(false); r.onCompleted(true); reject(r);
        r = good; r.onCompleted(true); reject(r);
        r = good; r.onScheduled(true); reject(r);
    } else if (!strcmp(argv[1], "fallback")) {
        assert(r.failure(cpu, 41));
        r.deferredCpuCopy = true; reject(r);
        r.gpuCommands = false; reject(r);
        assert(!r.failure(cpu, 41)); // CPU + no-op fence
        r.submissions = r.completions = r.fence = 0;
        r.poll = -1;
        assert(!r.failure(cpu, 41)); // CPU only
        r.wrong = 1; assert(r.failure(cpu, 41));
        r = good; r.gpuCommands = false; reject(r);
    } else if (!strcmp(argv[1], "data")) {
        uint8_t s[bytes], t[bytes];
        for (const auto &copy : cases) {
            for (size_t i = 0; i < bytes; ++i) s[i] = copy.input(i);
            memset(t, poison, bytes);
            assert(!copy.mismatches(s, t, false));
            assert(copy.mismatches(s, t, true));
            memcpy(t + copy.dst, s + copy.src, copy.length);
            assert(!copy.mismatches(s, t, true));
            r.earlyWrites = copy.mismatches(s, t, false); reject(r);
            r.earlyWrites = 0;
            const size_t locations[] = {copy.dst - 1, copy.dst + copy.length / 2,
                                        copy.dst + copy.length - 1, copy.dst + copy.length};
            for (size_t i : locations) {
                t[i] ^= 1;
                r.wrong = copy.mismatches(s, t, true);
                assert(r.wrong == 1); reject(r);
                t[i] ^= 1;
            }
            s[copy.src] ^= 1;
            t[copy.dst] ^= 1;
            assert(copy.mismatches(s, t, true) == 2);
            r = good;
        }
    } else return 2;
}
'''


class NativeMetalFenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(dir=os.environ.get("TB371FC_HOST_BUILD_DIR"))
        cls.addClassCleanup(tmp.cleanup)
        path = Path(tmp.name)
        cls.binary = path / "check"
        (path / "check.cpp").write_text(HARNESS)
        (path / "IOKit").mkdir()
        (path / "IOKit/IOTypes.h").write_text(IOTYPES)
        (path / "IOKit/IOLib.h").write_text(IOLIB)
        subprocess.run(shlex.split(os.environ.get("CXX", "c++")) + [
            "-std=c++17", "-Wall", "-Wextra", "-Werror", "-UNDEBUG", "-I",
            str(ROOT / "scripts/route_a_native_metal"), "-I", str(path), "-I", str(DRIVER),
            "-I", str(PM4), "-Wno-misleading-indentation", "-x", "c++",
            str(DRIVER / "NativeAdrenoRing.cpp"), str(PM4 / "AdrenoPM4.c"), str(path / "check.cpp"),
            "-o", str(cls.binary),
        ], check=True, timeout=60)

    def test_poll_rereads_cp_timestamp_after_software_retirement(self):
        subprocess.run([self.binary, "poll"], check=True, timeout=10)

    def test_requires_fresh_retired_fence_even_if_data_match(self):
        subprocess.run([self.binary, "fence"], check=True, timeout=10)

    def test_requires_ordered_successful_completion(self):
        subprocess.run([self.binary, "callbacks"], check=True, timeout=10)

    def test_cpu_copy_with_a_valid_fence_is_still_software(self):
        subprocess.run([self.binary, "fallback"], check=True, timeout=10)

    def test_early_writes_payload_source_and_both_guards(self):
        subprocess.run([self.binary, "data"], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
