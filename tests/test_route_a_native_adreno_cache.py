# SPDX-License-Identifier: MIT
"""Replay the driver's physical page walk with host callbacks for ARM instructions."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest

DRIVER = Path(__file__).resolve().parents[1] / "drivers/Adreno650"


def program():
    cpu = (DRIVER / "NativeAdrenoCpu.cpp").read_text()
    cpu = cpu[cpu.index("IOReturn NativeAdrenoMaintainPhysicalPages("):cpu.index("/* A user BO's pages")]
    cpu = cpu.replace('__asm__ volatile("mrs %0, ctr_el0":"=r"(ctr))', 'ctr = lineCode << 16')
    cpu = cpu.replace('__asm__ volatile("dsb sy":::"memory")', 'barrier()')
    for instruction, op in (("cvac", "Clean"), ("civac", "CleanInvalidate"), ("ivac", "Invalidate")):
        cpu = cpu.replace(f'__asm__ volatile("dc {instruction}, %0"::"r"(address):"memory")',
                          f'touch(address, NativeAdreno{op})')
    memory = (DRIVER / "NativeAdrenoMemory.cpp").read_text()
    walk = memory[memory.index("IOReturn NativeAdrenoMemory::maintainImported("):].split("\n}", 1)[0] + "\n}"
    return STUBS + cpu + walk + CASES


STUBS = r'''
#include "NativeAdrenoMemory.h"
#include <cassert>
#include <vector>
using vm_offset_t = uintptr_t;
constexpr uint64_t gPhysBase = 0x10000000, gPhysSize = 0x40000000;
uint64_t lineCode = 4, failedPage, barriers, passes, maintained, lines;
bool pinned;
std::vector<uint64_t> translated;
NativeAdrenoCacheOperation expected;
uint64_t mach_absolute_time() { return 7; }
void disable_preemption() { assert(!pinned); pinned = true; }
void enable_preemption() { assert(pinned && !(barriers % 2)); pinned = false; }
void barrier() { assert(pinned); ++barriers; }
vm_offset_t phystokv(uint64_t page) {
    assert(pinned && barriers % 2 && page >= gPhysBase && page - gPhysBase < gPhysSize);
    translated.push_back(page);
    return page == failedPage ? 0 : page;
}
void touch(uintptr_t address, NativeAdrenoCacheOperation op) {
    assert(pinned && barriers % 2 && op == expected);
    assert(address == translated.back() + (lines % 64) * 64);
    ++lines;
}
void noteMaintenance(uint64_t start, size_t bytes) {
    assert(!pinned && start == 7 && bytes > 0 && bytes <= 64 * 4096);
    ++passes;
    maintained += bytes;
}
'''

CASES = r'''
int main() {
    constexpr size_t page = 4096, total = 2944 * 1840 * 8 / page;
    std::vector<NativeAdrenoPhysicalSpan> fragments;
    for (size_t i = 0; i < total; ++i)
        fragments.push_back({i * page, gPhysBase + 2 * i * page, page});
    NativeAdrenoMemory memory;
    memory.spans_ = fragments.data();
    memory.span_count_ = fragments.size();
    expected = NativeAdrenoClean;
    assert(memory.maintainImported(0, total * page, expected) == kIOReturnSuccess);
    assert(!pinned && maintained == total * page && passes == 166 && barriers == 2 * passes);
    assert(translated.size() == total && lines == total * 64);
    for (size_t i = 0; i < total; ++i) assert(translated[i] == fragments[i].physical);

    NativeAdrenoPhysicalSpan spans[] = {
        {0, gPhysBase, 66 * page}, {66 * page, gPhysBase - page, page},
        {67 * page, gPhysBase + 90 * page, 4 * page}};
    memory.spans_ = spans;
    memory.span_count_ = 3;
    translated.clear();
    expected = NativeAdrenoCleanInvalidate;
    assert(memory.maintainImported(2 * page, 67 * page, expected) == kIOReturnSuccess);
    assert(passes == 168 && translated.size() == 66 && maintained == (total + 67) * page);
    for (size_t i = 0; i < 64; ++i) assert(translated[i] == gPhysBase + (i + 2) * page);
    assert(translated[64] == spans[2].physical && translated[65] == spans[2].physical + page);

    expected = NativeAdrenoInvalidate;
    failedPage = gPhysBase + page;
    translated.clear();
    assert(memory.maintainImported(0, 68 * page, expected) == kIOReturnUnsupported);
    assert(!pinned && translated.size() == 2 && barriers == 338 && passes == 168);
    uint64_t pages[] = {gPhysBase, 1};
    assert(NativeAdrenoMaintainPhysicalPages(pages, 2, expected) == kIOReturnBadArgument);
    assert(NativeAdrenoMaintainPhysicalPages(pages, 65, expected) == kIOReturnBadArgument);
    assert(NativeAdrenoMaintainPhysicalPages(pages, 0, expected) == kIOReturnBadArgument);
    lineCode = 11;
    assert(NativeAdrenoMaintainPhysicalPages(pages, 1, expected) == kIOReturnUnsupported);
    assert(!pinned && translated.size() == 2 && barriers == 338);
}
'''


class CacheMaintenance(unittest.TestCase):
    def test_scattered_surface_and_partial_ranges(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "IOKit").mkdir()
            (path / "IOKit/IOTypes.h").write_text(
                "using IOReturn = int;\n"
                "enum { kIOReturnSuccess = 0, kIOReturnBadArgument = -1, kIOReturnUnsupported = -2 };\n")
            header = (DRIVER / "NativeAdrenoMemory.h").read_text()
            (path / "NativeAdrenoMemory.h").write_text(header.replace(
                "class NativeAdrenoMemory final {", "class NativeAdrenoMemory final {\npublic:"))
            source = path / "check.cpp"
            source.write_text(program())
            binary = path / "check"
            compiler = shlex.split(os.environ.get("CXX", "c++"))
            subprocess.run([*compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                            "-I", path, source, "-o", binary], check=True)
            subprocess.run([binary], check=True)


if __name__ == "__main__":
    unittest.main()
