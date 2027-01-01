# SPDX-License-Identifier: BSD-2-Clause-Patent
"""NATIVEMETAL_ROOT=/path/to/NativeMetal python3 tests/test_route_a_native_metal_copy.py
Set METAL_COPY_BENCH=1 to compare host CPU times. No Metal device or Apple data needed.
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

REV = "232a723ca2d573414436b9fa3dc5526e5d5bd999"
SOURCE = "objc/NativeAdrenoMetalV2/NativeAdrenoMetalV2.mm"
PATCH = Path(__file__).resolve().parents[1] / "scripts/route_a_native_metal/nativemetal-a650-macos.patch"

PRELUDE = r"""
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <vector>
using BOOL = bool;
constexpr BOOL YES=true, NO=false;
static size_t copies;
static void *counted(void *dst, const void *src, size_t n) {
    ++copies;
    return memcpy(dst, src, n);
}
"""

HARNESS = r"""
int main(int argc, char **) {
    // Count only the candidate's memcpy calls. Compare complete allocations including guards and padding.
    auto check = [](size_t row, size_t h, size_t d, size_t sp, size_t dp, size_t ss, size_t ds,
                    size_t n, bool bounce=false, bool same=false, size_t dst=8192) {
        std::vector<uint8_t> a(16384);
        for (size_t i=0;i<a.size();++i) a[i]=uint8_t(i*31u+(i>>7));
        auto b=a;
        auto run = [&](auto fn, uint8_t *data) {
            return fn(data,a.size(),dst,dp,ds,7,data,a.size(),3,sp,ss,3,same,row,h,d,bounce);
        };
        assert(run(before, a.data()));
        copies=0;
        assert(run(instrumented, b.data()) && copies==n && a==b);
    };
    check(64,32,1,64,64,0,0,1);
    check(33,8,3,33,33,264,264,1);
    check(33,8,3,33,33,264,300,3);
    check(33,8,3,33,33,300,264,3);
    check(33,8,3,33,33,260,261,3);  // slices overlap within each region
    check(33,8,3,34,33,272,264,24);
    check(33,8,3,33,34,264,272,24);
    check(64,32,1,64,64,0,0,64,true);
    check(64,32,1,64,64,0,0,64,false,true);  // disjoint VAs with overlapping physical ranges
    check(64,32,1,64,64,0,0,0,false,false,7); // overlapping VAs use memmove
    uint8_t buf[64]={};
    copies=0;
    assert(!instrumented(buf,31,0,16,32,0,buf+32,32,0,16,32,0,false,16,2,1));
    assert(!instrumented(buf,32,0,16,32,0,buf+32,31,0,16,32,0,false,16,2,1));
    assert(!instrumented(buf,32,0,16,UINT64_MAX,0,buf+32,32,0,16,32,0,false,16,2,2));
    assert(copies==0);
    if (argc==1) return 0;
    for (size_t row : {64u, 256u, 1024u, 2944u*4u}) {
        const size_t h=row==2944u*4u ? 1840u : 256u, bytes=h*row;
        std::vector<uint8_t> a(bytes,75), b(bytes,0);
        size_t reps=(64u<<20)/bytes;
        auto measure = [&](auto fn) {
            auto t=std::clock();
            for (size_t i=0;i<reps;++i) {
                assert(fn(b.data(),bytes,0,row,0,0,a.data(),bytes,0,row,0,0,false,row,h,1,false));
                asm volatile("" : : "r"(b.data()) : "memory");
            }
            assert(a==b);
            return 1e9*(std::clock()-t)/CLOCKS_PER_SEC/reps;
        };
        double old[11], now[11];
        for (int i=0;i<11;++i) {
            if (i&1) {now[i]=measure(after); old[i]=measure(before);}
            else {old[i]=measure(before); now[i]=measure(after);}
        }
        std::sort(old,old+11); std::sort(now,now+11);
        std::printf("Host CPU %zu bytes x %zu rows, median ns/copy %.1f -> %.1f (%.2fx)\n",
                    row,h,old[5],now[5],old[5]/now[5]);
    }
}
"""


def function(src, name):
    start = src.index(name)
    return src[start:src.index("\n}", start) + 2] + "\n"


@unittest.skipUnless(os.getenv("NATIVEMETAL_ROOT"), "requires the pinned NativeMetal checkout")
class NativeMetalCopy(unittest.TestCase):
    def test_texture_rows(self):
        original = subprocess.check_output(["git", "-C", os.environ["NATIVEMETAL_ROOT"], "show",
                                            f"{REV}:{SOURCE}"], text=True)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=work, check=True)
            obj = work / SOURCE
            obj.parent.mkdir(parents=True)
            obj.write_text(original)
            subprocess.run(["git", "apply", f"--include={SOURCE}", PATCH], cwd=work, check=True)
            name = "nm_v2_copy_2d_rows_safe"
            pre = function(original, "static BOOL " + name)
            post = function(obj.read_text(), "static BOOL " + name)
            src = PRELUDE + function(original, "static inline BOOL nm_v2_u64_ranges_overlap")
            src += pre.replace(name, "before") + post.replace(name, "after")
            src += post.replace(name, "instrumented").replace("memcpy(", "counted(") + HARNESS
            exe = work / "rows"
            subprocess.run([*shlex.split(os.getenv("CXX", "c++")), "-std=c++20", "-Wall", "-Wextra",
                            "-Werror", "-O2", "-UNDEBUG", "-x", "c++", "-", "-o", exe],
                           input=src, text=True, check=True)
            subprocess.run([exe, *(["bench"] if os.getenv("METAL_COPY_BENCH") else [])], check=True)


if __name__ == "__main__":
    unittest.main()
