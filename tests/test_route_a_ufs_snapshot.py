# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the actual read loop with instrumented allocation, media and I/O sinks."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts/route_a_owner_ufs_root/ufs_normal_root.cpp"


def extracted():
    source = SOURCE.read_text()

    def section(start, end):
        offset = source.index(start)
        return source[offset:source.index(end, offset)]

    return (SHIM.replace("/* LIMITS */", section("constexpr uint64_t kSectorBytes", "constexpr const char *kFamily"))
            .replace("/* READ */", section("static IOReturn ioStatus", "/* Read an optional") +
                     section("static_assert(kReadChunk", "class RouteATb371fcUfsNormalBlock final"))
            .replace("/* REQUEST */", section("    IOReturn doAsyncReadWrite", "\n};")))


SHIM = r"""
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <algorithm>

/* LIMITS */
using UInt64 = uint64_t;
using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnBadArgument, kIOReturnNoMemory, kIOReturnNotWritable,
       kIOReturnNotReady, kIOReturnNotPrivileged, kIOReturnIOError, kIODirectionIn };
#ifndef EAUTH
#define EAUTH 1001
#endif
constexpr size_t VR_BLOCK_BYTES = 4096;
enum { VR_OK, VR_BLOCK };
static uint8_t media[16 * kReadChunk], output[sizeof media];
static struct View { size_t image_bytes; const uint8_t *hashes; } gVerifiedView{sizeof media, media};
static const size_t gRootBytes = sizeof media;
static struct Slice { unsigned valid; } gActiveSlice{1};
static unsigned route_a_ufs_normal_verified_state, route_a_ufs_normal_verified_status;
static uint64_t route_a_ufs_normal_io_failures, route_a_ufs_normal_integrity_failures;
static uint64_t route_a_ufs_normal_verified_blocks, route_a_ufs_normal_reads, route_a_ufs_normal_read_failures;
static bool gSdRoot, noMemory, shortWrite;
static size_t allocations, capacity, reads, written, completions, checks, failRead, failCheck, revoke;
static uint8_t *scratch;
static IOReturn completed;
static void *IOMalloc(size_t n) {
    assert(!scratch);
    ++allocations;
    capacity = n;
    return scratch = noMemory ? nullptr : static_cast<uint8_t *>(malloc(n));
}
static void IOFree(void *p, size_t n) {
    assert(p == scratch && n == capacity);
    free(p);
    scratch = nullptr;
}
enum { rawUfsRead, RouteASdcc2Read };
static int route_a_ufs_slice_read(Slice *, int transport, void *, size_t pos, void *dst, size_t n) {
    assert(transport == (gSdRoot ? RouteASdcc2Read : rawUfsRead));
    assert(dst == scratch && n <= capacity && pos + n <= sizeof media);
    assert(pos % VR_BLOCK_BYTES == 0 && n % VR_BLOCK_BYTES == 0);
    memcpy(dst, media + pos, n);
    return ++reads == failRead ? EIO : 0;
}
static int sliceRead(size_t pos, void *dst, size_t n) {
    return route_a_ufs_slice_read(&gActiveSlice, gSdRoot ? RouteASdcc2Read : rawUfsRead, nullptr, pos, dst, n);
}
static int verifyRootBlock(size_t index, const uint8_t *p) {
    assert(!memcmp(p, media + index * VR_BLOCK_BYTES, VR_BLOCK_BYTES));
    if (++checks == revoke) route_a_ufs_normal_verified_state = 3;
    return checks == failCheck ? -1 : 0;
}
/* READ */
struct IOMemoryDescriptor {
    size_t getLength() { return sizeof output; }
    int getDirection() { return kIODirectionIn; }
    size_t writeBytes(size_t pos, const void *p, size_t n) {
        assert(pos == written && verifiedReady() && checks == route_a_ufs_normal_verified_blocks);
        const auto *src = static_cast<const uint8_t *>(p);
        assert(src >= scratch && src + n <= scratch + capacity);
        if (shortWrite) --n;
        memcpy(output + pos, p, n);
        written += n;
        return n;
    }
};
struct IOStorageCompletion {
    void (*action)(int, int, int, uint64_t) = [](int, int, int status, uint64_t count) {
        assert(!scratch && count == written);
        ++completions;
        completed = status;
    };
    int target = 0, parameter = 0;
};
struct IOStorageAttributes {};
struct Storage {
    virtual IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64,
                                      IOStorageAttributes *, IOStorageCompletion *) = 0;
};
struct Device : Storage {
    bool online = true;
    size_t capacityBytes = sizeof media;
    /* REQUEST */
};
static void run(size_t sector, size_t count, int status, size_t delivered) {
    route_a_ufs_normal_verified_state = 2;
    route_a_ufs_normal_verified_blocks = 0;
    allocations = reads = written = completions = checks = 0;
    memset(output, 0xa5, sizeof output);
    IOMemoryDescriptor buffer;
    IOStorageCompletion done;
    int rc = Device{}.doAsyncReadWrite(&buffer, sector, count, nullptr, &done);
    assert(!scratch && allocations == 1);
    if (noMemory) {
        assert(rc == kIOReturnNoMemory && !completions && !reads);
    } else {
        assert(rc == kIOReturnSuccess && completions == 1 && completed == status);
    }
    assert(written == delivered && !memcmp(output, media + sector * kSectorBytes, delivered));
    for (size_t i = delivered; i < sizeof output; ++i) assert(output[i] == 0xa5);
    noMemory = shortWrite = false;
    failRead = failCheck = revoke = 0;
}
int main() {
    for (size_t i = 0; i < sizeof media; ++i) media[i] = (i * 17 + i / 512) & 255;
    route_a_ufs_normal_verified_state = 2;
    uint8_t tiny[1];
    assert(verifiedSliceRead(512, 4096, tiny, sizeof tiny) == EINVAL);
    assert(verifiedSliceRead(sizeof media - 1, 2, tiny, sizeof tiny) == EINVAL);
    assert(!reads && !checks);
    for (bool sd : {false, true}) {
        gSdRoot = sd;
        for (size_t shift = 0; shift < 8; ++shift) {
            for (size_t n : {1, 8, 127, 128, 129, 263}) {
                run(shift, n, kIOReturnSuccess, n * 512);
                assert(capacity == ((shift + std::min<size_t>(128, n) + 7) / 8) * 4096);
                assert(reads == (n + 127) / 128);
                assert(checks == (shift + n + 7) / 8 + (shift ? reads - 1 : 0));
            }
        }
        run(0, sizeof media / 512, kIOReturnSuccess, sizeof media);
        assert(capacity == kReadChunk && reads == 16 && checks == 256);
        run(sizeof media / 512 - 1, 1, kIOReturnSuccess, 512);
        assert(capacity == 4096);
        failCheck = 17; // last block of the first unaligned span
        run(1, 129, kIOReturnNotPrivileged, 0);
        failCheck = 18; // second chunk, only earlier verified bytes delivered
        run(1, 129, kIOReturnNotPrivileged, kReadChunk);
        failRead = 2;
        run(1, 129, kIOReturnIOError, kReadChunk);
        revoke = 1;
        run(0, 1, kIOReturnNotPrivileged, 0);
        shortWrite = true;
        run(1, 8, kIOReturnIOError, 4095);
        noMemory = true;
        run(0, 1, kIOReturnNoMemory, 0);
    }
}
"""


class PrivateSnapshot(unittest.TestCase):
    def test_read_loop(self):
        with tempfile.TemporaryDirectory() as temp:
            src = Path(temp) / "read.cpp"
            src.write_text(extracted())
            exe = src.with_suffix("")
            subprocess.run(["c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                            "-fsanitize=undefined", "-fno-sanitize-recover=all", src, "-o", exe], check=True)
            subprocess.run([exe], check=True)
