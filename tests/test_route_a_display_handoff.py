"""Host test of the display handoff with the actual presenter and swap branches.

The XNU work loop, IOSurface allocation, CPU retry scheduling, family retirement
and hardware are outside this test. No original framebuffer ABI is needed.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

DISPLAY = Path(__file__).resolve().parents[1] / "package" / "Tb371fcDisplay"


def between(text, start, end):
    a = text.index(start)
    return text[a:text.index(end, a)]


def harness():
    gop = (DISPLAY / "NativeGOPPresenter.cpp").read_text()
    legacy = (DISPLAY / "NativeLegacyDisplay.cpp").read_text()
    adreno = (DISPLAY.parents[1] / "drivers/Adreno650/NativeAdrenoPublish.cpp").read_text()
    bridge = (DISPLAY.parents[1] / "drivers/AdrenoMetal/NativeMetalBridgePhase.h").read_text()
    return r'''
#include <cassert>
#include <cstring>
#include <cstddef>
#include <strings.h>
#include "NativeGOPWire.h"
using std::size_t;
using task_t = int;
using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnUnsupported, kIOReturnNotReady,
       kIOReturnBadArgument, kIOReturnTimeout, kIOReturnNoMemory,
       kIOReturnAborted, kMillisecondScale, kIOMapAnywhere,
       THREAD_ABORTSAFE, THREAD_AWAKENED };
uint64_t native_gop_gpu_failures, native_gop_gpu_completions;
uint64_t native_gop_gpu_abandoned, native_gop_gpu_offers, native_gop_wait_stats[7];
bool locked;
void IOLockLock(int) {assert(!locked); locked = true;}
void IOLockUnlock(int) {assert(locked); locked = false;}
void IOLockWakeup(int, void*, bool) {}
int IOLockSleepDeadline(int, void*, uint64_t, int) {return 0;}
void clock_interval_to_deadline(uint32_t, int, uint64_t *d) {*d = 0;}
uint64_t mach_absolute_time() {return 0;}
void absolutetime_to_nanoseconds(uint64_t t, uint64_t *n) {*n = t;}
#define OSSafeReleaseNULL(p) do {if (p) (p)->release(); (p) = nullptr;} while (0)
struct Ref {
    int refs = 0;
    void retain() {++refs;}
    void release() {assert(!locked && refs > 0); --refs;}
};
struct IOMemoryMap : Ref {
    uint64_t addr = 4096;
    uint64_t getVirtualAddress() {return addr;}
    uint64_t getLength() {return 64;}
};
struct IOMemoryDescriptor : Ref {
    IOMemoryMap map;
    bool fail = false;
    void (*duringMap)() = nullptr;
    IOMemoryMap *createMappingInTask(task_t, int, int) {
        assert(!locked);
        if (duringMap) duringMap();
        if (fail) return nullptr;
        map.retain();
        return &map;
    }
};
void native_legacy_gpu_complete(void *, int);
struct NativeGOPPresenter : Ref {
    NGPMode mode = {};
    IOReturn handoffCall(const bool *, uint32_t, task_t, const void *, size_t, void *, size_t);
    int gate = 1;
    bool online = true;
''' + between(gop, "    bool gpuMode=", "public:") + r'''
    void abandonSwap(const bool * = nullptr);
    bool offer(void *, IOMemoryDescriptor *, uint64_t, uint32_t, uint32_t);
} presenter;
''' + between(gop, "bool NativeGOPPresenter::offer(", 'extern "C" void native_gop_presenter_set_source') + r'''
using IOLock = int;
IOLock dummy;
IOLock *handoffGate = &dummy;
NativeGOPPresenter *gHandoff = &presenter;
void IOLockLock(int *p) {IOLockLock(*p);}
void IOLockUnlock(int *p) {IOLockUnlock(*p);}
''' + between(gop, "IOReturn NativeGOPPresenter::handoffCall(", "// The scanout as") + r'''
''' + between(gop, "static NativeGOPPresenter *copyHandoff(", 'extern "C" IOMemoryDescriptor *native_gop_handoff_memory') + r'''
struct Forwarder {
    bool handoffClosed_ = false;
    enum {NativeAdrenoHandoffBase = 0x7000, NativeAdrenoHandoffLast = 0x7003};
    task_t current_task() {return 1;}
    IOReturn run(uint32_t method, const void *input, size_t input_size, void *output, size_t output_size) {
''' + between(adreno, "    if(method>=NativeAdrenoHandoffBase", "    if(method==NativeAdrenoExportMethod)") + r'''
        return kIOReturnUnsupported;
    }
    void close(int status) {
''' + between(adreno, "    if (!status) {\n        // Release the scanout offer", "        terminate();") + r'''
        }
    }
} forwarder;
struct Gpu {
    unsigned conn = 0, port = 0;
    int (*openFn)(unsigned, unsigned, uint32_t, unsigned *) = nullptr;
    int (*closeFn)(unsigned) = nullptr;
};
unsigned mach_task_self() {return 1;}
''' + between(bridge, "struct ScanoutContext {", "static void serveScanout(") + r'''
struct OriginalLegacySwapRequest {} head, replacement;
unsigned retired, fallback, kicks, observed, lost, closedLinks, removed;
void native_legacy_gpu_fallback_observed(int status) {assert(status); ++fallback;}
void native_legacy_swap_stage(unsigned) {}
bool native_legacy_prepare_scanout() {return true;}
void native_legacy_transfer_observed(int status, const void *request, uint64_t bytes) {
    if (status == kIOReturnAborted) {assert(!request && !bytes); ++lost; return;}
    assert(!status && request == &head && bytes == 64);
    ++observed;
}
bool native_legacy_gpu_offer(void *d, IOMemoryDescriptor *m, uint64_t s, uint32_t w, uint32_t h) {
    return presenter.offer(d, m, s, w, h);
}
struct Display : Ref {
    const OriginalLegacySwapRequest *pending = &head;
    const OriginalLegacySwapRequest *pendingSwapRequest() {return pending;}
    void removeValidated(const OriginalLegacySwapRequest *r) {assert(r == &head); ++removed;}
    bool shadowValid = true, transferred = false;
''' + between(legacy, "    const OriginalLegacySwapRequest *gpuRequest=", "    // The refresh tick") + r'''
    void finishTransfer(const OriginalLegacySwapRequest *r, bool force) {
        assert(force && transferred && r == &head); ++retired; transferred = false;
    }
    void kickSwapQueue() {assert(!locked); ++kicks;}
    void submit(IOMemoryDescriptor *memory) {
        const auto *request = &head;
        const unsigned width = 4, height = 4, sourceStride = 16, length = 64;
''' + between(legacy, "        const bool retryOnCpu =", "        IOMemoryMap *source=memory->map") + r'''
        ++cpuAttempts;
        if (retryOnCpu && cpuCopySucceeded) {
            transferred = true;
''' + between(legacy, "        cpuRetry = nullptr;\n        finishTransfer", "    }\n    // The GPU client") + r'''
        }
    }
    bool cpuCopySucceeded = false;
    unsigned cpuAttempts = 0;
''' + between(legacy, "    void finishGpuSwap(", "    // Hands the pending head") + r'''
} display;
void native_legacy_gpu_complete(void *d, int status) {
    assert(d == &display && !locked);
    display.finishGpuSwap(status);
    display.release();
}
bool client, other;
int main() {
    Gpu shared;
    shared.conn = 41;
    {
        ScanoutContext context;
        context.marker = &shared;
        context.link.openFn = [](unsigned, unsigned, uint32_t, unsigned *c) { *c = 42; return 0; };
        assert(context.openLink() != 0 && !context.link.conn);
        context.link.closeFn = [](unsigned c) { assert(c == 42); ++closedLinks; return 0; };
        assert(context.openLink() == 0 && context.link.conn == 42);
        assert(context.openLink() != 0);
    }
    assert(closedLinks == 1 && shared.conn == 41);
    IOMemoryDescriptor frame;
    NGPSwap out = {};
    presenter.gpuMode = true;
    display.submit(&frame);
    assert(!display.transferred && !display.gpuRequest && display.shadowValid);
    assert(display.cpuAttempts == 1 && !display.refs);
    assert(presenter.waitSwap(&client, 1, 0, &out) == kIOReturnTimeout);
    display.submit(&frame);
    assert(display.transferred && display.gpuRequest == &head && !display.shadowValid);
    assert(!observed && !retired && !display.cpuRetry && display.refs == 1);
    presenter.abandonSwap(&other);
    assert(presenter.waitSwap(&other, 1, 0, &out) == kIOReturnNotReady);
    assert(presenter.swap.offered);
    frame.duringMap = [] {
        assert(presenter.completeSwap(&client, presenter.swap.sequence, 0) == kIOReturnBadArgument);
    };
    assert(presenter.waitSwap(&client, 1, 0, &out) == 0 && !retired && out.address == 4096);
    assert(presenter.completeSwap(&client, out.sequence+1, 0) == kIOReturnBadArgument);
    assert(presenter.completeSwap(&other, out.sequence, 0) == kIOReturnBadArgument);
    assert(!retired && presenter.completeSwap(&client, out.sequence, 0) == 0);
    assert(!display.refs);
    assert(retired == 1 && observed == 1 && !display.transferred);
    assert(presenter.completeSwap(&client, out.sequence, 0) == kIOReturnBadArgument);
    auto first = out;
    frame.duringMap = nullptr;
    display.submit(&frame);
    assert(presenter.waitSwap(&client, 1, 0, &out) == 0 && out.reserved == first.reserved);
    assert(out.sequence != first.sequence && presenter.completeSwap(&client, out.sequence, 7) == 0);
    assert(retired == 1 && kicks == 1 && fallback == 1 && display.cpuRetry);
    display.submit(&frame);
    assert(display.cpuAttempts == 2 && display.cpuRetry == &head && !presenter.swap.offered);
    assert(!display.refs && retired == 1);
    display.cpuCopySucceeded = true;
    display.submit(&frame);
    assert(retired == 2 && !display.cpuRetry && !presenter.swap.offered);
    presenter.abandonSwap(&client);
    assert(!frame.refs && !frame.map.refs);

    for (int i = 0; i != 2; ++i) {
        assert(presenter.waitSwap(&client, 1, 0, &out) == kIOReturnTimeout);
        frame.fail = (i == 0);
        frame.map.addr = 0;
        display.submit(&frame);
        assert(presenter.waitSwap(&client, 1, 0, &out) == kIOReturnNoMemory);
        assert(!display.transferred && !presenter.swap.offered && !presenter.accepting);
        assert(!frame.refs && !frame.map.refs && display.cpuRetry);
        display.submit(&frame);
    }
    assert(display.cpuAttempts == 5 && retired == 4 && fallback == 3);
    assert(!display.refs && !display.cpuRetry);
    assert(presenter.waitSwap(&client, 1, 0, &out) == kIOReturnTimeout);
    frame.map.addr = 4096;
    frame.duringMap = [] { client = true; presenter.abandonSwap(&client); };
    display.submit(&frame);
    assert(presenter.waitSwap(&client, 1, 0, &out) == kIOReturnAborted);
    assert(fallback == 4 && kicks == 4 && retired == 4 && observed == 1);
    assert(!frame.refs && !frame.map.refs && !locked && !presenter.swap.offered);
    assert(presenter.waitSwap(&client, 1, 0, &out) == kIOReturnNotReady);
    display.submit(&frame);
    assert(retired == 5 && !display.refs);

    frame.duringMap = nullptr;
    assert(presenter.waitSwap(&other, 2, 0, &out) == kIOReturnTimeout);
    display.submit(&frame);
    assert(presenter.waitSwap(&other, 2, 0, &out) == 0 && out.reserved != first.reserved);
    presenter.abandonSwap(&client);
    assert(presenter.swap.offered && display.refs == 1);
    display.pending = &replacement;
    assert(presenter.completeSwap(&other, out.sequence, 0) == 0);
    assert(retired == 5 && removed == 1 && !display.transferred);
    display.pending = &head;
    display.submit(&frame);
    other = true;
    presenter.abandonSwap(&other); // Offered but never mapped.
    assert(presenter.completeSwap(&other, out.sequence, 0) == kIOReturnBadArgument);
    assert(!frame.refs && !frame.map.refs && !display.refs && !presenter.gpuClient);
    assert(fallback == 5 && retired == 5);
    display.submit(&frame);
    assert(retired == 6);
    NGPWait wait = {};
    auto next = [&] {return forwarder.run(0x7002, &wait, sizeof wait, &out, sizeof out);};
    assert(next() == kIOReturnTimeout);
    display.submit(&frame);
    assert(next() == 0);
    forwarder.close(7);
    assert(presenter.swap.offered && !forwarder.handoffClosed_);
    NGPComplete ack = {out.sequence, 0, 0};
    assert(forwarder.run(0x7003, &ack, sizeof ack, nullptr, 0) == 0 && retired == 7);
    display.submit(&frame);
    assert(next() == 0);
    forwarder.close(0);
    assert(!presenter.swap.offered && forwarder.handoffClosed_ && fallback == 5);
    assert(retired == 7 && lost == 1 && display.transferred && !display.cpuRetry);
    assert(forwarder.run(0x7003, &ack, sizeof ack, nullptr, 0) == kIOReturnNotReady);
    assert(next() == kIOReturnNotReady);
    assert(!frame.refs && !frame.map.refs && !display.refs && !presenter.refs && !locked);
    return 0;
}
'''


def pixels():
    return r'''
#include <cassert>
#include <cstring>
#include <vector>
#include "NativeLegacyRequest.h"

int main() {
    constexpr unsigned w = 2944, h = 1840, row = w * 4;
    constexpr unsigned srcPitch = row + 13, dstPitch = row + 32;
    constexpr unsigned srcSize = h * srcPitch, dstSize = h * dstPitch;
    std::vector<unsigned char> storage(srcSize + 1, 0xcc);
    std::vector<uint64_t> panel(dstSize / 8, UINT64_MAX), shadow(h * row / 8);
    auto *src = storage.data() + 1;
    auto *dst = reinterpret_cast<unsigned char *>(panel.data());
    for (unsigned y = 0; y < h; ++y)
        for (unsigned x = 0; x < row; ++x)
            src[y * srcPitch + x] = (x * 11 + y * 17) & 255;
    auto verify = [&] {
        for (unsigned y = 0; y < h; ++y) {
            assert(!memcmp(src + y * srcPitch, dst + y * dstPitch, row));
            for (unsigned x = row; x < dstPitch; ++x)
                assert(dst[y * dstPitch + x] == 0xff);
        }
    };
    assert(!native_legacy_copy_pixels(dst, dstSize, dstPitch, src, srcSize-1, srcPitch, w, h));
    assert(!native_legacy_copy_pixels(dst, dstSize-1, dstPitch, src, srcSize, srcPitch, w, h));
    for (auto v : panel) assert(v == UINT64_MAX);
    assert(native_legacy_copy_pixels(dst, dstSize, dstPitch, src, srcSize, srcPitch, w, h));
    verify();
    assert(native_legacy_fill_pixels(dst, dstSize, dstPitch, w, h, 0xff000000));
    uint64_t box[5];
    assert(native_legacy_frame_scan(dst, dstSize, dstPitch, w, h, box) && !box[0]);
    auto diff = [&](int valid) {
        return native_legacy_copy_diff(dst, dstSize, dstPitch, src, srcSize, srcPitch,
                                       w, h, shadow.data(), valid);
    };
    assert(diff(0) == h * row);
    verify();
    assert(diff(1) == 0);
    src[(h-1) * srcPitch + row-4] ^= 0x80;
    assert(diff(1) == 64);
    verify();
    // A failed GPU copy may have overwritten pixels that still match the shadow.
    dst[0] ^= 1;
    assert(diff(0) == h * row);
    verify();
    return 0;
}
'''


class DisplayHandoffTests(unittest.TestCase):
    def compile_run(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "display"
            subprocess.run(["c++", "-std=c++17", "-Wall", "-Werror", "-I", str(DISPLAY),
                            "-x", "c++", "-", "-o", str(binary)], input=source,
                           check=True, text=True, timeout=30)
            subprocess.run([str(binary)], check=True, timeout=10)

    def test_swap_completion_and_failure_paths(self):
        self.compile_run(harness())

    def test_padded_scanout_and_shadow_recovery(self):
        self.compile_run(pixels())
