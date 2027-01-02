// SPDX-License-Identifier: BSD-2-Clause-Patent
// The panel as macOS sees it. The arm64 WindowServer drives IOMobileFramebuffer services, so this is a platform subclass of the
// unchanged IOMobileFramebufferLegacy from the user's own IOMobileGraphicsFamily: Apple's class keeps the swap queue, fences, user
// clients and notifications, and this class does what a display pipe driver does for it. It has one mode, says when a swap is on the
// screen, and puts the displayed layers there.
// There is no display pipe driver yet. The panel stays as the boot loader lit it, and each frame is copied to the boot framebuffer, by
// the GPU's 2D engine where the Adreno driver runs and else by the CPU, on a work-loop timer that stands in for the vertical blank: no tearing control, no real vsync, no panel power switch.
// The class declaration is made from the kernelcache by scripts/route_a_native_display.py and stays in the private build output.
#include "LegacyFramebuffer.generated.h"
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <kern/clock.h>
#include <kern/startup.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSNumber.h>
#include <pexpert/pexpert.h>

#include "MobileFramebufferCopy.h"
#include "MobileFramebufferDpuFlip.h"
#include "../../drivers/Adreno650/NativeAdrenoScanout.h"

// The places of the pointer's last 128 swaps: swap, its layers, x and y in pixels. InputTestSysctl.c has the real ones (kern.tb_cursor_trace).
extern "C" {
__attribute__((weak)) int32_t tb371fc_cursor_trace[128][4] = {};
__attribute__((weak)) volatile uint32_t tb371fc_cursor_traced = 0;
}

extern "C" __attribute__((weak)) void tb371fc_backlight_display(bool) {}   // Backlight.cpp has the real one
extern "C" __attribute__((weak)) void tb371fc_backlight_nits(uint32_t) {}     // and of this
extern "C" __attribute__((weak)) int boot_progress_picture(const void *, uint32_t) {return 0;}   // boot_progress.c has the real one
extern "C" __attribute__((weak)) uint64_t native_gpu_work_count() {return 0;}   // GpuProbe.cpp has the real one
// NativeAdrenoPublish.cpp has the real one
extern "C" __attribute__((weak)) IOReturn native_gpu_scanout_batch(IOMemoryDescriptor *, IOMemoryDescriptor *, uint64_t, bool,
    const NativeAdrenoScanoutBlit *, unsigned) {return kIOReturnUnsupported;}

namespace {
constexpr const char *kFamily = "com.apple.iokit.IOMobileGraphicsFamily", *kClass = "Tb371fcMobileFramebuffer";
constexpr unsigned kLayers = 4;
constexpr uint32_t kPatchPixels = 256 * 256;        // the pointer, where it was and where it is now

// Fields of the family's object that a platform subclass owns or reads.
enum Field : unsigned {
    kTakesPower = 0x8c,     // the family's start clears it, the platform's driver sets it: without it every request to switch the display is refused
    kDisplayedSourceRects = 0x18c9, kDisplayedTargetRects = 0x1909, kDisplayedSurfaces = 0x1bf0,
    kCurrentSwap = 0x2000, kSwapQueue = 0x2008, kVsyncClients = 0x2078, kWorkLoop = 0x2110, kDefaultSurface = 0x2118,
    kWidth = 0x21b0, kHeight = 0x21b4, kPowerTarget = 0x21d0, kPowerState = 0x21d4, kDefaultFormat = 0x2200,
    kMainDisplay = 0x2282, kConnected = 0x2284,
};
// Fields of the swap as the program sends it (IOMFBSwapRec, packed): whether it sets the brightness, and the nits as a double.
enum SwapField : unsigned { kSetsBrightness = 0x3b4, kBrightness = 0x3be };
// A double in thousandths without the floating point unit, which the kernel leaves alone. Zero for what is no positive number.
uint32_t thousandths(uint64_t number) {
    const int exponent = int(number >> 52) - 1023;          // a set sign makes it too large
    if (exponent < -10 || exponent > 20) return 0;
    return uint32_t((((number & ((1ull << 52) - 1)) | 1ull << 52) * 1000) >> (52 - exponent));
}
// Links of a queued IOMFBSwapIORequest (a BSD tail queue).
enum RequestField : unsigned { kSwapID = 0x474, kEnabledLayers = 0x478, kRequestSurfaces = 0xd08, kNext = 0xfc8, kPrevious = 0xfd0 };

template <typename T> T load(const void *object, unsigned offset) {
    T value; memcpy(&value, static_cast<const uint8_t *>(object) + offset, sizeof(value)); return value;
}
template <typename T> void store(void *object, unsigned offset, T value) {
    memcpy(static_cast<uint8_t *>(object) + offset, &value, sizeof(value));
}

class LateMetaClass final : public OSMetaClass {
public:
    LateMetaClass(const OSMetaClass *parent, unsigned size) : OSMetaClass(kClass, parent, size) {}
    OSObject *alloc() const override;
    static void *operator new(size_t, void *storage) {return storage;}
};
alignas(LateMetaClass) uint8_t metaStorage[sizeof(LateMetaClass)];
LateMetaClass *lateMeta;

class Tb371fcMobileFramebuffer final : public IOMobileFramebufferLegacy {
    IOMemoryMap *panel;
    IODeviceMemory *panelMemory;
    IOMemoryMap *dpuMmio;
    IOMemoryDescriptor *dpuActiveMem;
    IOMemoryDescriptor *dpuRetiredMem[2];
    IOTimerEventSource *blank;
    Tb371fcDpuState dpu;
    uint64_t interval, next;
    Tb371fcCadence cadence;
    uint32_t rateLimit, frameRegister;
    uint64_t windowStart, maxPresent, presentTotal;
    uint32_t windowSwaps, windowOver, windowUnchanged, windowLate, windowFires, windowVsyncs;
    // Work-loop gated. A begin notification may be a fence wakeup for an existing request.
    bool traceLatency;
    struct Delay {
        uint64_t total, peak;
        uint32_t count;
        void add(uint64_t ticks) {
            ++count;
            total += ticks;
            if (ticks > peak) peak = ticks;
        }
    };
    struct {
        Delay arm, toDue, timerLate, emptyGap, blockedGap;
        uint64_t waitingSince;
        bool waitingBlocked;
        uint32_t begins, coalesced, failed, past, fires, busy, empty, blocked;
    } latency;
    static uint64_t delayUs(uint64_t ticks) {
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(ticks, &ns);
        return ns / 1000;
    }
    struct CopyCost {
        uint64_t ticks;
        uint32_t attempts, over;
        void add(uint64_t elapsed, uint64_t budget) {
            ticks += elapsed;
            ++attempts;
            if (elapsed > budget) ++over;
        }
        uint64_t us() const {
            uint64_t ns = 0;
            absolutetime_to_nanoseconds(ticks, &ns);
            return ns / 1000;
        }
    };
    struct LayerStats {
        uint32_t single, multi, pointer, bgra, rgha, full, offset, badOffset, badLength, candidates;
        CopyCost candidateCopy, halfCopy, pointerCopy, multiCopy, otherCopy;
    } windowLayers;
    void resetWindow(uint64_t startNs) {
        windowStart = startNs;
        maxPresent = presentTotal = 0;
        windowSwaps = windowOver = windowUnchanged = windowLate = 0;
        windowFires = windowVsyncs = 0;
        windowLayers = {};
        latency = {};
    }
    void sampleCadence(uint64_t now) {
        uint64_t nowNs = 0;
        absolutetime_to_nanoseconds(now, &nowNs);
        uint32_t frames = 0;
        const bool powered = load<uint32_t>(this, kPowerState) != 0;
        const bool valid = powered && dpuRead32(this, frameRegister, &frames);
        const uint64_t elapsed = cadence.seeded ? nowNs - cadence.start_ns : 0;
        const uint32_t delta = cadence.seeded && valid ? frames - cadence.frames : 0;
        const uint32_t oldHz = cadence.hz;
        const uint32_t hz = tb371fc_cadence_sample(&cadence, rateLimit, nowNs, valid, frames);
        if (hz != oldHz) {
            clock_interval_to_absolutetime_interval(1000000000u / hz, 1, &interval);
            IOLog("TB FB: work-loop %u Hz, DPU counter %u valid %u, sample %llu us %u frames\n",
                hz, frames, unsigned(valid), elapsed / 1000, delta);
        }
        if (!powered) {
            resetWindow(0);
            return;
        }
        if (!windowStart) windowStart = nowNs;
        if (nowNs - windowStart >= 10000000000ull) {
            uint64_t totalNs = 0, maxNs = 0;
            absolutetime_to_nanoseconds(presentTotal, &totalNs);
            absolutetime_to_nanoseconds(maxPresent, &maxNs);
            // Subtract whole-microsecond endpoints so the reader can check continuity exactly.
            const uint64_t endUs = nowNs / 1000;
            IOLog("TB FB: window %llu us, end %llu us, tick %u Hz, counter %u valid %u, "
                "%u swaps, %u unchanged, %u late, %u over budget, present total %llu us max %llu us, %u fires %u vsync\n",
                endUs - windowStart / 1000, endUs, hz, frames, unsigned(valid), windowSwaps, windowUnchanged, windowLate,
                windowOver, totalNs / 1000, maxNs / 1000, windowFires, windowVsyncs);
            if (windowSwaps) {
                const auto &layers = windowLayers;
                IOLog("TB FB: layers end %llu us, single %u multi %u pointer %u, BGRA %u RGhA %u full %u "
                    "offset %u badOffset %u badLength %u candidates %u\n", endUs, layers.single, layers.multi,
                    layers.pointer, layers.bgra, layers.rgha, layers.full, layers.offset, layers.badOffset,
                    layers.badLength, layers.candidates);
                IOLog("TB FB: copy end %llu us, attempts/us/over candidate %u/%llu/%u RGhA %u/%llu/%u "
                    "pointer %u/%llu/%u multi %u/%llu/%u other %u/%llu/%u\n", endUs,
                    layers.candidateCopy.attempts, layers.candidateCopy.us(), layers.candidateCopy.over,
                    layers.halfCopy.attempts, layers.halfCopy.us(), layers.halfCopy.over,
                    layers.pointerCopy.attempts, layers.pointerCopy.us(), layers.pointerCopy.over,
                    layers.multiCopy.attempts, layers.multiCopy.us(), layers.multiCopy.over,
                    layers.otherCopy.attempts, layers.otherCopy.us(), layers.otherCopy.over);
            }
            if (traceLatency && (latency.begins || latency.fires)) {
                const auto &stats = latency;
                IOLog("TB FB: latency end %llu us, noVsync begins %u coalesced %u failed %u past %u "
                    "fires %u busy %u empty %u blocked %u\n", endUs, stats.begins, stats.coalesced, stats.failed,
                    stats.past, stats.fires, stats.busy, stats.empty, stats.blocked);
                IOLog("TB FB: delay end %llu us, count/total_us/max_us arm %u/%llu/%llu toDue %u/%llu/%llu "
                    "timerLate %u/%llu/%llu emptyGap %u/%llu/%llu blockedGap %u/%llu/%llu\n", endUs,
                    stats.arm.count, delayUs(stats.arm.total), delayUs(stats.arm.peak),
                    stats.toDue.count, delayUs(stats.toDue.total), delayUs(stats.toDue.peak),
                    stats.timerLate.count, delayUs(stats.timerLate.total), delayUs(stats.timerLate.peak),
                    stats.emptyGap.count, delayUs(stats.emptyGap.total), delayUs(stats.emptyGap.peak),
                    stats.blockedGap.count, delayUs(stats.blockedGap.total), delayUs(stats.blockedGap.peak));
            }
            resetWindow(nowNs);
        }
    }
    uint32_t width, height, panelStride, reported;
    uint32_t presents, unchanged, engineCopies, late;
    uint64_t copyTime, statsAt;
    bool frameArmed;
    // What a copied frame was made of. WindowServer shows the same surfaces again and again; the seeds change with every write of
    // a processor, the count with every submission to the GPU.
    struct Frame {
        uint64_t work;
        struct {IOSurface *surface; uint32_t seed, locks; Tb371fcRect source, target;} layer[kLayers];
    } last;
    unsigned lastShown;
    bool basePublished = false;
    Tb371fcRect drawn;              // where the layers above the first one are on the panel
    uint32_t *patch;
    uint32_t patched, overtaken, pointerSwap;
    uint32_t patchGeometryFallbacks = 0;
    Tb371fcRect pointerAt;          // the newest swap's

    static bool dpuRead32(void *opaque, uint32_t offset, uint32_t *out) {
        auto *self = static_cast<Tb371fcMobileFramebuffer *>(opaque);
        if (!self->dpuMmio || (offset & 3u) || offset + 4u > self->dpuMmio->getLength()) return false;
        *out = *reinterpret_cast<const volatile uint32_t *>(self->dpuMmio->getVirtualAddress() + offset);
        return true;
    }
    static bool dpuWrite32(void *opaque, uint32_t offset, uint32_t value) {
        auto *self = static_cast<Tb371fcMobileFramebuffer *>(opaque);
        if (!self->dpuMmio || (offset & 3u) || offset + 4u > self->dpuMmio->getLength()) return false;
        *reinterpret_cast<volatile uint32_t *>(self->dpuMmio->getVirtualAddress() + offset) = value;
        return true;
    }
    static void dpuBarrier(void *) { __asm__ volatile("dsb sy" ::: "memory"); }
    static const Tb371fcDpuOps &dpuOps() {
        static const Tb371fcDpuOps ops = {&dpuRead32, &dpuWrite32, &dpuBarrier};
        return ops;
    }
    void releaseDpuMemory(IOMemoryDescriptor *&mem) {
        if (mem) {
            mem->complete();
            OSSafeReleaseNULL(mem);
        }
    }
    bool hasPendingRetiredDpuSurface() const {
        return dpuRetiredMem[0] != nullptr || dpuRetiredMem[1] != nullptr;
    }
    void queueRetiredDpuSurface(IOMemoryDescriptor *mem) {
        if (!mem) return;
        if (!dpuRetiredMem[0]) dpuRetiredMem[0] = mem;
        else if (!dpuRetiredMem[1]) dpuRetiredMem[1] = mem;
        else releaseDpuMemory(mem); // unreachable while flip path gates on !hasPendingRetiredDpuSurface()
    }
    void retirePreviousDpuSurface() {
        if (hasPendingRetiredDpuSurface() && (!dpu.active || !tb371fc_dpu_flip_pending(&dpu, &dpuOps(), this))) {
            releaseDpuMemory(dpuRetiredMem[0]);
            releaseDpuMemory(dpuRetiredMem[1]);
        }
    }

    void arm() {
        if (traceLatency) latency.waitingSince = 0;
        if (!blank || frameArmed) return;
        // A swap or fence notification replaces any pending idle sample.
        const uint64_t deadline = tb371fc_next_blank(next, mach_absolute_time(), interval);
        if (blank->wakeAtTime(deadline) == kIOReturnSuccess) {
            next = deadline;
            frameArmed = true;
        }
    }
    static void blankFired(OSObject *owner, IOTimerEventSource *) {static_cast<Tb371fcMobileFramebuffer *>(owner)->timerFired();}
    void timerFired() {
        const bool frame = frameArmed;
        frameArmed = false;
        const uint64_t firedAt = rateLimit ? mach_absolute_time() : 0;
        if (rateLimit) sampleCadence(firedAt);
        if (frame) verticalBlank(firedAt);
        else if (load<void *>(this, kVsyncClients)) arm();

        // Keep the counter fresh without polling fences or advancing the frame phase.
        // A family callback inside verticalBlank may already have armed the next frame.
        if (blank && !frameArmed && rateLimit && load<uint32_t>(this, kPowerState)) {
            blank->setTimeoutMS(500);
        }
    }
    bool ready(void *request) {return request && load<uint32_t>(this, kPowerState) && check_swap_unblocked_gated(request);}

    void verticalBlank(uint64_t firedAt) {
        if (rateLimit && windowStart) ++windowFires;
        const bool measure = traceLatency && windowStart && !load<void *>(this, kVsyncClients);
        if (measure) {
            ++latency.fires;
            if (firedAt > next) latency.timerLate.add(firedAt - next);
        }
        retirePreviousDpuSurface();
        void *request = load<void *>(this, kSwapQueue);
        const bool busy = load<void *>(this, kCurrentSwap) != nullptr;
        if (!busy && ready(request)) {
            void *following = load<void *>(request, kNext);
            void **link = load<void **>(request, kPrevious);
            if (following) store(following, kPrevious, link); else store(this, kSwapQueue + 8, link);
            *link = following;
            store(this, kCurrentSwap, request);
            const uint32_t swap = load<uint32_t>(request, kSwapID), layers = load<uint32_t>(request, kEnabledLayers);
            // The family records the layers as displayed and holds their surfaces until a later swap replaces them.
            legacy_swap_complete(this, true);
            if (layers & 2) {
                // WindowServer moves the pointer from two threads. The one that began its swap first may queue it last, and the
                // pointer would jump back to where it was. The newest swap says where it is.
                auto at = load<Tb371fcRect>(this, kDisplayedTargetRects + 16);
                if (tb371fc_swap_is_older(swap, pointerSwap) && at.width == pointerAt.width && at.height == pointerAt.height) {
                    at = pointerAt;
                    store(this, kDisplayedTargetRects + 16, at);
                    ++overtaken;
                } else {
                    pointerSwap = swap;
                    pointerAt = at;
                }
                int32_t *entry = tb371fc_cursor_trace[tb371fc_cursor_traced & 127];
                entry[0] = int32_t(swap); entry[1] = int32_t(layers);
                entry[2] = load<IOSurface *>(this, kDisplayedSurfaces + 8) ? int32_t(at.x) : -1; entry[3] = int32_t(at.y);
                tb371fc_cursor_traced = tb371fc_cursor_traced + 1;
            }
            const uint64_t began = rateLimit ? mach_absolute_time() : 0;
            const uint32_t oldUnchanged = unchanged, oldLate = late;
            const unsigned shown = present(layers);
            if (rateLimit) {
                const uint64_t ticks = mach_absolute_time() - began;
                presentTotal += ticks;
                if (ticks > maxPresent) maxPresent = ticks;
                ++windowSwaps;
                windowUnchanged += unchanged - oldUnchanged;
                windowLate += late - oldLate;
                if (ticks > interval) ++windowOver;
            }
            if (reported < 8) {++reported; IOLog("TB FB: swap %u layers %x shown %x\n", swap, layers, shown);}
        } else if (measure) {
            if (busy) ++latency.busy;
            else if (!request) ++latency.empty;
            else ++latency.blocked;
        }
        const bool clients = load<void *>(this, kVsyncClients) != nullptr;
        if (clients) {
            if (rateLimit && windowStart) ++windowVsyncs;
            legacy_vsync(this, mach_absolute_time(), mach_continuous_time(), interval);
        }
        void *head = clients ? nullptr : load<void *>(this, kSwapQueue);
        if (clients || ready(head)) arm();
        else if (measure && !frameArmed) {
            // No reentrant arm. Time the wait for the next gated notification, excluding idle sampler fires.
            latency.waitingSince = mach_absolute_time();
            latency.waitingBlocked = head != nullptr;
        }
    }

    // Layer 0 by the GPU's 2D engine. The processor's read of a GPU surface is not cached: a 43 MB half float frame took it a second.
    IOReturn engineCopy(IOMemoryDescriptor *memory, uint64_t size, uint64_t offset, uint32_t stride, uint32_t surfaceWidth,
                    uint32_t surfaceHeight, uint32_t format, const Tb371fcRect &source, const Tb371fcRect &target, bool written,
                    const Tb371fcRect *hole = nullptr) {
        const bool half = format == 0x52476841 /* RGhA */;
        if (!memory || !panelMemory || (!half && format != 0x42475241 /* BGRA */) || source.width != target.width ||
            source.height != target.height || source.x > surfaceWidth || source.width > surfaceWidth - source.x ||
            source.y > surfaceHeight || source.height > surfaceHeight - source.y ||
            target.x > width || target.width > width - target.x || target.y > height ||
            target.height > height - target.y || size < offset || uint64_t(stride) * surfaceHeight > size - offset) return kIOReturnUnsupported;
        Tb371fcRect parts[NativeAdrenoScanoutMaxBlits] = {target};
        const unsigned count = hole ? tb371fc_rect_around(&target, hole, parts) : 1;
        if (!count) return kIOReturnSuccess; // the pointer patch covers the complete layer
        NativeAdrenoScanoutBlit blits[NativeAdrenoScanoutMaxBlits];
        for (unsigned i = 0; i < count; ++i) {
            const auto &p = parts[i];
            blits[i] = {0, 0, 0, stride, panelStride, surfaceWidth, surfaceHeight,
                source.x + (p.x - target.x), source.y + (p.y - target.y), p.x, p.y, p.width, p.height, half};
        }
        const IOReturn status = native_gpu_scanout_batch(panelMemory, memory, offset, written, blits, count);
        basePublished = status == kIOReturnSuccess;
        if (basePublished) ++engineCopies;
        return status;
    }

    bool describe(unsigned layer, IOMemoryMap *&map, Tb371fcLayer &out) {
        auto *surface = load<IOSurface *>(this, kDisplayedSurfaces + 8 * layer);
        IOMemoryDescriptor *memory = surface ? surface_memory(surface) : nullptr;
        const uint64_t size = surface ? surface_size(surface) : 0, offset = surface ? surface_offset(surface) : 0;
        map = memory && size >= offset ? memory->map(kIOMapAnywhere | kIOMapReadOnly) : nullptr;
        if (!map || map->getLength() < size) return false;
        out = {reinterpret_cast<const uint8_t *>(map->getVirtualAddress()) + offset, size - offset, surface_stride(surface),
            surface_width(surface), surface_height(surface), surface_format(surface),
            load<Tb371fcRect>(this, kDisplayedSourceRects + 16 * layer), load<Tb371fcRect>(this, kDisplayedTargetRects + 16 * layer)};
        return true;
    }
    // A frame with a pointer. Where the pointer is, the picture is put together first and shown at once; the GPU copies what is around it,
    // and a swap that only moves the pointer leaves the rest alone. kIOReturnUnsupported: the whole frame has to be drawn the plain way.
    IOReturn pointerFrame(const Frame &frame, unsigned enabled, bool publishBase, unsigned &shown) {
        Tb371fcRect now = {0, 0, 0, 0};
        unsigned count = 0;
        bool scaled = false;
        const Tb371fcRect whole = {0, 0, width, height};
        for (unsigned layer = 1; layer < kLayers; ++layer) {
            const auto &part = frame.layer[layer];
            if (!part.surface) continue;
            if (part.source.width != part.target.width || part.source.height != part.target.height) scaled = true;
            const Tb371fcRect inside = tb371fc_rect_common(&part.target, &whole);
            now = tb371fc_rect_both(&now, &inside);
        }
        const auto &base = frame.layer[0];
        const bool still = !(enabled & 1) && (lastShown & 1) && !memcmp(&base, &last.layer[0], sizeof base);
        if (!base.surface || (tb371fc_rect_empty(&now) && !still) || uint64_t(now.width) * now.height > kPatchPixels ||
            (still && uint64_t(drawn.width) * drawn.height > kPatchPixels)) return kIOReturnUnsupported;
        // tb371fc_patch needs unscaled layers and a background under the entire
        // clipped patch. Otherwise the fallback would publish and blit the base again.
        const Tb371fcRect covered = tb371fc_rect_common(&base.target, &now);
        if (!still && (scaled || covered.width != now.width || covered.height != now.height)) {
            ++patchGeometryFallbacks;
            return kIOReturnUnsupported;
        }
        if (!patch && !(patch = static_cast<uint32_t *>(IOMallocData(kPatchPixels * 4)))) return kIOReturnUnsupported;
        if (!still) {
            auto *surface = base.surface;
            const IOReturn engine = engineCopy(surface_memory(surface), surface_size(surface), surface_offset(surface), surface_stride(surface),
                surface_width(surface), surface_height(surface), surface_format(surface), base.source, base.target, publishBase, &now);
            if (engine != kIOReturnSuccess) return engine;
        }
        IOMemoryMap *maps[kLayers] = {};
        Tb371fcLayer layers[kLayers];
        bool good = true;
        shown = 0;
        for (unsigned layer = 0; good && layer < kLayers; ++layer) {
            if (!frame.layer[layer].surface) continue;
            good = describe(layer, maps[layer], layers[count]);
            ++count;
            shown |= 1u << layer;
        }
        auto *screen = reinterpret_cast<uint32_t *>(panel->getVirtualAddress());
        Tb371fcRect both;
        const bool together = still && tb371fc_merge_patches(&drawn, &now, kPatchPixels, &both);
        good = good && tb371fc_patch(screen, panelStride, width, height, patch, kPatchPixels, layers, count, together ? &both : &now);
        if (still && !together)
            good = good && tb371fc_patch(screen, panelStride, width, height, patch, kPatchPixels, layers, count, &drawn);
        for (auto *&map : maps) OSSafeReleaseNULL(map);
        if (!good) return kIOReturnUnsupported;
        drawn = now;
        ++patched;
        return kIOReturnSuccess;
    }

    // Layer 0 replaces the screen, the others are blended over it. Returns the layers that could be shown.
    // When tb371fc-dpu-flip=1 probed an active SM8250 DPU scanout pipe, a single full-screen contiguous
    // BGRA layer flips SSPP SRC0_ADDR + CTL_FLUSH directly (zero CPU copy); all other cases restore the
    // boot framebuffer scanout address and fall back cleanly to the CPU layer copy.
    unsigned present(unsigned enabled) {
        retirePreviousDpuSurface();
        unsigned activeMask = 0;
        for (unsigned layer = 0; layer < kLayers; ++layer) {
            if (load<IOSurface *>(this, kDisplayedSurfaces + 8 * layer)) activeMask |= 1u << layer;
        }
        // Count displayed layers, including a stationary pointer on a background-only update.
        CopyCost *cost = nullptr;
        if (rateLimit && activeMask) {
            const bool multi = (activeMask & (activeMask - 1u)) != 0;
            windowLayers.single += activeMask == 1u;
            windowLayers.multi += multi;
            windowLayers.pointer += (activeMask & 2u) != 0;
            if (activeMask & 2u) cost = &windowLayers.pointerCopy;
            else if (multi) cost = &windowLayers.multiCopy;
            else cost = &windowLayers.otherCopy;
        }
        const bool tryFlip = dpu.active && activeMask == 1u && !hasPendingRetiredDpuSurface();
        if (tryFlip || (rateLimit && (activeMask & 1u))) {
            auto *surface = load<IOSurface *>(this, kDisplayedSurfaces);
            const auto source = load<Tb371fcRect>(this, kDisplayedSourceRects);
            const auto target = load<Tb371fcRect>(this, kDisplayedTargetRects);
            const uint32_t format = surface_format(surface), stride = surface_stride(surface);
            const uint32_t sw = surface_width(surface), sh = surface_height(surface);
            const uint64_t size = surface_size(surface), offset = surface_offset(surface);
            IOMemoryDescriptor *memory = surface_memory(surface);
            const uint64_t length = memory ? memory->getLength() : 0;
            const bool badOffset = offset > size || offset > length || (offset & 3u);
            // A physical segment can extend beyond the surface allocation. Check both before wiring.
            const bool fits = !badOffset && memory && size <= length && uint64_t(stride) * sh <= size - offset;
            const Tb371fcRect whole = {0, 0, width, height};
            const bool full = sw >= width && sh >= height && !memcmp(&source, &whole, sizeof whole) &&
                !memcmp(&target, &whole, sizeof whole);
            const bool bgra = format == 0x42475241u, half = format == 0x52476841u;
            const bool candidate = activeMask == 1u && bgra && full && fits &&
                stride >= width * 4u && stride <= 0xffffu && !(stride & 3u);
            if (rateLimit) {
                windowLayers.bgra += bgra;
                windowLayers.rgha += half;
                windowLayers.full += full;
                windowLayers.offset += offset != 0;
                windowLayers.badOffset += badOffset;
                windowLayers.badLength += !badOffset && !fits;
                windowLayers.candidates += candidate;
                if (candidate) cost = &windowLayers.candidateCopy;
                else if (activeMask == 1u && half) cost = &windowLayers.halfCopy;
            }
            // Statistics stop at metadata. Only a real flip request may wire and inspect the segment.
            if (tryFlip && candidate && memory->prepare() == kIOReturnSuccess) {
                IOByteCount segLen = 0;
                const addr64_t segPa = memory->getPhysicalSegment(
                    static_cast<IOByteCount>(offset), &segLen, kIOMemoryMapperNone);
                if (tb371fc_dpu_can_flip(&dpu, activeMask, format, sw, sh,
                                         stride, static_cast<uint64_t>(segPa), static_cast<uint64_t>(segLen),
                                         &source, &target) &&
                    tb371fc_dpu_commit_flip(&dpu, &dpuOps(), this, static_cast<uint64_t>(segPa), stride)) {
                    memory->retain();
                    queueRetiredDpuSurface(dpuActiveMem);
                    dpuActiveMem = memory;
                    // The boot framebuffer and its cursor patch are now stale.
                    // Force the next fallback to refresh the whole background.
                    lastShown = 0;
                    drawn = {};
                    if (reported < 8) IOLog("TB FB: layer 0 DPU page-flip pa %#llx stride %u ctl %u pipes %u\n",
                        static_cast<unsigned long long>(segPa), stride, dpu.ctl_index, dpu.pipe_count);
                    return 1u;
                }
                memory->complete();
            }
        }
        if (dpu.active && activeMask == 1u) ++dpu.cpu_fallbacks;
        // When falling back to CPU copy, restore DPU scanout to the boot framebuffer and keep
        // dpuActiveMem (and any prior in-flight retired descriptor) wired until CTL_FLUSH clears.
        if (dpu.active && dpuActiveMem) {
            if (tb371fc_dpu_restore_boot_fb(&dpu, &dpuOps(), this)) {
                queueRetiredDpuSurface(dpuActiveMem);
                dpuActiveMem = nullptr;
            }
        }

        Frame frame;
        bzero(&frame, sizeof frame);
        frame.work = native_gpu_work_count();
        for (unsigned layer = 0; layer < kLayers; ++layer) {
            auto &part = frame.layer[layer];
            part.surface = load<IOSurface *>(this, kDisplayedSurfaces + 8 * layer);
            if (!part.surface) continue;
            part.seed = surface_unlock_seed(part.surface);
            part.locks = surface_lock_seed(part.surface);
            part.source = load<Tb371fcRect>(this, kDisplayedSourceRects + 16 * layer);
            part.target = load<Tb371fcRect>(this, kDisplayedTargetRects + 16 * layer);
        }
        ++presents;
        if (frame.work && lastShown && !memcmp(&frame, &last, sizeof frame)) {
            ++unchanged;
            return lastShown;
        }
        const uint64_t begin = mach_absolute_time();
        auto timedOut = [&]() {
            // The GPU still draws this frame. Include the wait in the cost of the attempt.
            if (cost) cost->add(mach_absolute_time() - begin, interval);
            ++late;
            lastShown = 0;
            return 1u;
        };
        unsigned shown = 0;
        // CPU fallback and an all-patch frame can advance last without publishing
        // the new seed. Keep the clean pending until a real batch succeeds.
        if (!(lastShown & 1) || frame.layer[0].surface != last.layer[0].surface || frame.layer[0].seed != last.layer[0].seed)
            basePublished = false;
        const bool publishBase = !basePublished;
        const IOReturn pointer = pointerFrame(frame, enabled, publishBase, shown);
        if (pointer == kIOReturnTimeout) return timedOut();
        if (pointer != kIOReturnSuccess) {shown = 0; drawn = {0, 0, 0, 0};}
        for (unsigned layer = 0; pointer != kIOReturnSuccess && layer < kLayers; ++layer) {
            auto *surface = load<IOSurface *>(this, kDisplayedSurfaces + 8 * layer);
            if (!surface) continue;
            const auto source = load<Tb371fcRect>(this, kDisplayedSourceRects + 16 * layer);
            const auto target = load<Tb371fcRect>(this, kDisplayedTargetRects + 16 * layer);
            const uint32_t format = surface_format(surface), stride = surface_stride(surface);
            const uint64_t size = surface_size(surface), offset = surface_offset(surface);
            IOMemoryDescriptor *memory = surface_memory(surface);
            const IOReturn engine = layer ? kIOReturnUnsupported : engineCopy(memory, size, offset, stride, surface_width(surface),
                surface_height(surface), format, source, target, publishBase);
            if (engine == kIOReturnTimeout) return timedOut();
            if (engine == kIOReturnSuccess) {
                shown |= 1u;
                if (reported < 8) IOLog("TB FB: layer 0 surface %ux%u format %08x stride %u copied by the GPU\n",
                    surface_width(surface), surface_height(surface), format, stride);
                continue;
            }
            IOMemoryMap *map = memory ? memory->map(kIOMapAnywhere | kIOMapReadOnly) : nullptr;
            const bool copied = map && map->getLength() >= size && size >= offset &&
                tb371fc_copy_layer(reinterpret_cast<uint32_t *>(panel->getVirtualAddress()), panelStride, width, height,
                    reinterpret_cast<const uint8_t *>(map->getVirtualAddress()) + offset, size - offset, stride,
                    surface_width(surface), surface_height(surface), format, &source, &target, layer != 0);
            if (copied) shown |= 1u << layer;
            if (copied && layer) drawn = tb371fc_rect_both(&drawn, &target);
            if (reported < 8) IOLog("TB FB: layer %u surface %ux%u format %08x stride %u offset %llu size %llu source %u,%u %ux%u target %u,%u %ux%u %s\n",
                layer, surface_width(surface), surface_height(surface), format, stride, offset, size, source.x, source.y, source.width,
                source.height, target.x, target.y, target.width, target.height, copied ? "copied" : "not shown");
            OSSafeReleaseNULL(map);
        }
        __asm__ volatile("dsb sy" ::: "memory");
        last = frame;
        lastShown = shown;
        const uint64_t end = mach_absolute_time();
        if (cost) cost->add(end - begin, interval);
        copyTime += end - begin;
        uint64_t since = 0, copied = 0;
        absolutetime_to_nanoseconds(end - statsAt, &since);
        if (since > 10000000000ull) {
            absolutetime_to_nanoseconds(copyTime, &copied);
            IOLog("TB FB: %u swaps, %u unchanged, %u copied by the GPU, %u with the pointer (%u overtaken), %u late, "
                "%llu ms copying, %u patch geometry fallbacks\n", presents, unchanged, engineCopies, patched,
                overtaken, late, copied / 1000000, patchGeometryFallbacks);
            statsAt = end;
        }
        return shown;
    }

public:
    Tb371fcMobileFramebuffer() : IOMobileFramebufferLegacy(lateMeta) {lateMeta->instanceConstructed();}
    ~Tb371fcMobileFramebuffer() override = default;
    static void *operator new(size_t size);
    static void operator delete(void *memory, size_t size);
    const OSMetaClass *getMetaClass() const override {return lateMeta;}

    // tb371fc-display-shot=SECONDS: every so often the panel's content goes out over the USB console at half size, as a binary PPM
    // behind a line "@@SHOT bytes". Read by scripts/route_a_first_light/console_shot.py.
    static void shots(void *owner, wait_result_t) {
        auto *self = static_cast<Tb371fcMobileFramebuffer *>(owner);
        uint32_t seconds = 0;
        PE_parse_boot_argn("tb371fc-display-shot", &seconds, sizeof(seconds));
        const uint32_t w = self->width / 2, h = self->height / 2, body = w * h * 3, room = body + 64;
        auto *data = static_cast<uint8_t *>(IOMallocData(room));
        while (data) {
            IOSleep(seconds * 1000);
            IOMemoryMap *map = self->panel;
            if (!map || !boot_progress_picture(nullptr, 0)) continue;
            char ppm[32];
            const int ppmLength = snprintf(ppm, sizeof ppm, "P6 %u %u 255\n", w, h);
            const int head = snprintf(reinterpret_cast<char *>(data), 64, "\n@@SHOT %u\n%s", body + ppmLength, ppm);
            uint8_t *out = data + head;
            for (uint32_t y = 0; y < h; ++y) {
                const auto *a = reinterpret_cast<const uint32_t *>(map->getVirtualAddress() + uint64_t(2 * y) * self->panelStride);
                const uint32_t *b = a + self->panelStride / 4;
                for (uint32_t x = 0; x < w; ++x) {
                    const uint32_t p[4] = {a[2 * x], a[2 * x + 1], b[2 * x], b[2 * x + 1]};
                    for (int shift = 16; shift >= 0; shift -= 8) {
                        uint32_t sum = 2;
                        for (uint32_t v : p) sum += v >> shift & 0xff;
                        *out++ = static_cast<uint8_t>(sum / 4);
                    }
                }
            }
            boot_progress_picture(data, head + body);
        }
        thread_terminate(current_thread());
    }

#if TB371FC_IOMFB_REFRESH
private:
    // The firmware keeps one mode even while the backlight is off. Its period is
    // separate from the work-loop interval, which can slow down after a stall.
    uint64_t modeTiming[6] = {};
    static constexpr const char *refreshKey = "IOMFBDisplayRefresh";
    static bool familyPeriod(uint64_t fixed, uint64_t ticks, uint32_t hz) {
        if (fixed != (1ull << 32) / hz || !ticks) return false;
        uint64_t expected = 0;
        clock_interval_to_absolutetime_interval(1000000000u / hz, 1, &expected);
        return ticks == expected;
    }

    static bool familyDefault(const uint64_t *timing) {
        return familyPeriod(timing[0], timing[1], 60) &&
            (familyPeriod(timing[2], timing[3], 60) || familyPeriod(timing[2], timing[3], 24));
    }

    int get_timing_attributes_gated(IOMFB::RefreshTimingAttributes *out, bool fixed) const override {
        if (!out) return 0;
        const int result = legacy_query_timing(this, out, fixed);
        if (result != 1 || !modeTiming[0]) return result;
        // A subsequent query can ask for a fixed period or return new limits.
        uint64_t original[4];
        memcpy(original, out, sizeof original);
        if (familyDefault(original)) memcpy(out, modeTiming, sizeof modeTiming);
        return result;
    }

    bool readRefresh(uint64_t (&timing)[6]) const {
        static const char *const keys[] = {
            "displayMinRefreshInterval", "displayMinRefreshIntervalMachTime",
            "displayMaxRefreshInterval", "displayMaxRefreshIntervalMachTime",
            "displayRefreshStep", "displayRefreshStepMachTime",
        };
        OSObject *property = copyProperty(refreshKey);
        auto *dict = OSDynamicCast(OSDictionary, property);
        bool valid = dict != nullptr;
        for (unsigned i = 0; valid && i < sizeof keys / sizeof keys[0]; ++i) {
            auto *number = OSDynamicCast(OSNumber, dict->getObject(keys[i]));
            if (number) timing[i] = number->unsigned64BitValue();
            else valid = false;
        }
        OSSafeReleaseNULL(property);
        return valid;
    }

    void clearRefresh() {
        if (!modeTiming[0]) return;
        uint64_t current[6];
        if (readRefresh(current) && !memcmp(current, modeTiming, sizeof current)) removeProperty(refreshKey);
        bzero(modeTiming, sizeof modeTiming);
    }

    void publishMeasuredRefresh() {
        // The family registers the service after start_hardware. Confirm the
        // inherited mode here, before WindowServer can cache the display limits.
        if (getProperty(refreshKey)) {
            IOLog("TB FB: keeping existing IOMFBDisplayRefresh\n");
            return;
        }
        Tb371fcCadence measured = {};
        for (unsigned sample = 0; sample < 3; ++sample) {
            if (sample) IOSleep(510);
            uint32_t frames = 0;
            uint64_t nowNs = 0;
            absolutetime_to_nanoseconds(mach_absolute_time(), &nowNs);
            if (!dpuRead32(this, frameRegister, &frames)) break;
            tb371fc_cadence_sample(&measured, rateLimit, nowNs, true, frames);
        }
        if (measured.hz <= 60 || getProperty(refreshKey)) {
            IOLog("TB FB: no confirmed high refresh at registration, using family timing\n");
            return;
        }
        // Before changing a query, ask the family to publish its own answer.
        // Check the complete dictionary and both clock domains on this build.
        uint64_t timing[6];
        const bool complete = legacy_publish_refresh(this) && readRefresh(timing);
        removeProperty(refreshKey);
        if (complete)
            IOLog("TB FB: inherited refresh min %#llx (%llu ticks), max %#llx (%llu ticks), step %#llx (%llu ticks)\n",
                timing[0], timing[1], timing[2], timing[3], timing[4], timing[5]);
        if (!complete || !familyDefault(timing)) {
            IOLog("TB FB: unrecognized IOMFBDisplayRefresh, using family timing\n");
            return;
        }
        // Minimum and maximum are one fixed period in 32.32 seconds and
        // absolute ticks. Both step fields are zero for this single mode.
        modeTiming[0] = modeTiming[2] = (1ull << 32) / measured.hz;
        clock_interval_to_absolutetime_interval(1000000000u / measured.hz, 1, &modeTiming[1]);
        modeTiming[3] = modeTiming[1];
        if (!modeTiming[1] || !legacy_publish_refresh(this) || !readRefresh(timing) ||
            memcmp(timing, modeTiming, sizeof timing)) {
            bzero(modeTiming, sizeof modeTiming);
            removeProperty(refreshKey);
            IOLog("TB FB: IOMFBDisplayRefresh rejected for %u Hz, using family timing\n", measured.hz);
            return;
        }
        cadence = measured;
        interval = modeTiming[1];
        IOLog("TB FB: IOMFBDisplayRefresh verified %u Hz, period %llu fixed %llu ticks\n",
            measured.hz, modeTiming[0], modeTiming[1]);
    }
public:
#endif

    bool start_hardware() override {
        PE_Video video = {};
        if (PE_current_console(&video)) return false;
        const uint64_t base = video.v_baseAddr & ~3ull;
        if (!base || video.v_depth != 32 || video.v_width > 16384 || video.v_height > 16384 || !video.v_width || !video.v_height ||
            video.v_rowBytes < video.v_width * 4 || video.v_rowBytes > UINT32_MAX ||
            video.v_rowBytes > UINT64_MAX / video.v_height || video.v_rowBytes % 4) return false;
        width = static_cast<uint32_t>(video.v_width);
        height = static_cast<uint32_t>(video.v_height);
        panelStride = static_cast<uint32_t>(video.v_rowBytes);
        // tb371fc-display=WIDTH<<16|HEIGHT uses the top left part of the panel; the QEMU GPU model draws every pixel in software.
        uint32_t mode = 0;
        PE_parse_boot_argn("tb371fc-display", &mode, sizeof(mode));
        if (mode >> 16 && mode >> 16 <= width && (mode & 0xffff) && (mode & 0xffff) <= height) {
            width = mode >> 16;
            height = mode & 0xffff;
        }
        panelMemory = IODeviceMemory::withRange(base, (video.v_rowBytes * video.v_height + 4095) & ~4095ull);
        if (panelMemory) panel = panelMemory->map(kIOMapAnywhere | kIOMapWriteCombineCache);
        auto *loop = load<IOWorkLoop *>(this, kWorkLoop);
        blank = IOTimerEventSource::timerEventSource(this, &Tb371fcMobileFramebuffer::blankFired);
        if (!panel || !loop || !blank || loop->addEventSource(blank) != kIOReturnSuccess) return false;
        clock_interval_to_absolutetime_interval(1000000000 / 60, 1, &interval);
        store(this, kWidth, width);
        store(this, kHeight, height);
        store(this, kDefaultFormat, uint32_t('BGRA'));
        store(this, kMainDisplay, uint8_t(1));
        store(this, kConnected, uint8_t(1));
        uint32_t dpuFlip = 0;
        PE_parse_boot_argn("tb371fc-dpu-flip", &dpuFlip, sizeof(dpuFlip));
        // This option measures the loader's mode. It never sets a DSI clock or enables page flips.
        rateLimit = 0;
        PE_parse_boot_argn("tb371fc-display-hz", &rateLimit, sizeof(rateLimit));
        if (rateLimit != 90 && rateLimit != 120 && rateLimit != 144) rateLimit = 0;
        cadence = {};
        frameArmed = false;
        next = 0;
        resetWindow(0);
        if (dpuFlip || rateLimit) {
            IODeviceMemory *mdss = IODeviceMemory::withRange(TB371FC_MDSS_BASE, TB371FC_MDSS_MMIO_SIZE);
            if (mdss) dpuMmio = mdss->map(kIOMapAnywhere | kIOMapInhibitCache);
            OSSafeReleaseNULL(mdss);
            if (dpuMmio && tb371fc_dpu_probe(&dpu, &dpuOps(), this, base, panelStride, width, height)) {
                frameRegister = dpu.intf_base + TB371FC_DPU_INTF_FRAME_COUNT;
                dpu.active = dpuFlip != 0;
                if (dpu.active) IOLog("TB FB: DPU page-flip active (ctl %u intf %u pipes %u flush %#x)\n",
                    dpu.ctl_index, dpu.intf_index, dpu.pipe_count, dpu.flush_mask);
            } else {
                OSSafeReleaseNULL(dpuMmio);
                rateLimit = 0;
                IOLog("TB FB: no matching DPU pipe, keeping 60 Hz work-loop and copy path\n");
            }
        }
        uint32_t latencyArg = 0;
        traceLatency = rateLimit && PE_parse_boot_argn("tb371fc-display-latency", &latencyArg, sizeof(latencyArg)) && latencyArg == 1;
        uint32_t reportRefresh = 0;
        if (PE_parse_boot_argn("tb371fc-display-refresh", &reportRefresh, sizeof(reportRefresh)) && reportRefresh == 1) {
#if TB371FC_IOMFB_REFRESH
            if (rateLimit && width == video.v_width && height == video.v_height) publishMeasuredRefresh();
            else IOLog("TB FB: refresh reporting requires a matched full-size pipe and display-hz\n");
#else
            IOLog("TB FB: display family lacks the reviewed refresh ABI\n");
#endif
        }
        IOLog("TB FB: %ux%u stride %u\n", width, height, panelStride);
        uint32_t shotEvery = 0;
        thread_t shooter;
        if (PE_parse_boot_argn("tb371fc-display-shot", &shotEvery, sizeof(shotEvery)) && shotEvery &&
            kernel_thread_start(&Tb371fcMobileFramebuffer::shots, this, &shooter) == KERN_SUCCESS) thread_deallocate(shooter);
        return true;
    }
    int stop_hardware_gated() override {
#if TB371FC_IOMFB_REFRESH
        clearRefresh();
#endif
        if (blank) {
            blank->cancelTimeout();
            load<IOWorkLoop *>(this, kWorkLoop)->removeEventSource(blank);
            OSSafeReleaseNULL(blank);
        }
        bool safeToRelease = true;
        if (dpu.active) {
            const bool restored = tb371fc_dpu_restore_boot_fb(&dpu, &dpuOps(), this);
            if (restored) {
                // Wait up to 50 ms (~3 frames at 60 Hz) for hardware vsync to latch the boot FB.
                for (unsigned waitMs = 0; waitMs < 50u && tb371fc_dpu_flip_pending(&dpu, &dpuOps(), this); ++waitMs) {
                    IOSleep(1);
                }
            }
            safeToRelease = restored && !tb371fc_dpu_flip_pending(&dpu, &dpuOps(), this);
            dpu.active = false;
        }
        if (safeToRelease) {
            releaseDpuMemory(dpuActiveMem);
            releaseDpuMemory(dpuRetiredMem[0]);
            releaseDpuMemory(dpuRetiredMem[1]);
        } else {
            if (dpuActiveMem || dpuRetiredMem[0] || dpuRetiredMem[1]) {
                IOLog("TB FB: DPU boot-FB restore still pending on stop; keeping scanout descriptors wired to prevent DMA UAF\n");
            }
            dpuActiveMem = nullptr;
            dpuRetiredMem[0] = nullptr;
            dpuRetiredMem[1] = nullptr;
        }
        OSSafeReleaseNULL(dpuMmio);
        OSSafeReleaseNULL(panel);
        return 0;
    }
    // The CPU reads the surfaces through their descriptors: there is no display MMU to map them for. The family's unmap, which
    // this class keeps, ends what the family's map begins: the device lock, the surface's own hold and the wiring of its
    // descriptor.
    int hold(IOSurface *surface) {
        if (int status = surface_lock(surface, 1)) return status;
        int status = surface_prepare(surface);
        if (!status) {
            IOMemoryDescriptor *memory = surface_memory(surface);
            status = memory ? memory->prepare() : kIOReturnNoMemory;
            if (status) surface_done(surface);
        }
        if (status) surface_unlock(surface, 1);
        return status;
    }
    // On Apple silicon the brightness comes with the swap and the display coprocessor sets the light; the family's own class passes over it.
    int swap_submit(void *swap, IOUserClient *client, unsigned *result) override {
        const uint32_t nits = swap && load<uint8_t>(swap, kSetsBrightness) ? thousandths(load<uint64_t>(swap, kBrightness)) : 0;
        const int status = legacy_swap_submit(this, swap, client, result);
        if (nits && !status) tb371fc_backlight_nits(nits);
        return status;
    }
    int swap_layer_map(void *request, unsigned layer) override {
        auto *surface = load<IOSurface *>(request, kRequestSurfaces + 8 * layer);
        return surface == load<IOSurface *>(this, kDefaultSurface) ? kIOReturnSuccess : hold(surface);
    }
    int surface_layer_map(void *, unsigned, IOSurface *surface) override {return hold(surface);}
    // The family reads this from the device node of an Apple display pipe. The panel is 12.7 inches, 2944x1840.
    int get_dot_pitch(unsigned *pixelsPerInch) override {
        if (!pixelsPerInch) return kIOReturnBadArgument;
        *pixelsPerInch = 273;
        return kIOReturnSuccess;
    }
    // The colours of the whole panel through a matrix, for the accessibility filters: three offsets before it, three rows, three offsets
    // after it. The one that changes nothing is what the panel shows anyway. WindowServer sets it with every frame until it is taken.
    // Others are refused: the panel's own colour correction (DSPP) is not driven yet.
    // The numbers are signed 32.32 fixed point. No matrix at all takes an earlier one away.
    int swap_set_color_matrix(void *matrix, unsigned function, unsigned) override {
        if (!matrix) return kIOReturnSuccess;
        int64_t number[15];
        memcpy(number, matrix, sizeof number);
        bool same = true;
        for (unsigned i = 0; i < 15; ++i) same &= number[i] == (i == 3 || i == 7 || i == 11 ? 1ll << 32 : 0);
        static bool told;
        if (!same && !told) {
            told = true;
            IOLog("TB FB: colour matrix %u not shown:", function);
            for (unsigned i = 0; i < 15; ++i) IOLog(" %llx", (unsigned long long)number[i]);
            IOLog("\n");
        }
        return same ? kIOReturnSuccess : kIOReturnUnsupported;
    }
    bool verify_swap(void *) override {return true;}
    void swap_begin_gated() override {
        if (!traceLatency || !windowStart || load<void *>(this, kVsyncClients)) {
            arm();
            return;
        }
        const bool pending = frameArmed;
        const uint64_t previous = next, waitingSince = latency.waitingSince;
        const uint64_t began = mach_absolute_time();
        arm();
        const uint64_t armed = mach_absolute_time();
        ++latency.begins;
        if (pending) ++latency.coalesced;
        else if (!frameArmed) ++latency.failed;
        else {
            latency.arm.add(armed - began);
            latency.toDue.add(next > armed ? next - armed : 0);
        }
        if (waitingSince) {
            auto &gap = latency.waitingBlocked ? latency.blockedGap : latency.emptyGap;
            gap.add(began - waitingSince);
            // The previous phase's next slot has already passed at notification time.
            if (began >= previous && began - previous >= interval) ++latency.past;
        }
    }
    int do_power_state_change_gated() override {
        const uint32_t target = load<uint32_t>(this, kPowerTarget);
        store(this, kPowerState, target);
        if (rateLimit && !target) sampleCadence(mach_absolute_time()); // Invalidate even if power returns before the next tick.
        tb371fc_backlight_display(target != 0);    // the pipe and the panel go on; the user sees them dark
        arm();
        return kIOReturnSuccess;
    }
    bool timing_enabled() override {return load<uint32_t>(this, kPowerState) != 0;}
    // Pipe features that do not exist here.
    int set_notify_tag_mask_gated(unsigned, void *, unsigned) override {return kIOReturnUnsupported;}
    int supported_frame_info(unsigned, unsigned *count, char (*)[64], unsigned *) override {
        if (count) *count = 0;
        return kIOReturnUnsupported;
    }
    int factory_portal(void *, task_t) override {return kIOReturnUnsupported;}
    int executeFactoryConfigurations_gated() override {return kIOReturnUnsupported;}
    int set_frame_info_notification_state_gated(void *, bool) override {return kIOReturnUnsupported;}
    void frame_info_dispatch(void *, void *) override {}
    void swap_frame_info(unsigned, uint64_t, uint64_t, unsigned) override {}
    void notify_crc_ready_gated(unsigned) override {}

    // The panel is already lit: say so once, as a power-up of the pipe would.
    void announcePower() {
        store<uint8_t>(this, kTakesPower, 1);
        load<IOWorkLoop *>(this, kWorkLoop)->runAction([](OSObject *owner, void *, void *, void *, void *) -> IOReturn {
            struct {uint32_t keepRequest, request, keepTarget, target; uint8_t onlyIfChanged, pad[15];} change = {0, 1, 0, 1, 0, {}};
            static_cast<Tb371fcMobileFramebuffer *>(owner)->do_power_state_change_action_gated(&change, false);
            return kIOReturnSuccess;
        }, this);
    }
};
OSDefineOperatorMethods(Tb371fcMobileFramebuffer)
OSObject *LateMetaClass::alloc() const {return new Tb371fcMobileFramebuffer;}

// The parent class exists only once the family has been started, so the class cannot be registered by a static constructor.
bool registerClass() {
    if (OSKext::loadKextWithIdentifier(kFamily, false, true, kOSKextExcludeNone, kOSKextExcludeNone) != kOSReturnSuccess) return false;
    const OSSymbol *parentName = OSSymbol::withCString("IOMobileFramebufferLegacy");
    void *handle = OSMetaClass::preModLoad(IOService::metaClass->getKmodName()->getCStringNoCopy());
    if (!handle || !parentName) return false;
    const OSMetaClass *parent = OSMetaClass::getMetaClassWithName(parentName);
    if (parent && parent->getClassSize() == sizeof(IOMobileFramebufferLegacy))
        lateMeta = new (metaStorage) LateMetaClass(parent, sizeof(Tb371fcMobileFramebuffer));
    parentName->release();
    return OSMetaClass::postModLoad(handle) == kOSReturnSuccess && lateMeta;
}

void publish(void *, wait_result_t) {
    while (!IOService::getPlatform()) IOSleep(100);
    OSDictionary *matching = IOService::serviceMatching("IOSurfaceRoot");
    IOService *surfaces = matching ? IOService::waitForMatchingService(matching) : nullptr;
    OSSafeReleaseNULL(matching);
    const bool registered = surfaces && registerClass();
    OSSafeReleaseNULL(surfaces);
    IOService *platform = IOService::getPlatform();
    auto *display = registered ? static_cast<Tb371fcMobileFramebuffer *>(lateMeta->alloc()) : nullptr;
    bool started = false;
    if (display && display->init(nullptr) && display->attach(platform)) {
        started = display->start(platform);
        if (started) display->announcePower(); else display->detach(platform);
    }
    IOLog("TB FB: class %s, display %s\n", registered ? "registered" : "not registered", started ? "started" : "not started");
    if (!started && display) display->release();
}
} // namespace

// Off without the tb371fc-display boot-arg (1: the panel's own size).
static void native_display_start(void) {
    uint32_t mode = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-display", &mode, sizeof(mode)) && mode &&
        kernel_thread_start(publish, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, native_display_start);
