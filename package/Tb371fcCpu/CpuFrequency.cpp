// SPDX-License-Identifier: BSD-2-Clause-Patent
// The processors' clocks, boot-arg tb371fc-cpu-mhz=N. The kernel otherwise runs at whatever level the starting Linux left behind.
// EPSS sets clock and voltage itself; a driver writes only the index of a level, as Linux qcom-cpufreq-hw.c does (epss_soc_data).
//   N = 1     say which levels are set, change nothing
//   N > 1     the highest level up to N MHz for each of the three domains, and the last level of the shared L3 cache
// The levels stay fixed: an idle processor stands still in WFI. The hardware still throttles by itself when it is hot, but no thermal
// driver runs here, so N should stay below the prime processor's boost.
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <kern/startup.h>
#include <pexpert/pexpert.h>

namespace {
constexpr uint32_t kEnable = 0, kLevels = 0x100, kLevel = 0x320, kMost = 40, kCrystal = 19200, kAlternate = 300000;   // kHz

struct Domain {const char *name; uint64_t base;};
constexpr Domain kDomains[] = {{"0-3", 0x18591000}, {"4-6", 0x18592000}, {"7", 0x18593000}, {"L3", 0x18590000}};

uint32_t rate(uintptr_t base, uint32_t level) {
    const uint32_t row = *reinterpret_cast<volatile uint32_t *>(base + kLevels + 4 * level);
    return row >> 30 ? (row & 0xff) * kCrystal : kAlternate;
}
void frequency(void *, wait_result_t) {
    uint32_t limit = 0;
    PE_parse_boot_argn("tb371fc-cpu-mhz", &limit, sizeof(limit));
    while (!IOService::getPlatform()) IOSleep(100);
    for (const Domain &domain : kDomains) {
        const bool cache = &domain == &kDomains[3];
        IODeviceMemory *memory = IODeviceMemory::withRange(domain.base, 0x1000);
        IOMemoryMap *map = memory ? memory->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        OSSafeReleaseNULL(memory);
        if (!map) continue;
        const uintptr_t base = map->getVirtualAddress();
        auto *level = reinterpret_cast<volatile uint32_t *>(base + kLevel);
        if (*reinterpret_cast<volatile uint32_t *>(base + kEnable) & 1) {
            // The table ends with a level of the same rate as the one before. One core count (18:16) of 1 marks a boost level.
            uint32_t best = 0, count = 0, previous = 0;
            for (; count < kMost; ++count) {
                const uint32_t now = rate(base, count);
                const bool boost = !cache && (*reinterpret_cast<volatile uint32_t *>(base + kLevels + 4 * count) >> 16 & 7) == 1;
                if (count && now == previous) break;
                previous = now;
                if (!boost && (cache || now <= limit * 1000)) best = count;
            }
            const uint32_t before = *level;
            if (limit > 1 && count > 1 && before < kMost) {
                *level = best;
                __asm__ volatile("dsb sy" ::: "memory");
            }
            IOLog("TB CPU clock %s: %u levels up to %u MHz, level %u (%u MHz), now %u (%u MHz)\n", domain.name, count, previous / 1000,
                before, before < kMost ? rate(base, before) / 1000 : 0, *level, rate(base, *level < kMost ? *level : 0) / 1000);
        } else IOLog("TB CPU clock %s: off\n", domain.name);
        map->release();
    }
}
void frequency_start(void) {
    uint32_t limit = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-cpu-mhz", &limit, sizeof(limit)) && limit &&
        kernel_thread_start(frequency, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
} // namespace
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, frequency_start);
