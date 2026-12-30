// SPDX-License-Identifier: BSD-2-Clause-Patent
// The time of day, boot-arg tb371fc-clock=1. The counter of the PM8150's clock counts seconds, but its start is not 1970: Android and Linux
// keep the difference in a file and never write the counter. tb371fc-clock-offset is that difference in seconds. tb371fc-clock-min is a
// time that has surely passed, for example when the image was made; it is used when the counter gives less, as after an empty battery.
// Nothing is written to the PMIC.
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <kern/startup.h>
#include <pexpert/pexpert.h>

#include "Tb371fcPmic.h"

namespace {
bool seconds(const Pmic &pmic, int channel, uint32_t &value) {
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        uint8_t low = 0, again = 1, byte = 0;
        uint32_t now = 0;
        if (!pmic.read(channel, 0x48, low)) return false;
        now = low;
        for (unsigned i = 1; i < 4; ++i) {
            if (!pmic.read(channel, uint8_t(0x48 + i), byte)) return false;
            now |= uint32_t(byte) << 8 * i;
        }
        if (!pmic.read(channel, 0x48, again)) return false;
        if (again < low) continue;              // the low byte ran over in between
        value = now;
        return true;
    }
    return false;
}

void keep(void *, wait_result_t) {
    static Pmic pmic;
    uint32_t offset = 0, least = 0, counter = 0;
    PE_parse_boot_argn("tb371fc-clock-offset", &offset, sizeof(offset));
    PE_parse_boot_argn("tb371fc-clock-min", &least, sizeof(least));
    const bool read = pmic.open() && seconds(pmic, pmic.channel(0x060), counter);
    const uint64_t start = mach_absolute_time();
    uint64_t base = read ? uint64_t(counter) + offset : 0;
    const bool trusted = base >= least && base < 0xffffffffu;
    if (!trusted) base = least;
    IOLog("TB CLOCK: counter %s %u, %s\n", read ? "read" : "not read", counter, trusted ? "used" : "too low, the least time is used");
    if (!base) return;
    // The kernel starts its calendar at 0 some seconds later, because nothing publishes IORTC. Set it again then; afterwards leave it to macOS.
    for (unsigned i = 0; i < 600; ++i, IOSleep(100)) {
        clock_sec_t now;
        clock_usec_t micro;
        clock_get_calendar_microtime(&now, &micro);
        if (now + 5 >= base) continue;
        uint64_t passed;
        absolutetime_to_nanoseconds(mach_absolute_time() - start, &passed);
        clock_set_calendar_microtime(clock_sec_t(base + passed / NSEC_PER_SEC), clock_usec_t(passed % NSEC_PER_SEC / NSEC_PER_USEC));
    }
}
void clock_start(void) {
    uint32_t on = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-clock", &on, sizeof(on)) && on == 1 && kernel_thread_start(keep, nullptr, &thread) == KERN_SUCCESS)
        thread_deallocate(thread);
}
} // namespace
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, clock_start);
