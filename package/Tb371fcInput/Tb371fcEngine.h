// SPDX-License-Identifier: BSD-2-Clause-Patent
// What the drivers of parts on an I2C bus of the board share: mapped registers, the clock of a serial engine, the engine itself.
#ifndef TB371FC_ENGINE_H
#define TB371FC_ENGINE_H
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include "../../scripts/route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.h"

namespace {
struct Window {
    uintptr_t base = 0;
    bool map(uint64_t physical, uint64_t size) {
        IODeviceMemory *memory = IODeviceMemory::withRange(physical, size);
        IOMemoryMap *mapping = memory ? memory->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;   // for the whole boot
        OSSafeReleaseNULL(memory);
        base = mapping ? mapping->getVirtualAddress() : 0;
        return base != 0;
    }
    uint32_t read(uint32_t offset) const {return *reinterpret_cast<volatile uint32_t *>(base + offset);}
    void write(uint32_t offset, uint32_t value) const {
        *reinterpret_cast<volatile uint32_t *>(base + offset) = value;
        __asm__ volatile("dsb sy" ::: "memory");
    }
};
constexpr uint64_t kPin = 0x1000, kGccVotes = 0x00152000, kGccEngines0 = 0x00117000, kGccEngines1 = 0x00118000;

uint32_t engineRead(void *context, uint32_t offset) {return static_cast<Window *>(context)->read(offset);}
void engineWrite(void *context, uint32_t offset, uint32_t value) {static_cast<Window *>(context)->write(offset, value);}
void engineDelay(void *, uint32_t microseconds) {IODelay(microseconds);}

// APCS_CLOCK_BRANCH_ENA_VOTE_1 is shared: other drivers add their own bits, all of them only at the start and never take one away.
// A lost bit would show as an engine without a clock, so ask until the engine's own branch runs.
inline bool engineClock(const Window &votes, const Window &branches, uint32_t bits, uint32_t branch) {
    for (unsigned i = 0; i < 1000; ++i) {
        if ((votes.read(8) & bits) != bits) votes.write(8, votes.read(8) | bits);
        if (!(branches.read(branch) >> 31)) return true;
        IODelay(10);
    }
    return false;
}
// 400 kHz from the 19.2 MHz crystal.
inline int engineStart(tb371fc_geni_i2c_t &bus, Window &engine) {
    const tb371fc_mmio_ops_t operations = {engineRead, engineWrite, engineDelay, &engine};
    return tb371fc_geni_i2c_init(&bus, &operations, 1u << 4 | 1u, 15u << 20 | 20u << 10 | 48u, 400000);
}
} // namespace
#endif
