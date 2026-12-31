// SPDX-License-Identifier: BSD-2-Clause-Patent
// The kernel owns the GIC (pe_fiq.c, sleh.c) and hands every SPI to one hook, which nothing used on this board: all drivers
// polled. This file sets the hook and gives single SPIs to drivers. Firmware at EL3 has put them all in Group 1.
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSSharedPtr.h>
#include "SharedInterrupts.h"
extern "C" {
#include <machine/machine_routines.h>
__attribute__((weak)) bool gic_v3_nonsecure;   // pe_fiq.c of the board's kernel has the real one
extern void (*volatile gic_v3_fiq_spi_handler)(uint32_t intid);
}

namespace {
constexpr uint64_t kDistributor = 0x17a00000;   // sm8250.dtsi, interrupt-controller@17a00000
constexpr unsigned kFirst = 32, kLimit = 1020, kSlots = 16;
constexpr unsigned kSetEnable = 0x100, kClearEnable = 0x180, kClearPending = 0x280, kPriority = 0x400, kConfig = 0xc00, kRouter = 0x6000;
constexpr uint8_t kSpiPriority = 0xa0;          // below the timer and the interrupt between processors

struct Slot {uint32_t intid; void (*handler)(void *); void *context; uint64_t count;} slots[kSlots];
volatile unsigned used;
IOLock *lock;
OSSharedPtr<IOMemoryMap> map;
void (*previous)(uint32_t);

template <typename T> volatile T &at(unsigned offset) {return *reinterpret_cast<volatile T *>(map->getVirtualAddress() + offset);}
void barrier() {__asm__ volatile("dsb sy" ::: "memory");}

void deliver(uint32_t intid) {
    const unsigned count = __atomic_load_n(&used, __ATOMIC_ACQUIRE);
    for (unsigned i = 0; i < count; ++i) {
        if (slots[i].intid != intid) continue;
        ++slots[i].count;
        slots[i].handler(slots[i].context);
        barrier();   // the device has seen what the handler wrote before the kernel completes the interrupt
        return;
    }
    if (previous) previous(intid);
}

bool prepare() {
    if (!gic_v3_nonsecure) return false;
    if (!lock) {
        IOLock *fresh = IOLockAlloc();
        if (fresh && !OSCompareAndSwapPtr(nullptr, fresh, &lock)) IOLockFree(fresh);
    }
    return lock != nullptr;
}
}

bool tb371fc_interrupt_attach(unsigned spi, bool edge, void (*handler)(void *), void *context) {
    const unsigned intid = kFirst + spi, bit = 1u << intid % 32, word = intid / 32 * 4;
    if (intid >= kLimit || !handler || !prepare()) return false;
    IOLockLock(lock);
    if (!map) {
        OSSharedPtr<IODeviceMemory> memory(IODeviceMemory::withRange(kDistributor, 0x10000), OSNoRetain);
        if (memory) map = OSSharedPtr<IOMemoryMap>(memory->map(kIOMapAnywhere | kIOMapInhibitCache), OSNoRetain);
    }
    bool free = map && used < kSlots;
    for (unsigned i = 0; free && i < used; ++i) free = slots[i].intid != intid;
    if (free) {
        at<uint32_t>(kClearEnable + word) = bit;
        uint32_t config = at<uint32_t>(kConfig + intid / 16 * 4);
        config = (config & ~(3u << intid % 16 * 2)) | (edge ? 2u << intid % 16 * 2 : 0);
        at<uint32_t>(kConfig + intid / 16 * 4) = config;
        at<uint8_t>(kPriority + intid) = kSpiPriority;
        const ml_topology_info_t *topology = ml_get_topology_info();
        at<uint64_t>(kRouter + 8 * intid) = topology->boot_cpu->phys_id & 0xffffff;
        at<uint32_t>(kClearPending + word) = bit;
        slots[used] = {intid, handler, context, 0};
        __atomic_store_n(&used, used + 1, __ATOMIC_RELEASE);
        if (gic_v3_fiq_spi_handler != deliver) {
            previous = gic_v3_fiq_spi_handler;
            barrier();
            gic_v3_fiq_spi_handler = deliver;
        }
        barrier();
        at<uint32_t>(kSetEnable + word) = bit;
        barrier();
    }
    IOLockUnlock(lock);
    return free;
}

uint64_t tb371fc_interrupt_count(unsigned spi) {
    for (unsigned i = 0; i < used; ++i) if (slots[i].intid == kFirst + spi) return slots[i].count;
    return 0;
}

// ---- The pins of the TLMM --------------------------------------------------------------------------------------------------------
namespace {
constexpr unsigned kTlmmSpi = 208, kPins = 8, kConfiguration = 2, kStatus = 3;   // sm8250.dtsi pinctrl@f100000; registers in words
// pinctrl-sm8250.c PINGROUP: enable, polarity (high), detection (two bits: level, rising), raw status, target (3: the application processors).
constexpr uint32_t kEnable = 1, kHigh = 2, kRising = 1 << 2, kRaw = 1 << 4, kToApps = 3 << 5;
tb371fc_pin *pins[kPins];
volatile unsigned pinCount;
bool summary;

uint32_t configuration(const tb371fc_pin *pin) {return kRaw | kToApps | (pin->mode == TB371FC_PIN_RISING ? kHigh | kRising : 0);}

void pinsChanged(void *) {
    const unsigned count = __atomic_load_n(&pinCount, __ATOMIC_ACQUIRE);
    for (unsigned i = 0; i < count; ++i) {
        tb371fc_pin *pin = pins[i];
        if (!(pin->registers[kConfiguration] & kEnable) || !(pin->registers[kStatus] & 1)) continue;
        if (pin->mode == TB371FC_PIN_LEVEL_LOW) pin->registers[kConfiguration] = configuration(pin);   // off until the thread waits again
        pin->registers[kStatus] = 0;
        pin->events = pin->events + 1;
        thread_wakeup(const_cast<uint32_t *>(&pin->events));
    }
}
}

bool tb371fc_pin_attach(tb371fc_pin *pin, volatile uint32_t *registers, tb371fc_pin_mode mode) {
    if (!prepare()) return false;
    IOLockLock(lock);
    bool free = pinCount < kPins;
    if (free) {
        *pin = {registers, mode, 0, 0, true};
        registers[kConfiguration] = configuration(pin);
        registers[kStatus] = 0;
        pins[pinCount] = pin;
        __atomic_store_n(&pinCount, pinCount + 1, __ATOMIC_RELEASE);
    }
    const bool first = free && !summary;
    if (first) summary = true;
    IOLockUnlock(lock);
    if (first && !tb371fc_interrupt_attach(kTlmmSpi, false, pinsChanged, nullptr)) summary = false;
    free = free && summary;
    if (free && mode == TB371FC_PIN_RISING) registers[kConfiguration] = configuration(pin) | kEnable;
    pin->attached = free;
    return free;
}

bool tb371fc_pin_wait(tb371fc_pin *pin, unsigned milliseconds) {
    if (pin->mode == TB371FC_PIN_LEVEL_LOW) {      // a line that is low already raises it at once
        pin->seen = pin->events;
        barrier();
        pin->registers[kConfiguration] = configuration(pin) | kEnable;
    }
    assert_wait_timeout(const_cast<uint32_t *>(&pin->events), THREAD_UNINT, milliseconds, NSEC_PER_MSEC);
    if (pin->events != pin->seen) clear_wait(current_thread(), THREAD_AWAKENED);
    thread_block(THREAD_CONTINUE_NULL);
    const uint32_t now = pin->events;
    const bool raised = now != pin->seen;
    pin->seen = now;
    return raised;
}
