// SPDX-License-Identifier: MIT
// XNU attachment for the polled SDCC2 host. Publication serializes open.
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSSharedPtr.h>
#include <libkern/libkern.h>
#include <pexpert/device_tree.h>
#include <sys/errno.h>
#include "sdcc2.h"

namespace {
struct Region {
    uint32_t physical;
    OSSharedPtr<IOMemoryMap> mapping;
};
static Region regions[] = {{0x00114000, {}}, {0x08804000, {}}, {0x0f54b000, {}}, {0x0f90e000, {}}};
static IOLock *lock;

static uintptr_t address(uint32_t reg)
{
    for (auto &region : regions) {
        if (reg - region.physical < 4096) {
            return region.mapping->getVirtualAddress() + (reg - region.physical);
        }
    }
    panic("SDCC2 invalid register");
}

static uint32_t load(uint32_t reg, unsigned width)
{
    uintptr_t p = address(reg);
    uint32_t value = width == 4 ? *reinterpret_cast<volatile uint32_t *>(p) :
        width == 2 ? *reinterpret_cast<volatile uint16_t *>(p) :
                     *reinterpret_cast<volatile uint8_t *>(p);
    __asm__ volatile("dmb osh" ::: "memory");
    return value;
}

static void store(uint32_t reg, unsigned width, uint32_t value)
{
    uintptr_t p = address(reg);
    __asm__ volatile("dmb osh" ::: "memory");
    if (width == 4) *reinterpret_cast<volatile uint32_t *>(p) = value;
    else if (width == 2) *reinterpret_cast<volatile uint16_t *>(p) = static_cast<uint16_t>(value);
    else *reinterpret_cast<volatile uint8_t *>(p) = static_cast<uint8_t>(value);
}

static void delay(unsigned us) { IODelay(us); }
static sdcc2_host host = {load, store, delay, 0};
} // namespace

extern "C" int RouteASdcc2Open(uint64_t *sectors)
{
    static const char compatible[] = "lenovo,tb371fc\0qcom,sm8250";
    DTEntry board;
    const void *property = nullptr;
    unsigned length = 0;
    if (SecureDTLookupEntry(nullptr, "/", &board) != kSuccess ||
        SecureDTGetProperty(board, "compatible", &property, &length) != kSuccess ||
        !property || length != sizeof(compatible) || memcmp(property, compatible, length)) return ENODEV;
    lock = IOLockAlloc();
    if (!lock) return ENOMEM;
    for (auto &region : regions) {
        IODeviceMemory *memory = IODeviceMemory::withRange(region.physical, 4096);
        if (!memory) return ENOMEM;
        region.mapping = OSSharedPtr<IOMemoryMap>(
            memory->map(kIOMapAnywhere | kIOMapInhibitCache), OSNoRetain);
        memory->release();
        if (!region.mapping) return ENOMEM;
    }
    int error = sdcc2_init(&host);
    if (!error) *sectors = host.sectors;
    return error;
}

extern "C" int RouteASdcc2Read(void *, uint64_t offset, void *dst, size_t bytes)
{
    if (!lock) return ENODEV;
    IOLockLock(lock);
    int error = sdcc2_read(&host, offset, dst, bytes);
    IOLockUnlock(lock);
    return error;
}
