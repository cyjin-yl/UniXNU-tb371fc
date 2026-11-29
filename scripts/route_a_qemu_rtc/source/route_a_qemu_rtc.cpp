/*
 * Copyright (c) 2026 Route A contributors.
 * SPDX-License-Identifier: MIT
 *
 * UTC backend for the explicitly declared QEMU virt entry fixture. This is
 * an IOService-backed IORTC resource, not an implementation of the abstract
 * IORTC alarm API. The PE C wrappers consume these actual MMIO operations.
 */
#if defined(XNU_ROUTE_A_QEMU_RTC) && XNU_ROUTE_A_QEMU_RTC

#if defined(ROUTE_A_RTC_HOST_TEST)
#include "rtc_xnu_shim.h"
#else
#ifndef IOKIT_ENABLE_SHARED_PTR
#define IOKIT_ENABLE_SHARED_PTR 1
#endif
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <pexpert/device_tree.h>
#endif

enum RouteARtcInitState {
    RA_RTC_NOT_ATTEMPTED = 0,
    RA_RTC_INITIALIZING = 1,
    RA_RTC_READY = 2,
    RA_RTC_NOT_THIS_FIXTURE = 3,
    RA_RTC_NO_DEVICE = 4,
    RA_RTC_BAD_DEVICE_TREE = 5,
    RA_RTC_MAP_FAILED = 6,
    RA_RTC_ID_MISMATCH = 7,
    RA_RTC_NO_RESOURCES = 8,
    RA_RTC_EXISTING_RESOURCE = 9,
    RA_RTC_CREATE_FAILED = 10,
    RA_RTC_ATTACH_FAILED = 11,
    RA_RTC_START_FAILED = 12,
    RA_RTC_PUBLISH_FAILED = 13,
};

enum RouteARtcError {
    RA_RTC_ERROR_NONE = 0,
    RA_RTC_ERROR_NOT_READY = 1,
    RA_RTC_ERROR_ARGUMENT = 2,
    RA_RTC_ERROR_SECONDS_RANGE = 3,
    RA_RTC_ERROR_WRITE_READBACK = 4,
};

extern "C" {
volatile uint32_t route_a_qemu_rtc_state = RA_RTC_NOT_ATTEMPTED;
volatile uint32_t route_a_qemu_rtc_last_error = RA_RTC_ERROR_NONE;
volatile uint32_t route_a_qemu_rtc_initial_seconds = 0;
volatile uint32_t route_a_qemu_rtc_publication_count = 0;
volatile vm_offset_t route_a_qemu_rtc_mmio = 0;
}

static const vm_offset_t kRtcPhysical = 0x09010000;
static const vm_size_t kRtcSize = 0x1000;
static const uint32_t kRtcData = 0x00;
static const uint32_t kRtcLoad = 0x08;
static const uint32_t kRtcControl = 0x0c;
static const uint32_t kRtcMask = 0x10;
static const uint32_t kRtcClear = 0x1c;
static uint32_t rtc_backend_ready;
static IOService *rtc_backend;
static IOMemoryMap *rtc_memory_map;

#if !defined(ROUTE_A_RTC_HOST_TEST)
static uint32_t
route_a_rtc_read32(vm_offset_t base, uint32_t offset)
{
    __asm__ volatile("dmb sy" ::: "memory");
    uint32_t value = *(volatile uint32_t *)(base + offset);
    __asm__ volatile("dmb sy" ::: "memory");
    return value;
}

static void
route_a_rtc_write32(vm_offset_t base, uint32_t offset, uint32_t value)
{
    __asm__ volatile("dmb sy" ::: "memory");
    *(volatile uint32_t *)(base + offset) = value;
    __asm__ volatile("dmb sy" ::: "memory");
}
#endif

static bool
rtc_property_equals(DTEntry entry, const char *name,
    const char *expected, unsigned int expected_size)
{
    const void *value = NULL;
    unsigned int size = 0;
    if (SecureDTGetProperty(entry, name, &value, &size) != kSuccess ||
        value == NULL || size != expected_size) {
        return false;
    }
    const unsigned char *bytes = (const unsigned char *)value;
    for (unsigned int i = 0; i < size; ++i) {
        if (bytes[i] != (unsigned char)expected[i]) {
            return false;
        }
    }
    return true;
}

static uint64_t
rtc_read_le64(const unsigned char *bytes)
{
    uint64_t value = 0;
    for (unsigned int i = 0; i < 8; ++i) {
        value |= (uint64_t)bytes[i] << (8 * i);
    }
    return value;
}

static bool
rtc_resolve_registers(DTEntry bus, DTEntry device, vm_offset_t *physical)
{
    const void *reg = NULL;
    const void *ranges = NULL;
    unsigned int reg_size = 0, ranges_size = 0;
    if (SecureDTGetProperty(device, "reg", &reg, &reg_size) != kSuccess ||
        SecureDTGetProperty(bus, "ranges", &ranges, &ranges_size) != kSuccess ||
        reg == NULL || ranges == NULL || reg_size != 16 || ranges_size != 24) {
        return false;
    }
    const unsigned char *r = (const unsigned char *)reg;
    const unsigned char *w = (const unsigned char *)ranges;
    uint64_t address = rtc_read_le64(r);
    uint64_t size = rtc_read_le64(r + 8);
    uint64_t child = rtc_read_le64(w);
    uint64_t parent = rtc_read_le64(w + 8);
    uint64_t span = rtc_read_le64(w + 16);
    if (address < child || size == 0 || size > span) {
        return false;
    }
    uint64_t displacement = address - child;
    if (displacement > span - size || parent > 0xffffffffffffffffULL - displacement) {
        return false;
    }
    uint64_t resolved = parent + displacement;
    /* Require this fixture's actual bus window as well as its resolved PA. */
    if (child != 0 || parent != 0x08000000 || span != 0x04000000 ||
        address != 0x01010000 || size != kRtcSize || resolved != kRtcPhysical) {
        return false;
    }
    *physical = (vm_offset_t)resolved;
    return true;
}

static int
rtc_finish(uint32_t state)
{
    __atomic_store_n(&route_a_qemu_rtc_state, state, __ATOMIC_RELEASE);
    if (state != RA_RTC_READY && state != RA_RTC_NOT_THIS_FIXTURE &&
        state != RA_RTC_EXISTING_RESOURCE) {
        IOLog("RouteA PL031 RTC: initialization status %u\n", state);
    }
    return (int)state;
}

extern "C" int
RouteAQemuRTCInitialize(void)
{
    uint32_t expected = RA_RTC_NOT_ATTEMPTED;
    if (!__atomic_compare_exchange_n(&route_a_qemu_rtc_state, &expected,
        RA_RTC_INITIALIZING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return (int)expected;
    }

    DTEntry root = NULL;
    DTEntry arm_io = NULL;
    DTEntry device = NULL;
    static const char model[] = "route-a-qemu-entry-fixture";
    static const char bus_type[] = "qemu-virt";
    static const char compatible[] = "arm,pl031\0arm,primecell";
    if (SecureDTLookupEntry(NULL, "/", &root) != kSuccess ||
        !rtc_property_equals(root, "model", model, sizeof(model))) {
        return rtc_finish(RA_RTC_NOT_THIS_FIXTURE);
    }
    if (SecureDTLookupEntry(NULL, "/arm-io", &arm_io) != kSuccess ||
        !rtc_property_equals(arm_io, "device_type", bus_type, sizeof(bus_type))) {
        return rtc_finish(RA_RTC_BAD_DEVICE_TREE);
    }
    if (SecureDTLookupEntry(NULL, "/arm-io/rtc@1010000", &device) != kSuccess) {
        return rtc_finish(RA_RTC_NO_DEVICE);
    }
    vm_offset_t physical = 0;
    if (!rtc_property_equals(device, "compatible", compatible, sizeof(compatible)) ||
        !rtc_resolve_registers(arm_io, device, &physical)) {
        return rtc_finish(RA_RTC_BAD_DEVICE_TREE);
    }

    IOService *resources = IOService::getResourceService();
    if (resources == NULL) {
        return rtc_finish(RA_RTC_NO_RESOURCES);
    }
    if (resources->getProperty("IORTC") != NULL) {
        return rtc_finish(RA_RTC_EXISTING_RESOURCE);
    }
    auto memory = IOMemoryDescriptor::withPhysicalAddress(
        physical, kRtcSize, kIODirectionInOut);
    if (!memory) {
        return rtc_finish(RA_RTC_MAP_FAILED);
    }
    auto mapping = memory->map(kIOMapInhibitCache);
    if (!mapping || mapping->getVirtualAddress() == 0 ||
        mapping->getLength() != kRtcSize) {
        return rtc_finish(RA_RTC_MAP_FAILED);
    }
    vm_offset_t mapped = mapping->getVirtualAddress();
    static const uint32_t ids[] = { 0x31, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1 };
    for (unsigned int i = 0; i < sizeof(ids) / sizeof(ids[0]); ++i) {
        if (route_a_rtc_read32(mapped, 0xfe0 + 4 * i) != ids[i]) {
            return rtc_finish(RA_RTC_ID_MISMATCH);
        }
    }
    if (route_a_rtc_read32(mapped, kRtcControl) != 1) {
        return rtc_finish(RA_RTC_ID_MISMATCH);
    }

    IOService *backend = new IOService;
    if (backend == NULL || !backend->init() ||
        !backend->setProperty("RTCPhysicalAddress", (uint64_t)physical, 64) ||
        !backend->setProperty("RTCRegisterSize", (uint64_t)kRtcSize, 64) ||
        !backend->setProperty("RTCResolutionNanoseconds", (uint64_t)1000000000, 64)) {
        if (backend != NULL) {
            backend->release();
        }
        return rtc_finish(RA_RTC_CREATE_FAILED);
    }
    backend->setName("RouteA QEMU PL031 RTC");
    if (!backend->attach(resources)) {
        backend->release();
        return rtc_finish(RA_RTC_ATTACH_FAILED);
    }
    if (!backend->start(resources)) {
        backend->detach(resources);
        backend->release();
        return rtc_finish(RA_RTC_START_FAILED);
    }

    /* This UTC-only backend owns no alarm interrupt handler. */
    route_a_rtc_write32(mapped, kRtcMask, 0);
    route_a_rtc_write32(mapped, kRtcClear, 1);
    route_a_qemu_rtc_initial_seconds = route_a_rtc_read32(mapped, kRtcData);
    route_a_qemu_rtc_mmio = mapped;
    rtc_backend = backend;  /* Kernel-lifetime ownership, in addition to resource retention. */
    /* The map retains its descriptor. Transfer the successful mapping's owned
     * reference to kernel lifetime before publication can wake UTC readers.
     * Earlier returns release both local shared pointers and unmap correctly. */
    rtc_memory_map = mapping.detach();
    __atomic_store_n(&rtc_backend_ready, 1, __ATOMIC_RELEASE);

    /* Publication may wake calendar consumers immediately: MMIO is ready first. */
    IOService::publishResource("IORTC", backend);
    if (resources->getProperty("IORTC") != backend) {
        /* Keep this working backend alive for concurrent UTC readers. The
         * missing resource remains missing, and the original wait still times
         * out. Preserve the publication failure instead of faking completion. */
        return rtc_finish(RA_RTC_PUBLISH_FAILED);
    }
    ++route_a_qemu_rtc_publication_count;
    backend->registerService(kIOServiceSynchronous);
    return rtc_finish(RA_RTC_READY);
}

/* The bool return is a routing result: true means the active backend handled
 * the call. The existing PE setter ABI is void; rejected requests are recorded
 * in route_a_qemu_rtc_last_error and logged, without falling through to a
 * different platform's setter or truncating an out-of-range timestamp. */
extern "C" bool
RouteAQemuRTCGetUTC(clock_sec_t *secs, clock_usec_t *usecs)
{
    if (!__atomic_load_n(&rtc_backend_ready, __ATOMIC_ACQUIRE)) {
        route_a_qemu_rtc_last_error = RA_RTC_ERROR_NOT_READY;
        return false;
    }
    if (secs == NULL || usecs == NULL) {
        route_a_qemu_rtc_last_error = RA_RTC_ERROR_ARGUMENT;
        return false;
    }
    *secs = route_a_rtc_read32(route_a_qemu_rtc_mmio, kRtcData);
    *usecs = 0;  /* PL031 has whole-second resolution. */
    route_a_qemu_rtc_last_error = RA_RTC_ERROR_NONE;
    return true;
}

extern "C" bool
RouteAQemuRTCSetUTC(clock_sec_t secs, clock_usec_t usecs)
{
    if (!__atomic_load_n(&rtc_backend_ready, __ATOMIC_ACQUIRE)) {
        route_a_qemu_rtc_last_error = RA_RTC_ERROR_NOT_READY;
        return false;
    }
    if (usecs >= 1000000) {
        route_a_qemu_rtc_last_error = RA_RTC_ERROR_ARGUMENT;
        IOLog("RouteA PL031 RTC: invalid UTC fraction\n");
        return true;
    }
    if (secs > (clock_sec_t)0xffffffffULL) {
        route_a_qemu_rtc_last_error = RA_RTC_ERROR_SECONDS_RANGE;
        IOLog("RouteA PL031 RTC: UTC seconds exceed the hardware range\n");
        return true;
    }
    uint32_t requested = (uint32_t)secs;
    route_a_rtc_write32(route_a_qemu_rtc_mmio, kRtcLoad, requested);
    uint32_t observed = route_a_rtc_read32(route_a_qemu_rtc_mmio, kRtcData);
    if (observed != requested && observed != (uint32_t)(requested + 1U)) {
        route_a_qemu_rtc_last_error = RA_RTC_ERROR_WRITE_READBACK;
        IOLog("RouteA PL031 RTC: UTC load readback mismatch\n");
        return true;
    }
    route_a_qemu_rtc_last_error = RA_RTC_ERROR_NONE;
    return true;
}

#endif /* XNU_ROUTE_A_QEMU_RTC */
