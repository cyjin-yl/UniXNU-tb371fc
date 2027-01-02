// SPDX-License-Identifier: MIT
// XNU attachment for the polled SDCC2 host. Publication serializes open.
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSSharedPtr.h>
#include <libkern/libkern.h>
#include <pexpert/device_tree.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include "sdcc2.h"

namespace {
struct Region {
    uint32_t physical;
    OSSharedPtr<IOMemoryMap> mapping;
};
// The pages sdcc2.c reaches; the first two only to see that GPLL0 runs. test_route_a_microsd.py holds the driver to this list.
static Region regions[] = {{0x00100000, {}}, {0x00152000, {}}, {0x00114000, {}}, {0x08804000, {}}, {0x0f54b000, {}}, {0x0f90e000, {}}, {0x0f9b7000, {}}};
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
// Written out before the step: a bus access that never answers leaves nothing behind.
extern "C" __attribute__((weak)) void boot_progress_stage(const char *) {}   // boot_progress.c has the real one
static sdcc2_host sdcc2Host = {load, store, delay, 0, 0, boot_progress_stage, nullptr, 0, nullptr, nullptr, nullptr, nullptr, nullptr, 0, 0, 0, 0, 0};
static uint64_t readBytes, readNs; /* under lock */

// ADMA2. The controller is not coherent, so the area's lines are cleaned and dropped on both sides of a transfer.
extern "C" __attribute__((weak)) int apps_smmu_bypass_stream(unsigned) {return 0;}   // boot_progress.c has the real one
static constexpr unsigned kSdcc2Stream = 0x4a0;   // sm8250.dtsi, mmc@8804000: iommus = <&apps_smmu 0x4a0 0x0>
static OSSharedPtr<IOBufferMemoryDescriptor> dmaMemory;

static void sync(sdcc2_host *host, size_t offset, size_t bytes, int)
{
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const uintptr_t line = 4u << ((ctr >> 16) & 15), start = reinterpret_cast<uintptr_t>(host->dma_area) + offset;
    for (uintptr_t a = start & ~(line - 1); a < start + bytes; a += line) __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

/* Under lock. Asked and slept say how late the processor comes back. */
static uint64_t restUs, restTicks, restCount, reads;
static void rest(unsigned us)
{
    const uint64_t start = mach_absolute_time();
    IOSleep(us / 1000);
    restTicks += mach_absolute_time() - start;
    restUs += us / 1000 * 1000;
    restCount++;
}

// The controller's line, sm8250.dtsi mmc@8804000: GIC_SPI 204, level. It carries only what the signal enable register lets through.
extern "C" __attribute__((weak)) bool tb371fc_interrupt_attach(unsigned, bool, void (*)(void *), void *) {return false;}   // SharedInterrupts.cpp has the real one
static constexpr unsigned kSdcc2Spi = 204;
static constexpr uint32_t kSignals = 0x08804038, kStatus = 0x08804030, kEnds = 0xffff8002u;   // transfer complete, any error
static volatile bool ended;
static unsigned lostEnds;

static void transferEnded(void *)
{
    store(kSignals, 4, 0);   // the status bit stays for the reader
    ended = true;
    thread_wakeup(const_cast<bool *>(&ended));
}

static void expectEnd(sdcc2_host *)
{
    ended = false;
    store(kSignals, 4, kEnds);
}

static void waitEnd(sdcc2_host *host)
{
    const uint64_t start = mach_absolute_time();
    assert_wait_timeout(const_cast<bool *>(&ended), THREAD_UNINT, 100, NSEC_PER_MSEC);
    if (ended) clear_wait(current_thread(), THREAD_AWAKENED);
    thread_block(THREAD_CONTINUE_NULL);
    restTicks += mach_absolute_time() - start;
    restCount++;
    if (ended) return;
    store(kSignals, 4, 0);
    if (!(load(kStatus, 4) & kEnds) || ++lostEnds < 3) return;
    host->wait_end = nullptr;   // the transfer had ended and nobody said so: back to sleeping and asking
    IOLog("RouteA SDCC2: no interrupts, polling\n");
}

static void useDma()
{
    uint32_t off = 0;
    if (PE_parse_boot_argn("sdcc2-pio", &off, sizeof off) && off) return;
    dmaMemory = OSSharedPtr<IOBufferMemoryDescriptor>(IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIOMemoryPhysicallyContiguous | kIODirectionInOut, SDCC2_DMA_BYTES, ~0xfffULL), OSNoRetain);
    if (!dmaMemory) return;
    IOByteCount length = 0;
    const uint64_t physical = dmaMemory->getPhysicalSegment(0, &length, kIOMemoryMapperNone);
    if (!physical || length < SDCC2_DMA_BYTES || !apps_smmu_bypass_stream(kSdcc2Stream)) return;
    sdcc2Host.dma_physical = physical;
    sdcc2Host.dma_sync = sync;
    sdcc2Host.sleep_us = rest;
    uint32_t poll = 0;
    store(kSignals, 4, 0);
    if (!(PE_parse_boot_argn("sdcc2-poll", &poll, sizeof poll) && poll) && tb371fc_interrupt_attach(kSdcc2Spi, false, transferEnded, nullptr)) {
        sdcc2Host.expect_end = expectEnd;
        sdcc2Host.wait_end = waitEnd;
    }
    sdcc2Host.dma_area = static_cast<uint8_t *>(dmaMemory->getBytesNoCopy());
}

/* Bounded SM8250 cmd-db (0x80860000) + Apps RSC DRV2 (0x18220000) VRM active-set
 * rail enable for SDCC2 (ldoc9 vmmc 2960 mV + ldoc6 vqmmc 2960 mV, HPM=7).
 * Real TB371FC Linux kexec leaves both rails OFF; if cmd-db magic is absent
 * (e.g. QEMU without rpmh-profile=reference), return silently and let sdcc2_init run.
 */
static uint16_t cdb_le16(uintptr_t base, uint32_t off)
{
    uint32_t b0 = *(volatile uint8_t *)(base + off);
    uint32_t b1 = *(volatile uint8_t *)(base + off + 1u);
    return (uint16_t)(b0 | (b1 << 8));
}

static uint32_t cdb_le32(uintptr_t base, uint32_t off)
{
    return (uint32_t)cdb_le16(base, off) |
           ((uint32_t)cdb_le16(base, off + 2u) << 16);
}

static bool cdb_name_eq(uintptr_t entry, const char *name)
{
    for (unsigned k = 0; k < 8u; ++k) {
        uint8_t c = *(volatile uint8_t *)(entry + k);
        uint8_t n = (uint8_t)name[k];
        if (c != n) return false;
        if (n == 0u) return true;
    }
    return name[8] == '\0';
}

static bool cdb_lookup_addr(uintptr_t db, const char *name, uint32_t *addr_out)
{
    const uint32_t kCmdDbSize = 0x20000u;
    const uint32_t kCmdDbMagic = 0x0c0330dbu;
    const uint32_t kDataOff = 144u;
    const uint16_t kSlvVrm = 4u;
    if (!db || !name || name[0] == '\0' || !addr_out) return false;
    if (cdb_le32(db, 4u) != kCmdDbMagic) return false;
    for (unsigned s = 0; s < 8u; ++s) {
        uint32_t ho = 8u + s * 16u;
        uint16_t slv = cdb_le16(db, ho);
        uint16_t hdr_off = cdb_le16(db, ho + 2u);
        uint16_t cnt = cdb_le16(db, ho + 6u);
        if (!slv) break;
        uint32_t base = kDataOff + (uint32_t)hdr_off;
        if (base > kCmdDbSize || (uint32_t)cnt * 24u > kCmdDbSize - base) return false;
        if (slv != kSlvVrm) continue;
        for (uint32_t i = 0; i < cnt; ++i) {
            uint32_t eo = base + i * 24u;
            if (!cdb_name_eq(db + eo, name)) continue;
            uint32_t addr = cdb_le32(db, eo + 16u);
            if (addr == 0u) return false;
            *addr_out = addr;
            return true;
        }
    }
    return false;
}

static inline uint32_t rsc_r32(uintptr_t base, uint32_t off)
{
    uint32_t v = *(volatile uint32_t *)(base + off);
    __asm__ volatile("dmb osh" ::: "memory");
    return v;
}

static inline void rsc_w32(uintptr_t base, uint32_t off, uint32_t val)
{
    __asm__ volatile("dmb osh" ::: "memory");
    *(volatile uint32_t *)(base + off) = val;
}

static int rpmh_amc_write(uintptr_t rsc, uint32_t addr, uint32_t data)
{
    const uint32_t kTcsBase = 0x0d00u;
    const uint32_t kTcsStride = 0x02a0u;
    const uint32_t kCmdBase = 0x0030u;
    const uint32_t kMsgWrite8 = 0x00010108u;
    const uint32_t kAmcEnable = (1u << 16);
    const uint32_t kAmcTrigger = (1u << 24);
    unsigned tcs = 0xffu;
    for (unsigned t = 0; t < 2u; ++t) {
        if ((rsc_r32(rsc, kTcsBase + t * kTcsStride + 0x18u) & 1u) != 0u) { tcs = t; break; }
    }
    if (tcs == 0xffu) return EBUSY;
    uint32_t tb = kTcsBase + tcs * kTcsStride;
    uint32_t bit = 1u << tcs;
    rsc_w32(rsc, kTcsBase + 0x08u, bit);
    rsc_w32(rsc, kTcsBase + 0x00u, rsc_r32(rsc, kTcsBase + 0x00u) | bit);
    rsc_w32(rsc, tb + 0x14u, kAmcEnable);
    rsc_w32(rsc, tb + 0x10u, 1u);
    rsc_w32(rsc, tb + kCmdBase + 0x00u, kMsgWrite8);
    rsc_w32(rsc, tb + kCmdBase + 0x04u, addr);
    rsc_w32(rsc, tb + kCmdBase + 0x08u, data);
    rsc_w32(rsc, tb + 0x1cu, 1u);
    rsc_w32(rsc, tb + 0x14u, kAmcEnable | kAmcTrigger);
    for (unsigned p = 0; p < 50000u; ++p) {
        if ((rsc_r32(rsc, tb + 0x18u) & 1u) != 0u && (rsc_r32(rsc, kTcsBase + 0x04u) & bit)) {
            rsc_w32(rsc, kTcsBase + 0x08u, bit);
            rsc_w32(rsc, tb + 0x1cu, 0u);
            rsc_w32(rsc, tb + 0x14u, 0u);
            return 0;
        }
        IODelay(2);
    }
    rsc_w32(rsc, kTcsBase + 0x08u, bit);
    rsc_w32(rsc, tb + 0x1cu, 0u);
    rsc_w32(rsc, tb + 0x14u, 0u);
    return ETIMEDOUT;
}

static bool sdcc2_rails(uint32_t (&addrs)[2], OSSharedPtr<IOMemoryMap> &rsc_map)
{
    IODeviceMemory *cdb_mem = IODeviceMemory::withRange(0x80860000ULL, 0x20000ULL);
    if (!cdb_mem) return false;
    OSSharedPtr<IOMemoryMap> cdb_map(cdb_mem->map(kIOMapAnywhere | kIOMapInhibitCache), OSNoRetain);
    cdb_mem->release();
    if (!cdb_map) return false;
    uintptr_t db = cdb_map->getVirtualAddress();
    if (!cdb_lookup_addr(db, "ldoc9", &addrs[0]) || !cdb_lookup_addr(db, "ldoc6", &addrs[1])) return false;
    IODeviceMemory *rsc_mem = IODeviceMemory::withRange(0x18220000ULL, 0x10000ULL);
    if (!rsc_mem) return false;
    rsc_map = OSSharedPtr<IOMemoryMap>(rsc_mem->map(kIOMapAnywhere | kIOMapInhibitCache), OSNoRetain);
    rsc_mem->release();
    return bool(rsc_map);
}

// Resolve these once. The final platform halt runs after normal allocation,
// scheduler and interrupt services may have stopped.
static uint32_t railAddress[2];
static OSSharedPtr<IOMemoryMap> railMapping;
static uintptr_t railBase;

static int releaseRails()
{
    if (!railBase) {
        boot_progress_stage("RouteA SDCC2: no RPMh mapping for release\n");
        return ENODEV;
    }
    // Remove the card supply and then the I/O supply, as sdhci-msm does.
    // Even when the first vote fails, try the other one with the bus isolated.
    const int card = rpmh_amc_write(railBase, railAddress[0] + 4u, 0u);
    const int io = rpmh_amc_write(railBase, railAddress[1] + 4u, 0u);
    if (card) boot_progress_stage("RouteA SDCC2: ldoc9 release failed\n");
    if (io) boot_progress_stage("RouteA SDCC2: ldoc6 release failed\n");
    return card ? card : io;
}

static int enableRails()
{
    for (uint32_t addr : railAddress) {
        int error = rpmh_amc_write(railBase, addr, 2960u);
        if (!error) error = rpmh_amc_write(railBase, addr + 8u, 7u);
        if (!error) error = rpmh_amc_write(railBase, addr + 4u, 1u);
        if (error) {
            (void)releaseRails();
            return error;
        }
    }
    IOSleep(20);
    return 0;
}

static int io_1v8(sdcc2_host *)
{
    return railBase ? rpmh_amc_write(railBase, railAddress[1], 1800u) : ENODEV;
}

static int stopFailedProbe()
{
    // Touching SDHCI after a failed GCC clock start can stall the bus.
    if (sdcc2Host.flags & SDCC2_HOST_ACCESSIBLE) {
        store(0x0880402c, 2, 0);
        store(0x08804029, 1, 0);
    }
    sdcc2_isolate(&sdcc2Host);
    return railBase ? releaseRails() : 0;
}

// The IOLock serializes normal transfers. The final halt must never try to
// acquire it: its owner may already have been stopped on another processor.
static constexpr unsigned kReady = 1, kInFlight = 2, kStopping = 4;
static unsigned transportState;

static bool publishTransport()
{
    unsigned expected = 0;
    return __atomic_compare_exchange_n(&transportState, &expected, kReady, false,
                                       __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

static bool beginOperation()
{
    unsigned expected = kReady;
    return __atomic_compare_exchange_n(&transportState, &expected, kReady | kInFlight, false,
                                       __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

static void endOperation()
{
    __atomic_fetch_and(&transportState, ~kInFlight, __ATOMIC_RELEASE);
}
} // namespace

extern "C" int RouteASdcc2Open(uint64_t *sectors)
{
    static const char compat_full[] = "lenovo,tb371fc\0qcom,sm8250";
    static const char compat_fl[] = "lenovo,tb371fc-first-light\0qcom,sm8250";
    DTEntry board;
    const void *property = nullptr;
    unsigned length = 0;
    if (SecureDTLookupEntry(nullptr, "/", &board) != kSuccess ||
        SecureDTGetProperty(board, "compatible", &property, &length) != kSuccess ||
        !property) return ENODEV;
    bool ok = (length == sizeof(compat_full) && memcmp(property, compat_full, length) == 0) ||
              (length == sizeof(compat_fl) && memcmp(property, compat_fl, length) == 0);
    if (!ok) return ENODEV;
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
    uint32_t slow = 0;
    if (PE_parse_boot_argn("sdcc2-default-speed", &slow, sizeof slow) && slow) sdcc2Host.flags |= SDCC2_HOST_DEFAULT_SPEED;
    uint32_t uhs = 0;
    if (PE_parse_boot_argn("sdcc2-uhs", &uhs, sizeof uhs) && uhs == 1) sdcc2Host.io_1v8 = io_1v8;
    boot_progress_stage("sdcc2 rails");
    if (sdcc2_rails(railAddress, railMapping)) {
        railBase = railMapping->getVirtualAddress();
        sdcc2_isolate(&sdcc2Host);
        int power = releaseRails();
        if (power) return power;
        IOSleep(100);
        power = enableRails();
        if (power) return power;
    }
    int error = sdcc2_init(&sdcc2Host);
    // The loader's kernel used the card at 1.8 V, a state that only a loss of power ends.
    for (unsigned again = 0; error && again < 3; ++again) {
        if (sdcc2Host.flags & SDCC2_HOST_ACCESSIBLE) {
            IOLog("RouteA SDCC2: start failed at CMD%u: %d, status %x present %x response %x silent %u; power cycle\n", sdcc2Host.last_command,
                  error, load(0x08804030, 4), load(0x08804024, 4), load(0x08804010, 4), sdcc2Host.silent_commands);
        } else {
            IOLog("RouteA SDCC2: clock or reset failed: %d\n", error);
        }
        sdcc2Host.io_1v8 = nullptr;   // 3 V from here on
        int power = stopFailedProbe();
        if (power) return power;
        if (railBase) {
            IOSleep(100);
            power = enableRails();
            if (power) return power;
        }
        error = sdcc2_init(&sdcc2Host);
    }
    if (!error) useDma();
    IOLog("RouteA SDCC2: %s, %s%s, %u commands without a completion bit\n", error ? "no card" : !(sdcc2Host.flags & SDCC2_HOST_HIGH_SPEED) ? "19.2 MHz" : sdcc2Host.flags & SDCC2_HOST_1V8 ? "100 MHz" : "50 MHz",
          sdcc2Host.dma_area ? "ADMA2" : "data port", sdcc2Host.wait_end ? " with interrupt" : "", sdcc2Host.silent_commands);
    if (!error) {
        const uint64_t capacity = sdcc2Host.sectors;
        if (!publishTransport()) return ENODEV;  // halt won the race with open
        *sectors = capacity;
    } else {
        (void)stopFailedProbe();
    }
    return error;
}

extern "C" int RouteASdcc2Read(void *, uint64_t offset, void *dst, size_t bytes)
{
    if (!lock) return ENODEV;
    IOLockLock(lock);
    if (!beginOperation()) {
        IOLockUnlock(lock);
        return ENODEV;
    }
    uint64_t start = mach_absolute_time(), ns = 0;
    int error = sdcc2_read(&sdcc2Host, offset, dst, bytes);
    absolutetime_to_nanoseconds(mach_absolute_time() - start, &ns);
    /* One line per 8 MiB: tells a slow card from a stopped system. */
    readBytes += bytes; readNs += ns; reads++;
    uint64_t slept = 0;
    absolutetime_to_nanoseconds(restTicks, &slept);
    const uint64_t count = reads, sleeps = restCount, asked = restUs / 1000;
    bool report = error || (readBytes >> 23) != ((readBytes - bytes) >> 23);
    uint64_t total = readBytes, ms = readNs / 1000000;
    uint32_t flags = (sdcc2Host.flags & ~SDCC2_HOST_ACCESSIBLE) | (sdcc2Host.dma_area ? 16u : 0u);
    endOperation();
    IOLockUnlock(lock);
    if (report) IOLog("RouteA SDCC2: %llu KiB read in %llu ms, %llu reads, %llu sleeps of %llu ms took %llu ms, flags %u, error %d\n",
                      total >> 10, ms, count, sleeps, asked, slept / 1000000, flags, error);
    return error;
}

// Only the partition that carries this name for this purpose, and only when it holds an APFS container already: nothing is formatted here.
extern "C" int RouteASdcc2OpenData(const struct route_a_ufs_slice *root, uint64_t *first, uint64_t *count)
{
    if (!lock || !root) return ENODEV;
    auto *block = static_cast<uint8_t *>(IOMallocData(4096));
    if (!block) return ENOMEM;
    int error = sdcc2_data_partition(RouteASdcc2Read, nullptr, root, block, first, count);
    if (!error) error = RouteASdcc2Read(nullptr, *first * 512, block, 4096);
    if (!error && memcmp(block + 32, "NXSB", 4)) error = EFTYPE;
    IOFreeData(block, 4096);
    IOLockLock(lock);
    if (!beginOperation()) {
        IOLockUnlock(lock);
        return ENODEV;
    }
    if (!error && !sdcc2Host.dma_area) error = ENOTSUP;
    if (!error) {
        sdcc2Host.write_first = *first;
        sdcc2Host.write_count = *count;
    }
    endOperation();
    IOLockUnlock(lock);
    if (error) IOLog("RouteA SDCC2: no data partition: %d\n", error);
    else IOLog("RouteA SDCC2: data partition at %llu, %llu sectors, writable\n", *first, *count);
    return error;
}

static uint64_t writtenBytes, writtenTicks, writeErrors; /* under lock */
extern "C" int RouteASdcc2Write(uint64_t offset, const void *src, size_t bytes)
{
    if (!lock) return ENODEV;
    IOLockLock(lock);
    if (!beginOperation()) {
        IOLockUnlock(lock);
        return ENODEV;
    }
    const uint64_t start = mach_absolute_time(), before = writtenBytes;
    const int error = sdcc2_write(&sdcc2Host, offset, src, bytes);
    writtenTicks += mach_absolute_time() - start;
    if (error) writeErrors++; else writtenBytes += bytes;
    const uint64_t total = writtenBytes, errors = writeErrors;
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(writtenTicks, &ns);
    endOperation();
    IOLockUnlock(lock);
    if (error || (total >> 24) != (before >> 24)) IOLog("RouteA SDCC2: %llu KiB written in %llu ms, %llu errors, last %d\n", total >> 10, ns / 1000000, errors, error);
    return error;
}

extern "C" int RouteASdcc2Shutdown(void)
{
    const unsigned previous = __atomic_fetch_or(&transportState, kStopping, __ATOMIC_ACQ_REL);
    if (!(previous & kReady) || (previous & kStopping)) return 0;
    for (unsigned i = 0; i < 10000; ++i) {
        if (!(__atomic_load_n(&transportState, __ATOMIC_ACQUIRE) & kInFlight)) {
            const int error = sdcc2_shutdown(&sdcc2Host, releaseRails);
            // The normal logging queues may have stopped. Use the bounded
            // first-light console after the controller's power acknowledgement.
            boot_progress_stage(error ? "RouteA SDCC2: shutdown incomplete\n" :
                                        "RouteA SDCC2: shutdown isolated, ldoc9 and ldoc6 votes released\n");
            return error;
        }
        IODelay(10);
    }
    boot_progress_stage("RouteA SDCC2: shutdown busy, keeping power\n");
    return EBUSY;  // leave a transfer on a halted CPU powered
}
