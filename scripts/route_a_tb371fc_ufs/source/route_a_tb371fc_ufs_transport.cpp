// SPDX-License-Identifier: BSD-2-Clause-Patent
// NativeUfs transport adaptation for the SM8250 board's explicitly selected
// read-only BSD root. The shared command/queue/SMMU code is pinned separately.
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <libkern/c++/OSSharedPtr.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <sys/errno.h>
#include <vm/vm_kern.h>
#include "route_a_tb371fc_ufs.h"

extern "C" {
volatile uint32_t route_a_ufs_state = 0; // 0 idle, 1 opening, 2 ready, 3 failed
volatile uint32_t route_a_ufs_stage = 0;
volatile uint32_t route_a_ufs_error = 0;
volatile uint32_t route_a_ufs_uic_result = 0xffffffff;
volatile uint64_t route_a_ufs_read_calls = 0;
volatile uint64_t route_a_ufs_read_bytes = 0;
}

namespace {
#include "RootTransportLayout.h"
#include "RootDiagnostics.h"
#include "TransferPoll.h"
#include "sm8250_smmu.h"
#include "sm8250_phy_values.inc"

struct UfsHost {
    OSSharedPtr<IOMemoryMap> hcMap, smmuMap, gccMap, phyMap;
    uintptr_t hc = 0, smmu = 0, cb = 0;
    IOBufferMemoryDescriptor *dma = nullptr;
    uint8_t *virt = nullptr;
    uint64_t phys = 0;
    IOLock *lock = nullptr;
    bool ready = false, poisoned = false;
};
static UfsHost gHost;
static UfsRootDiagnostics gRootDiagnostic;
static route_a_ufs_media gMedia;
static IOLock *gReadLock;
alignas(64) static uint8_t gReadScratch[4096];

static uint32_t read32(uintptr_t base, unsigned offset)
{
    uint32_t value = *reinterpret_cast<volatile uint32_t *>(base + offset);
    __asm__ volatile("dmb oshld" ::: "memory");
    return value;
}

static void write32(uintptr_t base, unsigned offset, uint32_t value)
{
    __asm__ volatile("dsb sy" ::: "memory");
    *reinterpret_cast<volatile uint32_t *>(base + offset) = value;
    __asm__ volatile("dsb sy" ::: "memory");
}

static uintptr_t mapPhys(uint64_t physical, uint64_t bytes,
                         OSSharedPtr<IOMemoryMap> &keep)
{
    IODeviceMemory *memory = IODeviceMemory::withRange(physical, bytes);
    if (!memory) return 0;
    keep = OSSharedPtr<IOMemoryMap>(
        memory->map(kIOMapAnywhere | kIOMapInhibitCache), OSNoRetain);
    memory->release();
    return keep ? static_cast<uintptr_t>(keep->getVirtualAddress()) : 0;
}

static bool waitRegister(uintptr_t base, unsigned offset, uint32_t mask,
                         uint32_t wanted, uint32_t timeoutUs)
{
    uint64_t deadline;
    clock_interval_to_deadline(timeoutUs, kMicrosecondScale, &deadline);
    do {
        if ((read32(base, offset) & mask) == wanted) return true;
        IODelay(10);
    } while (mach_absolute_time() < deadline);
    return false;
}

static IOReturn recordTransport(IOReturn result, uint32_t ocs)
{
    gRootDiagnostic.result = static_cast<uint32_t>(result);
    gRootDiagnostic.ocs = ocs;
    if (result != kIOReturnSuccess && gHost.hc) {
        gRootDiagnostic.hcs = read32(gHost.hc, 0x30);
        gRootDiagnostic.hce = read32(gHost.hc, 0x34);
        gRootDiagnostic.doorbell = read32(gHost.hc, 0x58);
        gRootDiagnostic.interrupt = read32(gHost.hc, 0x20);
        gRootDiagnostic.list = uint64_t(read32(gHost.hc, 0x50)) |
                              (uint64_t(read32(gHost.hc, 0x54)) << 32);
        gRootDiagnostic.runStop = read32(gHost.hc, 0x60);
        for (unsigned i = 0; i < 5; ++i)
            gRootDiagnostic.uic[i] = read32(gHost.hc, 0x38 + i * 4);
        if (gHost.smmu && gHost.cb) {
            gRootDiagnostic.gfsr = read32(gHost.smmu, 0x48);
            gRootDiagnostic.fsr = read32(gHost.cb, 0x58);
            gRootDiagnostic.fsyn = read32(gHost.cb, 0x68);
            gRootDiagnostic.far = uint64_t(read32(gHost.cb, 0x60)) |
                                  (uint64_t(read32(gHost.cb, 0x64)) << 32);
        }
    }
    return result;
}

static void cacheCivac(const void *start, size_t bytes)
{
    uintptr_t address = reinterpret_cast<uintptr_t>(start) & ~uintptr_t(63);
    uintptr_t end = reinterpret_cast<uintptr_t>(start) + bytes;
    for (; address < end; address += 64)
        __asm__ volatile("dc civac, %0" :: "r"(address) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

static void cacheInvalidate(const void *start, size_t bytes)
{
    __asm__ volatile("dsb sy" ::: "memory");
    uintptr_t address = reinterpret_cast<uintptr_t>(start);
    for (uintptr_t end = address + bytes; address < end; address += 64)
        __asm__ volatile("dc ivac, %0" :: "r"(address) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

static void hostWrite(unsigned offset, uint32_t value)
{
    write32(gHost.hc, offset, value);
}

#include "RootQueue.h"
#include "RootCommands.h"

static int asErrno(IOReturn result)
{
    if (result == kIOReturnSuccess) return 0;
    if (result == kIOReturnTimeout) return ETIMEDOUT;
    if (result == kIOReturnBusy) return EBUSY;
    if (result == kIOReturnBadArgument) return EINVAL;
    if (result == kIOReturnNoMemory) return ENOMEM;
    return EIO;
}

static bool selectedBoard()
{
    uint32_t selected = 0;
    char root[16] = {};
    if (!PE_parse_boot_argn("native-ufs-apfs-root", &selected, sizeof(selected)) ||
        selected != 1 || !PE_parse_boot_argn("rd", root, sizeof(root)) ||
        memcmp(root, "ufs0\0", 5) != 0) return false;
    DTEntry entry;
    const void *property = nullptr;
    unsigned length = 0;
    if (SecureDTLookupEntry(nullptr, "/", &entry) != kSuccess ||
        SecureDTGetProperty(entry, "compatible", &property, &length) != kSuccess ||
        !property || length > 4096) return false;
    const char *bytes = static_cast<const char *>(property);
    bool board = false, soc = false;
    for (unsigned at = 0; at < length;) {
        unsigned end = at;
        while (end < length && bytes[end]) ++end;
        if (end == length) return false;
        if (end - at == sizeof("lenovo,tb371fc") - 1 &&
            memcmp(bytes + at, "lenovo,tb371fc", sizeof("lenovo,tb371fc") - 1) == 0) board = true;
        if (end - at == sizeof("qcom,sm8250") - 1 &&
            memcmp(bytes + at, "qcom,sm8250", sizeof("qcom,sm8250") - 1) == 0) soc = true;
        at = end + 1;
    }
    return board && soc;
}

static int coldLink(const char **why)
{
    route_a_ufs_stage = 1;
    *why = "GCC mapping";
    uintptr_t gcc = mapPhys(0x00100000, 0x100000, gHost.gccMap);
    if (!gcc) return ENOMEM;
    // GDSCR SW_COLLAPSE is bit 0. Preserve the remaining power policy.
    write32(gcc, 0x77004, read32(gcc, 0x77004) & ~1U);
    *why = "GDSC power-on timeout";
    if (!waitRegister(gcc, 0x77004, 0x80000000U, 0x80000000U, 100000)) return ETIMEDOUT;
    static constexpr unsigned clocks[] = {0x77018, 0x77010, 0x770cc, 0x7705c, 0x7709c, 0x8c000};
    for (unsigned offset : clocks) {
        write32(gcc, offset, read32(gcc, offset) | 1U);
        *why = "UFS bus/reference clock timeout";
        if (!waitRegister(gcc, offset, 0x80000001U, 1, 100000)) return ETIMEDOUT;
    }
    route_a_ufs_stage = 2;
    *why = "HCI/PHY mapping";
    gHost.hc = mapPhys(0x01d84000, 0x3000, gHost.hcMap);
    uintptr_t phy = mapPhys(0x01d87000, 0x1000, gHost.phyMap);
    if (!gHost.hc || !phy) return ENOMEM;
    gRootDiagnostic.cap = read32(gHost.hc, 0);
    gRootDiagnostic.version = read32(gHost.hc, 8);
    if (gRootDiagnostic.version != 0x300) { *why = "unsupported UFSHCI version"; return ENODEV; }
    if (read32(gHost.hc, 0x58) || read32(gHost.hc, 0x78)) {
        *why = "existing UFS transfer/task owns controller"; return EBUSY;
    }
    if (read32(gHost.hc, 0x20) & kUfsFatalStatus) {
        *why = "existing UFS fatal status"; return EIO;
    }
    hostWrite(0x24, 0); // Polled transport; no UFS interrupt registration.
    hostWrite(0x18, 0); // AHIT disabled while taking ownership of the list.
    if (!(read32(gHost.hc, 0x34) & 1)) hostWrite(0x34, 1);
    *why = "controller-enable timeout";
    if (!waitRegister(gHost.hc, 0x34, 1, 1, 100000)) return ETIMEDOUT;
    route_a_ufs_stage = 3;
    if (!(read32(phy, 0xd80) & 1)) {
        if ((read32(phy, 0xc08) & 1) == 0 || (read32(phy, 0xc00) & 1)) {
            *why = "PHY is neither ready nor in cold reset"; return EBUSY;
        }
        write32(phy, 0xc04, read32(phy, 0xc04) | 1U);
        for (const auto &item : routeAUfsPhyValues) write32(phy, item.offset, item.value);
        write32(phy, 0xc08, read32(phy, 0xc08) & ~1U);
        write32(phy, 0xc00, read32(phy, 0xc00) | 1U);
        *why = "QMP PHY ready timeout";
        if (!waitRegister(phy, 0xd80, 1, 1, 100000)) return ETIMEDOUT;
    }
    static constexpr unsigned symbolClocks[] = {0x7701c, 0x77020, 0x770b8};
    for (unsigned offset : symbolClocks) {
        write32(gcc, offset, read32(gcc, offset) | 1U);
        *why = "UFS symbol clock timeout";
        if (!waitRegister(gcc, offset, 0x80000001U, 1, 100000)) return ETIMEDOUT;
    }
    route_a_ufs_stage = 4;
    if ((read32(gHost.hc, 0x30) & 0x0f) != 0x0f) {
        *why = "UIC command-ready timeout";
        if (!waitRegister(gHost.hc, 0x30, 8, 8, 100000)) return ETIMEDOUT;
        hostWrite(0x20, 1U << 10); // Only the preceding UIC completion bit.
        hostWrite(0x94, 0);
        hostWrite(0x98, 0);
        hostWrite(0x9c, 0);
        hostWrite(0x90, 0x16); // DME_LINK_STARTUP
        *why = "UIC link-startup timeout";
        if (!waitRegister(gHost.hc, 0x20, 1U << 10, 1U << 10, 1000000)) return ETIMEDOUT;
        route_a_ufs_uic_result = read32(gHost.hc, 0x98) & 0xff;
        if (route_a_ufs_uic_result) { *why = "UIC link-startup failed"; return EIO; }
        hostWrite(0x20, 1U << 10);
    } else {
        route_a_ufs_uic_result = 0;
    }
    *why = "UFS link/list readiness timeout";
    if (!waitRegister(gHost.hc, 0x30, 0x0f, 0x0f, 100000)) return ETIMEDOUT;
    return 0;
}

static int configureStream(uint16_t stream, const char **why)
{
    auto read = [](unsigned offset) { return read32(gHost.smmu, offset); };
    // Check this allocation even when an exclusive firmware context is reused.
    // SCTLR.M=0 is still bounded by the SMMU's input/intermediate/output widths.
    if (!ufsSmmuDmaAddressable(read(0x28), gHost.phys, kDmaBytes)) {
        *why = "DMA exceeds SMMU address width";
        return EOVERFLOW;
    }
    UfsSmmuReuse reuse = reuseUfsSmmuStream(stream, read);
    unsigned bank = reuse.bank;
    if (reuse.error) {
        UfsSmmuPlan plan = planUfsSmmu(stream, gHost.phys, kDmaBytes, read);
        if (plan.error) { *why = plan.error; return EBUSY; }
        UfsSmmuConfigDiagnostic diagnostic;
        const char *failure = configureUfsSmmu(plan, stream, read,
            [](unsigned offset, uint32_t value) { write32(gHost.smmu, offset, value); },
            &diagnostic);
        if (failure) {
            IOLog("TB371FC UFS SMMU sid=%x step=%s offset=%x expected=%x actual=%x\n",
                  stream, failure, diagnostic.offset, diagnostic.expected, diagnostic.actual);
            *why = failure;
            return EIO;
        }
        bank = plan.bank;
    }
    if (stream == 0xe0) {
        unsigned pages = 1U << (((read32(gHost.smmu, 0x24) >> 28) & 7) + 1);
        gHost.cb = gHost.smmu + (pages + bank) * 4096;
    }
    return 0;
}

static IOReturn initializeDevice()
{
    if (!hostClearUcd()) return kIOReturnNotReady;
    uint8_t *ucd = gHost.virt + kUcdOffset;
    ucd[0] = 0x16;
    ucd[3] = 1;
    ucd[5] = 0x81; // Standard write query.
    ucd[12] = 0x06; // SET_FLAG
    ucd[13] = 0x01; // fDeviceInit
    uint32_t ocs;
    IOReturn result = hostSubmit(0, 0, 1000000, &ocs);
    if (result != kIOReturnSuccess) return result;
    result = hostResponseHeader(0x36, 0, 1);
    if (result != kIOReturnSuccess) return result;
    const uint8_t *rsp = ucd + kRspOffset;
    if (rsp[10] || rsp[11]) return hostProtocolError(4);
    if (rsp[12] != 6 || rsp[13] != 1 || rsp[14] || rsp[15]) return hostProtocolError(5);
    if (rsp[6]) return kIOReturnIOError;
    uint64_t deadline;
    clock_interval_to_deadline(1000, kMillisecondScale, &deadline);
    do {
        uint32_t flag = 0;
        result = hostQueryRead(5, 1, &flag);
        if (result != kIOReturnSuccess) return result;
        if (flag == 0) return kIOReturnSuccess;
        if (flag != 1) return hostProtocolError(5);
        IOSleep(1);
    } while (mach_absolute_time() < deadline);
    gHost.poisoned = true;
    return kIOReturnTimeout;
}

static int openTransport(const char **why)
{
    int error = coldLink(why);
    if (error) return error;
    route_a_ufs_stage = 5;
    *why = "DMA and lock allocation";
    gHost.dma = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
        static_cast<IOOptionBits>(kIODirectionInOut) |
        static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous) |
        static_cast<IOOptionBits>(kIOMemoryMapperNone), kDmaBytes, 4096);
    gHost.lock = IOLockAlloc();
    gReadLock = IOLockAlloc();
    if (!gHost.dma || !gHost.lock || !gReadLock) return ENOMEM;
    gHost.virt = static_cast<uint8_t *>(gHost.dma->getBytesNoCopy());
    IOByteCount contiguous = 0;
    gHost.phys = gHost.dma->getPhysicalSegment(0, &contiguous, kIOMemoryMapperNone);
    gRootDiagnostic.dma = gHost.phys;
    gRootDiagnostic.contiguous = contiguous;
    if (!gHost.virt || !gHost.phys || (gHost.phys & 4095) || contiguous < kDmaBytes ||
        (!(read32(gHost.hc, 0) & 0x01000000) && gHost.phys + kDmaBytes > 0x100000000ULL)) {
        *why = "DMA address/contiguity"; return EIO;
    }
    bzero(gHost.virt, kDmaBytes);
    cacheCivac(gHost.virt, kDmaBytes);
    if (!hostStopQueue(why)) return EIO;
    route_a_ufs_stage = 6;
    *why = "SMMU mapping";
    gHost.smmu = mapPhys(0x15000000, kSm8250SmmuBytes, gHost.smmuMap);
    if (!gHost.smmu) return ENOMEM;
    auto smmuRead = [](unsigned offset) { return read32(gHost.smmu, offset); };
    UfsSmmuActivation activation = planUfsSmmuActivation(smmuRead);
    if (activation.error) { *why = activation.error; return EBUSY; }
    error = configureStream(0xe0, why);
    if (!error) error = configureStream(0x4e0, why);
    if (error) return error;
    const char *failure = activateUfsSmmu(activation, smmuRead,
        [](unsigned offset, uint32_t value) { write32(gHost.smmu, offset, value); },
        [](unsigned offset, uint32_t mask, uint32_t expected) {
            return waitRegister(gHost.smmu, offset, mask, expected, 100000);
        });
    if (failure) { *why = failure; return EIO; }
    if (!hostStartQueue(why)) return EIO;
    route_a_ufs_stage = 7;
    *why = "NOP transport exchange";
    error = asErrno(hostNop());
    if (error) return error;
    *why = "device initialization query";
    error = asErrno(initializeDevice());
    if (error) return error;
    uint32_t power = 0;
    *why = "power mode query";
    error = asErrno(hostQueryRead(3, 2, &power));
    if (error) return error;
    gRootDiagnostic.power = power;
    if ((power & 0xff) != 0x11) {
        uint8_t cdb[6] = {0x1b, 0, 0, 0, 0x10, 0};
        uint32_t status;
        *why = "device active power transition";
        error = asErrno(hostScsi(0xd0, cdb, sizeof(cdb), false, 0, 500000, &status));
        if (error) return error;
    }
    route_a_ufs_stage = 8;
    *why = "LUN 0 test-unit-ready";
    for (unsigned attempt = 0; attempt < 20; ++attempt) {
        uint8_t cdb[6] = {};
        uint32_t status;
        IOReturn result = hostScsi(0, cdb, sizeof(cdb), false, 0, 200000, &status);
        if (result == kIOReturnSuccess) { gHost.ready = true; break; }
        if (gHost.poisoned) return asErrno(result);
        IOSleep(10);
    }
    if (!gHost.ready) return EIO;
    UfsReadCapacity capacity;
    *why = "LUN 0 read-capacity";
    error = asErrno(hostReadCapacity(0, &capacity));
    if (error) return error;
    if (capacity.blockBytes != 4096) { *why = "unsupported logical UFS sector size"; return ENOTSUP; }
    if (capacity.lastLba == 0xffffffffU) { *why = "READ CAPACITY(16) required"; return EOVERFLOW; }
    gMedia.block_size = capacity.blockBytes;
    gMedia.lun = 0;
    gMedia.block_count = uint64_t(capacity.lastLba) + 1;
    gMedia.capacity_bytes = gMedia.block_count * gMedia.block_size;
    route_a_ufs_stage = 9;
    *why = "ready";
    IOLog("TB371FC UFS: LUN 0 ready, block=%u count=%llu DMA=%llx; read-only BSD root\n",
          gMedia.block_size, static_cast<unsigned long long>(gMedia.block_count),
          static_cast<unsigned long long>(gHost.phys));
    return 0;
}
} // namespace

extern "C" int RouteATb371fcUfsOpen(struct route_a_ufs_media *media)
{
    if (!media) return EINVAL;
    if (!selectedBoard()) return ENODEV;
    uint32_t expected = 0;
    if (__atomic_compare_exchange_n(&route_a_ufs_state, &expected, 1, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        const char *why = "not started";
        int error = openTransport(&why);
        route_a_ufs_error = error;
        if (error) {
            gHost.ready = false;
            IOLog("TB371FC UFS: open failed stage=%u errno=%d reason=%s OCS=%x SCSI=%x protocol=%u IS=%x\n",
                  route_a_ufs_stage, error, why, gRootDiagnostic.ocs,
                  gRootDiagnostic.scsi, gRootDiagnostic.protocol, gRootDiagnostic.interrupt);
        }
        __atomic_store_n(&route_a_ufs_state, error ? 3 : 2, __ATOMIC_RELEASE);
        if (error) return error;
    } else if (expected != 2) {
        return expected == 1 ? EBUSY : static_cast<int>(route_a_ufs_error);
    }
    *media = gMedia;
    return 0;
}

extern "C" int RouteATb371fcUfsRead(uint64_t offset, void *destination, size_t bytes)
{
    if (__atomic_load_n(&route_a_ufs_state, __ATOMIC_ACQUIRE) != 2) return ENXIO;
    if ((!destination && bytes) || (offset & 511) || (bytes & 511) ||
        offset > gMedia.capacity_bytes || bytes > gMedia.capacity_bytes - offset) return EINVAL;
    if (!bytes) return 0;
    IOLockLock(gReadLock);
    route_a_ufs_read_calls = route_a_ufs_read_calls + 1;
    uint8_t *output = static_cast<uint8_t *>(destination);
    size_t remaining = bytes;
    int error = 0;
    while (remaining) {
        uint64_t lba = offset / 4096;
        size_t within = offset & 4095;
        size_t amount;
        if (!within && remaining >= 4096) {
            uint32_t blocks = static_cast<uint32_t>(remaining / 4096 > kDataMax / 4096 ?
                                                    kDataMax / 4096 : remaining / 4096);
            amount = blocks * 4096;
            error = asErrno(hostRead4k(0, lba, blocks, output));
        } else {
            amount = remaining < 4096 - within ? remaining : 4096 - within;
            error = asErrno(hostRead4k(0, lba, 1, gReadScratch));
            if (!error) memcpy(output, gReadScratch + within, amount);
        }
        if (error) break;
        remaining -= amount;
        output += amount;
        offset += amount;
    }
    if (!error) route_a_ufs_read_bytes = route_a_ufs_read_bytes + bytes;
    else route_a_ufs_error = error;
    IOLockUnlock(gReadLock);
    return error;
}
