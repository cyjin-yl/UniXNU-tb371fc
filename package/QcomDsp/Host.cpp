// SPDX-License-Identifier: BSD-2-Clause-Patent
// Starts the tablet's DSPs and keeps their channels, boot-arg tb371fc-dsp: 1 the ADSP (sound), 2 the SLPI (sensors), 3 both. As Linux's
// qcom_q6v5_pas.c: their supplies, a word to the always-on processor, the signed image through the secure world, then the DSP's own signals.
// Everything is looked at by one thread; the DSPs' interrupts are not used yet.
#include <stdarg.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <kern/kalloc.h>
#include <kern/startup.h>
#include <libkern/c++/OSSharedPtr.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>

#include "../RootFile/RootFile.h"
#include "../Tb371fcCpu/SharedInterrupts.h"
#include "Dsp.h"
#include "QcomScm.h"
#include "Rpmh.h"
#include "SensorsHost.h"
#include "Sound.h"
#include "SoundHost.h"

extern uint64_t vm_first_phys, vm_last_phys;
extern "C" struct vnode *rootvnode;
extern "C" vm_offset_t ml_io_map(vm_offset_t physical, vm_size_t size);
extern "C" int vsnprintf(char *, size_t, const char *, va_list);

namespace {
constexpr uint64_t kSmem = 0x80900000, kSmemSize = 0x200000;            // sm8250.dtsi smem_mem
constexpr uint64_t kSmemLock = 0x1f40000 + 3 * 0x1000;                  // tcsr_mutex 3
constexpr uint64_t kIpcc = 0x408000, kAoss = 0xc300000;
constexpr uint32_t kAop = 0;                                            // IPCC_CLIENT_AOP

struct Dsp {
    const char *name, *file, *image;
    uint32_t pas, ipcc;
    uint64_t base, size;
    dsp_config config;
    dsp *talk;
    bool ready, handed, lost;
};
dsp_receive_t offered(void *, dsp_channel *channel, const char *name, void **receiver) {
    if (strcmp(name, SOUND_CHANNEL)) return nullptr;
    sound_host_start();
    return sound_offer(channel, receiver);
}

Dsp dsps[] = {
    {"adsp", ROOT_FILE_FIRMWARE "qcom/sm8250/lenovo/tb371fc/adsp.mbn", "adsp", 1, 3, 0x8a100000, 0x1d00000,
     {"adsp", 2, 443, 429, offered, &dsps[0]}, nullptr, false, false, false},
    {"slpi", ROOT_FILE_FIRMWARE "qcom/sm8250/lenovo/tb371fc/slpi.mbn", "slpi", 12, 4, 0x88c00000, 0x1500000,
     {"slpi", 3, 481, 430, sensors_offer, &dsps[1]}, nullptr, false, false, false},
};
volatile uint32_t *ipcc, *hwlock, *aoss;
dsp_memory memory;
IOLock *sending;

volatile uint32_t *registers(uint64_t at, uint32_t size) {return reinterpret_cast<volatile uint32_t *>(ml_io_map(at, size));}
void barrier() {__asm__ volatile("dsb sy" ::: "memory");}
// Memory that a DSP uses as well: never cached here.
OSSharedPtr<IOMemoryMap> shared(uint64_t at, uint64_t size) {
    OSSharedPtr<IOMemoryMap> map;
    if (at + size > vm_first_phys && at < vm_last_phys) return map;       // it must not be memory that XNU hands out
    if (IODeviceMemory *m = IODeviceMemory::withRange(at, size)) {
        map = OSSharedPtr<IOMemoryMap>(m->map(kIOMapAnywhere | kIOMapWriteCombineCache), OSNoRetain);
        m->release();
    }
    return map;
}

// What a DSP rings with (qcom-ipcc.c): the handler takes every signal, the thread below looks at the queues.
constexpr unsigned kIpccSpi = 229;                                      // sm8250.dtsi mailbox@408000, level
constexpr unsigned kRingId = 0x10 / 4, kRingEnable = 0x14 / 4, kRingClear = 0x1c / 4;
volatile uint32_t rung;
void ring(void *) {
    for (unsigned i = 0; i < 64; ++i) {
        const uint32_t id = ipcc[kRingId];
        if (id == 0xffffffff) break;
        ipcc[kRingClear] = id;
    }
    rung = rung + 1;
    thread_wakeup(const_cast<uint32_t *>(&rung));
}
// Until a DSP rings, or that long. An interrupt that never came is not relied on.
void waitForRing(uint32_t &seen, unsigned milliseconds) {
    if (!rung && milliseconds > 5) milliseconds = 5;
    assert_wait_timeout(const_cast<uint32_t *>(&rung), THREAD_UNINT, milliseconds, NSEC_PER_MSEC);
    if (rung != seen) clear_wait(current_thread(), THREAD_AWAKENED);
    thread_block(THREAD_CONTINUE_NULL);
    seen = rung;
}

// The always-on processor's mailbox (qcom_aoss.c, OpenBSD's qcaoss.c): it wants to know when a DSP starts.
bool aossWait(unsigned reg, uint32_t value) {
    for (unsigned i = 0; i < 1000; ++i, IOSleep(1)) if (aoss[reg] == value) return true;
    return false;
}
void aossRing() {barrier(); ipcc[3] = kAop << 16; barrier();}
int aossSay(const char *text, uint32_t size) {
    static bool open;
    constexpr uint32_t up = 0xffff;
    if (!open) {
        if (aoss[0] != 0x4d41494c || aoss[1] != 1 || !aoss[13]) return ENODEV;
        aoss[4] = aoss[3];
        aoss[9] = up; aossRing();
        if (!aossWait(10, up)) return ETIMEDOUT;
        aoss[11] = up; aossRing();
        if (!aossWait(5, up)) return ETIMEDOUT;
        aoss[6] = up; aossRing();
        if (!aossWait(12, up)) return ETIMEDOUT;
        open = true;
    }
    const uint32_t box = aoss[14] / 4;
    if ((size & 3) || size + 4 > aoss[13] || aoss[14] + size + 4 > 0x400) return EINVAL;
    for (uint32_t i = 0; i < size; i += 4) {uint32_t word; memcpy(&word, text + i, 4); aoss[box + 1 + i / 4] = word;}
    aoss[box] = size;
    aossRing();
    if (aossWait(box, 0)) return 0;
    aoss[box] = 0;
    return ETIMEDOUT;
}

// The image (qcom_mdt_loader.c): its headers and hashes for the secure world, its segments into the DSP's memory.
int load(const Dsp &dsp, const uint8_t *file, size_t size) {
    struct Header {uint32_t type, offset, virt, phys, filesz, memsz, flags, align;};
    uint32_t at;
    uint16_t entry, count;
    if (size < 52 || memcmp(file, "\177ELF\1", 5)) return ENOEXEC;
    memcpy(&at, file + 28, 4); memcpy(&entry, file + 42, 2); memcpy(&count, file + 44, 2);
    if (entry != sizeof(Header) || count < 2 || count > 64 || at > size || at + size_t(count) * sizeof(Header) > size) return ENOEXEC;
    auto header = [&](unsigned i) {Header h; memcpy(&h, file + at + i * sizeof(Header), sizeof(h)); return h;};
    auto hashes = [](const Header &h) {return (h.flags >> 24 & 7) == 2;};
    auto loads = [&](const Header &h) {return h.type == 1 && !hashes(h) && h.memsz;};
    unsigned hash = 0;
    uint64_t low = ~0ull, high = 0;
    bool moves = false;
    for (unsigned i = 0; i < count; ++i) {
        const Header h = header(i);
        if (!hash && i && hashes(h)) hash = i;
        if (!loads(h)) continue;
        moves |= h.flags >> 27 & 1;
        if (h.phys < low) low = h.phys;
        if (((uint64_t(h.phys) + h.memsz + 0xfff) & ~0xfffull) > high) high = (uint64_t(h.phys) + h.memsz + 0xfff) & ~0xfffull;
    }
    const Header first = header(0), table = header(hash);
    if (!hash || first.type == 1 || low >= high || high - low > dsp.size || (!moves && (low < dsp.base || high > dsp.base + dsp.size))
        || first.filesz > size || table.offset > size || table.filesz > size - table.offset) return ENOEXEC;
    const size_t bytes = (size_t(first.filesz) + table.filesz + 0xfff) & ~size_t(0xfff);
    auto metadata = OSSharedPtr<IOBufferMemoryDescriptor>(IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
        IOOptionBits(kIODirectionInOut) | IOOptionBits(kIOMemoryPhysicallyContiguous) | IOOptionBits(kIOMapWriteCombineCache), bytes, 0xfffffff000ull),
        OSNoRetain);
    if (!metadata || metadata->prepare() != kIOReturnSuccess) return ENOMEM;
    uint8_t *copy = static_cast<uint8_t *>(metadata->getBytesNoCopy());
    memcpy(copy, file, first.filesz);
    memcpy(copy + first.filesz, file + table.offset, table.filesz);
    barrier();
    ScmRes done = scmInitImage(dsp.pas, metadata->getPhysicalSegment(0, nullptr));
    IOLog("DSP %s: image %lld/%llu, %u segments, %llu KiB\n", dsp.name, done.a0, done.a1, count, (high - low) >> 10);
    if (done.a0 || done.a1) return EAUTH;
    done = scmMemory(dsp.pas, dsp.base, high - low);
    if (done.a0 || done.a1) return EACCES;
    {
        OSSharedPtr<IOMemoryMap> map = shared(dsp.base, dsp.size);
        if (!map) return ENOMEM;
        uint8_t *region = reinterpret_cast<uint8_t *>(map->getVirtualAddress());
        const uint64_t base = moves ? low : dsp.base;
        for (unsigned i = 0; i < count; ++i) {
            const Header h = header(i);
            if (!loads(h)) continue;
            // A segment without contents may name a place behind the end of the file: the last one of the tablet's ADSP does.
            if (h.filesz > h.memsz || (h.filesz && (h.offset > size || h.filesz > size - h.offset)) || h.phys - base + h.memsz > dsp.size) return ENOEXEC;
            if (h.filesz) memcpy(region + (h.phys - base), file + h.offset, h.filesz);
            bzero(region + (h.phys - base) + h.filesz, h.memsz - h.filesz);
        }
        barrier();
    }       // this view is gone before the secure world takes the memory
    done = scmStart(dsp.pas);
    IOLog("DSP %s: start %lld/%llu\n", dsp.name, done.a0, done.a1);
    if (done.a0 || done.a1) {(void)scmStop(dsp.pas); return EAUTH;}
    metadata->complete();
    return 0;
}

int start(Dsp &dsp) {
    void *file = nullptr;
    size_t size = 0;
    int error = root_file_read(dsp.file, 32u << 20, &file, &size);
    if (error) return error;
    dsp.talk = dsp_create(&memory, &dsp.config, &dsp);
    if (!dsp.talk) error = ENOMEM;
    if (!error) {
        // As on Linux it is only a warning when a vote or the word to the always-on processor fails: the DSP then says so itself.
        (void)rpmh_level("lcx.lvl", 384);
        (void)rpmh_level("lmx.lvl", 384);
        char text[64] = {};
        snprintf(text, sizeof(text), "{class: image, res: load_state, name: %s, val: on}", dsp.image);
        const int said = aossSay(text, sizeof(text));
        if (said) IOLog("DSP %s: always-on processor: error %d\n", dsp.name, said);
        error = load(dsp, static_cast<const uint8_t *>(file), size);
    }
    root_file_free(file, size);
    return error;
}

void watch(Dsp &dsp) {
    const uint32_t signals = dsp_signals(dsp.talk);
    if (!dsp.ready && signals & DSP_READY) {dsp.ready = true; IOLog("DSP %s: runs\n", dsp.name);}
    if (!dsp.lost && signals & DSP_FATAL) {
        dsp.lost = true;
        uint32_t length = 0;
        const char *why = static_cast<const char *>(dsp_memory_get(&memory, dsp.config.processor, dsp.config.processor == 2 ? 423 : 424, &length));
        IOLog("DSP %s: stopped by itself: %.*s\n", dsp.name, why ? int(length < 200 ? length : 200) : 0, why ? why : "");
        if (dsp.config.processor == 3) sensors_lost();
    }
    if (!dsp.handed && signals & DSP_HANDOVER) dsp.handed = true;
}

void run(void *, wait_result_t) {
    uint32_t wanted = 0;
    PE_parse_boot_argn("tb371fc-dsp", &wanted, sizeof(wanted));
    while (!rootvnode) IOSleep(200);
    if (wanted == 8) {sound_host_start_nowhere(); return;}
    sending = IOLockAlloc();
    ipcc = registers(kIpcc, 0x1000);
    hwlock = registers(kSmemLock, 0x1000);
    aoss = registers(kAoss, 0x400);
    static OSSharedPtr<IOMemoryMap> map;
    map = shared(kSmem, kSmemSize);
    if (!sending || !ipcc || !hwlock || !aoss || !map) {IOLog("DSP: no registers or memory\n"); return;}
    const int error = dsp_memory_open(&memory, reinterpret_cast<void *>(map->getVirtualAddress()), kSmemSize, nullptr);
    if (error) {IOLog("DSP: the shared memory is not that of the boot loader, error %d\n", error); return;}
    const bool rings = tb371fc_interrupt_attach(kIpccSpi, false, ring, nullptr);
    if (!rings) IOLog("DSP: no interrupt, polling\n");
    for (unsigned i = 0; i < 2; ++i) {
        if (!(wanted >> i & 1)) continue;
        if (rings) {
            ipcc[kRingEnable] = dsps[i].ipcc << 16 | DSP_SIGNAL_GLINK;
            ipcc[kRingEnable] = dsps[i].ipcc << 16 | DSP_SIGNAL_SMP2P;
        }
        const int failed = start(dsps[i]);
        if (failed) {IOLog("DSP %s: not started, error %d\n", dsps[i].name, failed); dsps[i].talk = nullptr;}
    }
    bool votes = true;
    uint32_t seen = 0;
    for (unsigned quiet = 0;; quiet = quiet > 1000 ? quiet : quiet + 1) {
        bool all = true;
        for (Dsp &dsp : dsps) {
            if (!dsp.talk) continue;
            if (dsp_poll(dsp.talk)) quiet = 0;
            watch(dsp);
            if (sound_offered()) sound_host_watch();
            all &= dsp.handed;
        }
        if (votes && all && (dsps[0].talk || dsps[1].talk)) {           // from here on the DSPs vote for themselves
            votes = false;
            (void)rpmh_level("lcx.lvl", 0);
            (void)rpmh_level("lmx.lvl", 0);
        }
        // While sound runs, sound_host_watch() has the time of each period.
        if (rings) waitForRing(seen, quiet < 200 ? 1 : sound_offered() ? 5 : 100);
        else IOSleep(quiet < 200 ? 1 : 5);
    }
}
void dsp_start(void) {
    uint32_t wanted = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-dsp", &wanted, sizeof(wanted)) && ((wanted && wanted < 4) || wanted == 8)
        && kernel_thread_start(run, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, dsp_start);
}

void dsp_host_ring(void *host, uint32_t signal) {barrier(); ipcc[3] = static_cast<const Dsp *>(host)->ipcc << 16 | signal; barrier();}
bool dsp_host_lock(void *) {
    for (unsigned i = 0; i < 100000; ++i, delay(10)) {
        *hwlock = 1;
        barrier();
        if (*hwlock == 1) return true;
    }
    return false;
}
void dsp_host_unlock(void *) {barrier(); *hwlock = 0; barrier();}
void dsp_host_lock_sending(void *) {IOLockLock(sending);}
void dsp_host_unlock_sending(void *) {IOLockUnlock(sending);}
void dsp_host_sleep(uint32_t us) {us < 1000 ? IOSleep(1) : IOSleep(us / 1000);}
void *dsp_host_alloc(size_t size) {return kalloc_data(size, zalloc_flags_t(Z_WAITOK | Z_ZERO));}
void dsp_host_free(void *p, size_t size) {kfree_data(p, size);}
void dsp_host_log(const char *format, ...) {
    char line[200];
    va_list list;
    va_start(list, format);
    vsnprintf(line, sizeof(line), format, list);
    va_end(list);
    IOLog("%s", line);
}
