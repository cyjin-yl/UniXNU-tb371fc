// SPDX-License-Identifier: BSD-2-Clause-Patent
// /dev/tb371fc-microphone: what the two microphones hear, 48 kHz, 16 bit, two channels, while a program has it open; closed, they have no
// supply. One program at a time. A program that reads too late loses sound, never gets old sound twice. The ioctl is that of /dev/tb371fc-sound.
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <libkern/c++/OSSharedPtr.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/uio.h>

#include "../Tb371fcInput/Tb371fcEngine.h"
#include "Microphone.h"
#include "Rpmh.h"
#include "Sound.h"
#include "SoundHost.h"

namespace {
constexpr uint64_t kBlocks[MIC_BLOCKS] = {0x03370000, 0x03220000, 0x03230000, 0x033c0000, 0x03550000};      // sm8250.dtsi
constexpr uint64_t kSizes[MIC_BLOCKS] = {0x1000, 0x1000, 0x2000, 0x3000, 0xb000};
constexpr uint64_t kReset = 0x0f500000 + 32 * kPin;                                              // gpio32, tile "south"

IOLock *lock;
OSSharedPtr<IOBufferMemoryDescriptor> memory;
Window blocks[MIC_BLOCKS], resetLine;
bool nowhere, busy;
uint32_t taken, offset;                                                 // periods that have been read, and bytes of the next one
uint64_t since;
volatile uint32_t sequence, seenPeriods;
volatile uint64_t seenAt;

uint32_t readBlock(void *, enum microphone_block block, uint32_t at) {return blocks[block].read(at);}
void writeBlock(void *, enum microphone_block block, uint32_t at, uint32_t value) {blocks[block].write(at, value);}
void setReset(void *, bool on) {
    resetLine.write(4, on ? 0 : 2);                                     // a low level resets
    resetLine.write(0, 1u << 9 | 7u << 6);                              // 16 mA
}
void rest(void *, uint32_t microseconds) {microseconds < 1000 ? IODelay(microseconds) : IOSleep((microseconds + 999) / 1000);}
constexpr struct microphone_io io = {nullptr, readBlock, writeBlock, setReset, rest};

// As in SoundHost.cpp: without the DSP the time passes and the microphones hear nothing.
uint32_t filled() {
    if (!nowhere) return record_filled();
    uint64_t passed = 0;
    if (since) absolutetime_to_nanoseconds(mach_absolute_time() - since, &passed);
    const uint64_t periods = passed * 3 / 62500 / SOUND_FRAMES;
    return periods < taken + SOUND_PERIODS ? uint32_t(periods) : taken + SOUND_PERIODS;
}

int prepare() {
    if (nowhere) return 0;
    if (const int error = sound_host_prepare()) return error;
    if (!memory) {
        memory = OSSharedPtr<IOBufferMemoryDescriptor>(IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
            IOOptionBits(kIODirectionInOut) | IOOptionBits(kIOMemoryPhysicallyContiguous) | IOOptionBits(kIOMapWriteCombineCache),
            SOUND_PERIODS * RECORD_PERIOD_BYTES, 0xffffff000ull), OSNoRetain);
        if (!memory || memory->prepare() != kIOReturnSuccess) {memory.reset(); return ENOMEM;}
        (void)rpmh_regulator_on("smpa4", 1800);                         // on in any case, half of the board lives from it
    }
    for (unsigned i = 0; i < MIC_BLOCKS; ++i) if (!blocks[i].base && !blocks[i].map(kBlocks[i], kSizes[i])) return ENXIO;
    return resetLine.base || resetLine.map(kReset, kPin) ? 0 : ENXIO;
}

void leave() {
    if (nowhere) return;
    record_close();
    if (record_clocks_run()) microphone_stop(&io);
    (void)record_clocks(false);
}

int openMicrophone(dev_t, int, int, struct proc *) {
    IOLockLock(lock);
    int error = busy ? EBUSY : prepare();
    const char *step = "";
    if (!error) {
        taken = offset = 0;
        if (!nowhere) {
            step = "clocks";
            error = record_clocks(true);
            if (!error) {step = "DSP"; error = record_open(memory->getPhysicalSegment(0, nullptr) | uint64_t(kSoundStream & 0xf) << 32);}
            if (!error) {step = "codec"; error = microphone_start(&io);}
            if (!error) {step = "start"; error = record_run();}
            if (error) leave();
        }
    }
    if (!error) {
        __atomic_add_fetch(&sequence, 1, __ATOMIC_ACQ_REL);
        seenPeriods = 0;
        seenAt = 0;
        since = mach_absolute_time();
        __atomic_add_fetch(&sequence, 1, __ATOMIC_RELEASE);
        busy = true;
    }
    IOLockUnlock(lock);
    if (error && error != EBUSY) IOLog("MICROPHONE: not opened, %s: error %d\n", step, error);
    return error;
}

int closeMicrophone(dev_t, int, int, struct proc *) {
    IOLockLock(lock);
    leave();
    since = 0;
    busy = false;
    IOLockUnlock(lock);
    return 0;
}

int readMicrophone(dev_t, struct uio *uio, int) {
    static char quiet[RECORD_PERIOD_BYTES];
    int error = 0;
    IOLockLock(lock);
    while (!error && uio_resid(uio) > 0) {
        for (unsigned waited = 0; filled() == taken && !error; ++waited) {
            if (waited == 500) error = EIO;
            IOSleep(1);
        }
        if (error) break;
        const user_ssize_t left = RECORD_PERIOD_BYTES - offset;
        const int part = int(uio_resid(uio) < left ? uio_resid(uio) : left);
        __asm__ volatile("dsb sy" ::: "memory");
        char *const from = nowhere ? quiet : static_cast<char *>(memory->getBytesNoCopy()) + taken % SOUND_PERIODS * RECORD_PERIOD_BYTES;
        error = uiomove(from + offset, part, uio);
        if (error) break;
        offset += uint32_t(part);
        if (offset == RECORD_PERIOD_BYTES) {
            if (!nowhere) error = record_again(taken);
            ++taken;
            offset = 0;
        }
    }
    IOLockUnlock(lock);
    return error;
}

int controlMicrophone(dev_t, u_long command, caddr_t data, int, struct proc *) {
    if (command != TB371FC_SOUND_POSITION) return ENOTTY;
    auto *position = reinterpret_cast<struct tb371fc_sound_position *>(data);
    uint32_t before;
    do {
        while ((before = __atomic_load_n(&sequence, __ATOMIC_ACQUIRE)) & 1) IODelay(1);
        position->frames = uint64_t(seenPeriods) * SOUND_FRAMES;
        position->time = seenAt;
        __asm__ volatile("dmb sy" ::: "memory");
    } while (before != __atomic_load_n(&sequence, __ATOMIC_RELAXED));
    return 0;
}

const struct cdevsw device = {
    .d_open = openMicrophone, .d_close = closeMicrophone, .d_read = readMicrophone, .d_write = eno_rdwrt, .d_ioctl = controlMicrophone,
    .d_stop = eno_stop, .d_reset = eno_reset, .d_ttys = nullptr, .d_select = eno_select, .d_mmap = eno_mmap, .d_strategy = eno_strat,
    .d_reserved_1 = eno_getc, .d_reserved_2 = eno_putc, .d_type = 0,
};
} // namespace

void microphone_host_start(bool without) {
    if (lock) return;
    nowhere = without;
    lock = IOLockAlloc();
    const int major = lock ? cdevsw_add(-1, &device) : -1;
    if (major < 0 || !devfs_make_node(makedev(major, 0), DEVFS_CHAR, 0, 0, 0666, "tb371fc-microphone")) IOLog("MICROPHONE: no device\n");
}

// From the thread that polls the DSP, each time.
void microphone_host_watch(void) {
    if (!__atomic_load_n(&busy, __ATOMIC_ACQUIRE)) return;
    const uint32_t now = filled();
    if (now == seenPeriods) return;
    __atomic_add_fetch(&sequence, 1, __ATOMIC_ACQ_REL);
    seenPeriods = now;
    seenAt = mach_absolute_time();
    __atomic_add_fetch(&sequence, 1, __ATOMIC_RELEASE);
}
