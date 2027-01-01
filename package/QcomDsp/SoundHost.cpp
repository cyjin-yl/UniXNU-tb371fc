// SPDX-License-Identifier: BSD-2-Clause-Patent
// /dev/tb371fc-sound: what is written there (48 kHz, 16 bit, stereo) plays. One program at a time. An ioctl says how far the DSP has come and
// when it was there, which is the clock that macOS's sound server needs. The amplifiers are switched by amplifier_start() and _stop().
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <libkern/c++/OSSharedPtr.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/uio.h>

#include "Sound.h"
#include "SoundHost.h"

extern "C" vm_offset_t ml_io_map(vm_offset_t physical, vm_size_t size);
extern "C" bool boot_progress_smmu_bypass(uint32_t stream, uint32_t attributes);
__attribute__((weak)) bool boot_progress_smmu_bypass(uint32_t, uint32_t) {return false;}

namespace {
constexpr uint32_t kAhead = 4;                                          // periods that wait in the DSP: 43 ms
constexpr uint32_t kInput = SOUND_FRAMES * 4;                           // a period as it is written: two channels

IOLock *lock, *asking, *preparing;
OSSharedPtr<IOBufferMemoryDescriptor> memory;
bool ready, common, busy, failed;
uint32_t written, filled;
int16_t input[SOUND_FRAMES * 2];
// The last period that came back, and when. Written by the thread that polls the DSP.
volatile uint32_t sequence, seenPeriods;
volatile uint64_t seenAt;

// Boot-arg tb371fc-dsp=8, for tests of macOS's sound on a machine without the DSP, such as QEMU: the device is there and keeps time by the
// machine's clock, and what is written is only counted.
bool nowhere;
uint64_t since;
uint32_t played() {
    if (!nowhere) return sound_played();
    uint64_t passed = 0;
    if (since) absolutetime_to_nanoseconds(mach_absolute_time() - since, &passed);
    const uint64_t periods = passed * 3 / 62500 / SOUND_FRAMES;           // 48000 frames in 10^9 ns
    return periods < written ? uint32_t(periods) : written;
}
void keepTime(void *, wait_result_t) {
    for (;; IOSleep(since ? 1 : 20)) sound_host_watch();
}

// The four lines of the primary TDM port, and no pull: pinctrl-sm8250.c, tile "west".
void pins() {
    const uintptr_t west = ml_io_map(0x0f100000 + 138 * 0x1000, 4 * 0x1000);
    for (unsigned i = 0; west && i < 4; ++i) *reinterpret_cast<volatile uint32_t *>(west + i * 0x1000) = 1u << 2 | 3u << 6;
}

int prepare() {
    if (ready || nowhere) return 0;
    if (const int error = sound_host_prepare()) return error;
    if (!memory) {
        memory = OSSharedPtr<IOBufferMemoryDescriptor>(IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
            IOOptionBits(kIODirectionInOut) | IOOptionBits(kIOMemoryPhysicallyContiguous) | IOOptionBits(kIOMapWriteCombineCache),
            SOUND_PERIODS * SOUND_PERIOD_BYTES, 0xffffff000ull), OSNoRetain);
        if (!memory || memory->prepare() != kIOReturnSuccess) {memory.reset(); return ENOMEM;}
    }
    pins();
    ready = true;
    return 0;
}

// Two channels become four: left and right for each pair of amplifiers.
int play() {
    while (written - played() >= kAhead) {
        static uint32_t last, waited;
        const uint32_t now = played();
        if (now != last) {last = now; waited = 0;}
        if (++waited > 1000) {waited = 0; return EIO;}
        IOSleep(1);
    }
    if (nowhere) {++written; filled = 0; return 0;}
    int16_t *const to = static_cast<int16_t *>(memory->getBytesNoCopy()) + written % SOUND_PERIODS * (SOUND_PERIOD_BYTES / 2);
    for (unsigned i = 0; i < SOUND_FRAMES; ++i) {
        to[i * 4] = to[i * 4 + 2] = input[i * 2];
        to[i * 4 + 1] = to[i * 4 + 3] = input[i * 2 + 1];
    }
    __asm__ volatile("dsb sy" ::: "memory");
    const int error = sound_write(written);
    if (!error) ++written;
    filled = 0;
    return error;
}

int openSound(dev_t, int, int, struct proc *) {
    IOLockLock(lock);
    int error = busy ? EBUSY : prepare();
    if (!error && nowhere) {
        written = filled = seenPeriods = 0;
        seenAt = since = 0;
        for (unsigned i = 0; i < TB371FC_SOUND_LEAD / SOUND_FRAMES; ++i) (void)play();
        since = mach_absolute_time();
        busy = true;
        failed = false;
        IOLockUnlock(lock);
        return 0;
    }
    if (!error) error = sound_open(memory->getPhysicalSegment(0, nullptr) | uint64_t(kSoundStream & 0xf) << 32);
    if (!error) {
        written = filled = 0;
        seenPeriods = 0;
        seenAt = 0;
        bzero(input, sizeof(input));
        for (unsigned i = 0; !error && i < TB371FC_SOUND_LEAD / SOUND_FRAMES; ++i) error = play();
        if (!error) error = sound_run();
        if (!error && amplifier_start()) error = EIO;
        if (error) {amplifier_stop(); sound_close();}
    }
    busy = busy || !error;
    failed = false;
    IOLockUnlock(lock);
    if (error && error != EBUSY) IOLog("SOUND: not opened, error %d\n", error);
    return error;
}

int closeSound(dev_t, int, int, struct proc *) {
    IOLockLock(lock);
    if (filled && !failed) {
        bzero(reinterpret_cast<uint8_t *>(input) + filled, kInput - filled);
        (void)play();
    }
    for (unsigned i = 0; !failed && i < 200 && played() != written; ++i) IOSleep(1);
    if (!nowhere) {
        amplifier_stop();
        sound_close();
    }
    since = 0;
    busy = false;
    IOLockUnlock(lock);
    return 0;
}

int writeSound(dev_t, struct uio *uio, int) {
    int error = 0;
    IOLockLock(lock);
    while (!error && uio_resid(uio) > 0) {
        const int part = int(uio_resid(uio) < user_ssize_t(kInput - filled) ? uio_resid(uio) : user_ssize_t(kInput - filled));
        error = failed ? EIO : uiomove(reinterpret_cast<char *>(input) + filled, part, uio);
        if (error) break;
        filled += uint32_t(part);
        if (filled == kInput && (error = play())) failed = true;
    }
    IOLockUnlock(lock);
    return error;
}

int controlSound(dev_t, u_long command, caddr_t data, int, struct proc *) {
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
    .d_open = openSound, .d_close = closeSound, .d_read = eno_rdwrt, .d_write = writeSound, .d_ioctl = controlSound,
    .d_stop = eno_stop, .d_reset = eno_reset, .d_ttys = nullptr, .d_select = eno_select, .d_mmap = eno_mmap, .d_strategy = eno_strat,
    .d_reserved_1 = eno_getc, .d_reserved_2 = eno_putc, .d_type = 0,
};
} // namespace

int sound_host_prepare(void) {
    IOLockLock(preparing);
    int error = common ? 0 : sound_offered() ? sound_wait_ready() : ENXIO;
    if (!error && !common) {
        common = boot_progress_smmu_bypass(kSoundStream, 0);
        if (!common) {IOLog("SOUND: no context bank of the SMMU\n"); error = ENOSPC;}
    }
    IOLockUnlock(preparing);
    return error;
}
void sound_host_ask(bool begin) {begin ? IOLockLock(asking) : IOLockUnlock(asking);}

// When the ADSP offers its sound channel.
void sound_host_start(void) {
    if (lock) return;
    asking = IOLockAlloc();
    preparing = IOLockAlloc();
    lock = IOLockAlloc();
    const int major = lock ? cdevsw_add(-1, &device) : -1;
    if (major < 0 || !devfs_make_node(makedev(major, 0), DEVFS_CHAR, 0, 0, 0666, "tb371fc-sound")) IOLog("SOUND: no device\n");
    microphone_host_start(nowhere);
}

// From the thread that polls the DSP, each time.
void sound_host_watch(void) {
    microphone_host_watch();
    const uint32_t now = played();
    if (now == seenPeriods) return;
    __atomic_add_fetch(&sequence, 1, __ATOMIC_ACQ_REL);
    seenPeriods = now;
    seenAt = mach_absolute_time();
    __atomic_add_fetch(&sequence, 1, __ATOMIC_RELEASE);
}

void sound_host_start_nowhere(void) {
    thread_t thread;
    nowhere = true;
    sound_host_start();
    if (kernel_thread_start(keepTime, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
    IOLog("SOUND: a device without speakers and microphones, for tests\n");
}
