// SPDX-License-Identifier: BSD-2-Clause-Patent
// The sensor DSP for programs, both devices for root only:
// /dev/fastrpc-sdsp has the ioctls of Linux's fastrpc driver that hexagonrpcd uses; that program serves the DSP its files.
// /dev/tb371fc-router is the DSP's channel IPCRTR as it is: each read and each write is one message of the QRTR protocol. What Linux has in
// net/qrtr is up to the program that opens it.
// One program at a time for each.
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSSharedPtr.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/systm.h>
#include <sys/uio.h>

#include "Fastrpc.h"
#include "SensorsHost.h"

extern "C" bool boot_progress_smmu_bypass(uint32_t stream, uint32_t attributes);
__attribute__((weak)) bool boot_progress_smmu_bypass(uint32_t, uint32_t) {return false;}

namespace {
constexpr uint32_t kStream = 0x541, kSession = 1;                        // sm8250.dtsi, slpi's compute-cb@1
constexpr uint32_t kCalls = 8, kGiven = 8, kClient = 1;
constexpr uint32_t kMessage = 4096, kWaiting = 64;                       // of the router

using Memory = OSSharedPtr<IOBufferMemoryDescriptor>;
Memory shared(uint64_t size) {
    Memory memory(IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
        IOOptionBits(kIODirectionInOut) | IOOptionBits(kIOMemoryPhysicallyContiguous) | IOOptionBits(kIOMapWriteCombineCache), size, 0xffffc000ull),
        OSNoRetain);
    if (memory && memory->prepare() != kIOReturnSuccess) memory.reset();
    if (memory) bzero(memory->getBytesNoCopy(), size);
    return memory;
}
uint64_t place(const Memory &memory) {return memory->getPhysicalSegment(0, nullptr) | uint64_t(kSession) << 32;}

IOLock *lock;
bool lost;

// A call keeps its memory until the DSP has answered, also when the program that waited for it is gone.
struct Call {
    enum {Free, Waits, Answered, Left} state;
    uint64_t context;
    int32_t result;
    Memory memory;
} calls[kCalls];
dsp_channel *rpc;
bool rpcOpen;
uint32_t domain;
uint64_t number;
Memory given[kGiven];                                                    // what the DSP asked for more; it keeps it until the program leaves

void answered(void *, dsp_channel *, const void *data, uint32_t size) {
    fastrpc_answer answer;
    if (size < 12) return;
    memcpy(&answer, data, 12);
    IOLockLock(lock);
    for (Call &call : calls) if (call.state != Call::Free && call.context == (answer.context & ~0xffull)) {
        call.result = answer.result;
        if (call.state == Call::Left) {call.memory.reset(); call.state = Call::Free;}
        else {call.state = Call::Answered; IOLockWakeup(lock, &call, false);}
    }
    IOLockUnlock(lock);
}

// `copy` moves the contents of buffer i: in with true, out with false.
template <typename Copy> int invoke(uint32_t handle, uint32_t sc, const uint64_t *lengths, Copy copy) {
    uint64_t offsets[FASTRPC_BUFFERS];
    const uint64_t size = fastrpc_layout(sc, lengths, offsets);
    if (!size) return EINVAL;
    Memory memory = shared(size);
    if (!memory) return ENOMEM;
    uint8_t *const bytes = static_cast<uint8_t *>(memory->getBytesNoCopy());
    fastrpc_describe(bytes, place(memory), sc, lengths, offsets);
    int error = 0;
    const uint32_t in = FASTRPC_IN(sc), all = in + FASTRPC_OUT(sc);
    for (uint32_t i = 0; !error && i < in; ++i) if (lengths[i]) error = copy(i, bytes + offsets[i], true);
    if (error) return error;

    fastrpc_message message = {handle == FASTRPC_KERNEL ? 0 : int32_t(kClient), 1, 0, handle, sc, place(memory), size};
    Call *mine = nullptr;
    IOLockLock(lock);
    if (lost) error = EPIPE;
    for (Call &call : calls) if (!error && !mine && call.state == Call::Free) mine = &call;
    if (!error && !mine) error = EBUSY;
    if (mine) {
        mine->state = Call::Waits;
        mine->context = ++number << 16 | uint64_t(mine - calls + 1) << 8;
        mine->memory = memory;
        message.context = mine->context | domain;
    }
    IOLockUnlock(lock);
    if (error) return error;
    __asm__ volatile("dsb sy" ::: "memory");
    error = dsp_send(rpc, &message, sizeof(message));

    IOLockLock(lock);
    if (error) {mine->memory.reset(); mine->state = Call::Free; IOLockUnlock(lock); return error;}
    // A listener waits here for the DSP's next wish, so there is no time limit; a signal ends it.
    while (mine->state == Call::Waits && !lost && !error)
        if (IOLockSleep(lock, mine, THREAD_ABORTSAFE) != THREAD_AWAKENED) error = EINTR;
    if (mine->state == Call::Answered) {
        error = 0;
        mine->memory.reset();
        mine->state = Call::Free;
    } else {
        mine->state = Call::Left;
        if (!error) error = EPIPE;
    }
    const int32_t result = mine->result;
    IOLockUnlock(lock);
    if (error) return error;
    __asm__ volatile("dsb sy" ::: "memory");
    for (uint32_t i = in; !error && i < all; ++i) if (lengths[i]) error = copy(i, bytes + offsets[i], false);
    // The DSP's own numbers do not fit an errno. As a negative one hexagonrpcd would not know them either: it reports and stops.
    if (!error && result) {IOLog("SENSORS: handle %u call 0x%x: the DSP says 0x%x\n", handle, sc, result); error = EIO;}
    return error;
}
int kernelCall(uint32_t sc, void *const *buffers, const uint64_t *lengths) {
    return invoke(FASTRPC_KERNEL, sc, lengths, [&](uint32_t i, uint8_t *at, bool in) {
        in ? memcpy(at, buffers[i], lengths[i]) : memcpy(buffers[i], at, lengths[i]);
        return 0;
    });
}
int member(uint32_t method) {                                            // the program joins or leaves its protection domain
    int32_t client = kClient;
    void *buffers[] = {&client};
    const uint64_t lengths[] = {sizeof(client)};
    return kernelCall(FASTRPC_CALL(method, 1, 0), buffers, lengths);
}
int give(fastrpc_req_mmap *wish) {
    if (wish->flags != 0x1000 || wish->vaddrin || !wish->size || wish->size > 4u << 20) return EINVAL;
    Memory *room = nullptr;
    for (Memory &one : given) if (!one && !room) room = &one;
    if (!room) return ENOMEM;
    Memory memory = shared((wish->size + 0xfff) & ~0xfffull);
    if (!memory) return ENOMEM;
    struct {int32_t client; uint32_t flags; uint64_t address; int32_t bytes;} message = {kClient, wish->flags, 0, 16};
    struct {uint64_t address, size;} page = {place(memory), memory->getLength()};
    uint64_t answer = 0;
    void *buffers[] = {&message, &page, &answer};
    const uint64_t lengths[] = {sizeof(message), sizeof(page), sizeof(answer)};
    *room = memory;                                                      // also after an error: the DSP may have it
    const int error = kernelCall(FASTRPC_CALL(FASTRPC_MMAP, 2, 1), buffers, lengths);
    if (!error) wish->vaddrout = answer;
    return error;
}

int openRpc(dev_t, int, int, struct proc *) {
    static bool seen;
    IOLockLock(lock);
    int error = rpcOpen ? EBUSY : lost || !rpc ? ENXIO : 0;
    if (!error) rpcOpen = true;
    IOLockUnlock(lock);
    if (error) return error;
    if (!seen && !(seen = boot_progress_smmu_bypass(kStream, 0))) {
        IOLog("SENSORS: no context bank of the SMMU\n");
        rpcOpen = false;
        return ENOSPC;
    }
    domain = FASTRPC_ROOT;
    return 0;
}
int closeRpc(dev_t, int, int, struct proc *) {
    const int error = lost ? 0 : member(FASTRPC_RELEASE);
    IOLockLock(lock);
    if (error) IOLog("SENSORS: the DSP does not let go, error %d; its memory stays\n", error);
    else for (Memory &one : given) one.reset();
    rpcOpen = false;
    IOLockUnlock(lock);
    return 0;
}
int controlRpc(dev_t, u_long command, caddr_t data, int, struct proc *) {
    switch (command) {
    case FASTRPC_IOCTL_INIT_ATTACH_SNS: case FASTRPC_IOCTL_INIT_ATTACH:
        domain = command == FASTRPC_IOCTL_INIT_ATTACH ? FASTRPC_ROOT : FASTRPC_SENSORS;
        return member(FASTRPC_ATTACH);
    case FASTRPC_IOCTL_MMAP: return give(reinterpret_cast<fastrpc_req_mmap *>(data));
    case FASTRPC_IOCTL_MUNMAP: return 0;                                 // given back when the program leaves
    case FASTRPC_IOCTL_INVOKE: break;
    default: return ENOTTY;
    }
    const auto *wish = reinterpret_cast<const fastrpc_invoke *>(data);
    const uint32_t count = FASTRPC_IN(wish->sc) + FASTRPC_OUT(wish->sc);
    fastrpc_invoke_args args[FASTRPC_BUFFERS];
    uint64_t lengths[FASTRPC_BUFFERS];
    if (wish->handle == FASTRPC_KERNEL) return EPERM;
    if (count > FASTRPC_BUFFERS) return EINVAL;
    if (count) if (const int error = copyin(user_addr_t(wish->args), args, count * sizeof(args[0]))) return error;
    for (uint32_t i = 0; i < count; ++i) lengths[i] = args[i].length;
    return invoke(wish->handle, wish->sc, lengths, [&](uint32_t i, uint8_t *at, bool in) {
        return in ? copyin(user_addr_t(args[i].ptr), at, lengths[i]) : copyout(at, user_addr_t(args[i].ptr), lengths[i]);
    });
}

// ---- The router's messages ----
struct Letter {uint32_t size; uint8_t bytes[kMessage];} *letters;
dsp_channel *router;
bool routerOpen;
uint32_t arrived, taken;

void letter(void *, dsp_channel *, const void *data, uint32_t size) {
    IOLockLock(lock);
    if (size <= kMessage && arrived - taken < kWaiting) {
        // Those from before the first program count as well: the DSP says hello and names its services once.
        Letter &to = letters[arrived++ % kWaiting];
        to.size = size;
        memcpy(to.bytes, data, size);
        IOLockWakeup(lock, &letters, false);
    } else IOLog("SENSORS: a message of %u bytes is lost\n", size);
    IOLockUnlock(lock);
}
int openRouter(dev_t, int, int, struct proc *) {
    IOLockLock(lock);
    const int error = routerOpen ? EBUSY : lost || !router ? ENXIO : 0;
    if (!error) routerOpen = true;
    IOLockUnlock(lock);
    return error;
}
int closeRouter(dev_t, int, int, struct proc *) {
    IOLockLock(lock);
    routerOpen = false;
    IOLockUnlock(lock);
    return 0;
}
int readRouter(dev_t, struct uio *uio, int) {
    int error = 0;
    IOLockLock(lock);
    while (!error && taken == arrived)
        error = lost ? EPIPE : IOLockSleep(lock, &letters, THREAD_ABORTSAFE) == THREAD_AWAKENED ? 0 : EINTR;
    if (!error) {
        const Letter &from = letters[taken % kWaiting];
        if (uio_resid(uio) < user_ssize_t(from.size)) error = EMSGSIZE;
        else {error = uiomove(reinterpret_cast<const char *>(from.bytes), int(from.size), uio); ++taken;}
    }
    IOLockUnlock(lock);
    return error;
}
int writeRouter(dev_t, struct uio *uio, int) {
    const user_ssize_t size = uio_resid(uio);
    if (size <= 0 || size > user_ssize_t(kMessage)) return EMSGSIZE;
    void *copy = dsp_host_alloc(size_t(size));
    if (!copy) return ENOMEM;
    int error = uiomove(static_cast<char *>(copy), int(size), uio);
    if (!error) error = lost ? EPIPE : dsp_send(router, copy, uint32_t(size));
    dsp_host_free(copy, size_t(size));
    return error;
}

constexpr struct cdevsw table(open_close_fcn_t *open, open_close_fcn_t *close, read_write_fcn_t *read, read_write_fcn_t *write, ioctl_fcn_t *control) {
    return {.d_open = open, .d_close = close, .d_read = read, .d_write = write, .d_ioctl = control, .d_stop = eno_stop, .d_reset = eno_reset,
            .d_ttys = nullptr, .d_select = eno_select, .d_mmap = eno_mmap, .d_strategy = eno_strat, .d_reserved_1 = eno_getc,
            .d_reserved_2 = eno_putc, .d_type = 0};
}
const struct cdevsw rpcDevice = table(openRpc, closeRpc, eno_rdwrt, eno_rdwrt, controlRpc);
const struct cdevsw routerDevice = table(openRouter, closeRouter, readRouter, writeRouter, eno_ioctl);
void device(const struct cdevsw *what, const char *name) {
    const int major = cdevsw_add(-1, what);
    if (major < 0 || !devfs_make_node(makedev(major, 0), DEVFS_CHAR, 0, 0, 0600, "%s", name)) IOLog("SENSORS: no /dev/%s\n", name);
}
} // namespace

dsp_receive_t sensors_offer(void *, dsp_channel *channel, const char *name, void **receiver) {
    *receiver = nullptr;
    if (!lock) lock = IOLockAlloc();
    if (!lock) return nullptr;
    if (!strcmp(name, FASTRPC_CHANNEL)) {
        if (!rpc) device(&rpcDevice, "fastrpc-sdsp");
        rpc = channel;
        return answered;
    }
    if (!strcmp(name, "IPCRTR")) {
        if (!letters) letters = static_cast<Letter *>(dsp_host_alloc(sizeof(Letter) * kWaiting));
        if (!letters) return nullptr;
        if (!router) device(&routerDevice, "tb371fc-router");
        router = channel;
        return letter;
    }
    return nullptr;
}

void sensors_lost(void) {
    if (!lock) return;
    IOLockLock(lock);
    lost = true;
    for (Call &call : calls) IOLockWakeup(lock, &call, false);
    IOLockWakeup(lock, &letters, false);
    IOLockUnlock(lock);
}
