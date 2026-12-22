// SPDX-License-Identifier: BSD-2-Clause-Patent
// The N2 compute job from inside the kernel, through the user-client methods of NativeAdreno (`tb371fc-gpu-n2=<n>`):
//   1  the job as it is: every word and every guard byte of the output page is compared after its fence
//   2  as 1, then the same job with the output page mapped read-only for the GPU
//   3  as 1, then the same job with a descriptor table at an address that is not mapped
// In 2 and 3 the wait must time out, the fence must not advance and the page must stay as it was. The CP does not recover from
// such a fault and this driver has no reset, so each needs a boot of its own.
// The Rust encoder (drivers/a650-pm4) writes the commands here, at run time. This is a kernel client: it proves the driver's
// BO, IOVA, submit and fence path, not that a process can use it.
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOUserClient.h>
#include <pexpert/pexpert.h>
#include "NativeAdrenoABI.h"
#include "NativeAdrenoUserClient.h"
#include "GpuN2Test.h"
#include "a650_pm4_n2.h"

extern "C" void a650_pm4_panic(void) {panic("a650-pm4: the encoder stopped on its own check");}

namespace {
constexpr uint32_t kPage = 4096, kWords = kPage / 4, kFill = 0xa5a5a5a5u;
// The first window NativeAdreno gives to an ordinary process, so the guest client uses the same addresses.
constexpr uint64_t kBase = 0x60000000ull;
constexpr uint64_t kUnmapped = kBase + 0x100000;
enum {kOutput, kShader, kDescriptors, kCommands, kObjects};
enum {kReadOnlyOutput = 2, kUnmappedDescriptors = 3};

struct Object {
    uint64_t handle, iova;
    IOMemoryDescriptor *descriptor;
    IOMemoryMap *map;
    // The view is device memory: aligned 32-bit accesses only.
    volatile uint32_t *words;
};

IOReturn call(IOUserClient *client, uint32_t method, const void *in, void *out) {
    IOExternalMethodArguments a{};
    a.version = kIOExternalMethodArgumentsCurrentVersion;
    a.selector = method;
    a.structureInputSize = uint32_t(NativeAdrenoUserClient::inputSize(method));
    a.structureInput = a.structureInputSize ? in : nullptr;
    a.structureOutputSize = uint32_t(NativeAdrenoUserClient::outputSize(method));
    a.structureOutput = a.structureOutputSize ? out : nullptr;
    return client->externalMethod(method, &a, nullptr, nullptr, nullptr);
}

IOReturn create(IOUserClient *client, Object *o, uint64_t iova, uint32_t permissions) {
    NativeAdrenoAbiBoAlloc alloc{kPage, 12, 0};
    NativeAdrenoAbiBoAllocReply allocated{};
    IOReturn status = call(client, NativeAdrenoMethodBoAlloc, &alloc, &allocated);
    if (status) return status;
    o->handle = allocated.handle;
    o->iova = iova;
    NativeAdrenoAbiBoMap map{o->handle, iova, permissions, 0, 2, 0};
    NativeAdrenoAbiBoMapReply mapped{};
    status = call(client, NativeAdrenoMethodBoMap, &map, &mapped);
    if (status) return status;
    NativeAdrenoAbiBoCpuMap view{o->handle};
    NativeAdrenoAbiBoCpuMapReply token{};
    status = call(client, NativeAdrenoMethodBoCpuMap, &view, &token);
    if (status) return status;
    IOOptionBits options = 0;
    status = client->clientMemoryForType(token.token, &options, &o->descriptor);
    if (status) return status;
    o->map = o->descriptor->createMappingInTask(kernel_task, 0, options);
    if (!o->map) return kIOReturnNoMemory;
    o->words = reinterpret_cast<volatile uint32_t *>(o->map->getVirtualAddress());
    return kIOReturnSuccess;
}

void store(const Object &o, const uint32_t *words, uint32_t count) {
    for (uint32_t i = 0; i < count; ++i) o.words[i] = words[i];
}

// One job from open to close. `failure` is 0 or one of the two cases above.
bool run(IOService *service, unsigned failure) {
    const char *name = failure == kReadOnlyOutput ? "read-only output" : failure ? "unmapped descriptors" : "job";
    IOUserClient *client = nullptr;
    IOReturn status = service->newUserClient(kernel_task, nullptr, 0x4147, nullptr, &client);
    if (status || !client) {IOLog("TB GPU: N2 KERNEL %s: open %x\n", name, status); return false;}
    Object o[kObjects] = {};
    static a650_n2_job job;   // one test thread; too large for a kernel stack frame
    const char *stage = "objects";
    for (unsigned i = 0; !status && i < kObjects; ++i)
        status = create(client, &o[i], kBase + kPage * (i + 1), i == kOutput && failure != kReadOnlyOutput ? 3 : 1);
    uint32_t good = 0, guard = 0, changed = 0, first = 0;
    uint64_t fence = 0;
    IOReturn waited = kIOReturnNotReady;
    if (!status) {
        stage = "encode";
        const uint64_t table = failure == kUnmappedDescriptors ? kUnmapped : o[kDescriptors].iova;
        if (a650_n2_encode(o[kOutput].iova, o[kShader].iova, table, &job)) status = kIOReturnInternalError;
    }
    if (!status) {
        for (uint32_t i = 0; i < kWords; ++i) o[kOutput].words[i] = kFill;
        store(o[kShader], job.shader, sizeof job.shader / 4);
        store(o[kDescriptors], job.descriptors, sizeof job.descriptors / 4);
        store(o[kCommands], job.commands, job.command_dwords);
        __asm__ volatile("dsb sy" ::: "memory");
        stage = "submit";
        static NativeAdrenoAbiSubmit submit;
        submit = {};
        submit.buffer_count = 1;
        submit.buffers[0] = {o[kCommands].handle, o[kCommands].iova, job.command_dwords * 4ull};
        NativeAdrenoAbiSubmitReply reply{};
        status = call(client, NativeAdrenoMethodSubmit, &submit, &reply);
        fence = reply.fence;
    }
    if (!status) {
        stage = "result";
        NativeAdrenoAbiWaitFence wait{fence, 500000000ull};
        waited = call(client, NativeAdrenoMethodWaitFence, &wait, nullptr);
        __asm__ volatile("dsb sy" ::: "memory");
        constexpr uint32_t begin = A650_N2_OUTPUT_OFFSET / 4;
        for (uint32_t i = 0; i < kWords; ++i) {
            const uint32_t seen = o[kOutput].words[i];
            changed += seen != kFill;
            if (i < begin || i >= begin + A650_N2_OUTPUT_WORDS) guard += seen == kFill;
            else good += seen == a650_n2_expected(i - begin);
            if (i == begin) first = seen;
        }
    }
    const bool ok = !status && fence &&
        (failure ? waited == kIOReturnTimeout && !changed
                 : !waited && good == A650_N2_OUTPUT_WORDS && guard == kWords - A650_N2_OUTPUT_WORDS);
    IOLog("TB GPU: N2 KERNEL %s %s at %s: status %x fence %llu wait %x words %u/%u guard %u/%u changed %u first %u ib %u\n", name,
          ok ? "PASS" : "FAIL", stage, status, fence, waited, good, A650_N2_OUTPUT_WORDS, guard, kWords - A650_N2_OUTPUT_WORDS,
          changed, first, job.command_dwords);
    for (Object &each : o) {
        if (each.map) each.map->release();
        if (each.descriptor) each.descriptor->release();
    }
    const IOReturn closed = client->clientClose();
    // An outstanding job keeps its objects: the close must refuse to free what the GPU may still use.
    IOLog("TB GPU: N2 KERNEL %s: close %x (%s)\n", name, closed, failure ? "refused while the job is outstanding" : "all freed");
    client->release();
    return ok && (failure ? closed != kIOReturnSuccess : closed == kIOReturnSuccess);
}
}  // namespace

extern "C" bool native_gpu_n2_test(IOService *service) {
    unsigned mode = 0;
    if (!PE_parse_boot_argn("tb371fc-gpu-n2", &mode, sizeof mode) || !mode) return true;
    if (!service || mode > kUnmappedDescriptors) {IOLog("TB GPU: N2 KERNEL no service or unknown mode %u\n", mode); return false;}
    // Twice: the second run proves that the IOVAs and the objects of the first are free again.
    bool ok = run(service, 0) && run(service, 0);
    if (ok && mode > 1) ok = run(service, mode);
    IOLog("TB GPU: N2 KERNEL COMPUTE %s (mode %u, kernel client)\n", ok ? "PASS" : "FAIL", mode);
    return ok;
}
