// SPDX-License-Identifier: BSD-2-Clause-Patent
// Transfer completed GPU pixels to actual firmware scanout. No CPU rendering,
// fabricated refresh event, Metal discovery or original display publication.
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <kern/task.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include "NativeGOPWire.h"
extern "C" {
volatile uint32_t native_gop_ready,native_gop_failures;
volatile uint64_t native_gop_transfers,native_gop_bytes,native_gop_physical,native_gop_virtual;
volatile uint64_t native_gop_gpu_offers,native_gop_gpu_completions,native_gop_gpu_failures,native_gop_gpu_abandoned;
/* waitSwap: [0] calls, [1] timeouts, [2] the requested timeout of the last call (ms), [3] time the last timed-out call really waited (ns), [4] the shortest
 * and [5] the longest such wait (ns), [6] total ns waited in timed-out calls. A timed wait that returns long before its deadline shows here. */
volatile uint64_t native_gop_wait_stats[7];
IOService *native_gop_presenter_create(void);
bool native_gop_gpu_offer(IOService *,void *display,IOMemoryDescriptor *,uint64_t stride,uint32_t width,uint32_t height);
void native_gop_presenter_set_source(IOService *presenter,IOService *nub);
// Provided by the display driver: finishes (status 0) or fails the swap that was offered.
void native_legacy_gpu_complete(void *display,int status);
}
class NativeGOPClient;
class NativeGOPPresenter;
static NativeGOPPresenter *gHandoff;   // the presenter in GPU mode: the hand-off entry points below reach it without the registry
// One lock for the lifetime of the built-in presenter registry. Hold it
// only to acquire a reference or to publish/withdraw the provider.
static IOLock *handoffGate;
class NativeGOPPresenter : public IOService {
    OSDeclareDefaultStructors(NativeGOPPresenter)
    friend class NativeGOPClient;
    IOMemoryMap *mapping=nullptr;
    IOLock *gate=nullptr;
    IOService *owner=nullptr;
    NGPMode mode={};
    bool online=false;
    IOService *memorySource=nullptr;
    // GPU hand-off (sheng-fb-gpu=1): one offered frame at a time, from the display driver to the privileged client.
    bool gpuMode=false;
    // Identity belongs to the open connection, including forwarded calls.
    const bool *gpuClient=nullptr;
    bool accepting=false;
    struct {bool offered,delivered;uint64_t sequence;void *display;IOMemoryDescriptor *memory;IOMemoryMap *map;
            uint64_t stride;uint32_t width,height;} swap={};
    uint64_t swapSequence=0;
    // The client task's mappings of the frames it was handed, kept across swaps: the compositor cycles through a few surfaces, so the
    // client imports each one into the GPU once instead of every frame (on the TB128FU each frame pinned and mapped about 2400 pages and
    // unmapped them again). NGPSwap.reserved names the entry: 0x80 | slot | generation << 8; a new generation means a new mapping.
    struct Cached {IOMemoryDescriptor *memory;IOMemoryMap *map;task_t task;uint32_t generation;uint64_t used;};
    Cached cached[4]={};
    uint32_t cacheGeneration=0;
    uint64_t cacheUse=0;
    IOReturn waitSwap(const bool *,task_t,uint64_t timeoutMs,NGPSwap *);
    IOReturn completeSwap(const bool *,uint64_t sequence,int status);
public:
    void setMemorySource(IOService *source) {memorySource=source;}
    void abandonSwap(const bool *closed=nullptr);
    IOReturn handoffCall(const bool *closed,uint32_t op,task_t task,const void *in,size_t inSize,void *out,size_t outSize);
    IOMemoryDescriptor *handoffMemory();
    bool offer(void *display,IOMemoryDescriptor *,uint64_t stride,uint32_t width,uint32_t height);
private:
    IOReturn transfer(task_t,const NGPPresent &,NGPTransfer *);
public:
    bool start(IOService *) override;
    void stop(IOService *) override;
    void free() override;
    bool handleOpen(IOService *client,IOOptionBits,void *) override {if(owner)return false;owner=client;return true;}
    void handleClose(IOService *client,IOOptionBits) override {if(owner==client)owner=nullptr;}
    bool handleIsOpen(const IOService *client) const override {return client?owner==client:owner!=nullptr;}
    IOReturn newUserClient(task_t,void *,UInt32,OSDictionary *,IOUserClient **) override;
};
class NativeGOPClient : public IOUserClient {
    OSDeclareDefaultStructors(NativeGOPClient)
    NativeGOPPresenter *controller=nullptr;
    task_t task=TASK_NULL;
    bool opened=false;
    bool handoffClosed=false;
    static IOReturn modeAction(OSObject *,void *,IOExternalMethodArguments *);
    static IOReturn presentAction(OSObject *,void *,IOExternalMethodArguments *);
    static IOReturn waitAction(OSObject *,void *,IOExternalMethodArguments *);
    static IOReturn completeAction(OSObject *,void *,IOExternalMethodArguments *);
public:
    bool initWithTask(task_t,void *,UInt32,OSDictionary *) override;
    bool start(IOService *) override;
    void stop(IOService *) override;
    void free() override;
    IOReturn clientClose() override {terminate();return kIOReturnSuccess;}
    IOReturn externalMethod(uint32_t,IOExternalMethodArguments *,IOExternalMethodDispatch *,OSObject *,void *) override;
    IOReturn clientMemoryForType(UInt32,IOOptionBits *,IOMemoryDescriptor **) override;
};
OSDefineMetaClassAndStructors(NativeGOPPresenter,IOService)
OSDefineMetaClassAndStructors(NativeGOPClient,IOUserClient)
IOService *native_gop_presenter_create(void) {return new NativeGOPPresenter;}
bool NativeGOPPresenter::start(IOService *provider) {
    if(!IOService::start(provider))return false;
    PE_Video video={};
    if(PE_current_console(&video) || !(video.v_baseAddr & ~3ull) || !video.v_width || !video.v_height ||
       video.v_width>16384 || video.v_height>16384 || video.v_depth!=32 || video.v_rotate ||
       video.v_rowBytes<video.v_width*4 || video.v_rowBytes>UINT64_MAX/video.v_height)return false;
    // The hand-off presenter is attached away from the display subsystem's node (the original display code enumerates that node's children),
    // so the framebuffer memory comes from the node it names instead of its provider.
    mapping=(memorySource?memorySource:provider)->mapDeviceMemoryWithIndex(0,kIOMapInhibitCache);
    if(!mapping || !mapping->getVirtualAddress() || mapping->getPhysicalAddress()!=(video.v_baseAddr & ~3ull) ||
       mapping->getLength()!=video.v_rowBytes*video.v_height)return false;
    gate=IOLockAlloc();if(!gate)return false;
    {unsigned v=0;PE_parse_boot_argn("sheng-fb-gpu",&v,sizeof v);gpuMode=(v==1);}
    mode={NGP_VERSION,NGP_BGRX8888,video.v_width,video.v_height,video.v_rowBytes,mapping->getLength()};
    native_gop_physical=mapping->getPhysicalAddress();native_gop_virtual=mapping->getVirtualAddress();
    if (gpuMode) {
        IOLock *lock = __atomic_load_n(&handoffGate, __ATOMIC_ACQUIRE);
        if (!lock) {
            IOLock *fresh = IOLockAlloc();
            if (!fresh) return false;
            if (__atomic_compare_exchange_n(&handoffGate, &lock, fresh, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                lock = fresh;
            else
                IOLockFree(fresh);
        }
        IOLockLock(lock);
        if (gHandoff) {IOLockUnlock(lock);return false;}
        online = true;
        gHandoff = this;
        IOLockUnlock(lock);
    } else {
        online = true;
    }
    native_gop_ready=1;registerService();return true;
}
void NativeGOPPresenter::stop(IOService *provider) {
    if (gpuMode) {
        IOLock *lock = __atomic_load_n(&handoffGate, __ATOMIC_ACQUIRE);
        if (lock) {
            IOLockLock(lock);
            if (gHandoff == this) gHandoff = nullptr;
            IOLockUnlock(lock);
        }
    }
    if(gate)IOLockLock(gate);online=false;native_gop_ready=0;if(gate){IOLockWakeup(gate,&swap,false);IOLockUnlock(gate);}
    abandonSwap();
    IOService::stop(provider);
}
void NativeGOPPresenter::free() {
    abandonSwap();
    OSSafeReleaseNULL(mapping);if(gate){IOLockFree(gate);gate=nullptr;}IOService::free();
}
IOReturn NativeGOPPresenter::transfer(task_t task,const NGPPresent &q,NGPTransfer *result) {
    if(gpuMode)return kIOReturnUnsupported;   // in GPU mode no CPU copy exists, not even on request
    if(!q.address || q.bytes!=mode.bytes || q.width!=mode.width || q.height!=mode.height ||
       q.stride!=mode.stride || q.format!=mode.format || q.address>UINT64_MAX-q.bytes)return kIOReturnBadArgument;
    IOMemoryDescriptor *input=IOMemoryDescriptor::withAddressRange(q.address,q.bytes,kIODirectionIn,task);
    if(!input)return kIOReturnNoMemory;
    IOReturn status=input->prepare(kIODirectionIn);
    if(status==kIOReturnSuccess) {
        IOLockLock(gate);
        if(!online)status=kIOReturnNotReady;
        else if(input->readBytes(0,reinterpret_cast<void *>(mapping->getVirtualAddress()),q.bytes)!=q.bytes)status=kIOReturnUnderrun;
        else {
            __asm__ volatile("dsb oshst" ::: "memory");
            native_gop_transfers=native_gop_transfers+1;result->sequence=native_gop_transfers;
            result->bytes=q.bytes;native_gop_bytes=native_gop_bytes+q.bytes;
        }
        IOLockUnlock(gate);
        IOReturn completion=input->complete(kIODirectionIn);if(status==kIOReturnSuccess)status=completion;
    }
    input->release();if(status!=kIOReturnSuccess)__atomic_fetch_add(&native_gop_failures,1,__ATOMIC_RELAXED);return status;
}
// The display driver offers a finished frame. Accepted only while the privileged GPU client is alive and waiting for work; otherwise the
// display driver keeps its own path (counted by it as a fallback).
bool NativeGOPPresenter::offer(void *display,IOMemoryDescriptor *memory,uint64_t stride,uint32_t width,uint32_t height) {
    if(!gpuMode || !memory || !display || !gate)return false;
    IOLockLock(gate);
    bool accepted=online && accepting && gpuClient && !swap.offered;
    if(accepted) {
        memory->retain();
        swap={true,false,++swapSequence,display,memory,nullptr,stride,width,height};
        native_gop_gpu_offers=native_gop_gpu_offers+1;
        IOLockWakeup(gate,&swap,false);
    }
    IOLockUnlock(gate);return accepted;
}
IOReturn NativeGOPPresenter::waitSwap(const bool *closed,task_t task,uint64_t timeoutMs,NGPSwap *out) {
    if(!gpuMode)return kIOReturnUnsupported;
    if(timeoutMs>1000)timeoutMs=1000;
    uint64_t deadline;clock_interval_to_deadline((uint32_t)timeoutMs,kMillisecondScale,&deadline);
    const uint64_t began=mach_absolute_time();
    native_gop_wait_stats[0]=native_gop_wait_stats[0]+1;native_gop_wait_stats[2]=timeoutMs;
    IOLockLock(gate);
    if (!closed || __atomic_load_n(closed, __ATOMIC_ACQUIRE) ||
        (gpuClient && gpuClient != closed) || !online) {
        IOLockUnlock(gate);
        return kIOReturnNotReady;
    }
    gpuClient = closed;
    accepting = true;
    while(online && gpuClient == closed && (!swap.offered || swap.delivered)) {
        if(IOLockSleepDeadline(gate,&swap,deadline,THREAD_ABORTSAFE)!=THREAD_AWAKENED) {
            IOLockUnlock(gate);
            uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time()-began,&ns);
            native_gop_wait_stats[1]=native_gop_wait_stats[1]+1;native_gop_wait_stats[3]=ns;
            if(!native_gop_wait_stats[4] || ns<native_gop_wait_stats[4])native_gop_wait_stats[4]=ns;
            if(ns>native_gop_wait_stats[5])native_gop_wait_stats[5]=ns;
            native_gop_wait_stats[6]=native_gop_wait_stats[6]+ns;
            return kIOReturnTimeout;
        }
    }
    if(!online || gpuClient != closed) {IOLockUnlock(gate);return kIOReturnNotReady;}
    swap.delivered=true;
    IOMemoryDescriptor *memory=swap.memory;memory->retain();
    const uint64_t sequence=swap.sequence,stride=swap.stride;const uint32_t width=swap.width,height=swap.height;
    IOMemoryMap *map=nullptr;uint32_t tag=0;
    for(unsigned i=0;i<4;++i)if(cached[i].map && cached[i].memory==memory && cached[i].task==task) {
        map=cached[i].map;map->retain();cached[i].used=++cacheUse;tag=0x80|i|(cached[i].generation<<8);break;
    }
    IOLockUnlock(gate);
    const bool cacheHit = map != nullptr;
    if (!cacheHit) {
        map = memory->createMappingInTask(task, 0, kIOMapAnywhere);
    }
    memory->release();
    IOLockLock(gate);
    // Mapping ran unlocked. An abandoned offer may have been replaced.
    if (!swap.offered || swap.sequence != sequence || !online) {
        IOLockUnlock(gate);
        OSSafeReleaseNULL(map);
        return kIOReturnAborted;
    }
    if (!map || !map->getVirtualAddress()) {
        // No sequence was delivered to the client. Return the same pending
        // frame for CPU presentation instead of waiting for an impossible ACK.
        accepting = false; // The client exits its serve loop on mapping failure.
        auto failed = swap;
        swap = {};
        IOLockUnlock(gate);
        OSSafeReleaseNULL(map);
        failed.memory->release();
        __atomic_fetch_add(&native_gop_gpu_failures, 1, __ATOMIC_RELAXED);
        native_legacy_gpu_complete(failed.display, kIOReturnNoMemory);
        return kIOReturnNoMemory;
    }
    Cached old = {};
    if (!cacheHit) {
        unsigned slot = 0;
        for (unsigned i = 0; i < 4; ++i) {
            if (!cached[i].map) {slot = i; break;}
            if (cached[i].used < cached[slot].used) slot = i;
        }
        old = cached[slot];
        swap.memory->retain();
        map->retain();
        cached[slot] = {swap.memory, map, task, ++cacheGeneration, ++cacheUse};
        tag = 0x80 | slot | (cached[slot].generation << 8);
    }
    swap.map=map;
    out->sequence=sequence;out->address=map->getVirtualAddress();out->bytes=map->getLength();out->stride=stride;
    out->width=width;out->height=height;out->format=NGP_BGRX8888;out->reserved=tag;
    IOLockUnlock(gate);
    if (old.map) {old.map->release();old.memory->release();}
    return kIOReturnSuccess;
}
IOReturn NativeGOPPresenter::completeSwap(const bool *closed,uint64_t sequence,int status) {
    IOLockLock(gate);
    if(gpuClient != closed || !swap.offered || !swap.delivered || !swap.map || swap.sequence!=sequence) {IOLockUnlock(gate);return kIOReturnBadArgument;}
    auto done=swap;swap={};
    IOLockUnlock(gate);
    OSSafeReleaseNULL(done.map);done.memory->release();
    if(status)__atomic_fetch_add(&native_gop_gpu_failures,1,__ATOMIC_RELAXED);
    else native_gop_gpu_completions=native_gop_gpu_completions+1;
    native_legacy_gpu_complete(done.display,status);return kIOReturnSuccess;
}
// No map means the frame never reached the client. A mapped frame may still
// be in flight on a separate GPU connection when this connection closes.
void NativeGOPPresenter::abandonSwap(const bool *closed) {
    if(!gate)return;
    Cached old[4];
    IOLockLock(gate);
    if (closed && gpuClient != closed) {IOLockUnlock(gate);return;}
    accepting = false;
    gpuClient = nullptr;
    auto done=swap;swap={};
    memcpy(old,cached,sizeof old);bzero(cached,sizeof cached);
    IOLockWakeup(gate,&swap,false);
    IOLockUnlock(gate);
    for(auto &entry:old)if(entry.map) {entry.map->release();entry.memory->release();}
    if(!done.offered)return;
    const int status = done.map ? kIOReturnAborted : kIOReturnNotReady;
    OSSafeReleaseNULL(done.map);if(done.memory)done.memory->release();
    __atomic_fetch_add(&native_gop_gpu_abandoned,1,__ATOMIC_RELAXED);
    native_legacy_gpu_complete(done.display,status);
}
extern "C" void native_gop_presenter_set_source(IOService *presenter,IOService *nub) {
    if(NativeGOPPresenter *p=OSDynamicCast(NativeGOPPresenter,presenter))p->setMemorySource(nub);
}
extern "C" bool native_gop_gpu_offer(IOService *presenter,void *display,IOMemoryDescriptor *memory,uint64_t stride,uint32_t width,uint32_t height) {
    NativeGOPPresenter *p=OSDynamicCast(NativeGOPPresenter,presenter);
    return p && p->offer(display,memory,stride,width,height);
}
// Entry points for the GPU client that reaches the hand-off through an already admitted connection (the Adreno accelerator's user client, which
// the original sandbox profiles allow where they do not allow this service): op 0 mode, 2 wait for a frame, 3 complete it (the NGP_METHOD_*
// numbers). Same checks as the service's own methods; sizes are the wire records'.
IOReturn NativeGOPPresenter::handoffCall(const bool *closed,uint32_t op,task_t task,const void *in,size_t inSize,void *out,size_t outSize) {
    if (!closed || __atomic_load_n(closed, __ATOMIC_ACQUIRE)) return kIOReturnNotReady;
    switch(op) {
    case NGP_METHOD_MODE:
        if(inSize || !out || outSize!=sizeof(NGPMode))return kIOReturnBadArgument;
        memcpy(out,&mode,sizeof(NGPMode));return kIOReturnSuccess;
    case NGP_METHOD_WAIT_SWAP: {
        if(!in || inSize!=sizeof(NGPWait) || !out || outSize!=sizeof(NGPSwap))return kIOReturnBadArgument;
        NGPWait q={};NGPSwap swap={};memcpy(&q,in,sizeof(q));
        IOReturn status=waitSwap(closed,task,q.timeout_ms,&swap);
        if(status==kIOReturnSuccess)memcpy(out,&swap,sizeof(swap));
        return status;
    }
    case NGP_METHOD_COMPLETE_SWAP: {
        if(!in || inSize!=sizeof(NGPComplete) || outSize)return kIOReturnBadArgument;
        NGPComplete q={};memcpy(&q,in,sizeof(q));
        return completeSwap(closed,q.sequence,(int)q.status);
    }
    default:return kIOReturnUnsupported;
    }
}
// The scanout as a writable, retained descriptor (GPU mode only); the caller maps it into its task.
IOMemoryDescriptor *NativeGOPPresenter::handoffMemory() {
    if(!mapping)return nullptr;
    IOMemoryDescriptor *memory=mapping->getMemoryDescriptor();
    if(memory)memory->retain();
    return memory;
}
static NativeGOPPresenter *copyHandoff() {
    IOLock *lock = __atomic_load_n(&handoffGate, __ATOMIC_ACQUIRE);
    if (!lock) return nullptr;
    IOLockLock(lock);
    auto *p = gHandoff;
    if (p) p->retain();
    IOLockUnlock(lock);
    return p;
}
extern "C" IOReturn native_gop_handoff_call(const bool *closed,uint32_t op,task_t task,const void *in,size_t inSize,void *out,size_t outSize) {
    auto *p = copyHandoff();
    if (!p) return kIOReturnNotReady;
    IOReturn result = p->handoffCall(closed,op,task,in,inSize,out,outSize);
    p->release();
    return result;
}
extern "C" void native_gop_handoff_close(const bool *closed) {
    if (auto *p = copyHandoff()) {
        p->abandonSwap(closed);
        p->release();
    }
}
extern "C" IOMemoryDescriptor *native_gop_handoff_memory(void) {
    auto *p = copyHandoff();
    if (!p) return nullptr;
    auto *memory = p->handoffMemory();
    p->release();
    return memory;
}
IOReturn NativeGOPPresenter::newUserClient(task_t task,void *security,UInt32 type,OSDictionary *properties,IOUserClient **out) {
    if(!out || type)return kIOReturnBadArgument;
    *out=nullptr;NativeGOPClient *client=new NativeGOPClient;if(!client)return kIOReturnNoMemory;
    bool attached=false;
    if(!client->initWithTask(task,security,type,properties) || !(attached=client->attach(this)) || !client->start(this)) {
        if(attached)client->detach(this);client->release();return kIOReturnNotOpen;
    }
    *out=client;return kIOReturnSuccess;
}
bool NativeGOPClient::initWithTask(task_t ownerTask,void *security,UInt32 type,OSDictionary *properties) {
    if(!ownerTask || type || clientHasPrivilege(security,kIOClientPrivilegeAdministrator)!=kIOReturnSuccess ||
       !IOUserClient::initWithTask(ownerTask,security,type,properties))return false;
    task=ownerTask;task_reference(task);return true;
}
bool NativeGOPClient::start(IOService *provider) {
    controller=OSDynamicCast(NativeGOPPresenter,provider);
    if(!controller || !IOUserClient::start(provider))return false;
    opened=controller->open(this);return opened;
}
void NativeGOPClient::stop(IOService *provider) {
    __atomic_store_n(&handoffClosed,true,__ATOMIC_RELEASE);
    if(opened && controller){controller->abandonSwap(&handoffClosed);controller->close(this);opened=false;}
    controller=nullptr;IOUserClient::stop(provider);
}
void NativeGOPClient::free() {if(task){task_deallocate(task);task=TASK_NULL;}IOUserClient::free();}
IOReturn NativeGOPClient::modeAction(OSObject *target,void *,IOExternalMethodArguments *a) {
    NativeGOPClient *client=OSDynamicCast(NativeGOPClient,target);
    if(!client || !client->opened || !client->controller)return kIOReturnNotOpen;
    if(a->structureOutputDescriptor || !a->structureOutput)return kIOReturnUnsupported;
    memcpy(a->structureOutput,&client->controller->mode,sizeof(NGPMode));return kIOReturnSuccess;
}
IOReturn NativeGOPClient::presentAction(OSObject *target,void *,IOExternalMethodArguments *a) {
    NativeGOPClient *client=OSDynamicCast(NativeGOPClient,target);
    if(!client || !client->opened || !client->controller)return kIOReturnNotOpen;
    if(a->structureInputDescriptor || a->structureOutputDescriptor || !a->structureInput || !a->structureOutput)return kIOReturnUnsupported;
    NGPPresent q={};NGPTransfer result={};memcpy(&q,a->structureInput,sizeof(q));
    IOReturn status=client->controller->transfer(client->task,q,&result);
    if(status==kIOReturnSuccess)memcpy(a->structureOutput,&result,sizeof(result));return status;
}
IOReturn NativeGOPClient::waitAction(OSObject *target,void *,IOExternalMethodArguments *a) {
    NativeGOPClient *client=OSDynamicCast(NativeGOPClient,target);
    if(!client || !client->opened || !client->controller)return kIOReturnNotOpen;
    if(a->structureInputDescriptor || a->structureOutputDescriptor || !a->structureInput || !a->structureOutput)return kIOReturnUnsupported;
    NGPWait q={};NGPSwap swap={};memcpy(&q,a->structureInput,sizeof(q));
    IOReturn status=client->controller->waitSwap(&client->handoffClosed,client->task,q.timeout_ms,&swap);
    if(status==kIOReturnSuccess)memcpy(a->structureOutput,&swap,sizeof(swap));return status;
}
IOReturn NativeGOPClient::completeAction(OSObject *target,void *,IOExternalMethodArguments *a) {
    NativeGOPClient *client=OSDynamicCast(NativeGOPClient,target);
    if(!client || !client->opened || !client->controller)return kIOReturnNotOpen;
    if(a->structureInputDescriptor || a->structureOutputDescriptor || !a->structureInput)return kIOReturnUnsupported;
    NGPComplete q={};memcpy(&q,a->structureInput,sizeof(q));
    return client->controller->completeSwap(&client->handoffClosed,q.sequence,(int)q.status);
}
IOReturn NativeGOPClient::externalMethod(uint32_t selector,IOExternalMethodArguments *a,IOExternalMethodDispatch *,OSObject *,void *) {
    static const IOExternalMethodDispatch methods[]={{modeAction,0,0,0,sizeof(NGPMode)},
                                                    {presentAction,0,sizeof(NGPPresent),0,sizeof(NGPTransfer)},
                                                    {waitAction,0,sizeof(NGPWait),0,sizeof(NGPSwap)},
                                                    {completeAction,0,sizeof(NGPComplete),0,0}};
    if(selector>=4)return kIOReturnUnsupported;
    return IOUserClient::externalMethod(selector,a,const_cast<IOExternalMethodDispatch *>(methods+selector),this,nullptr);
}
IOReturn NativeGOPClient::clientMemoryForType(UInt32 type,IOOptionBits *options,IOMemoryDescriptor **memory) {
    if(type>NGP_MEMORY_SCANOUT_RW || !options || !memory)return kIOReturnBadArgument;
    *memory=nullptr;if(!opened || !controller || !controller->online)return kIOReturnNotReady;
    // Type 1: the scanout itself, writable, for the GPU to write; only in GPU mode, where no CPU copy exists.
    if(type==NGP_MEMORY_SCANOUT_RW && !controller->gpuMode)return kIOReturnUnsupported;
    *memory=controller->mapping->getMemoryDescriptor();if(!*memory)return kIOReturnNoMemory;
    (*memory)->retain();if(type!=NGP_MEMORY_SCANOUT_RW)*options|=kIOMapReadOnly;return kIOReturnSuccess;
}
