/* SPDX-License-Identifier: MIT
 * Real, read-only IOBlockStorageDevice front end for the Route A UFS transport.
 * IOStorageFamily is retained provider code, not a second native implementation.
 */
#if defined(XNU_NATIVE_TB371FC_UFS) && XNU_NATIVE_TB371FC_UFS

#define IOKIT_ENABLE_SHARED_PTR 1
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOBSD.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/types.h>
#include "route_a_tb371fc_ufs.h"
#include "route_a_tb371fc_ufs_iokit.h"
#if defined(XNU_NATIVE_TB371FC_UFS_VERIFIED) && XNU_NATIVE_TB371FC_UFS_VERIFIED
#include "route_a_tb371fc_ufs_verified.h"
#endif

#if TARGET_OS_OSX
#error This provider requires the pinned iOS IOBlockStorageDevice interface
#endif

namespace {

constexpr uint64_t kSectorBytes = 512;
constexpr size_t kReadChunk = 64 * 1024;
constexpr const char *kFamily = "com.apple.iokit.IOStorageFamily";
constexpr const char *kClass = "RouteATb371fcUfsBlock";

class RouteATb371fcUfsBlock;

/*
 * The normal OSDefineMetaClassAndStructors macro would construct this meta
 * object in native __mod_init_func, before the retained family initializes.
 * This is a real OSMetaClass, constructed later in static writable storage,
 * with the original IOBlockStorageDevice's registered meta object as parent.
 */
class UfsLateMetaClass final : public OSMetaClass {
public:
    explicit UfsLateMetaClass(const OSMetaClass *parent, unsigned int bytes)
        : OSMetaClass(kClass, parent, bytes) {}
    ~UfsLateMetaClass() override = default;
    OSObject *alloc() const override;
    static void *operator new(size_t, void *storage) { return storage; }
};

alignas(UfsLateMetaClass) unsigned char metaStorage[sizeof(UfsLateMetaClass)];
UfsLateMetaClass *ufsMeta;
RouteATb371fcUfsBlock *publishedBlock;
IOService *publishedRootMedia;
uint32_t publicationState; /* 0 retryable, 1 in progress, 2 published */
uint32_t rootSelectionState;

static IOReturn ioStatus(int error)
{
    switch (error) {
    case 0: return kIOReturnSuccess;
    case EINVAL: return kIOReturnBadArgument;
    case ENOMEM: return kIOReturnNoMemory;
    case EROFS: return kIOReturnNotWritable;
    case ENXIO: return kIOReturnNoDevice;
    case ETIMEDOUT: return kIOReturnTimeout;
    case EAUTH: return kIOReturnNotPrivileged;
    default: return kIOReturnIOError;
    }
}

class RouteATb371fcUfsBlock final : public IOBlockStorageDevice {
    uint64_t capacityBytes;
    bool online;

public:
    RouteATb371fcUfsBlock()
        : IOBlockStorageDevice(ufsMeta), capacityBytes(0), online(false)
    {
        ufsMeta->instanceConstructed();
    }
    ~RouteATb371fcUfsBlock() override = default;
    static void *operator new(size_t size);
    static void operator delete(void *memory, size_t size);
    const OSMetaClass *getMetaClass() const override { return ufsMeta; }

    bool configure(const route_a_ufs_media &media)
    {
        if (media.lun != 0 || media.block_size != 4096 ||
            media.block_count == 0 ||
            media.block_count > UINT64_MAX / media.block_size ||
            media.capacity_bytes != media.block_count * media.block_size ||
            media.capacity_bytes > INT64_MAX) {
            return false;
        }
        capacityBytes = media.capacity_bytes;
#if defined(XNU_NATIVE_TB371FC_UFS_VERIFIED) && XNU_NATIVE_TB371FC_UFS_VERIFIED
        return RouteATb371fcUfsVerifiedOpen(capacityBytes) == 0;
#else
        return true;
#endif
    }

#if defined(XNU_NATIVE_TB371FC_UFS_VERIFIED) && XNU_NATIVE_TB371FC_UFS_VERIFIED
    bool authenticatesVolume(const char *uuid) const
    {
        return __atomic_load_n(&online, __ATOMIC_ACQUIRE) &&
            RouteATb371fcUfsVerifiedVolume(uuid);
    }
#endif

    bool start(IOService *provider) override
    {
        if (!capacityBytes || !IOBlockStorageDevice::start(provider)) {
            return false;
        }
        __atomic_store_n(&online, true, __ATOMIC_RELEASE);
        registerService();
        return true;
    }

    void stop(IOService *provider) override
    {
        __atomic_store_n(&online, false, __ATOMIC_RELEASE);
        IOBlockStorageDevice::stop(provider);
    }

    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("Route A"); }
    char *getProductString() override { return const_cast<char *>("TB371FC UFS LUN0"); }
    char *getRevisionString() override { return const_cast<char *>("1"); }
    char *getAdditionalDeviceInfoString() override
    {
        return const_cast<char *>("Read-only SCSI over the native UFS transport");
    }
    IOReturn reportBlockSize(UInt64 *value) override
    {
        if (!value) { return kIOReturnBadArgument; }
        *value = kSectorBytes;
        return kIOReturnSuccess;
    }
    IOReturn reportMaxValidBlock(UInt64 *value) override
    {
        if (!value) { return kIOReturnBadArgument; }
        if (!capacityBytes) { return kIOReturnNotReady; }
        *value = capacityBytes / kSectorBytes - 1;
        return kIOReturnSuccess;
    }
    IOReturn reportEjectability(bool *value) override
    {
        if (!value) { return kIOReturnBadArgument; }
        *value = false;
        return kIOReturnSuccess;
    }
    IOReturn reportRemovability(bool *value) override
    {
        return reportEjectability(value);
    }
    IOReturn reportWriteProtection(bool *value) override
    {
        if (!value) { return kIOReturnBadArgument; }
        *value = true;
        return kIOReturnSuccess;
    }
    IOReturn reportMediaState(bool *present, bool *changed) override
    {
        if (!present) { return kIOReturnBadArgument; }
        *present = __atomic_load_n(&online, __ATOMIC_ACQUIRE);
        if (changed) { *changed = false; }
        return kIOReturnSuccess;
    }
    IOReturn getWriteCacheState(bool *value) override
    {
        if (!value) { return kIOReturnBadArgument; }
        *value = false;
        return kIOReturnSuccess;
    }
    IOReturn setWriteCacheState(bool) override { return kIOReturnNotWritable; }
    IOReturn doSynchronizeCache() override
    {
        /* There are no accepted writes and no dirty write cache to flush. */
        return __atomic_load_n(&online, __ATOMIC_ACQUIRE) ?
            kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn doSynchronize(UInt64 block, UInt64 count,
        IOStorageSynchronizeOptions) override
    {
        uint64_t blocks = capacityBytes / kSectorBytes;
        if (count ? (block >= blocks || count > blocks - block) : block != 0) {
            return kIOReturnBadArgument;
        }
        return doSynchronizeCache();
    }
    IOReturn doUnmap(IOBlockStorageDeviceExtent *, UInt32,
        IOStorageUnmapOptions) override
    {
        return kIOReturnNotWritable;
    }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block,
        UInt64 count, IOStorageAttributes *, IOStorageCompletion *completion) override
    {
        const uint64_t blocks = capacityBytes / kSectorBytes;
        if (!buffer || !completion || !completion->action || !count ||
            block >= blocks || count > blocks - block ||
            buffer->getLength() < count * kSectorBytes) {
            return kIOReturnBadArgument;
        }
        if (buffer->getDirection() != kIODirectionIn) {
            return kIOReturnNotWritable;
        }
        if (!__atomic_load_n(&online, __ATOMIC_ACQUIRE)) {
            return kIOReturnNotReady;
        }

        /* Private to this request: no provider lock spans writeBytes/faults. */
        void *bounce = IOMalloc(kReadChunk);
        if (!bounce) { return kIOReturnNoMemory; }
        const IOStorageCompletion done = *completion;
        const uint64_t length = count * kSectorBytes;
        const uint64_t start = block * kSectorBytes;
        uint64_t copied = 0;
        IOReturn status = kIOReturnSuccess;
        __atomic_fetch_add(&route_a_ufs_iokit_reads, 1, __ATOMIC_RELAXED);
        while (copied < length) {
            const size_t amount = static_cast<size_t>(
                length - copied < kReadChunk ? length - copied : kReadChunk);
#if defined(XNU_NATIVE_TB371FC_UFS_VERIFIED) && XNU_NATIVE_TB371FC_UFS_VERIFIED
            status = ioStatus(RouteATb371fcUfsVerifiedRead(start + copied, bounce, amount));
#else
            status = ioStatus(RouteATb371fcUfsRead(start + copied, bounce, amount));
#endif
            if (status != kIOReturnSuccess) { break; }
            const uint64_t actual = buffer->writeBytes(copied, bounce, amount);
            if (actual > amount) {
                status = kIOReturnIOError;
                break;
            }
            copied += actual;
            if (actual != amount) {
                status = kIOReturnIOError;
                break;
            }
        }
        IOFree(bounce, kReadChunk);
        if (status != kIOReturnSuccess) {
            __atomic_fetch_add(&route_a_ufs_iokit_read_failures, 1, __ATOMIC_RELAXED);
        }
        /* Accepted requests complete once, with only bytes actually copied. */
        done.action(done.target, done.parameter, status, copied);
        return kIOReturnSuccess;
    }
};

OSDefineOperatorMethods(RouteATb371fcUfsBlock)

OSObject *UfsLateMetaClass::alloc() const
{
    return new RouteATb371fcUfsBlock;
}

static int registerLateClass()
{
    if (ufsMeta) { return 0; }
    /* Standard retained-kext loading, before opening a new meta-load scope. */
    OSReturn loaded = OSKext::loadKextWithIdentifier(kFamily, false, true,
        kOSKextExcludeNone, kOSKextExcludeNone);
    if (loaded != kOSReturnSuccess) { return ENXIO; }

    auto parentName = OSSymbol::withCString("IOBlockStorageDevice");
    auto ownName = OSSymbol::withCString(kClass);
    if (!parentName || !ownName) { return ENOMEM; }
    const OSSymbol *kernelName = IOService::metaClass->getKmodName();
    if (!kernelName || strcmp(kernelName->getCStringNoCopy(), "__kernel__")) {
        return EINVAL;
    }
    void *handle = OSMetaClass::preModLoad(kernelName->getCStringNoCopy());
    if (!handle) { return ENOMEM; }
    const OSMetaClass *parent = OSMetaClass::getMetaClassWithName(parentName.get());
    UfsLateMetaClass *meta = nullptr;
    int error = 0;
    /* The registered parent is the retained family's actual meta object. */
    if (!parent || parent->getClassSize() != sizeof(IOBlockStorageDevice) ||
        OSMetaClass::getMetaClassWithName(ownName.get())) {
        error = EINVAL;
    } else {
        meta = new (metaStorage) UfsLateMetaClass(parent,
            static_cast<unsigned int>(sizeof(RouteATb371fcUfsBlock)));
        if (!OSMetaClass::checkModLoad(handle)) {
            meta->~UfsLateMetaClass();
            meta = nullptr;
            error = ENOMEM;
        }
    }
    OSReturn registered = OSMetaClass::postModLoad(handle);
    if (registered != kOSReturnSuccess) {
        if (meta) { meta->~UfsLateMetaClass(); }
        return EIO;
    }
    if (error) { return error; }
    ufsMeta = meta;
    return 0;
}

} // namespace

extern "C" {
volatile uint32_t route_a_ufs_iokit_stage;
volatile uint32_t route_a_ufs_iokit_error;
volatile uint64_t route_a_ufs_iokit_reads;
volatile uint64_t route_a_ufs_iokit_read_failures;
}

extern "C" int RouteATb371fcUfsBlockPublish(void **blockService)
{
    if (!blockService) { return EINVAL; }
    *blockService = nullptr;
    if (!RouteATb371fcUfsRootRequested()) { return ENXIO; }
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&publicationState, &expected, 1, false,
            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (expected != 2) { return EBUSY; }
        *blockService = publishedBlock;
        return 0;
    }

    route_a_ufs_iokit_stage = 1;
    route_a_ufs_media media = {};
    int error = RouteATb371fcUfsOpen(&media);
    if (error < 0) { error = EIO; }
    RouteATb371fcUfsBlock *device = nullptr;
    IOService *provider = IOService::getPlatform();
    bool attached = false;
    if (!error && !provider) { error = ENXIO; }
    if (!error) {
        route_a_ufs_iokit_stage = 2;
        error = registerLateClass();
    }
    if (!error) {
        route_a_ufs_iokit_stage = 3;
        device = static_cast<RouteATb371fcUfsBlock *>(ufsMeta->alloc());
        if (!device) { error = ENOMEM; }
        else if (!device->init(nullptr) || !device->configure(media)) { error = EINVAL; }
    }
    if (!error) {
        attached = device->attach(provider);
        if (!attached) { error = ENXIO; }
    }
    if (!error) {
        route_a_ufs_iokit_stage = 4;
        if (!device->start(provider)) { error = ENXIO; }
    }
    if (error) {
        if (attached) { device->detach(provider); }
        if (device) { device->release(); }
        route_a_ufs_iokit_error = static_cast<uint32_t>(error);
        __atomic_store_n(&publicationState, 0, __ATOMIC_RELEASE);
        return error;
    }
    publishedBlock = device; /* Permanent owner; registered clients may do I/O. */
    route_a_ufs_iokit_error = 0;
    route_a_ufs_iokit_stage = 5;
    __atomic_store_n(&publicationState, 2, __ATOMIC_RELEASE);
    *blockService = device;
    return 0;
}

/*
 * Only the whole media directly published above this exact transport object
 * is a root candidate. Partition descendants and disks on other controllers
 * cannot satisfy this identity check. No BSD properties are written here.
 */
static int copyPublishedRoot(char *name, size_t size, dev_t *device,
    uint32_t *flags, IOService **mediaOut)
{
    auto matching = IOService::serviceMatching("IOMedia");
    if (!matching) { return ENOMEM; }
    auto iterator = IOService::getMatchingServices(matching.get());
    /*
     * copyExistingServices returns nullptr when its matched set is empty;
     * getMatchingServices preserves that result. It does not distinguish an
     * iterator allocation failure. Wait within the same finite root deadline.
     */
    if (!iterator) { return EAGAIN; }
    IOService *chosen = nullptr;
    unsigned int inspected = 0;
    while (OSObject *object = iterator->getNextObject()) {
        if (++inspected > 256) {
            if (chosen) { chosen->release(); }
            return EOVERFLOW;
        }
        IOService *media = OSDynamicCast(IOService, object);
        if (!media || !media->metaCast("IOMedia")) { continue; }
        IOService *driver = media->getProvider();
        if (!driver || !driver->metaCast("IOBlockStorageDriver") ||
            driver->getProvider() != publishedBlock) { continue; }
        auto wholeProperty = media->copyProperty("Whole");
        auto nameProperty = media->copyProperty(kIOBSDNameKey);
        auto majorProperty = media->copyProperty(kIOBSDMajorKey);
        auto minorProperty = media->copyProperty(kIOBSDMinorKey);
        const OSBoolean *whole = OSDynamicCast(OSBoolean, wholeProperty.get());
        const OSString *bsdName = OSDynamicCast(OSString, nameProperty.get());
        const OSNumber *bsdMajor = OSDynamicCast(OSNumber, majorProperty.get());
        const OSNumber *bsdMinor = OSDynamicCast(OSNumber, minorProperty.get());
        if (!whole || !whole->isTrue() || !bsdName || !bsdMajor || !bsdMinor) {
            continue; /* IOMediaBSDClient may still be publishing properties. */
        }
        const uint64_t majorValue = bsdMajor->unsigned64BitValue();
        const uint64_t minorValue = bsdMinor->unsigned64BitValue();
        const char *text = bsdName->getCStringNoCopy();
        const size_t length = bsdName->getLength();
        if (!text || !length || length >= size || majorValue > 0xff ||
            minorValue > 0xffffff) {
            if (chosen) { chosen->release(); }
            return EINVAL;
        }
        if (chosen) {
            chosen->release();
            return EEXIST;
        }
        const dev_t number = makedev(static_cast<uint32_t>(majorValue),
            static_cast<uint32_t>(minorValue));
        if (number == NODEV || major(number) != majorValue ||
            minor(number) != minorValue) { return EINVAL; }
        memcpy(name, text, length + 1);
        *device = number;
        *flags = 0;
        media->retain();
        chosen = media;
    }
    if (!chosen) { return EAGAIN; }
    *mediaOut = chosen;
    return 0;
}

extern "C" int RouteATb371fcUfsIokitRoot(char *name, size_t size,
    dev_t *device, uint32_t *flags, void **rootService)
{
    if (!name || !size || !device || !flags || !rootService) { return EINVAL; }
    name[0] = 0;
    *device = NODEV;
    *flags = 0;
    *rootService = nullptr;
    if (!RouteATb371fcUfsRootRequested()) { return ENXIO; }
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&rootSelectionState, &expected, 1, false,
            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { return EBUSY; }
    void *block = nullptr;
    int error = RouteATb371fcUfsBlockPublish(&block);
    IOService *media = nullptr;
    if (!error) {
        route_a_ufs_iokit_stage = 6;
        /* This BSD root thread is not the IOKit matching worker. */
        for (unsigned int attempt = 0; attempt != 300; ++attempt) {
            error = copyPublishedRoot(name, size, device, flags, &media);
            if (error != EAGAIN) { break; }
            IOSleep(100);
        }
        if (error == EAGAIN) { error = ETIMEDOUT; }
    }
    if (error) {
        name[0] = 0;
        *device = NODEV;
        *flags = 0;
        route_a_ufs_iokit_error = static_cast<uint32_t>(error);
        __atomic_store_n(&rootSelectionState, 0, __ATOMIC_RELEASE);
        return error;
    }
    publishedRootMedia = media; /* Hold the real registry object for root life. */
    route_a_ufs_iokit_error = 0;
    route_a_ufs_iokit_stage = 7;
    *rootService = publishedRootMedia;
    __atomic_store_n(&rootSelectionState, 2, __ATOMIC_RELEASE);
    return 0;
}

#if defined(XNU_NATIVE_TB371FC_UFS_VERIFIED) && XNU_NATIVE_TB371FC_UFS_VERIFIED
/* Adapted from the pinned VirtioMmioBlock verifiedVolumeQuery, using the
 * actual TB371FC provider object. No UUID or BSD properties are fabricated. */
extern "C" {
volatile uint32_t route_a_ufs_owner_query_device;
volatile uint32_t route_a_ufs_owner_query_matches;
volatile uint32_t route_a_ufs_owner_query_depth;
volatile uint32_t route_a_ufs_owner_query_accepted;
char route_a_ufs_owner_query_uuid[37];
}

extern "C" int native_verified_block_root_authorized(dev_t device)
{
    route_a_ufs_owner_query_device = static_cast<uint32_t>(device);
    route_a_ufs_owner_query_matches = 0;
    route_a_ufs_owner_query_depth = 0;
    route_a_ufs_owner_query_accepted = 0;
    bzero(route_a_ufs_owner_query_uuid, sizeof(route_a_ufs_owner_query_uuid));
    if (device == NODEV || !RouteATb371fcUfsVerifiedReady() ||
        __atomic_load_n(&publicationState, __ATOMIC_ACQUIRE) != 2 ||
        __atomic_load_n(&rootSelectionState, __ATOMIC_ACQUIRE) != 2 ||
        !publishedBlock || !publishedRootMedia) { return 0; }
    auto matching = IOService::serviceMatching("IOMedia");
    if (!matching) { return 0; }
    auto iterator = IOService::getMatchingServices(matching.get());
    if (!iterator) { return 0; }
    unsigned inspected = 0, matches = 0;
    bool authenticated = false;
    while (OSObject *object = iterator->getNextObject()) {
        if (++inspected > 256) { return 0; }
        IOService *media = OSDynamicCast(IOService, object);
        if (!media || !media->metaCast("IOMedia")) { continue; }
        auto mjrProperty = media->copyProperty(kIOBSDMajorKey);
        auto mnrProperty = media->copyProperty(kIOBSDMinorKey);
        const OSNumber *mjr = OSDynamicCast(OSNumber, mjrProperty.get());
        const OSNumber *mnr = OSDynamicCast(OSNumber, mnrProperty.get());
        if (!mjr || !mnr || mjr->unsigned64BitValue() != major(device) ||
            mnr->unsigned64BitValue() != minor(device)) { continue; }
        route_a_ufs_owner_query_matches = ++matches;
        if (matches != 1) { return 0; }
        auto uuidProperty = media->copyProperty("UUID");
        auto writableProperty = media->copyProperty("Writable");
        const OSString *uuid = OSDynamicCast(OSString, uuidProperty.get());
        const OSBoolean *writable = OSDynamicCast(OSBoolean, writableProperty.get());
        if (!uuid || uuid->getLength() != 36 || !writable || writable->isTrue()) {
            continue;
        }
        strlcpy(route_a_ufs_owner_query_uuid, uuid->getCStringNoCopy(),
            sizeof(route_a_ufs_owner_query_uuid));
        bool selectedAncestor = false;
        unsigned depth = 0;
        for (IOService *ancestor = media; ancestor && depth < 64;
             ancestor = ancestor->getProvider()) {
            route_a_ufs_owner_query_depth = ++depth;
            if (ancestor == publishedRootMedia) { selectedAncestor = true; }
            if (ancestor == publishedBlock) {
                authenticated = selectedAncestor &&
                    publishedBlock->authenticatesVolume(uuid->getCStringNoCopy());
                break;
            }
        }
    }
    const bool accepted = matches == 1 && authenticated && RouteATb371fcUfsVerifiedReady();
    route_a_ufs_owner_query_accepted = accepted ? 1 : 0;
    return accepted ? 1 : 0;
}
#endif

#endif
