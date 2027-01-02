// SPDX-License-Identifier: BSD-2-Clause-Patent
// A writable disk for macOS's Data volume; the signed root stays read-only. It is the card's partition SDCC2_DATA_NAME when there is one
// (sdcc2_gpt.c; tb371fc-data-card=0 leaves it alone). Else it is in memory, and what the system writes is gone after a restart: memory is taken for a block when it is first written, and given back when APFS frees it (unmap).
#if defined(XNU_OWNER_UFS_NORMAL_BOOT) && XNU_OWNER_UFS_NORMAL_BOOT
#define IOKIT_ENABLE_SHARED_PTR 1
#include <IOKit/IOBSD.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>

#include "data_disk.h"
#include "sdcc2.h"

// ufs_normal_root.cpp: where the root is on the card; null when it is not on a card.
extern "C" const struct route_a_ufs_slice *RouteASdRootSlice(void);

// Decides which methods IOBlockStorageDevice has: without it every call after the first difference goes to another method.
#if !TARGET_OS_OSX || !XNU_ROUTE_A_MACOS_IOSTORAGE_ABI
#error the disk must be compiled for the macOS IOStorageFamily
#endif

namespace {
constexpr uint32_t kSector = 512, kPerBlock = TB_DATA_BLOCK / kSector;
constexpr const char *kClass = "Tb371fcDataDisk";
class DataDisk;

class DataMeta final : public OSMetaClass {
public:
    explicit DataMeta(const OSMetaClass *parent, unsigned bytes) : OSMetaClass(kClass, parent, bytes) {}
    OSObject *alloc() const override;
    static void *operator new(size_t, void *storage) {return storage;}
};
alignas(DataMeta) unsigned char metaStorage[sizeof(DataMeta)];
DataMeta *meta;

class DataDisk final : public IOBlockStorageDevice {
    uint8_t **table = nullptr;
    uint32_t blocks = 0, held = 0;
    IOLock *lock = nullptr;
    uint64_t cardFirst = 0, cardSectors = 0;    // on the card, instead of the table
    uint8_t *bounce = nullptr;
    static constexpr uint32_t kBounce = 64 << 10;

    // One piece of a block. A block that was never written reads as zeros.
    bool piece(IOMemoryDescriptor *buffer, uint64_t at, uint32_t block, uint32_t inside, uint32_t bytes, bool write) {
        static const uint8_t zeros[TB_DATA_BLOCK] = {};
        uint8_t *&data = table[block];
        if (!write) return buffer->writeBytes(at, data ? data + inside : zeros, bytes) == bytes;
        if (!data) {
            data = static_cast<uint8_t *>(IOMallocZeroData(TB_DATA_BLOCK));
            if (!data) return false;
            ++held;
        }
        return buffer->readBytes(at, data + inside, bytes) == bytes;
    }

public:
    DataDisk() : IOBlockStorageDevice(meta) {meta->instanceConstructed();}
    static void *operator new(size_t size);
    static void operator delete(void *memory, size_t size);
    const OSMetaClass *getMetaClass() const override {return meta;}

    bool fill(const uint8_t *seed, size_t bytes) {
        const auto *head = reinterpret_cast<const tb_data_seed *>(seed);
        if (bytes < sizeof(*head) || memcmp(head->magic, TB_DATA_MAGIC, sizeof(head->magic)) || !head->blocks || head->used > head->blocks) return false;
        const uint64_t list = (sizeof(*head) + 4ull * head->used + TB_DATA_BLOCK - 1) / TB_DATA_BLOCK * TB_DATA_BLOCK;
        if (bytes != list + uint64_t(head->used) * TB_DATA_BLOCK) return false;
        blocks = head->blocks;
        lock = IOLockAlloc();
        table = IONewZero(uint8_t *, blocks);
        if (!lock || !table) return false;
        const auto *number = reinterpret_cast<const uint32_t *>(head + 1);
        for (uint32_t i = 0; i < head->used; ++i) {
            if (number[i] >= blocks || table[number[i]]) return false;
            auto *data = static_cast<uint8_t *>(IOMallocData(TB_DATA_BLOCK));
            if (!data) return false;
            memcpy(data, seed + list + uint64_t(i) * TB_DATA_BLOCK, TB_DATA_BLOCK);
            table[number[i]] = data;
            ++held;
        }
        return true;
    }
    bool useCard(uint64_t first, uint64_t sectors) {
        lock = IOLockAlloc();
        bounce = static_cast<uint8_t *>(IOMallocData(kBounce));
        cardFirst = first;
        cardSectors = sectors;
        return lock && bounce;
    }
    uint64_t sectors() const {return bounce ? cardSectors : uint64_t(blocks) * kPerBlock;}
    void free() override {
        if (bounce) IOFreeData(bounce, kBounce);
        for (uint32_t i = 0; table && i < blocks; ++i) if (table[i]) IOFreeData(table[i], TB_DATA_BLOCK);
        if (table) IODelete(table, uint8_t *, blocks);
        if (lock) IOLockFree(lock);
        IOBlockStorageDevice::free();
    }
    bool start(IOService *provider) override {
        if (!IOBlockStorageDevice::start(provider)) return false;
        // APFS tells the disk about freed blocks only when it offers this.
        auto features = OSDictionary::withCapacity(1);
        if (!bounce && features && features->setObject("Unmap", kOSBooleanTrue)) setProperty("IOStorageFeatures", features.get());
        registerService();
        return true;
    }

    IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 sector, UInt64 count, IOStorageAttributes *, IOStorageCompletion *completion) override {
        const uint64_t all = sectors();
        if (!buffer || !completion || !completion->action || !count || sector >= all || count > all - sector || buffer->getLength() < count * kSector) {
            return kIOReturnBadArgument;
        }
        const bool write = buffer->getDirection() == kIODirectionOut;
        const IOStorageCompletion done = *completion;
        const uint64_t bytes = count * kSector;
        uint64_t at = 0;
        IOLockLock(lock);
        if (bounce) {
            int error = 0;
            while (!error && at < bytes) {
                const uint32_t now = bytes - at < kBounce ? uint32_t(bytes - at) : kBounce;
                const uint64_t place = (cardFirst + sector) * kSector + at;
                if (write) error = buffer->readBytes(at, bounce, now) == now ? RouteASdcc2Write(place, bounce, now) : EIO;
                else if (!(error = RouteASdcc2Read(nullptr, place, bounce, now)) && buffer->writeBytes(at, bounce, now) != now) error = EIO;
                if (!error) at += now;
            }
            IOLockUnlock(lock);
            done.action(done.target, done.parameter, error ? kIOReturnIOError : kIOReturnSuccess, at);
            return kIOReturnSuccess;
        }
        while (at < bytes) {
            const uint64_t place = sector * kSector + at;
            const uint32_t inside = place % TB_DATA_BLOCK, room = TB_DATA_BLOCK - inside, now = bytes - at < room ? uint32_t(bytes - at) : room;
            if (!piece(buffer, at, uint32_t(place / TB_DATA_BLOCK), inside, now, write)) break;
            at += now;
        }
        IOLockUnlock(lock);
        done.action(done.target, done.parameter, at == bytes ? kIOReturnSuccess : kIOReturnNoMemory, at);
        return kIOReturnSuccess;
    }
    IOReturn doUnmap(IOBlockStorageDeviceExtent *extents, UInt32 count, IOStorageUnmapOptions) override {
        if (bounce) return kIOReturnUnsupported;
        IOLockLock(lock);
        for (UInt32 i = 0; i < count; ++i) {
            const uint64_t first = extents[i].blockStart, end = first + extents[i].blockCount;
            for (uint64_t b = (first + kPerBlock - 1) / kPerBlock; (b + 1) * kPerBlock <= end && b < blocks; ++b) {
                if (!table[b]) continue;
                IOFreeData(table[b], TB_DATA_BLOCK);
                table[b] = nullptr;
                --held;
            }
        }
        IOLockUnlock(lock);
        return kIOReturnSuccess;
    }
    IOReturn doSynchronizeCache() override {
        // All chunks of an I/O run under this lock. Each SD write waits for
        // DAT0 and CMD13, and this driver never enables the SD write cache.
        IOLockLock(lock);
        IOLockUnlock(lock);
        return kIOReturnSuccess;
    }
    IOReturn doSynchronize(UInt64, UInt64, IOStorageSynchronizeOptions) override {return doSynchronizeCache();}
    IOReturn doEjectMedia() override {return kIOReturnUnsupported;}
    IOReturn doFormatMedia(UInt64) override {return kIOReturnUnsupported;}
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override {return 0;}
    char *getVendorString() override {return const_cast<char *>("Route A");}
    char *getProductString() override {return const_cast<char *>(bounce ? "Data on the card" : "Data in memory");}
    char *getRevisionString() override {return const_cast<char *>("1");}
    char *getAdditionalDeviceInfoString() override {return const_cast<char *>("");}
    IOReturn reportBlockSize(UInt64 *value) override {*value = kSector; return kIOReturnSuccess;}
    IOReturn reportMaxValidBlock(UInt64 *value) override {*value = sectors() - 1; return kIOReturnSuccess;}
    IOReturn reportEjectability(bool *value) override {*value = false; return kIOReturnSuccess;}
    IOReturn reportRemovability(bool *value) override {*value = false; return kIOReturnSuccess;}
    IOReturn reportWriteProtection(bool *value) override {*value = false; return kIOReturnSuccess;}
    IOReturn reportMediaState(bool *present, bool *changed) override {
        *present = true;
        if (changed) *changed = false;
        return kIOReturnSuccess;
    }
    IOReturn getWriteCacheState(bool *value) override {*value = false; return kIOReturnSuccess;}
    IOReturn setWriteCacheState(bool) override {return kIOReturnUnsupported;}
};
OSDefineOperatorMethods(DataDisk)
OSObject *DataMeta::alloc() const {return new DataDisk;}

// IOStorageFamily is loaded: the root disk (ufs_normal_root.cpp) is of the same parent class.
int registerClass() {
    if (meta) return 0;
    auto parentName = OSSymbol::withCString("IOBlockStorageDevice");
    const OSSymbol *kernel = IOService::metaClass->getKmodName();
    void *handle = kernel ? OSMetaClass::preModLoad(kernel->getCStringNoCopy()) : nullptr;
    if (!handle || !parentName) return ENOMEM;
    const OSMetaClass *parent = OSMetaClass::getMetaClassWithName(parentName.get());
    DataMeta *made = parent && parent->getClassSize() == sizeof(IOBlockStorageDevice) ? new (metaStorage) DataMeta(parent, sizeof(DataDisk)) : nullptr;
    const bool good = made && OSMetaClass::checkModLoad(handle);
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess || !good) return EIO;
    meta = made;
    return 0;
}

// The volume that APFS made of the disk.
bool findVolume(const IOService *disk, char *device, size_t size) {
    auto matching = IOService::serviceMatching("AppleAPFSVolume");
    auto iterator = matching ? IOService::getMatchingServices(matching.get()) : nullptr;
    while (OSObject *object = iterator ? iterator->getNextObject() : nullptr) {
        auto *volume = OSDynamicCast(IOService, object);
        const IOService *above = volume;
        for (unsigned depth = 0; above && above != disk && depth < 64; ++depth) above = above->getProvider();
        if (!volume || above != disk) continue;
        auto property = volume->copyProperty(kIOBSDNameKey);
        const auto *name = OSDynamicCast(OSString, property.get());
        if (name) return snprintf(device, size, "/dev/%s", name->getCStringNoCopy()) < int(size);
    }
    return false;
}
} // namespace

extern "C" int tb_data_disk_open(const uint8_t *seed, size_t bytes, char *device, size_t size) {
    if (const int error = registerClass()) return error;
    IOService *platform = IOService::getPlatform();
    auto *disk = new DataDisk;
    uint32_t card = 1;
    uint64_t first = 0, sectors = 0;
    (void)PE_parse_boot_argn("tb371fc-data-card", &card, sizeof(card));
    const auto *root = card ? RouteASdRootSlice() : nullptr;
    const bool onCard = root && !RouteASdcc2OpenData(root, &first, &sectors);
    if (!platform || !disk || !disk->init(nullptr) || !(onCard ? disk->useCard(first, sectors) : disk->fill(seed, bytes))) return EINVAL;
    if (!disk->attach(platform) || !disk->start(platform)) return EIO;
    for (unsigned i = 0; i < 200; ++i) {
        if (findVolume(disk, device, size)) return 0;
        IOSleep(50);
    }
    return ETIMEDOUT;
}
#endif
