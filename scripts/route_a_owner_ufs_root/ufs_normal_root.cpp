/* SPDX-License-Identifier: MIT
 * macOS 27 owner-verified UFS normal-boot bridge (rootdev=ufs0) with strictly
 * read-only, fail-closed, bounds-clamped GPT partition-slice support.
 *
 * Keeps Stage 6A frozen files in scripts/route_a_tb371fc_ufs/ and
 * scripts/route_a_tb371fc_owner_root/ completely untouched while reusing the
 * real RouteATb371fcUfsOpen/Read transport, UniXNU VerifiedRoot RSA-3072 +
 * per-4 KiB SHA-256 verification, and route_a_owner_ram_root post-mount tmpfs
 * overlay + IOPlatformUUID publishing.
 */
#if defined(XNU_NATIVE_TB371FC_UFS) && XNU_NATIVE_TB371FC_UFS && \
    defined(XNU_OWNER_UFS_NORMAL_BOOT) && XNU_OWNER_UFS_NORMAL_BOOT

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
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <pexpert/boot.h>
#include <arm/machine_routines.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/types.h>
#include "route_a_tb371fc_ufs.h"
#include "route_a_tb371fc_ufs_gpt_slice.h"
#include "route_a_owner_ufs_root.h"
#include "sdcc2.h"
#include "hash_table.h"
#include "ram_root.h"
#include "verified_root.h"

#if !DEVELOPMENT && !DEBUG
#error The Route A owner UFS normal-boot bridge is an explicit development build
#endif

#if TARGET_OS_OSX && !(defined(XNU_ROUTE_A_MACOS_IOSTORAGE_ABI) && XNU_ROUTE_A_MACOS_IOSTORAGE_ABI)
#error macOS 27 UFS provider requires XNU_ROUTE_A_MACOS_IOSTORAGE_ABI=1
#endif

extern "C" {
extern const uint8_t route_a_owner_root_public_key[VR_KEY_BYTES];
extern const struct vr_crypto vr_xnu_crypto;

volatile uint32_t route_a_ufs_normal_stage;
volatile uint32_t route_a_ufs_normal_error;
volatile uint32_t route_a_ufs_normal_slice_mode;
volatile uint64_t route_a_ufs_normal_slice_start_lba;
volatile uint64_t route_a_ufs_normal_slice_block_count;
volatile uint32_t route_a_ufs_normal_verified_state; /* 0 idle, 1 opening, 2 ready, 3 failed */
volatile uint32_t route_a_ufs_normal_verified_status;
volatile uint64_t route_a_ufs_normal_verified_blocks;
volatile uint64_t route_a_ufs_normal_integrity_failures;
volatile uint64_t route_a_ufs_normal_io_failures;
volatile uint64_t route_a_ufs_normal_reads;
volatile uint64_t route_a_ufs_normal_read_failures;
volatile uint32_t route_a_ufs_normal_query_device;
volatile uint32_t route_a_ufs_normal_query_matches;
volatile uint32_t route_a_ufs_normal_query_depth;
volatile uint32_t route_a_ufs_normal_query_accepted;
char route_a_ufs_normal_query_uuid[37];
}

namespace {

constexpr uint64_t kSectorBytes = 512;
constexpr size_t kReadChunk = 64 * 1024;
constexpr const char *kFamily = "com.apple.iokit.IOStorageFamily";
constexpr const char *kClass = "RouteATb371fcUfsBlock";

struct vr_view gVerifiedView;
struct route_a_ufs_slice gActiveSlice;
bool gSdRoot;
uint64_t gRootBytes;    // the root in the slice: all of it, or what is before the hash table

// The hash table on the card, for a manifest that signs the table (hash_table.h). Groups of it stay in memory.
struct HashGroup {
    uint64_t number;    // plus one; 0: nothing here
    uint8_t bytes[kTbGroup * kTbBlock];
};
constexpr uint64_t kHashGroups = 512;   // 8 MiB, the hashes of 1 GiB
uint64_t gTableAt;      // in the slice; 0: the manifest has the hashes of the root itself
HashGroup *gHashGroups;
IOLock *gHashLock;

// Route even incomplete SD requests into the rejecting path before UFS open.
static bool sdRequested()
{
    char name[32] = {};
    return (PE_parse_boot_arg_str("rootdev", name, sizeof(name)) && !strcmp(name, "sd0")) ||
        PE_parse_boot_arg_str("root-transport", name, sizeof(name)) ||
        PE_parse_boot_arg_str("sd-root-part-guid", name, sizeof(name)) ||
        PE_parse_boot_arg_str("sd-root-lba", name, sizeof(name));
}

class RouteATb371fcUfsNormalBlock;

class UfsNormalLateMetaClass final : public OSMetaClass {
public:
    explicit UfsNormalLateMetaClass(const OSMetaClass *parent, unsigned int bytes)
        : OSMetaClass(kClass, parent, bytes) {}
    ~UfsNormalLateMetaClass() override = default;
    OSObject *alloc() const override;
    static void *operator new(size_t, void *storage) { return storage; }
};

alignas(UfsNormalLateMetaClass) unsigned char gMetaStorage[sizeof(UfsNormalLateMetaClass)];
UfsNormalLateMetaClass *gUfsMeta = nullptr;
RouteATb371fcUfsNormalBlock *gPublishedBlock = nullptr;
IOService *gPublishedRootMedia = nullptr;
uint32_t gPublicationState = 0;   /* 0 idle, 1 publishing, 2 ready */
uint32_t gRootSelectionState = 0; /* 0 idle, 1 selecting, 2 selected */

static int rawUfsRead(void *, uint64_t byteOffset, void *dst, size_t bytes)
{
    return RouteATb371fcUfsRead(byteOffset, dst, bytes);
}

static IOReturn ioStatus(int error)
{
    switch (error) {
    case 0: return kIOReturnSuccess;
    case EINVAL:
    case ERANGE: return kIOReturnBadArgument;
    case ENOMEM: return kIOReturnNoMemory;
    case EROFS: return kIOReturnNotWritable;
    case ENODEV:
    case ENXIO: return kIOReturnNotReady;
    case EAUTH: return kIOReturnNotPrivileged;
    default: return kIOReturnIOError;
    }
}

static int verifiedReady()
{
    return __atomic_load_n(&route_a_ufs_normal_verified_state, __ATOMIC_ACQUIRE) == 2 &&
        gVerifiedView.hashes != nullptr && gVerifiedView.image_bytes != 0 &&
        gActiveSlice.valid == 1U;
}

static int failPolicy(uint32_t status)
{
    __atomic_store_n(&route_a_ufs_normal_verified_status, status, __ATOMIC_RELAXED);
    __atomic_store_n(&route_a_ufs_normal_verified_state, 3, __ATOMIC_RELEASE);
    return EAUTH;
}

/* Read an optional NUL-terminated string property from /chosen in ADT.
 * Returns: 1 found and copied, 0 not present, -1 malformed. */
static int readChosenString(const char *propName, char *out, size_t outSize)
{
    DTEntry chosen = nullptr;
    const void *prop = nullptr;
    unsigned int propLen = 0;

    out[0] = '\0';
    if (SecureDTLookupEntry(nullptr, "/chosen", &chosen) != kSuccess) {
        return 0;
    }
    if (SecureDTGetProperty(chosen, propName, &prop, &propLen) != kSuccess) {
        return 0;
    }
    if (!prop || propLen == 0 || propLen > outSize) {
        return -1;
    }
    const char *text = static_cast<const char *>(prop);
    /* Accept NUL-terminated or exact non-NUL ASCII string fitting in outSize-1. */
    size_t len = propLen;
    while (len > 0 && text[len - 1] == '\0') {
        --len;
    }
    if (len == 0 || len >= outSize) {
        return -1;
    }
    for (size_t i = 0; i < len; ++i) {
        if (text[i] == '\0') {
            return -1;
        }
    }
    memcpy(out, text, len);
    out[len] = '\0';
    return 1;
}

/* Merge an optional selector value from boot-args and ADT /chosen.
 * Fail-closed if malformed or if both are present and disagree. */
static int resolveSelectorString(const char *name, char *out, size_t outSize, bool *found)
{
    char fromArg[64] = {0};
    char fromDt[64] = {0};

    *found = false;
    out[0] = '\0';
    const bool hasArg = PE_parse_boot_arg_str(name, fromArg, static_cast<int>(sizeof(fromArg))) != FALSE;
    const int dtRes = readChosenString(name, fromDt, sizeof(fromDt));
    if (dtRes < 0) {
        return EINVAL;
    }
    const bool hasDt = dtRes == 1;
    if (hasArg && fromArg[0] == '\0') {
        return EINVAL;
    }
    if (hasArg && hasDt && strcmp(fromArg, fromDt) != 0) {
        return EINVAL;
    }
    const char *chosen = hasArg ? fromArg : (hasDt ? fromDt : nullptr);
    if (!chosen) {
        return 0;
    }
    const size_t len = strlen(chosen);
    if (len == 0 || len >= outSize) {
        return EINVAL;
    }
    memcpy(out, chosen, len + 1);
    *found = true;
    return 0;
}

/* Merge optional ufs-root-part-guid from boot-args and ADT /chosen by parsing
 * each present value into a 16-byte UEFI GPT GUID and comparing parsed bytes
 * (case-insensitive canonical RFC 4122 equivalence), failing closed on any
 * malformed GUID or mismatch. */
static int resolvePartGuidSelector(uint8_t guidOut[16], uint8_t *hasGuidOut)
{
    char fromArg[64] = {0};
    char fromDt[64] = {0};
    char bootUuid[64] = {0};

    const char *key = gSdRoot ? "sd-root-part-guid" : "ufs-root-part-guid";
    const bool hasArg = PE_parse_boot_arg_str(key, fromArg,
                                              static_cast<int>(sizeof(fromArg))) != FALSE;
    const int dtRes = readChosenString(key, fromDt, sizeof(fromDt));
    if (gSdRoot && (!hasArg || dtRes != 1)) { return EINVAL; }
    if (dtRes < 0) {
        bzero(guidOut, 16);
        *hasGuidOut = 0;
        return EINVAL;
    }
    const bool hasDt = dtRes == 1;
    const char *bootUuidPtr = nullptr;
    if ((hasArg && strcmp(fromArg, "boot-uuid") == 0) ||
        (hasDt && strcmp(fromDt, "boot-uuid") == 0)) {
        if (readChosenString("boot-uuid", bootUuid, sizeof(bootUuid)) != 1) {
            bzero(guidOut, 16);
            *hasGuidOut = 0;
            return EINVAL;
        }
        bootUuidPtr = bootUuid;
    }
    return route_a_ufs_resolve_part_guid_selector(
        hasArg ? fromArg : nullptr,
        hasDt ? fromDt : nullptr,
        bootUuidPtr,
        guidOut,
        hasGuidOut);
}

static int loadSliceSelector(struct route_a_ufs_slice_selector *selector)
{
    bzero(selector, sizeof(*selector));

    int err = resolvePartGuidSelector(selector->part_guid_raw, &selector->has_part_guid);
    if (err) {
        return err;
    }

    if (gSdRoot) {
        char value[64] = {};
        int enabled = 0;
        if (!selector->has_part_guid ||
            !PE_parse_boot_arg_str("rootdev", value, sizeof(value)) || strcmp(value, "sd0") ||
            !PE_parse_boot_arg_str("root-transport", value, sizeof(value)) || strcmp(value, "sdcc2") ||
            PE_parse_boot_arg_str("rd", value, sizeof(value)) ||
            PE_parse_boot_argn("native-ufs-apfs-root", &enabled, sizeof(enabled)) ||
            PE_parse_boot_arg_str("ufs-root-part-guid", value, sizeof(value)) ||
            PE_parse_boot_arg_str("ufs-root-lba", value, sizeof(value)) ||
            readChosenString("ufs-root-part-guid", value, sizeof(value)) != 0 ||
            readChosenString("ufs-root-lba", value, sizeof(value)) != 0) { return EINVAL; }
        /* Optional: a contiguous file inside the partition, in 512-byte LBAs. */
        if (PE_parse_boot_arg_str("sd-root-lba", value, sizeof(value))) {
            err = route_a_ufs_parse_lba_range(value, &selector->expected_start_lba,
                                              &selector->expected_block_count);
            if (err) { return err; }
            selector->has_lba_range = 1;
        }
        return 0;
    }
    char lbaText[64] = {0};
    bool hasLba = false;
    err = resolveSelectorString("ufs-root-lba", lbaText, sizeof(lbaText), &hasLba);
    if (err) {
        return err;
    }
    if (hasLba) {
        err = route_a_ufs_parse_lba_range(lbaText, &selector->expected_start_lba,
                                          &selector->expected_block_count);
        if (err) {
            return err;
        }
        selector->has_lba_range = 1;
    }
    return 0;
}

static int copyOwnerManifest(uint64_t capacity, const uint8_t **bytes, size_t *length,
                             void **owned)
{
    *bytes = nullptr;
    *length = 0;
    *owned = nullptr;

    DTEntry entry = nullptr;
    const void *property = nullptr;
    unsigned int propertyBytes = 0;
    if (SecureDTLookupEntry(nullptr, "/chosen/memory-map", &entry) != kSuccess ||
        SecureDTGetProperty(entry, "OwnerRootManifest", &property, &propertyBytes) != kSuccess ||
        !property || propertyBytes != sizeof(DTMemoryMapRange)) {
        return EAUTH;
    }
    static_assert(sizeof(DTMemoryMapRange) == 16, "native firmware range ABI changed");
    DTMemoryMapRange range;
    memcpy(&range, property, sizeof(range));

    const boot_args *boot = static_cast<const boot_args *>(PE_state.bootArgs);
    const uint64_t blocks = capacity / VR_BLOCK_BYTES;
    constexpr uint64_t prefix = VR_HEADER_BYTES + VR_SIGNATURE_BYTES;
    if (!boot || boot->Version != kBootArgsVersion2 || boot->Revision != kBootArgsRevision2 ||
        blocks > (SIZE_MAX - prefix) / 32) {
        return EAUTH;
    }
    // As many hashes as the slice has blocks, or fewer: then they are those of the hash table.
    const uint64_t expected = range.length;
    if (expected <= prefix || (expected - prefix) % 32 || (expected - prefix) / 32 > blocks || expected > boot->memSize / 2 ||
        expected > SIZE_MAX - 0x3fff || (range.paddr & 0x3fff) ||
        !boot->memSize || boot->physBase > UINT64_MAX - boot->memSize ||
        boot->topOfKernelData <= boot->physBase ||
        boot->topOfKernelData > boot->physBase + boot->memSize ||
        range.paddr < boot->physBase || range.paddr >= boot->topOfKernelData) {
        return EAUTH;
    }
    const uint64_t reserved = (expected + 0x3fff) & ~UINT64_C(0x3fff);
    if (reserved > boot->topOfKernelData - range.paddr) {
        return EAUTH;
    }
    void *copy = IOMalloc(static_cast<size_t>(expected));
    if (!copy) {
        return ENOMEM;
    }
    const void *source = reinterpret_cast<const void *>(
        ml_static_ptovirt(static_cast<vm_offset_t>(range.paddr)));
    if (!source) {
        IOFree(copy, static_cast<size_t>(expected));
        return EAUTH;
    }
    memcpy(copy, source, static_cast<size_t>(expected));
    *bytes = static_cast<const uint8_t *>(copy);
    *length = static_cast<size_t>(expected);
    *owned = copy;
    return 0;
}

static int sliceRead(uint64_t offset, void *bytes, size_t length)
{
    return gSdRoot
        ? sdcc2_slice_read(&gActiveSlice, RouteASdcc2Read, nullptr, offset, bytes, length)
        : route_a_ufs_slice_read(&gActiveSlice, rawUfsRead, nullptr, offset, bytes, length);
}

static int openHashTable(uint64_t capacity)
{
    const uint64_t table = gVerifiedView.image_bytes;
    auto *head = static_cast<uint8_t *>(IOMalloc(kTbBlock));
    if (!head) { return ENOMEM; }
    int error = sliceRead(capacity - table, head, kTbBlock);
    if (!error && vr_verify_block(&gVerifiedView, 0, head, kTbBlock, &vr_xnu_crypto) != VR_OK) { error = EAUTH; }
    const uint64_t root = error ? 0 : tb_table_root_bytes(head, table, capacity, gVerifiedView.volume_uuid);
    IOFree(head, kTbBlock);
    if (error || !root) { return error ? error : EAUTH; }
    gHashLock = IOLockAlloc();
    gHashGroups = static_cast<HashGroup *>(IOMallocZeroData(kHashGroups * sizeof(HashGroup)));
    if (!gHashLock || !gHashGroups) { return ENOMEM; }
    gTableAt = capacity - table;
    gRootBytes = root;
    IOLog("RouteA: root of %llu B, its hash table of %llu B stays on the card\n", root, table);
    return 0;
}

// `data` is not trusted before this returns 0. An error number, or -1 when the bytes are not those of the owner.
static int verifyRootBlock(uint64_t block, const uint8_t *data)
{
    if (!gTableAt) { return vr_verify_block(&gVerifiedView, block, data, VR_BLOCK_BYTES, &vr_xnu_crypto) == VR_OK ? 0 : -1; }
    uint64_t number, offset;
    tb_table_place(block, &number, &offset);
    uint8_t expected[32];
    int error = 0;
    IOLockLock(gHashLock);
    HashGroup *group = &gHashGroups[number % kHashGroups];
    if (group->number != number + 1) {
        const uint64_t first = 1 + number * kTbGroup, left = gVerifiedView.block_count - first;
        const uint64_t count = left < kTbGroup ? left : kTbGroup;
        group->number = 0;
        error = sliceRead(gTableAt + first * kTbBlock, group->bytes, count * kTbBlock);
        for (uint64_t i = 0; !error && i != count; ++i) {
            if (vr_verify_block(&gVerifiedView, first + i, group->bytes + i * kTbBlock, kTbBlock, &vr_xnu_crypto) != VR_OK) { error = -1; }
        }
        if (!error) { group->number = number + 1; }
    }
    memcpy(expected, group->bytes + offset, sizeof(expected));
    IOLockUnlock(gHashLock);
    if (error) { return error; }
    struct vr_view one = {};
    one.hashes = expected;
    one.image_bytes = VR_BLOCK_BYTES;
    one.block_count = 1;
    return vr_verify_block(&one, 0, data, VR_BLOCK_BYTES, &vr_xnu_crypto) == VR_OK ? 0 : -1;
}

static int openVerifiedManifest(uint64_t capacity)
{
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&route_a_ufs_normal_verified_state, &expected, 1, false,
            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return expected == 2 && gActiveSlice.byte_length == capacity ? 0 : EAUTH;
    }
    if (!capacity || (capacity % VR_BLOCK_BYTES) || capacity > static_cast<uint64_t>(INT64_MAX)) {
        return failPolicy(VR_FORMAT);
    }
    const uint8_t *manifest = nullptr;
    size_t manifestBytes = 0;
    void *snapshot = nullptr;
    const int inputError = copyOwnerManifest(capacity, &manifest, &manifestBytes, &snapshot);
    if (inputError) {
        failPolicy(VR_FORMAT);
        return inputError;
    }
    const int result = vr_open(manifest, manifestBytes,
        route_a_owner_root_public_key, 1, &vr_xnu_crypto, &gVerifiedView);
    if (result != VR_OK) {
        if (snapshot) { IOFree(snapshot, manifestBytes); }
        return failPolicy(static_cast<uint32_t>(result));
    }
    if (!gVerifiedView.hashes || gVerifiedView.image_bytes % VR_BLOCK_BYTES || gVerifiedView.image_bytes > capacity ||
        gVerifiedView.block_count != gVerifiedView.image_bytes / VR_BLOCK_BYTES) {
        if (snapshot) { IOFree(snapshot, manifestBytes); }
        return failPolicy(VR_FORMAT);
    }
    gRootBytes = capacity;
    if (gVerifiedView.image_bytes != capacity) {
        const int error = openHashTable(capacity);
        if (error) {
            if (snapshot) { IOFree(snapshot, manifestBytes); }
            failPolicy(VR_HASH_TABLE);
            return error;
        }
    }
    __atomic_store_n(&route_a_ufs_normal_verified_status, VR_OK, __ATOMIC_RELAXED);
    __atomic_store_n(&route_a_ufs_normal_verified_state, 2, __ATOMIC_RELEASE);
    return 0;
}

static int verifiedVolumeMatches(const char *uuid)
{
    if (!uuid || !verifiedReady()) {
        return 0;
    }
    static const char digits[] = "0123456789ABCDEF";
    unsigned at = 0;
    for (unsigned i = 0; i != 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            if (uuid[at++] != '-') { return 0; }
        }
        if (uuid[at++] != digits[gVerifiedView.volume_uuid[i] >> 4] ||
            uuid[at++] != digits[gVerifiedView.volume_uuid[i] & 15]) {
            return 0;
        }
    }
    return uuid[at] == '\0' && verifiedReady();
}

/* Every non-final chunk advances by an integral number of verification
 * blocks. The first aligned span therefore bounds all later spans. */
static_assert(kReadChunk % VR_BLOCK_BYTES == 0, "read chunk must preserve block offset");
static size_t snapshotSpan(uint64_t offset, size_t bytes)
{
    const size_t covered = offset % VR_BLOCK_BYTES + bytes;
    return (covered + VR_BLOCK_BYTES - 1) / VR_BLOCK_BYTES * VR_BLOCK_BYTES;
}

/* Only the requesting thread owns snapshot. It may contain unverified data
 * after an error, so never pass the caller's I/O descriptor as scratch. */
static int verifiedSliceRead(uint64_t offset, size_t bytes, uint8_t *snapshot, size_t capacity)
{
    if (!verifiedReady()) {
        return EAUTH;
    }
    if (!snapshot || !bytes || bytes > kReadChunk ||
        offset >= gRootBytes || bytes > gRootBytes - offset) {
        return EINVAL;
    }
    const uint64_t begin = offset - offset % VR_BLOCK_BYTES;
    const size_t span = snapshotSpan(offset, bytes);
    if (span > capacity || span > gRootBytes - begin) {
        return EINVAL;
    }
    int error = sliceRead(begin, snapshot, span);
    if (error) {
        __atomic_fetch_add(&route_a_ufs_normal_io_failures, 1, __ATOMIC_RELAXED);
        failPolicy(VR_BLOCK);
    } else {
        for (size_t pos = 0; pos < span; pos += VR_BLOCK_BYTES) {
            const int result = verifyRootBlock((begin + pos) / VR_BLOCK_BYTES, snapshot + pos);
            if (result) {
                __atomic_fetch_add(result < 0 ? &route_a_ufs_normal_integrity_failures : &route_a_ufs_normal_io_failures, 1, __ATOMIC_RELAXED);
                error = failPolicy(VR_BLOCK);
                break;
            }
            __atomic_fetch_add(&route_a_ufs_normal_verified_blocks, 1, __ATOMIC_RELAXED);
        }
    }
    if (!error && !verifiedReady()) {
        error = EAUTH;
    }
    return error;
}

class RouteATb371fcUfsNormalBlock final : public IOBlockStorageDevice {
    uint64_t capacityBytes = 0;
    bool sliced = false;
    bool online = false;

public:
    RouteATb371fcUfsNormalBlock()
        : IOBlockStorageDevice(gUfsMeta)
    {
        gUfsMeta->instanceConstructed();
    }
    ~RouteATb371fcUfsNormalBlock() override = default;
    static void *operator new(size_t size);
    static void operator delete(void *memory, size_t size);
    const OSMetaClass *getMetaClass() const override { return gUfsMeta; }
    static RouteATb371fcUfsNormalBlock *withCapacity(uint64_t capacity, bool isSliced)
    {
        if (!capacity || (capacity % kSectorBytes) || !gUfsMeta) {
            return nullptr;
        }
        auto *self = new RouteATb371fcUfsNormalBlock;
        if (!self) {
            return nullptr;
        }
        if (!self->IOBlockStorageDevice::init(nullptr)) {
            self->release();
            return nullptr;
        }
        self->capacityBytes = capacity;
        self->sliced = isSliced;
        return self;
    }

    bool authenticatesVolume(const char *uuid) const
    {
        return __atomic_load_n(&online, __ATOMIC_ACQUIRE) && verifiedVolumeMatches(uuid);
    }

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
    char *getProductString() override
    {
        if (gSdRoot) return const_cast<char *>("TB371FC SDCC2 GPT Slice");
        return const_cast<char *>(sliced ? "TB371FC UFS GPT Slice" : "TB371FC UFS LUN0");
    }
    char *getRevisionString() override { return const_cast<char *>("2"); }
    char *getAdditionalDeviceInfoString() override
    {
        if (gSdRoot) return const_cast<char *>("Read-only VerifiedRoot over SDCC2");
        return const_cast<char *>(sliced
            ? "Read-only VerifiedRoot GPT partition slice over native UFS LUN0"
            : "Read-only VerifiedRoot over native UFS LUN0");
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
    IOReturn reportRemovability(bool *value) override { return reportEjectability(value); }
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
        return __atomic_load_n(&online, __ATOMIC_ACQUIRE) ? kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn doSynchronize(UInt64 block, UInt64 count, IOStorageSynchronizeOptions) override
    {
        const uint64_t blocks = capacityBytes / kSectorBytes;
        if (count ? (block >= blocks || count > blocks - block) : block != 0) {
            return kIOReturnBadArgument;
        }
        return doSynchronizeCache();
    }
    IOReturn doUnmap(IOBlockStorageDeviceExtent *, UInt32, IOStorageUnmapOptions) override
    {
        return kIOReturnNotWritable;
    }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                              IOStorageAttributes *, IOStorageCompletion *completion) override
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
        const uint64_t length = count * kSectorBytes;
        const uint64_t start = block * kSectorBytes;
        const size_t capacity = snapshotSpan(start, length < kReadChunk ? length : kReadChunk);
        uint8_t *snapshot = static_cast<uint8_t *>(IOMalloc(capacity));
        if (!snapshot) {
            return kIOReturnNoMemory;
        }
        const IOStorageCompletion done = *completion;
        uint64_t copied = 0;
        IOReturn status = kIOReturnSuccess;
        __atomic_fetch_add(&route_a_ufs_normal_reads, 1, __ATOMIC_RELAXED);
        while (copied < length) {
            const size_t amount = static_cast<size_t>(
                length - copied < kReadChunk ? length - copied : kReadChunk);
            const uint64_t offset = start + copied;
            status = ioStatus(verifiedSliceRead(offset, amount, snapshot, capacity));
            if (status != kIOReturnSuccess) {
                break;
            }
            const uint64_t actual = buffer->writeBytes(copied, snapshot + (offset % VR_BLOCK_BYTES), amount);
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
        IOFree(snapshot, capacity);
        if (status != kIOReturnSuccess) {
            __atomic_fetch_add(&route_a_ufs_normal_read_failures, 1, __ATOMIC_RELAXED);
        }
        done.action(done.target, done.parameter, status, copied);
        return kIOReturnSuccess;
    }
};

OSDefineOperatorMethods(RouteATb371fcUfsNormalBlock)

OSObject *UfsNormalLateMetaClass::alloc() const
{
    return new RouteATb371fcUfsNormalBlock;
}

static int registerLateClass()
{
    if (gUfsMeta) {
        return 0;
    }
    OSReturn loaded = OSKext::loadKextWithIdentifier(kFamily, false, true,
        kOSKextExcludeNone, kOSKextExcludeNone);
    if (loaded != kOSReturnSuccess) {
        return ENXIO;
    }
    auto parentName = OSSymbol::withCString("IOBlockStorageDevice");
    auto ownName = OSSymbol::withCString(kClass);
    if (!parentName || !ownName) {
        return ENOMEM;
    }
    const OSSymbol *kernelName = IOService::metaClass->getKmodName();
    if (!kernelName || strcmp(kernelName->getCStringNoCopy(), "__kernel__")) {
        return EINVAL;
    }
    void *handle = OSMetaClass::preModLoad(kernelName->getCStringNoCopy());
    if (!handle) {
        return ENOMEM;
    }
    const OSMetaClass *parent = OSMetaClass::getMetaClassWithName(parentName.get());
    UfsNormalLateMetaClass *meta = nullptr;
    int error = 0;
    if (!parent || parent->getClassSize() != sizeof(IOBlockStorageDevice) ||
        OSMetaClass::getMetaClassWithName(ownName.get())) {
        error = EINVAL;
    } else {
        meta = new (gMetaStorage) UfsNormalLateMetaClass(parent,
            static_cast<unsigned int>(sizeof(RouteATb371fcUfsNormalBlock)));
        if (!OSMetaClass::checkModLoad(handle)) {
            meta->~UfsNormalLateMetaClass();
            meta = nullptr;
            error = ENOMEM;
        }
    }
    OSReturn registered = OSMetaClass::postModLoad(handle);
    if (registered != kOSReturnSuccess) {
        if (meta) { meta->~UfsNormalLateMetaClass(); }
        return EIO;
    }
    if (error) {
        return error;
    }
    gUfsMeta = meta;
    return 0;
}

static int copyPublishedRoot(char *name, size_t size, dev_t *device,
                             uint32_t *flags, IOService **mediaOut)
{
    auto matching = IOService::serviceMatching("IOMedia");
    if (!matching) { return ENOMEM; }
    auto iterator = IOService::getMatchingServices(matching.get());
    /* copyExistingServices returns nullptr when the matched set is still empty. */
    if (!iterator) { return EAGAIN; }
    IOService *chosen = nullptr;
    while (OSObject *object = iterator->getNextObject()) {
        IOService *media = OSDynamicCast(IOService, object);
        if (!media || !media->metaCast("IOMedia")) { continue; }
        IOService *driver = media->getProvider();
        if (!driver || !driver->metaCast("IOBlockStorageDriver") ||
            driver->getProvider() != gPublishedBlock) {
            continue;
        }
        auto wholeProperty = media->copyProperty("Whole");
        auto nameProperty = media->copyProperty(kIOBSDNameKey);
        auto majorProperty = media->copyProperty(kIOBSDMajorKey);
        auto minorProperty = media->copyProperty(kIOBSDMinorKey);
        const OSBoolean *whole = OSDynamicCast(OSBoolean, wholeProperty.get());
        const OSString *bsdName = OSDynamicCast(OSString, nameProperty.get());
        const OSNumber *bsdMajor = OSDynamicCast(OSNumber, majorProperty.get());
        const OSNumber *bsdMinor = OSDynamicCast(OSNumber, minorProperty.get());
        if (!whole || !whole->isTrue() || !bsdName || !bsdMajor || !bsdMinor) {
            continue;
        }
        const uint64_t majorValue = bsdMajor->unsigned64BitValue();
        const uint64_t minorValue = bsdMinor->unsigned64BitValue();
        const char *text = bsdName->getCStringNoCopy();
        const size_t length = bsdName->getLength();
        if (!text || !length || length >= size || majorValue > 0xff || minorValue > 0xffffff) {
            if (chosen) { chosen->release(); }
            return EINVAL;
        }
        if (chosen) {
            chosen->release();
            return EEXIST;
        }
        const dev_t number = makedev(static_cast<uint32_t>(majorValue),
                                     static_cast<uint32_t>(minorValue));
        if (number == NODEV || major(number) != majorValue || minor(number) != minorValue) {
            return EINVAL;
        }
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

} // namespace

extern "C" int route_a_ufs_normal_root_requested(void)
{
    if (sdRequested()) return 1;
    int enabled = 0;
    char rd[8] = {0};
    char rootdev[8] = {0};

    if (!PE_parse_boot_argn("native-ufs-apfs-root", &enabled, sizeof(enabled)) ||
        enabled != 1) {
        return 0;
    }
    if (PE_parse_boot_argn("rd", rd, sizeof(rd))) {
        return 0;
    }
    if (!PE_parse_boot_argn("rootdev", rootdev, sizeof(rootdev))) {
        return 0;
    }
    return memcmp(rootdev, "ufs0", sizeof("ufs0")) == 0;
}

extern "C" int route_a_ufs_any_root_requested(void)
{
    if (sdRequested()) return 1;
    int enabled = 0;
    char name[8] = {0};

    if (!PE_parse_boot_argn("native-ufs-apfs-root", &enabled, sizeof(enabled)) ||
        enabled != 1) {
        return 0;
    }
    if (PE_parse_boot_argn("rd", name, sizeof(name))) {
        return memcmp(name, "ufs0", sizeof("ufs0")) == 0;
    }
    if (PE_parse_boot_argn("rootdev", name, sizeof(name))) {
        return memcmp(name, "ufs0", sizeof("ufs0")) == 0;
    }
    return 0;
}

extern "C" int route_a_ufs_normal_verified_volume_uuid(uint8_t uuid_out[16])
{
    if (!uuid_out || !verifiedReady()) {
        return EAUTH;
    }
    memcpy(uuid_out, gVerifiedView.volume_uuid, 16);
    return 0;
}

extern "C" int RouteATb371fcUfsNormalBlockPublish(void **blockService)
{
    if (!blockService) { return EINVAL; }
    *blockService = nullptr;
    if (!route_a_ufs_any_root_requested()) { return ENXIO; }

    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gPublicationState, &expected, 1, false,
            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (expected == 2 && gPublishedBlock) {
            *blockService = gPublishedBlock;
            return 0;
        }
        return EBUSY;
    }

    int error = 0;
    struct route_a_ufs_media rawMedia = {};
    struct route_a_ufs_slice_selector selector = {};
    uint8_t *scratch = nullptr;
    RouteATb371fcUfsNormalBlock *block = nullptr;
    IOService *platform = nullptr;

    route_a_ufs_normal_stage = 1;
    gSdRoot = sdRequested();
    error = loadSliceSelector(&selector);

    if (!error) {
        route_a_ufs_normal_stage = 2;
        if (gSdRoot) {
            error = RouteASdcc2Open(&rawMedia.block_count);
        } else {
            error = RouteATb371fcUfsOpen(&rawMedia);
        }
        if (error < 0) { error = EIO; }
    }
    if (!error && !gSdRoot) {
        if (rawMedia.lun != 0 || rawMedia.block_size != ROUTE_A_UFS_GPT_SECTOR_BYTES ||
            rawMedia.block_count == 0 ||
            rawMedia.block_count > UINT64_MAX / rawMedia.block_size ||
            rawMedia.capacity_bytes != rawMedia.block_count * rawMedia.block_size ||
            rawMedia.capacity_bytes > static_cast<uint64_t>(INT64_MAX)) {
            error = EINVAL;
        }
    }
    if (!error) {
        route_a_ufs_normal_stage = 3;
        scratch = static_cast<uint8_t *>(IOMalloc(ROUTE_A_UFS_GPT_SECTOR_BYTES));
        if (!scratch) {
            error = ENOMEM;
        } else {
            error = gSdRoot
                ? sdcc2_slice_open(RouteASdcc2Read, nullptr, rawMedia.block_count,
                                   &selector, scratch, &gActiveSlice)
                : route_a_ufs_slice_open(rawUfsRead, nullptr, rawMedia.block_size,
                                         rawMedia.block_count, &selector, scratch, &gActiveSlice);
            IOFree(scratch, ROUTE_A_UFS_GPT_SECTOR_BYTES);
            scratch = nullptr;
        }
    }
    if (!error) {
        route_a_ufs_normal_slice_mode = gActiveSlice.mode;
        route_a_ufs_normal_slice_start_lba = gActiveSlice.start_lba;
        route_a_ufs_normal_slice_block_count = gActiveSlice.block_count;
        if (gActiveSlice.mode != ROUTE_A_UFS_SLICE_MODE_RAW_LUN0) {
            char guidStr[37];
            route_a_ufs_format_gpt_guid_to_uuid(gActiveSlice.partition_guid, guidStr);
            IOLog("RouteA %s GPT slice: mode=%u part#%u guid=%s lba=%llu count=%llu (%llu B, read-only)\n",
                  gSdRoot ? "SDCC2" : "UFS",
                  gActiveSlice.mode, gActiveSlice.partition_index, guidStr,
                  static_cast<unsigned long long>(gActiveSlice.start_lba),
                  static_cast<unsigned long long>(gActiveSlice.block_count),
                  static_cast<unsigned long long>(gActiveSlice.byte_length));
        } else {
            IOLog("RouteA UFS raw LUN0: lba=0 count=%llu (%llu B, read-only)\n",
                  static_cast<unsigned long long>(gActiveSlice.block_count),
                  static_cast<unsigned long long>(gActiveSlice.byte_length));
        }
        route_a_ufs_normal_stage = 4;
        error = openVerifiedManifest(gActiveSlice.byte_length);
    }
    if (!error) {
        route_a_ufs_normal_stage = 5;
        error = registerLateClass();
    }
    if (!error) {
        route_a_ufs_normal_stage = 6;
        platform = IOService::getPlatform();
        block = RouteATb371fcUfsNormalBlock::withCapacity(
            gRootBytes,
            gActiveSlice.mode != ROUTE_A_UFS_SLICE_MODE_RAW_LUN0);
        if (!platform || !block) {
            error = ENOMEM;
        } else if (!block->attach(platform)) {
            error = EIO;
        } else if (!block->start(platform)) {
            block->detach(platform);
            error = EIO;
        }
    }
    if (error) {
        if (block) { block->release(); }
        route_a_ufs_normal_error = static_cast<uint32_t>(error);
        __atomic_store_n(&gPublicationState, 0, __ATOMIC_RELEASE);
        return error;
    }
    gPublishedBlock = block;
    route_a_ufs_normal_error = 0;
    route_a_ufs_normal_stage = 7;
    __atomic_store_n(&gPublicationState, 2, __ATOMIC_RELEASE);
    *blockService = gPublishedBlock;
    return 0;
}

extern "C" int RouteATb371fcUfsNormalIokitRoot(char *name, size_t size,
    dev_t *device, uint32_t *flags, void **rootService)
{
    if (!name || !size || !device || !flags || !rootService) { return EINVAL; }
    name[0] = 0;
    *device = NODEV;
    *flags = 0;
    *rootService = nullptr;
    if (!route_a_ufs_any_root_requested()) { return ENXIO; }

    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gRootSelectionState, &expected, 1, false,
            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return EBUSY;
    }
    void *block = nullptr;
    int error = RouteATb371fcUfsNormalBlockPublish(&block);
    IOService *media = nullptr;
    if (!error) {
        route_a_ufs_normal_stage = 8;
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
        route_a_ufs_normal_error = static_cast<uint32_t>(error);
        __atomic_store_n(&gRootSelectionState, 0, __ATOMIC_RELEASE);
        return error;
    }
    gPublishedRootMedia = media;
    route_a_ufs_normal_error = 0;
    route_a_ufs_normal_stage = 9;
    *rootService = gPublishedRootMedia;
    __atomic_store_n(&gRootSelectionState, 2, __ATOMIC_RELEASE);
    return 0;
}

// For the Data volume beside it (data_disk.cpp).
extern "C" const struct route_a_ufs_slice *RouteASdRootSlice(void);
extern "C" const struct route_a_ufs_slice *RouteASdRootSlice(void)
{
    return gSdRoot && verifiedReady() ? &gActiveSlice : nullptr;
}

extern "C" int route_a_ufs_root_authorized(dev_t device)
{
    route_a_ufs_normal_query_device = static_cast<uint32_t>(device);
    route_a_ufs_normal_query_matches = 0;
    route_a_ufs_normal_query_depth = 0;
    route_a_ufs_normal_query_accepted = 0;
    bzero(route_a_ufs_normal_query_uuid, sizeof(route_a_ufs_normal_query_uuid));

    if (device == NODEV || !verifiedReady() ||
        __atomic_load_n(&gPublicationState, __ATOMIC_ACQUIRE) != 2 ||
        __atomic_load_n(&gRootSelectionState, __ATOMIC_ACQUIRE) != 2 ||
        !gPublishedBlock || !gPublishedRootMedia) {
        return 0;
    }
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
            mnr->unsigned64BitValue() != minor(device)) {
            continue;
        }
        route_a_ufs_normal_query_matches = ++matches;
        if (matches != 1) { return 0; }
        auto uuidProperty = media->copyProperty("UUID");
        auto writableProperty = media->copyProperty("Writable");
        const OSString *uuid = OSDynamicCast(OSString, uuidProperty.get());
        const OSBoolean *writable = OSDynamicCast(OSBoolean, writableProperty.get());
        if (!uuid || uuid->getLength() != 36 || !writable || writable->isTrue()) {
            continue;
        }
        strlcpy(route_a_ufs_normal_query_uuid, uuid->getCStringNoCopy(),
                sizeof(route_a_ufs_normal_query_uuid));
        bool selectedAncestor = false;
        unsigned depth = 0;
        for (IOService *ancestor = media; ancestor && depth < 64;
             ancestor = ancestor->getProvider()) {
            route_a_ufs_normal_query_depth = ++depth;
            if (ancestor == gPublishedRootMedia) { selectedAncestor = true; }
            if (ancestor == gPublishedBlock) {
                authenticated = selectedAncestor &&
                    gPublishedBlock->authenticatesVolume(uuid->getCStringNoCopy());
                break;
            }
        }
    }
    const bool accepted = matches == 1 && authenticated && verifiedReady();
    route_a_ufs_normal_query_accepted = accepted ? 1 : 0;
    return accepted ? 1 : 0;
}

extern "C" int native_verified_block_root_authorized(dev_t device)
{
    if (route_a_ram_root_requested()) {
        return route_a_ram_root_authorized(device);
    }
    if (route_a_ufs_any_root_requested()) {
        return route_a_ufs_root_authorized(device);
    }
    return 0;
}

extern "C" void route_a_owner_root_post_mount(void)
{
    if (route_a_ram_root_requested()) {
        route_a_ram_root_volumes();
        return;
    }
    if (route_a_ufs_normal_root_requested()) {
        uint8_t uuid[16];
        if (route_a_ufs_normal_verified_volume_uuid(uuid) == 0) {
            route_a_owner_root_mount_volumes_for_uuid(uuid);
        }
    }
}

#endif /* XNU_NATIVE_TB371FC_UFS && XNU_OWNER_UFS_NORMAL_BOOT */
