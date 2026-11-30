/* SPDX-License-Identifier: MIT
 * Binding of UniXNU VerifiedRoot to the real TB371FC read-only UFS transport.
 * The unchanged upstream parser and XNU RSA adapter authenticate the policy.
 */
#if defined(XNU_NATIVE_TB371FC_UFS_VERIFIED) && XNU_NATIVE_TB371FC_UFS_VERIFIED

#include <IOKit/IOLib.h>
#include <sys/errno.h>
#if defined(XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD) && XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <pexpert/boot.h>
#include <arm/machine_routines.h>
#endif
#include "route_a_tb371fc_ufs.h"
#include "route_a_tb371fc_ufs_verified.h"
#include "verified_root.h"

#if !DEVELOPMENT && !DEBUG
#error The Route A owner root integration is an explicit development build
#endif

extern "C" {
/* The independent public anchor always remains immutable, non-executable
 * native __TEXT data. A payload build never obtains its key from firmware. */
#if !defined(XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD) || !XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD
extern const uint8_t route_a_ufs_owner_manifest[];
extern const uint8_t route_a_ufs_owner_manifest_end[];
#endif
extern const uint8_t route_a_ufs_owner_public_key[VR_KEY_BYTES];
extern const struct vr_crypto vr_xnu_crypto;
volatile uint32_t route_a_ufs_verified_state; /* 0 unopened, 1 opening, 2 ready, 3 failed */
volatile uint32_t route_a_ufs_verified_status;
volatile uint64_t route_a_ufs_verified_blocks;
volatile uint64_t route_a_ufs_integrity_failures;
volatile uint64_t route_a_ufs_verified_io_failures;
volatile uint32_t route_a_ufs_manifest_source; /* 1 embedded, 2 separate boot payload */
volatile uint32_t route_a_ufs_manifest_stage;
volatile uint64_t route_a_ufs_manifest_bytes;
volatile uint64_t route_a_ufs_manifest_copied_bytes;
volatile uint64_t route_a_ufs_manifest_physical;
}

namespace {
struct vr_view authenticated;
constexpr size_t kMaximumRead = 64 * 1024;

/* Resolve only the explicitly reserved, size-matched boot payload. Copy it
 * into private wired kernel memory before the parser sees any bytes. The
 * successful authenticated view retains that CPU-owned allocation for life;
 * it is never returned to a caller or exposed as a DMA target. */
static int manifestInput(uint64_t capacity, const uint8_t **bytes, size_t *length,
    void **owned)
{
    *bytes = nullptr;
    *length = 0;
    *owned = nullptr;
#if defined(XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD) && XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD
    route_a_ufs_manifest_source = 2;
    route_a_ufs_manifest_stage = 1;
    DTEntry entry = nullptr;
    const void *property = nullptr;
    unsigned propertyBytes = 0;
    if (SecureDTLookupEntry(nullptr, "chosen/memory-map", &entry) != kSuccess ||
        SecureDTGetProperty(entry, "OwnerRootManifest", &property, &propertyBytes) != kSuccess ||
        !property || propertyBytes != sizeof(DTMemoryMapRange)) { return EAUTH; }
    static_assert(sizeof(DTMemoryMapRange) == 16, "native firmware range ABI changed");
    DTMemoryMapRange range;
    memcpy(&range, property, sizeof(range));
    const boot_args *boot = static_cast<const boot_args *>(PE_state.bootArgs);
    const uint64_t blocks = capacity / VR_BLOCK_BYTES;
    constexpr uint64_t prefix = VR_HEADER_BYTES + VR_SIGNATURE_BYTES;
    if (!boot || boot->Version != kBootArgsVersion2 || boot->Revision != kBootArgsRevision2 ||
        blocks > (SIZE_MAX - prefix) / 32) { return EAUTH; }
    const uint64_t expected = prefix + blocks * 32;
    if (range.length != expected || expected > boot->memSize / 2 ||
        expected > SIZE_MAX - 0x3fff || (range.paddr & 0x3fff) ||
        !boot->memSize || boot->physBase > UINT64_MAX - boot->memSize ||
        boot->topOfKernelData <= boot->physBase ||
        boot->topOfKernelData > boot->physBase + boot->memSize ||
        range.paddr < boot->physBase || range.paddr >= boot->topOfKernelData) { return EAUTH; }
    const uint64_t reserved = (expected + 0x3fff) & ~UINT64_C(0x3fff);
    if (reserved > boot->topOfKernelData - range.paddr) { return EAUTH; }
    route_a_ufs_manifest_stage = 2;
    route_a_ufs_manifest_bytes = expected;
    route_a_ufs_manifest_physical = range.paddr;
    const vm_offset_t first = ml_static_ptovirt(range.paddr);
    const vm_offset_t last = ml_static_ptovirt(range.paddr + range.length - 1);
    if (!first || last < first || last - first != range.length - 1) { return EAUTH; }
    void *snapshot = IOMalloc(static_cast<size_t>(expected));
    if (!snapshot) { return ENOMEM; }
    route_a_ufs_manifest_stage = 3;
    const vm_size_t copied = ml_nofault_copy(first, reinterpret_cast<vm_offset_t>(snapshot),
        static_cast<vm_size_t>(expected));
    route_a_ufs_manifest_copied_bytes = copied;
    if (copied != expected) {
        IOFree(snapshot, static_cast<size_t>(expected));
        return EAUTH;
    }
    *owned = snapshot;
    *bytes = static_cast<const uint8_t *>(snapshot);
    *length = static_cast<size_t>(expected);
    route_a_ufs_manifest_stage = 4;
#else
    (void)capacity;
    route_a_ufs_manifest_source = 1;
    const uintptr_t begin = reinterpret_cast<uintptr_t>(route_a_ufs_owner_manifest);
    const uintptr_t end = reinterpret_cast<uintptr_t>(route_a_ufs_owner_manifest_end);
    if (end <= begin || end - begin > SIZE_MAX) { return EAUTH; }
    *bytes = route_a_ufs_owner_manifest;
    *length = static_cast<size_t>(end - begin);
    route_a_ufs_manifest_bytes = *length;
    route_a_ufs_manifest_stage = 4;
#endif
    return 0;
}

static int failPolicy(uint32_t status)
{
    __atomic_store_n(&route_a_ufs_verified_status, status, __ATOMIC_RELAXED);
    __atomic_store_n(&route_a_ufs_verified_state, 3, __ATOMIC_RELEASE);
    return EAUTH;
}
}

extern "C" int RouteATb371fcUfsVerifiedReady(void)
{
    return __atomic_load_n(&route_a_ufs_verified_state, __ATOMIC_ACQUIRE) == 2;
}

extern "C" int RouteATb371fcUfsVerifiedOpen(uint64_t capacity)
{
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&route_a_ufs_verified_state, &expected, 1,
            false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return expected == 2 && authenticated.image_bytes == capacity ? 0 : EAUTH;
    }
    if (!capacity || (capacity % VR_BLOCK_BYTES) || capacity > INT64_MAX) {
        return failPolicy(VR_FORMAT);
    }
    const uint8_t *manifest = nullptr;
    size_t manifestBytes = 0;
    void *snapshot = nullptr;
    const int inputError = manifestInput(capacity, &manifest, &manifestBytes, &snapshot);
    if (inputError) {
        failPolicy(VR_FORMAT);
        return inputError;
    }
    route_a_ufs_manifest_stage = 5;
    const int result = vr_open(manifest, manifestBytes,
        route_a_ufs_owner_public_key, 1, &vr_xnu_crypto, &authenticated);
    if (result != VR_OK) {
        if (snapshot) { IOFree(snapshot, manifestBytes); }
        return failPolicy(static_cast<uint32_t>(result));
    }
    if (!authenticated.hashes || authenticated.image_bytes != capacity ||
        authenticated.block_count != capacity / VR_BLOCK_BYTES) {
        if (snapshot) { IOFree(snapshot, manifestBytes); }
        return failPolicy(VR_FORMAT);
    }
    /* The authenticated hash table owns a successful private snapshot for the
     * root lifetime; no code mutates it after signature/table verification. */
    route_a_ufs_manifest_stage = 6;
    __atomic_store_n(&route_a_ufs_verified_status, VR_OK, __ATOMIC_RELAXED);
    __atomic_store_n(&route_a_ufs_verified_state, 2, __ATOMIC_RELEASE);
    return 0;
}

extern "C" int RouteATb371fcUfsVerifiedVolume(const char *uuid)
{
    if (!uuid || !RouteATb371fcUfsVerifiedReady()) { return 0; }
    static const char digits[] = "0123456789ABCDEF";
    unsigned at = 0;
    for (unsigned i = 0; i != 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            if (uuid[at++] != '-') { return 0; }
        }
        if (uuid[at++] != digits[authenticated.volume_uuid[i] >> 4] ||
            uuid[at++] != digits[authenticated.volume_uuid[i] & 15]) { return 0; }
    }
    return uuid[at] == '\0' && RouteATb371fcUfsVerifiedReady();
}

extern "C" int RouteATb371fcUfsVerifiedRead(uint64_t offset, void *output, size_t bytes)
{
    if (!RouteATb371fcUfsVerifiedReady()) { return EAUTH; }
    if (!output || !bytes || bytes > kMaximumRead ||
        offset >= authenticated.image_bytes || bytes > authenticated.image_bytes - offset) {
        return EINVAL;
    }
    const uint64_t begin = offset & ~static_cast<uint64_t>(VR_BLOCK_BYTES - 1);
    const uint64_t end = (offset + bytes + VR_BLOCK_BYTES - 1) &
        ~static_cast<uint64_t>(VR_BLOCK_BYTES - 1);
    const size_t span = static_cast<size_t>(end - begin);
    if (end > authenticated.image_bytes || span > kMaximumRead + VR_BLOCK_BYTES) {
        return EINVAL;
    }
    /* UfsRead waits for real DMA and copies into this CPU-owned allocation.
     * No DMA address is exposed to the hash function or the caller. */
    void *snapshot = IOMalloc(span);
    if (!snapshot) { return ENOMEM; }
    int error = RouteATb371fcUfsRead(begin, snapshot, span);
    if (error) {
        __atomic_fetch_add(&route_a_ufs_verified_io_failures, 1, __ATOMIC_RELAXED);
        failPolicy(VR_BLOCK);
    } else {
        for (size_t pos = 0; pos < span; pos += VR_BLOCK_BYTES) {
            const int result = vr_verify_block(&authenticated,
                begin / VR_BLOCK_BYTES + pos / VR_BLOCK_BYTES,
                static_cast<const uint8_t *>(snapshot) + pos, VR_BLOCK_BYTES, &vr_xnu_crypto);
            if (result != VR_OK) {
                __atomic_fetch_add(&route_a_ufs_integrity_failures, 1, __ATOMIC_RELAXED);
                error = failPolicy(static_cast<uint32_t>(result));
                break;
            }
            __atomic_fetch_add(&route_a_ufs_verified_blocks, 1, __ATOMIC_RELAXED);
        }
    }
    if (!error && !RouteATb371fcUfsVerifiedReady()) { error = EAUTH; }
    if (!error) {
        /* A successful operation exposes only bytes authenticated above.
         * A concurrent failure closes admission for future operations; it
         * cannot turn this request's immutable, verified snapshot into DMA. */
        memcpy(output, static_cast<const uint8_t *>(snapshot) + (offset - begin), bytes);
    }
    IOFree(snapshot, span);
    return error;
}

#endif
