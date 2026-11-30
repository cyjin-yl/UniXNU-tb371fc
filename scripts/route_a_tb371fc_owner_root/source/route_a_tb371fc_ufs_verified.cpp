/* SPDX-License-Identifier: MIT
 * Binding of UniXNU VerifiedRoot to the real TB371FC read-only UFS transport.
 * The unchanged upstream parser and XNU RSA adapter authenticate the policy.
 */
#if defined(XNU_NATIVE_TB371FC_UFS_VERIFIED) && XNU_NATIVE_TB371FC_UFS_VERIFIED

#include <IOKit/IOLib.h>
#include <sys/errno.h>
#include "route_a_tb371fc_ufs.h"
#include "route_a_tb371fc_ufs_verified.h"
#include "verified_root.h"

#if !DEVELOPMENT && !DEBUG
#error The Route A owner root integration is an explicit development build
#endif

extern "C" {
/* Both are immutable non-executable __TEXT constant sections in the owned native image.
 * The trusted key is an independent build input, never supplied by the disk. */
extern const uint8_t route_a_ufs_owner_manifest[];
extern const uint8_t route_a_ufs_owner_manifest_end[];
extern const uint8_t route_a_ufs_owner_public_key[VR_KEY_BYTES];
extern const struct vr_crypto vr_xnu_crypto;
volatile uint32_t route_a_ufs_verified_state; /* 0 unopened, 1 opening, 2 ready, 3 failed */
volatile uint32_t route_a_ufs_verified_status;
volatile uint64_t route_a_ufs_verified_blocks;
volatile uint64_t route_a_ufs_integrity_failures;
volatile uint64_t route_a_ufs_verified_io_failures;
}

namespace {
struct vr_view authenticated;
constexpr size_t kMaximumRead = 64 * 1024;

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
    const uintptr_t begin = reinterpret_cast<uintptr_t>(route_a_ufs_owner_manifest);
    const uintptr_t end = reinterpret_cast<uintptr_t>(route_a_ufs_owner_manifest_end);
    if (end <= begin || end - begin > SIZE_MAX) { return failPolicy(VR_FORMAT); }
    const int result = vr_open(route_a_ufs_owner_manifest, static_cast<size_t>(end - begin),
        route_a_ufs_owner_public_key, 1, &vr_xnu_crypto, &authenticated);
    if (result != VR_OK) { return failPolicy(static_cast<uint32_t>(result)); }
    if (!authenticated.hashes || authenticated.image_bytes != capacity ||
        authenticated.block_count != capacity / VR_BLOCK_BYTES) {
        return failPolicy(VR_FORMAT);
    }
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
