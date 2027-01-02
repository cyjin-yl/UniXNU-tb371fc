/* Host adapters for the pinned XNU functions extracted by the Python test. */
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <strings.h>

#define PAGE_MASK (PAGE_SIZE - 1)
#define FOURK_PAGE_SIZE 4096u
#define FOURK_PAGE_SHIFT 12
#define VMP_CS_ALL_TRUE 0xf
#define VMP_CS_ALL_FALSE 0
#define CS_VALIDATE_TAINTED 1
#define CS_VALIDATE_NX 2
#define CS_HASH_MAX_SIZE 64
#define CS_SUPPORTSSCATTER 0x20100
#define CS_SUPPORTSEXECSEG 0x20400
#define CS_SUPPORTSRUNTIME 0x20500
#define CS_VALID 1
#define CS_PLATFORM_BINARY 0x04000000
#define CS_PLATFORM_PATH 0x08000000
#define CPU_TYPE_ARM64 0x0100000c
#define CPU_SUBTYPE_ARM64E 2
#define UI_CSBLOBINVALID 0x100
#define TRUE 1
#define FALSE 0
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define CAST_DOWN(type, addr) ((type)(addr))
#define panic(...) abort()
#define assertf(cond, ...) assert(cond)
#define ntohll(value) __builtin_bswap64(value)
#define TUNABLE(type, name, arg, initial) type name = initial
#define os_atomic_load(ptr, order) __atomic_load_n(ptr, __ATOMIC_RELAXED)
#define os_atomic_inc(ptr, order) __atomic_add_fetch(ptr, 1, __ATOMIC_RELAXED)

typedef int boolean_t;
typedef void *memory_object_t;
typedef unsigned long long memory_object_offset_t;
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
static int cs_debug;
static uint32_t cs_blob_generation_count = 1;

struct cs_blob {
	struct cs_blob *csb_next;
	struct vnode *csb_vnode;
	off_t csb_base_offset, csb_start_offset, csb_end_offset;
	unsigned csb_flags, csb_platform_binary, csb_platform_path;
	int csb_cpu_type, csb_cpu_subtype, csb_hash_pageshift, csb_hash_firstlevel_pageshift;
	void *csb_mem_kaddr;
	size_t csb_mem_size, csb_mem_offset;
	const struct __CodeDirectory *csb_cd;
	const struct cs_hash *csb_hashtype;
	uint8_t csb_cdhash[20];
};
struct ubc_info {
	struct cs_blob *cs_blobs;
	memory_object_t ui_pager;
	uint32_t ui_flags, cs_add_gen;
};
struct vnode { struct ubc_info *v_ubcinfo; };
#define UBCINFOEXISTS(vp) ((vp)->v_ubcinfo != NULL)
#define ubc_get_cs_blobs(vp) ((vp)->v_ubcinfo->cs_blobs)

union cs_hash_union { EVP_MD_CTX *ctx; };
static void sha_init(void *opaque)
{
	union cs_hash_union *hash = opaque;
	hash->ctx = EVP_MD_CTX_new();
	assert(hash->ctx && EVP_DigestInit_ex(hash->ctx, EVP_sha256(), NULL) == 1);
}
static void sha_update(void *opaque, const void *data, size_t size)
{
	union cs_hash_union *hash = opaque;
	assert(EVP_DigestUpdate(hash->ctx, data, size) == 1);
}
static void sha_final(void *out, void *opaque)
{
	union cs_hash_union *hash = opaque;
	assert(EVP_DigestFinal_ex(hash->ctx, out, NULL) == 1);
	EVP_MD_CTX_free(hash->ctx);
}

#include "xnu_functions.h"

static void validate(struct vnode *vp, uint64_t pos, int valid, int taint, int nx)
{
	int validated = -1, tainted = -1, no_exec = -1;
	cs_validate_page(vp, vp, SLICE + pos, original + pos, &validated, &tainted, &no_exec);
	assert(validated == valid && tainted == taint && no_exec == nx);
}

static void check_short_page(struct vnode *vp, struct cs_blob blob)
{
	/* A synthetic last page whose signed prefix hashes correctly is NX. */
	uint8_t directory[512];
	assert(blob.csb_mem_size <= sizeof(directory));
	memcpy(directory, blob.csb_mem_kaddr, blob.csb_mem_size);
	CS_CodeDirectory *cd = (void *)directory;
	cd->codeLimit = htonl(LIMIT - 4);
	uint8_t *last_slot = directory + ntohl(cd->hashOffset) + 2 * 32;
	assert(EVP_Digest(original + 2 * PAGE_SIZE, PAGE_SIZE - 4, last_slot, NULL, EVP_sha256(), NULL) == 1);
	blob.csb_mem_kaddr = directory;
	blob.csb_cd = cd;
	struct cs_blob *saved = vp->v_ubcinfo->cs_blobs;
	vp->v_ubcinfo->cs_blobs = &blob;
	validate(vp, 2 * PAGE_SIZE, 15, 0, 15);
	vp->v_ubcinfo->cs_blobs = saved;
}

static void check_vnode(size_t length)
{
	struct ubc_info info = {.cs_add_gen = 1};
	struct vnode vnode = {.v_ubcinfo = &info};
	info.ui_pager = &vnode;
	const struct cs_hash sha = {
		.cs_size = 32, .cs_digest_size = 32,
		.cs_init = sha_init, .cs_update = sha_update, .cs_final = sha_final,
	};
	uint8_t *directory = original + LIMIT + 20;
	struct cs_blob blob = {
		.csb_vnode = &vnode, .csb_base_offset = SLICE, .csb_end_offset = LIMIT,
		.csb_flags = CS_VALID, .csb_cpu_type = CPU_TYPE_ARM64, .csb_cpu_subtype = CPU_SUBTYPE_ARM64E,
		.csb_mem_kaddr = directory, .csb_mem_size = length - LIMIT - 20,
		.csb_cd = (const void *)directory, .csb_hash_pageshift = TEST_SHIFT, .csb_hashtype = &sha,
	};
	memcpy(blob.csb_cdhash, entry.original_cdhash, sizeof(blob.csb_cdhash));
	info.cs_blobs = &blob;
	validate(&vnode, PAGE_SIZE, 15, 0, 0); /* default off */
	sosetta_page_patch_mode = 2;
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	sosetta_page_patch_mode = 1;
	validate(&vnode, 0, 15, 0, 0); /* header page excluded */
	info.ui_flags = UI_CSBLOBINVALID;
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	info.ui_flags = 0;
	info.cs_add_gen = 0;
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	info.cs_add_gen = 1;
	blob.csb_flags = CS_VALID | CS_PLATFORM_BINARY;
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	blob.csb_flags = 0;
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	blob.csb_flags = CS_VALID;
	blob.csb_cdhash[0] ^= 1;
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	blob.csb_cdhash[0] ^= 1;
	info.cs_blobs = NULL;
	validate(&vnode, PAGE_SIZE, 0, 0, 0);
	info.cs_blobs = &blob;
	original[PAGE_SIZE + 0x500] ^= 1; /* an unedited data byte fails XNU hashing */
	validate(&vnode, PAGE_SIZE, 15, 15, 0);
	original[PAGE_SIZE + 0x500] ^= 1;
	check_short_page(&vnode, blob);
	assert(sosetta_page_patch_hits == 0 && sosetta_page_patch_mismatches == 0);
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	validate(&vnode, 2 * PAGE_SIZE, 15, 0, 0);
	assert(sosetta_page_patch_hits == 3);
	translated[PAGE_SIZE + 0x500] ^= 1;
	validate(&vnode, PAGE_SIZE, 15, 0, 0);
	translated[PAGE_SIZE + 0x500] ^= 1;
	assert(sosetta_page_patch_hits == 3 && sosetta_page_patch_mismatches == 1);
	printf("PASS: signed-vnode validation, gates and byte-exact reference checks\n");
}
