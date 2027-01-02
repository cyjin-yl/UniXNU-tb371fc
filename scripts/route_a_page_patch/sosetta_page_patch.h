/*
 * Authenticated SOSP v1 page-patch ABI and kernel hook declarations.
 *
 * Wire format matches cyjin-yl/sosetta crates/sosetta-core/src/page_patch.rs:
 *   - 100-byte little-endian header (SOSP magic, version 1, HMAC-SHA256)
 *   - edit_count * 16-byte little-endian page-edit entries
 *
 * Prototype only: gated behind CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH (default 0)
 * and runtime boot-arg "sosetta-page-patch=1" so default boot behavior is
 * unchanged until QEMU and real-hardware verification complete.
 */
#ifndef ROUTE_A_SOSETTA_PAGE_PATCH_H
#define ROUTE_A_SOSETTA_PAGE_PATCH_H

#include <stddef.h>
#include <stdint.h>

#ifndef CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH
#define CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH 0
#endif

#define SOSETTA_PAGE_PATCH_BOOT_ARG "sosetta-page-patch"

#define SOSETTA_PAGE_PATCH_MAGIC_0 'S'
#define SOSETTA_PAGE_PATCH_MAGIC_1 'O'
#define SOSETTA_PAGE_PATCH_MAGIC_2 'S'
#define SOSETTA_PAGE_PATCH_MAGIC_3 'P'
#define SOSETTA_PAGE_PATCH_VERSION 1u
#define SOSETTA_PAGE_PATCH_MIN_PAGE_SIZE 4096u
#define SOSETTA_PAGE_PATCH_CDHASH_LEN 20u
#define SOSETTA_PAGE_PATCH_HMAC_LEN 32u
#define SOSETTA_PAGE_PATCH_HEADER_SIZE 100u
#define SOSETTA_PAGE_PATCH_ENTRY_SIZE 16u

/* Wire-format header (packed, little-endian). */
struct __attribute__((packed)) sosetta_page_patch_header {
	uint8_t  magic[4];                                    /* 0x00..0x04 */
	uint32_t version;                                     /* 0x04..0x08 */
	uint32_t page_size;                                   /* 0x08..0x0C */
	uint64_t code_limit;                                  /* 0x0C..0x14 */
	uint32_t target_cpu_id;                               /* 0x14..0x18 */
	uint32_t translator_abi_rev;                          /* 0x18..0x1C */
	uint8_t  original_cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN]; /* 0x1C..0x30 */
	uint64_t slice_offset;                                /* 0x30..0x38 */
	uint32_t edit_count;                                  /* 0x38..0x3C */
	uint64_t reserved;                                    /* 0x3C..0x44 */
	uint8_t  hmac_sha256[SOSETTA_PAGE_PATCH_HMAC_LEN];    /* 0x44..0x64 */
};

/* Wire-format entry (packed, little-endian). */
struct __attribute__((packed)) sosetta_page_patch_entry {
	uint32_t page_index;    /* 0x00..0x04 */
	uint32_t offset;        /* 0x04..0x08 (4-byte aligned, < page_size) */
	uint32_t original_word; /* 0x08..0x0C */
	uint32_t new_word;      /* 0x0C..0x10 */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct sosetta_page_patch_header) == SOSETTA_PAGE_PATCH_HEADER_SIZE,
    "sosetta_page_patch_header must be 100 bytes");
_Static_assert(offsetof(struct sosetta_page_patch_header, magic) == 0, "magic offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, version) == 4, "version offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, page_size) == 8, "page_size offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, code_limit) == 12, "code_limit offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, target_cpu_id) == 20, "target_cpu_id offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, translator_abi_rev) == 24, "translator_abi_rev offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, original_cdhash) == 28, "original_cdhash offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, slice_offset) == 48, "slice_offset offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, edit_count) == 56, "edit_count offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, reserved) == 60, "reserved offset");
_Static_assert(offsetof(struct sosetta_page_patch_header, hmac_sha256) == 68, "hmac_sha256 offset");

_Static_assert(sizeof(struct sosetta_page_patch_entry) == SOSETTA_PAGE_PATCH_ENTRY_SIZE,
    "sosetta_page_patch_entry must be 16 bytes");
_Static_assert(offsetof(struct sosetta_page_patch_entry, page_index) == 0, "page_index offset");
_Static_assert(offsetof(struct sosetta_page_patch_entry, offset) == 4, "offset offset");
_Static_assert(offsetof(struct sosetta_page_patch_entry, original_word) == 8, "original_word offset");
_Static_assert(offsetof(struct sosetta_page_patch_entry, new_word) == 12, "new_word offset");
#endif

/*
 * Return codes for the Rust no_std verifier/applier FFI bridge
 * (sosetta-core::page_patch). Values mirror a future C ABI wrapper.
 */
enum sosetta_page_patch_status {
	SOSETTA_PP_OK = 0,
	SOSETTA_PP_DISABLED = 1,
	SOSETTA_PP_ERR_BAD_MAGIC = -1,
	SOSETTA_PP_ERR_BAD_VERSION = -2,
	SOSETTA_PP_ERR_BAD_PAGE_SIZE = -3,
	SOSETTA_PP_ERR_RESERVED_NONZERO = -4,
	SOSETTA_PP_ERR_TRUNCATED = -5,
	SOSETTA_PP_ERR_CDHASH_MISMATCH = -6,
	SOSETTA_PP_ERR_SLICE_MISMATCH = -7,
	SOSETTA_PP_ERR_HMAC_INVALID = -8,
	SOSETTA_PP_ERR_BAD_ENTRY = -9,
	SOSETTA_PP_ERR_ORIG_WORD_MISMATCH = -10,
};

#ifdef KERNEL
struct vnode;
struct _vm_map;
struct vm_named_entry;

/* Returns non-zero only when boot-arg sosetta-page-patch=1 is present. */
int sosetta_page_patch_enabled(void);

/*
 * Called from bsd/kern/mach_loader.c (non-SG_PROTECTED_VERSION_1 branch at
 * line 2853) when mapping an unencrypted executable segment via execve/posix_spawn.
 * Implementations must look up an authenticated SOSP blob bound to the vnode's
 * original CDHash, slice offset, target CPU ID, and translator ABI rev.
 */
int sosetta_page_patch_attach_exec(
	struct vnode *vp,
	uint64_t pager_offset,
	struct _vm_map *map,
	uint64_t vm_start,
	uint64_t vm_size);

/*
 * Called from bsd/kern/kern_mman.c (non-swap vnode-backed mmap() path at
 * lines 824-833) when a caller maps a file with PROT_EXEC.
 * Returning NULL leaves the normal ubc_getobject() control untouched.
 */
void *sosetta_page_patch_wrap_mmap_control(
	struct vnode *vp,
	void *orig_control,
	int prot,
	uint64_t file_offset,
	uint64_t map_size);
#endif /* KERNEL */

#endif /* ROUTE_A_SOSETTA_PAGE_PATCH_H */
