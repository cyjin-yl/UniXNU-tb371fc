/* SPDX-License-Identifier: MIT
 * Owner-verified RAM root (boot argument rootdev=md0).
 *
 * rd=md0 is XNU's exemption from root authentication, and it also puts Apple's
 * launchd into its restore environment. rootdev=md0 names the same memory device
 * and takes neither; APFS knows both words. Before the disk can become the root,
 * every 4 KiB block is checked against the owner's signed manifest (UniXNU VerifiedRoot),
 * and the device refuses writes from then on. Apple's own root check still runs
 * first, and its error is printed. This is the project's development owner
 * policy; it is not an Apple seal.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/mount_internal.h>
#include <sys/vnode_internal.h>
#include <sys/kauth.h>
#include <kern/kalloc.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <arm/machine_routines.h>
#include <uuid/uuid.h>
#include "verified_root.h"
#include "ram_root.h"

#if !DEVELOPMENT && !DEBUG
#error the owner root is an explicit development build
#endif

extern dev_t mdevlookup(int devid);
extern int mdevgetrange(int devid, uint64_t *base, uint64_t *size);
extern const uint8_t route_a_owner_root_public_key[VR_KEY_BYTES];
extern const struct vr_crypto vr_xnu_crypto;
int native_verified_block_root_authorized(dev_t device);

static struct vr_view authenticated;
static int verified_unit = -1;

int
route_a_ram_root_requested(void)
{
	char name[8] = {0};
	/* IOFindBSDRoot prefers rd=, so with rd= the root is not ours to check. */
	return !PE_parse_boot_argn("rd", name, sizeof(name)) &&
	       PE_parse_boot_argn("rootdev", name, sizeof(name)) && strcmp(name, "md0") == 0;
}

/* The manifest is copied out of the boot payload before anything parses it, and
 * the copy stays: the authenticated view points into it. */
static int
copy_manifest(uint64_t image_bytes, uint8_t **copy, size_t *bytes)
{
	DTEntry entry = NULL;
	const void *property = NULL;
	unsigned int length = 0;
	DTMemoryMapRange range;
	const boot_args *boot = (const boot_args *)PE_state.bootArgs;

	if (SecureDTLookupEntry(NULL, "/chosen/memory-map", &entry) != kSuccess ||
	    SecureDTGetProperty(entry, "OwnerRootManifest", &property, &length) != kSuccess ||
	    length != sizeof(range)) {
		return ENOENT;
	}
	memcpy(&range, property, sizeof(range));
	const uint64_t expected = VR_HEADER_BYTES + VR_SIGNATURE_BYTES + image_bytes / VR_BLOCK_BYTES * 32;
	if (range.length != expected || range.paddr < boot->physBase ||
	    range.paddr > boot->topOfKernelData || expected > boot->topOfKernelData - range.paddr) {
		return EINVAL;
	}
	uint8_t *data = kalloc_data((size_t)expected, Z_WAITOK);
	if (data == NULL) {
		return ENOMEM;
	}
	memcpy(data, (const void *)ml_static_ptovirt((vm_offset_t)range.paddr), (size_t)expected);
	*copy = data;
	*bytes = (size_t)expected;
	return 0;
}

int
route_a_ram_root_verify(int unit)
{
	uint64_t base = 0, size = 0;
	uint8_t *manifest = NULL;
	size_t manifest_bytes = 0;

	verified_unit = -1;
	if (mdevgetrange(unit, &base, &size) != 0 || size == 0 || size % VR_BLOCK_BYTES != 0) {
		return ENXIO;
	}
	/* From here on nothing can write through the device. */
	int error = mdevprotect(unit);
	if (error == 0) {
		error = copy_manifest(size, &manifest, &manifest_bytes);
	}
	if (error != 0) {
		return error;
	}
	int status = vr_open(manifest, manifest_bytes, route_a_owner_root_public_key, 1, &vr_xnu_crypto, &authenticated);
	uint64_t block = 0;
	if (status == VR_OK && authenticated.image_bytes != size) {
		status = VR_FORMAT;
	}
	for (; status == VR_OK && block < authenticated.block_count; block++) {
		status = vr_verify_block(&authenticated, block, (const void *)(uintptr_t)(base + block * VR_BLOCK_BYTES),
		    VR_BLOCK_BYTES, &vr_xnu_crypto);
	}
	if (status != VR_OK) {
		kfree_data(manifest, manifest_bytes);
		authenticated = (struct vr_view){0};
		printf("RouteA owner root: md%d refused, status %d at block %llu\n", unit, status, block);
		return EAUTH;
	}
	verified_unit = unit;
	printf("RouteA owner root: md%d verified, %llu blocks, policy generation %llu, write protected\n",
	    unit, block, authenticated.generation);
	return 0;
}

/* bsd_init asks this after Apple's own check has answered. The mounted root must
 * be a read-only APFS volume of the verified device, with the signed UUID. */
int
native_verified_block_root_authorized(dev_t device)
{
	extern volatile int native_owner_root_apple_autherr;
	uuid_string_t uuid = "";
	int accepted = 0;

	vnode_t root = rootvnode;
	mount_t mp = root ? vnode_mount(root) : NULL;
	if (verified_unit >= 0 && mp != NULL && (vfs_flags(mp) & MNT_RDONLY) != 0) {
		struct vfs_attr attributes;
		const struct vfsstatfs *status = vfs_statfs(mp);
		VFSATTR_INIT(&attributes);
		VFSATTR_WANTED(&attributes, f_uuid);
		if (vfs_getattr(mp, &attributes, vfs_context_kernel()) == 0 && VFSATTR_IS_SUPPORTED(&attributes, f_uuid)) {
			uuid_unparse_upper(attributes.f_uuid, uuid);
			accepted = strcmp(status->f_fstypename, "apfs") == 0 &&
			    device == mdevlookup(verified_unit) &&
			    memcmp(attributes.f_uuid, authenticated.volume_uuid, sizeof(uuid_t)) == 0;
		}
		printf("RouteA owner root: %s on device %x, volume %s: %s\n", status->f_mntfromname, device, uuid,
		    accepted ? "accepted by the owner policy" : "refused");
	}
	return accepted;
}

void
native_owner_root_report(int apple_error, int owner)
{
	printf("RouteA owner root: Apple's root check returned %d; owner policy %s\n", apple_error,
	    owner ? "accepts this root" : "does not accept this root");
}

/* A RAM root is read-only and has no Data volume, but every service needs a
 * writable /private/var, and some a writable /Library: logd stops when it cannot
 * make /Library/Preferences/Logging. The mounts are made here, before launchd: with System
 * Integrity Protection on, the sandbox refuses them to any process. */
void
route_a_ram_root_volumes(void)
{
	static const struct {
		const char *path;
		uint64_t bytes;
		mode_t mode;
	} volumes[] = {
		{ "/private/var", 256ULL << 20, 0755 },
		{ "/private/tmp", 32ULL << 20, 01777 },
		{ "/Library", 32ULL << 20, 0755 },
	};
	vfs_context_t context = vfs_context_kernel();
	extern volatile int native_owner_rosv_state;

	/* vfs.generic.apfs.rosp, 1: a read-only system volume without a mounted Data
	 * volume. APFS takes that from the volume group, which this root does not
	 * have (kern_newsysctl.c). With 0, mount(8) would try to make / writable. */
	native_owner_rosv_state = 1;

	for (size_t i = 0; i < sizeof(volumes) / sizeof(volumes[0]); i++) {
		/* The argument record of Apple's mount_tmpfs: pages, nodes, case-insensitive. */
		uint64_t arguments[3] = { volumes[i].bytes / PAGE_SIZE, 65536, 1 };
		vnode_t top = NULLVP;
		struct vnode_attr attributes;
		int error = kernel_mount("tmpfs", NULLVP, NULLVP, volumes[i].path, arguments, sizeof(arguments),
		    MNT_NOSUID | MNT_NODEV, 0, context);
		if (error == 0) {
			error = vnode_lookup(volumes[i].path, 0, &top, context);
		}
		if (error == 0) {
			VATTR_INIT(&attributes);
			VATTR_SET(&attributes, va_mode, volumes[i].mode);
			error = vnode_setattr(top, &attributes, context);
			vnode_put(top);
		}
		printf("RouteA owner root: memory volume on %s: error %d\n", volumes[i].path, error);
	}
}
