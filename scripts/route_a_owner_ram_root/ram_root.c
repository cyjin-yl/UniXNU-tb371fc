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
#include <sys/vnode_if.h>
#include <sys/kauth.h>
#include <sys/namei.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <kern/kalloc.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <arm/machine_routines.h>
#include <uuid/uuid.h>
#include "verified_root.h"
#include "ram_root.h"
#if defined(XNU_OWNER_UFS_NORMAL_BOOT) && XNU_OWNER_UFS_NORMAL_BOOT
#include "data_disk.h"
#endif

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
route_a_ram_root_authorized(dev_t device)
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

#if !defined(XNU_OWNER_UFS_NORMAL_BOOT) || !XNU_OWNER_UFS_NORMAL_BOOT
int
native_verified_block_root_authorized(dev_t device)
{
	return route_a_ram_root_authorized(device);
}
#endif

void
native_owner_root_report(int apple_error, int owner)
{
	printf("RouteA owner root: Apple's root check returned %d; owner policy %s\n", apple_error,
	    owner ? "accepts this root" : "does not accept this root");
}

static int
read_root_file(const char *path, off_t most, uint8_t **data, size_t *bytes, vfs_context_t context)
{
	vnode_t file = NULLVP;
	off_t size = 0;
	int left = 0;
	int error = vnode_lookup(path, 0, &file, context);
	if (error != 0) {
		return error;
	}
	*data = NULL;
	error = vnode_vtype(file) == VREG ? vnode_size(file, &size, context) : EISDIR;
	if (error == 0 && size > most) {
		error = EFBIG;
	}
	if (error == 0) {
		*bytes = (size_t)size;
		*data = kalloc_data(*bytes + 1, Z_WAITOK | Z_ZERO);     /* the seed of the Data volume is too large for Z_NOFAIL */
		error = *data == NULL ? ENOMEM : vn_rdwr(UIO_READ, file, (caddr_t)*data, (int)size, 0, UIO_SYSSPACE, IO_NOAUTH,
		    vfs_context_ucred(context), &left, vfs_context_proc(context));
		if (error == 0 && left != 0) {
			error = EIO;
		}
		if (error != 0 && *data != NULL) {
			kfree_data(*data, *bytes + 1);
			*data = NULL;
		}
	}
	vnode_put(file);
	return error;
}

static int
make_node(char *path, mode_t mode, const uint8_t *data, size_t bytes, vfs_context_t context)
{
	struct nameidata *name = kalloc_type(struct nameidata, Z_WAITOK | Z_ZERO | Z_NOFAIL);
	struct vnode_attr attributes;
	vnode_t node = NULLVP;
	int left = 0;

	NDINIT(name, CREATE, data ? OP_LINK : OP_MKDIR, LOCKPARENT | AUDITVNPATH1, UIO_SYSSPACE,
	    CAST_USER_ADDR_T(path), context);
	if (data == NULL) {
		name->ni_cnd.cn_flags |= WILLBEDIR;
	}
	int error = namei(name);
	if (error == 0) {
		vnode_t parent = name->ni_dvp;
		node = name->ni_vp;
		if (node != NULLVP) {
			error = EEXIST;
		} else {
			VATTR_INIT(&attributes);
			VATTR_SET(&attributes, va_type, data ? VREG : VDIR);
			VATTR_SET(&attributes, va_mode, mode);
			VATTR_SET(&attributes, va_uid, 0);
			VATTR_SET(&attributes, va_gid, 0);
			error = vn_create(parent, &node, name, &attributes, VN_CREATE_NOAUTH, 0, NULL, context);
		}
		nameidone(name);
		vnode_put(parent);
	}
	if (error == 0 && bytes != 0) {
		error = vn_rdwr(UIO_WRITE, node, __DECONST(caddr_t, data), (int)bytes, 0, UIO_SYSSPACE, IO_NOAUTH,
		    vfs_context_ucred(context), &left, vfs_context_proc(context));
		if (error == 0 && left != 0) {
			error = EIO;
		}
	}
	if (node != NULLVP) {
		vnode_put(node);
	}
	kfree_type(struct nameidata, name);
	return error;
}

static int
make_link(char *path, const char *target, vfs_context_t context)
{
	struct nameidata *name = kalloc_type(struct nameidata, Z_WAITOK | Z_ZERO | Z_NOFAIL);
	struct vnode_attr attributes;
	vnode_t node = NULLVP;

	NDINIT(name, CREATE, OP_SYMLINK, LOCKPARENT | AUDITVNPATH1, UIO_SYSSPACE, CAST_USER_ADDR_T(path), context);
	int error = namei(name);
	if (error == 0) {
		vnode_t parent = name->ni_dvp;
		node = name->ni_vp;
		if (node != NULLVP) {
			error = EEXIST;
		} else {
			VATTR_INIT(&attributes);
			VATTR_SET(&attributes, va_type, VLNK);
			VATTR_SET(&attributes, va_mode, 0755);
			VATTR_SET(&attributes, va_uid, 0);
			VATTR_SET(&attributes, va_gid, 0);
			error = VNOP_SYMLINK(parent, &node, &name->ni_cnd, &attributes, __DECONST(char *, target), context);
		}
		nameidone(name);
		vnode_put(parent);
	}
	if (node != NULLVP) {
		vnode_put(node);
	}
	kfree_type(struct nameidata, name);
	return error;
}

/* An installed Mac starts with a Data volume that Apple's installer filled from
 * /System/Library/Templates/Data; without the account records there opendirectoryd
 * stops the machine. The root builder lists what it took, one "mode path" a line,
 * a directory with a final slash, a link to the template itself with S_IFLNK in
 * its mode. It is copied here for the reason given for the
 * mounts below: the sandbox lets no process write the account records. */
static void
fill_data_volume(vfs_context_t context)
{
#define DATA_TEMPLATE "/System/Library/Templates/Data/"
	uint8_t *list = NULL;
	size_t list_bytes = 0, made = 0;
	int error = read_root_file("/usr/libexec/route-a/data.list", 1 << 20, &list, &list_bytes, context);
	if (error == ENOENT) {
		return;
	}
	char *from = kalloc_data(MAXPATHLEN, Z_WAITOK | Z_ZERO | Z_NOFAIL);
	char *next = (char *)list, *line;
	while (error == 0 && (line = strsep(&next, "\n")) != NULL && *line != '\0') {
		char *path = NULL;
		uint8_t *data = NULL;
		size_t bytes = 0;
		mode_t mode = (mode_t)strtoul(line, &path, 8);
		size_t length = strlen(path);
		if (length < 3 || path[0] != ' ' || snprintf(from, MAXPATHLEN, DATA_TEMPLATE "%s", path + 1) >= MAXPATHLEN) {
			error = EINVAL;
			break;
		}
		const bool directory = path[length - 1] == '/', link = S_ISLNK(mode);
		if (link) {
			path[0] = '/';
			error = make_link(path, from, context);
			made += error == 0;
		} else if (directory) {
			path[length - 1] = '\0';
		} else {
			error = read_root_file(from, 1 << 20, &data, &bytes, context);
		}
		if (error == 0 && !link) {
			path[0] = '/';
			error = make_node(path, mode, data, bytes, context);
			made += error == 0;
		}
		if (data != NULL) {
			kfree_data(data, bytes + 1);
		}
		if (error != 0) {
			printf("RouteA owner root: %s: error %d\n", path, error);
		}
	}
	printf("RouteA owner root: %zu files and directories of the data volume made: error %d\n", made, error);
	kfree_data(from, MAXPATHLEN);
	if (list != NULL) {
		kfree_data(list, list_bytes + 1);
	}
}

#if defined(XNU_OWNER_UFS_NORMAL_BOOT) && XNU_OWNER_UFS_NORMAL_BOOT
#define DATA_VOLUME "/System/Volumes/Data"

/* APFS sets the firmlinks of a Data volume in the system volume's own group only. This one is on another disk. */
static int
set_firmlinks(char *list, vfs_context_t context)
{
	char *target = kalloc_data(MAXPATHLEN, Z_WAITOK | Z_ZERO | Z_NOFAIL), *next = list, *path;
	int error = 0;
	while (error == 0 && (path = strsep(&next, "\n")) != NULL && *path != '\0') {
		vnode_t from = NULLVP, to = NULLVP;
		char *relative = strchr(path, '\t');
		if (relative == NULL) {
			error = EINVAL;
			break;
		}
		*relative++ = '\0';
		if (snprintf(target, MAXPATHLEN, DATA_VOLUME "/%s", relative) >= MAXPATHLEN) {
			error = ENAMETOOLONG;
			break;
		}
		error = vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &from, context);
		if (error == 0) {
			error = vnode_lookup(target, VNODE_LOOKUP_NOFOLLOW, &to, context);
		}
		if (error == 0) {
			error = vnode_vtype(from) == VDIR && vnode_vtype(to) == VDIR ? vnode_setasfirmlink(from, to) : ENOTDIR;
		}
		if (to != NULLVP) {
			vnode_put(to);
		}
		if (from != NULLVP) {
			vnode_put(from);
		}
		if (error != 0) {
			printf("RouteA owner root: firmlink %s: error %d\n", path, error);
		}
	}
	kfree_data(target, MAXPATHLEN);
	return error;
}

/* macOS's layout: a writable Data volume at /System/Volumes/Data, and firmlinks from the system volume into it. The volume is on a disk
 * in memory (data_disk.cpp) that starts from the root builder's data.seed. ENOENT: this root has none. */
static int
mount_data_volume(vfs_context_t context)
{
	uint8_t *seed = NULL, *links = NULL;
	size_t bytes = 0, link_bytes = 0;
	char device[64] = "";
	/* What mount_apfs gives mount(2): the device's name first (vfs_syscalls.c), a plain writable mount, no other owner for the files. */
	struct {
		char *device;
		uint64_t flags;
		uint16_t mode;
		uint8_t rest[0x144 - 18];
		uint32_t user, group;
		uint32_t end;
	} arguments = { .device = device, .mode = 1, .user = UINT32_MAX, .group = UINT32_MAX };
	_Static_assert(offsetof(__typeof__(arguments), user) == 0x144, "APFS's arguments");
	vnode_t top = NULLVP;
	int error = read_root_file("/usr/libexec/route-a/data.seed", 256 << 20, &seed, &bytes, context);
	if (error != 0) {
		return error;
	}
	error = read_root_file("/usr/libexec/route-a/firmlinks", 1 << 20, &links, &link_bytes, context);
	if (error == 0) {
		error = tb_data_disk_open(seed, bytes, device, sizeof(device));
	}
	kfree_data(seed, bytes + 1);
	if (error == 0) {
		error = kernel_mount("apfs", NULLVP, NULLVP, DATA_VOLUME, &arguments, sizeof(arguments), MNT_DONTBROWSE,
		    KERNEL_MOUNT_BASESYSTEMROOT, context);
	}
	if (error == 0) {
		error = vnode_lookup(DATA_VOLUME, 0, &top, context);
	}
	if (error == 0) {
		error = vnode_vfsisrdonly(top) ? EROFS : set_firmlinks((char *)links, context);
		vnode_put(top);
	}
	if (links != NULL) {
		kfree_data(links, link_bytes + 1);
	}
	printf("RouteA owner root: Data volume %s: error %d\n", device, error);
	return error;
}
#endif

/* A RAM root is read-only and has no Data volume, but every service needs a
 * writable /private/var, and some a writable /Library or /Volumes: logd stops when it cannot
 * make /Library/Preferences/Logging. The mounts are made here, before launchd: with System
 * Integrity Protection on, the sandbox refuses them to any process. */
void
route_a_owner_root_mount_volumes_for_uuid(const uint8_t *volume_uuid)
{
	static const struct {
		const char *path;
		uint64_t bytes;
		mode_t mode;
	} volumes[] = {
		{ "/private/var", 256ULL << 20, 0755 },
		{ "/private/tmp", 32ULL << 20, 01777 },
		{ "/Library", 32ULL << 20, 0755 },
		{ "/Users", 128ULL << 20, 0755 },  /* a link to /private/var/Users would end every open without links (ELOOP) */
		{ "/Volumes", 4ULL << 20, 0755 },  /* diskarbitrationd makes its mount points here */
		{ "/System/Volumes/Data", 4ULL << 20, 0755 },  /* IconServices takes the icon of / from this path; Finder and the sandbox resolve it */
	};
	vfs_context_t context = vfs_context_kernel();
	extern volatile int native_owner_rosv_state;

	/* vfs.generic.apfs.rosp, 1: a read-only system volume without a mounted Data
	 * volume. APFS takes that from the volume group, which this root does not
	 * have (kern_newsysctl.c). With 0, mount(8) would try to make / writable. */
	native_owner_rosv_state = 1;
#if defined(XNU_OWNER_UFS_NORMAL_BOOT) && XNU_OWNER_UFS_NORMAL_BOOT
	if (mount_data_volume(context) == 0) {
		native_owner_rosv_state = 2;    /* a read-only system volume with its Data volume */
		if (volume_uuid != NULL) {
			route_a_publish_machine_uuid(volume_uuid);
		}
		return;
	}
#endif

	for (size_t i = 0; i < sizeof(volumes) / sizeof(volumes[0]); i++) {
		/* The argument record of Apple's mount_tmpfs: pages, nodes, case-insensitive. */
		uint64_t arguments[3] = { volumes[i].bytes / PAGE_SIZE, 65536, 1 };
		vnode_t top = NULLVP;
		struct vnode_attr attributes;
		int error = kernel_mount("tmpfs", NULLVP, NULLVP, volumes[i].path, arguments, sizeof(arguments),
		    MNT_NOSUID | MNT_NODEV | MNT_DONTBROWSE /* no icons on the desktop */, 0, context);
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
	fill_data_volume(context);
	if (volume_uuid != NULL) {
		route_a_publish_machine_uuid(volume_uuid);
	}
}

void
route_a_ram_root_volumes(void)
{
	route_a_owner_root_mount_volumes_for_uuid(authenticated.volume_uuid);
}
