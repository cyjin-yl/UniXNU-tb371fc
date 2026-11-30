/* SPDX-License-Identifier: MIT
 * Read-only BSD block front end for the explicitly selected Route A UFS LUN0.
 * Transport and SMMU/DMA ownership remain in RouteATb371fcUfsOpen/Read.
 */
#if defined(XNU_NATIVE_TB371FC_UFS) && XNU_NATIVE_TB371FC_UFS

#ifdef ROUTE_A_UFS_BSD_HOST_TEST
#include "ufs_bsd_test_shim.h"
#else
#include <sys/param.h>
#include <sys/buf.h>
#include <sys/conf.h>
#include <sys/disk.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#endif
#include "route_a_tb371fc_ufs.h"

#define UFS_FRONTEND_SECTOR 512U
#define UFS_NATIVE_BLOCK 4096U
#define UFS_MAX_READ (128U * 1024U)

static LCK_GRP_DECLARE(ufs_bsd_lock_group, "route-a-ufs-bsd");
static LCK_MTX_DECLARE(ufs_bsd_lock, &ufs_bsd_lock_group);

static struct {
    struct route_a_ufs_media media;
    uint32_t sector_size;
    int ready;
    int block_major;
    int char_major;
    dev_t block_device;
    dev_t char_device;
    void *block_node;
    void *char_node;
} ufs_bsd;

static open_close_fcn_t ufs_open;
static open_close_fcn_t ufs_close;
static strategy_fcn_t ufs_strategy;
static psize_fcn_t ufs_size;
static ioctl_fcn_t ufs_block_ioctl;
static ioctl_fcn_t ufs_char_ioctl;
static read_write_fcn_t ufs_read;
static read_write_fcn_t ufs_write;

static const struct bdevsw ufs_bdevsw = {
    .d_open = ufs_open, .d_close = ufs_close, .d_strategy = ufs_strategy,
    .d_ioctl = ufs_block_ioctl, .d_dump = eno_dump, .d_psize = ufs_size,
    .d_type = D_DISK,
};
static const struct cdevsw ufs_cdevsw = {
    .d_open = ufs_open, .d_close = ufs_close, .d_read = ufs_read,
    .d_write = ufs_write, .d_ioctl = ufs_char_ioctl,
    .d_stop = eno_stop, .d_reset = eno_reset, .d_ttys = NULL,
    .d_select = eno_select, .d_mmap = eno_mmap, .d_strategy = eno_strat,
    .d_reserved_1 = eno_getc, .d_reserved_2 = eno_putc, .d_type = D_DISK,
};

/* All callers below hold ufs_bsd_lock while using mutable device state. */
static int
ufs_valid(dev_t device)
{
    return ufs_bsd.ready &&
           (device == ufs_bsd.block_device || device == ufs_bsd.char_device);
}

static int
ufs_errno(int error)
{
    return error < 0 ? EIO : error;
}

int
RouteATb371fcUfsRootRequested(void)
{
    int enabled = 0;
    char requested[8] = {0};

    if (!PE_parse_boot_argn("native-ufs-apfs-root", &enabled, sizeof(enabled)) ||
        enabled != 1 ||
        !PE_parse_boot_argn("rd", requested, sizeof(requested))) {
        return 0;
    }
    /* Compare the terminator too; never accept prefixes or a truncated name. */
    return memcmp(requested, "ufs0", sizeof("ufs0")) == 0;
}

static int
ufs_register(void)
{
    struct route_a_ufs_media media = {0};
    int block_major, char_major, error;
    void *block_node, *char_node;
    dev_t block_device, char_device;

    if (ufs_bsd.ready) {
        return 0;
    }
    error = ufs_errno(RouteATb371fcUfsOpen(&media));
    if (error) {
        return error;
    }
    if (media.lun != 0 || media.block_size != UFS_NATIVE_BLOCK ||
        media.block_count == 0 || media.block_count > UINT64_MAX / media.block_size ||
        media.capacity_bytes != media.block_count * media.block_size ||
        media.capacity_bytes > INT64_MAX) {
        return EINVAL;
    }
    block_major = bdevsw_add(-1, &ufs_bdevsw);
    if (block_major < 0) {
        return ENXIO;
    }
    char_major = cdevsw_add_with_bdev(-1, &ufs_cdevsw, block_major);
    if (char_major < 0) {
        (void)bdevsw_remove(block_major, &ufs_bdevsw);
        return ENXIO;
    }
    block_device = makedev(block_major, 0);
    char_device = makedev(char_major, 0);
    block_node = devfs_make_node(block_device, DEVFS_BLOCK, UID_ROOT,
                                GID_OPERATOR, 0400, "ufs0");
    if (block_node == NULL) {
        (void)cdevsw_remove(char_major, &ufs_cdevsw);
        (void)bdevsw_remove(block_major, &ufs_bdevsw);
        return ENXIO;
    }
    char_node = devfs_make_node(char_device, DEVFS_CHAR, UID_ROOT,
                               GID_OPERATOR, 0400, "rufs0");
    if (char_node == NULL) {
        devfs_remove(block_node);
        (void)cdevsw_remove(char_major, &ufs_cdevsw);
        (void)bdevsw_remove(block_major, &ufs_bdevsw);
        return ENXIO;
    }
    ufs_bsd.media = media;
    ufs_bsd.sector_size = UFS_FRONTEND_SECTOR;
    ufs_bsd.block_major = block_major;
    ufs_bsd.char_major = char_major;
    ufs_bsd.block_device = block_device;
    ufs_bsd.char_device = char_device;
    ufs_bsd.block_node = block_node;
    ufs_bsd.char_node = char_node;
    ufs_bsd.ready = 1;
    return 0;
}

int
RouteATb371fcUfsBsdRoot(char *name, size_t name_size, dev_t *device, uint32_t *flags)
{
    int error;

    if (!RouteATb371fcUfsRootRequested()) {
        return ENXIO;
    }
    if (name == NULL || name_size < sizeof("ufs0") || device == NULL || flags == NULL) {
        return EINVAL;
    }
    lck_mtx_lock(&ufs_bsd_lock);
    error = ufs_register();
    if (!error) {
        memcpy(name, "ufs0", sizeof("ufs0"));
        *device = ufs_bsd.block_device;
        *flags = 0; /* Local block media, not a network root. */
    }
    lck_mtx_unlock(&ufs_bsd_lock);
    return error;
}

static int
ufs_open(dev_t device, int flags, __unused int type, __unused struct proc *process)
{
    int error;
    lck_mtx_lock(&ufs_bsd_lock);
    error = !ufs_valid(device) ? ENXIO : ((flags & FWRITE) ? EROFS : 0);
    lck_mtx_unlock(&ufs_bsd_lock);
    return error;
}

static int
ufs_close(dev_t device, __unused int flags, __unused int type, __unused struct proc *process)
{
    int error;
    lck_mtx_lock(&ufs_bsd_lock);
    error = ufs_valid(device) ? 0 : ENXIO;
    lck_mtx_unlock(&ufs_bsd_lock);
    return error;
}

static void
ufs_strategy(struct buf *buffer)
{
    uint32_t count = buf_count(buffer), transfer = count;
    daddr64_t block = buf_blkno(buffer);
    uint64_t offset;
    caddr_t address = NULL;
    int error = 0, unmap_error;

    buf_setresid(buffer, count);
    lck_mtx_lock(&ufs_bsd_lock);
    if (!ufs_bsd.ready || buf_device(buffer) != ufs_bsd.block_device) {
        error = ENXIO;
        goto done;
    }
    if (!(buf_flags(buffer) & B_READ)) {
        error = EROFS;
        goto done;
    }
    if (block < 0 || (uint64_t)block > UINT64_MAX / ufs_bsd.sector_size ||
        count % UFS_FRONTEND_SECTOR || count > UFS_MAX_READ) {
        error = EINVAL;
        goto done;
    }
    offset = (uint64_t)block * ufs_bsd.sector_size;
    if (offset > ufs_bsd.media.capacity_bytes) {
        error = EINVAL;
        goto done;
    }
    if (transfer > ufs_bsd.media.capacity_bytes - offset) {
        transfer = (uint32_t)(ufs_bsd.media.capacity_bytes - offset);
    }
    if (!transfer) {
        goto done; /* EOF retains residual count; an empty read has residual 0. */
    }
    error = buf_map(buffer, &address);
    if (error) {
        goto done;
    }
    if (address == NULL) {
        error = EFAULT;
    } else {
        error = ufs_errno(RouteATb371fcUfsRead(offset, address, transfer));
    }
    unmap_error = buf_unmap(buffer);
    if (!error) {
        error = unmap_error;
    }
    if (!error) {
        buf_setresid(buffer, count - transfer);
    }
done:
    lck_mtx_unlock(&ufs_bsd_lock);
    buf_seterror(buffer, error);
    buf_biodone(buffer);
}

static int
ufs_read(dev_t device, struct uio *uio, __unused int ioflag)
{
    char read_buffer[UFS_FRONTEND_SECTOR];
    int error = 0;
    off_t signed_offset;
    user_ssize_t remaining;
    uint64_t capacity;

    if (uio == NULL) {
        return EINVAL;
    }
    lck_mtx_lock(&ufs_bsd_lock);
    if (!ufs_bsd.ready || device != ufs_bsd.char_device) {
        error = ENXIO;
        goto done;
    }
    signed_offset = uio_offset(uio);
    remaining = uio_resid(uio);
    if (uio_rw(uio) != UIO_READ || signed_offset < 0 || remaining < 0 ||
        (uint64_t)signed_offset % UFS_FRONTEND_SECTOR ||
        (uint64_t)remaining % UFS_FRONTEND_SECTOR) {
        error = EINVAL;
        goto done;
    }
    if ((uint64_t)signed_offset > ufs_bsd.media.capacity_bytes) {
        error = EINVAL;
        goto done;
    }
    capacity = ufs_bsd.media.capacity_bytes;
    lck_mtx_unlock(&ufs_bsd_lock);
    /* A user copy may fault into this root device. Never hold the transport
     * mutex across uiomove, and never expose a shared scratch buffer to it.
     * The registered read-only medium has no detach or capacity-change path.
     */
    while (uio_resid(uio) > 0 && (uint64_t)uio_offset(uio) < capacity) {
        uint64_t available = capacity - (uint64_t)uio_offset(uio);
        size_t count = sizeof(read_buffer);
        if ((uint64_t)uio_resid(uio) < count) {
            count = (size_t)uio_resid(uio);
        }
        if (available < count) {
            count = (size_t)available;
        }
        lck_mtx_lock(&ufs_bsd_lock);
        error = ufs_errno(RouteATb371fcUfsRead((uint64_t)uio_offset(uio), read_buffer, count));
        lck_mtx_unlock(&ufs_bsd_lock);
        if (error) {
            break;
        }
        error = uiomove(read_buffer, (int)count, uio);
        if (error) {
            break;
        }
    }
    return error;
done:
    lck_mtx_unlock(&ufs_bsd_lock);
    return error;
}

static int
ufs_write(dev_t device, __unused struct uio *uio, __unused int ioflag)
{
    int error;
    lck_mtx_lock(&ufs_bsd_lock);
    error = ufs_valid(device) ? EROFS : ENXIO;
    lck_mtx_unlock(&ufs_bsd_lock);
    return error;
}

static int
ufs_ioctl(dev_t device, u_long command, caddr_t data, int is_char)
{
    uint32_t *word = (uint32_t *)(void *)data;
    uint64_t *wide = (uint64_t *)(void *)data;
    int error = 0;

    lck_mtx_lock(&ufs_bsd_lock);
    if (!ufs_valid(device) || device != (is_char ? ufs_bsd.char_device : ufs_bsd.block_device)) {
        error = ENXIO;
        goto done;
    }
    if (data == NULL && IOCPARM_LEN(command) != 0) {
        error = EINVAL;
        goto done;
    }
    switch (command) {
    case DKIOCGETBLOCKSIZE: *word = ufs_bsd.sector_size; break;
    case DKIOCGETPHYSICALBLOCKSIZE: *word = ufs_bsd.media.block_size; break;
    case DKIOCGETBLOCKCOUNT: *wide = ufs_bsd.media.capacity_bytes / ufs_bsd.sector_size; break;
    case DKIOCISWRITABLE: *word = 0; break;
    case DKIOCISFORMATTED: *word = 1; break; /* Capacity/readable block media, not an FS claim. */
    case DKIOCGETFEATURES: *word = 0; break;
    case DKIOCGETCOMMANDPOOLSIZE: *word = 1; break;
    case DKIOCGETLOCATION: *wide = DK_LOCATION_INTERNAL; break;
    case DKIOCGETBSDUNIT: *word = 0; break;
    case DKIOCGETBASE: *wide = 0; break;
    case DKIOCGETMAXBLOCKCOUNTREAD: *wide = UFS_MAX_READ / ufs_bsd.sector_size; break;
    case DKIOCGETMAXBYTECOUNTREAD:
    case DKIOCGETMAXSEGMENTBYTECOUNTREAD: *wide = UFS_MAX_READ; break;
    case DKIOCGETMAXSEGMENTCOUNTREAD: *wide = 1; break;
    case DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT: *wide = 1; break;
    /* vfs_init_io_attributes requires these read-only metadata queries even
     * for a read-only mount. Zero leaves its default upper limits in place;
     * DKIOCISWRITABLE and the I/O callbacks remain the write permission gates.
     */
    case DKIOCGETMAXBLOCKCOUNTWRITE:
    case DKIOCGETMAXBYTECOUNTWRITE:
    case DKIOCGETMAXSEGMENTCOUNTWRITE:
    case DKIOCGETMAXSEGMENTBYTECOUNTWRITE: *wide = 0; break;
    case DKIOCSETBLOCKSIZE:
        if (is_char) {
            error = ENODEV;
        } else if (*word < UFS_FRONTEND_SECTOR || *word > ufs_bsd.media.block_size ||
                   (*word & (*word - 1)) || ufs_bsd.media.capacity_bytes % *word) {
            error = EINVAL;
        } else {
            ufs_bsd.sector_size = *word; /* Addressing unit only; never writes media. */
        }
        break;
    case DKIOCFORMAT:
    case DKIOCUNMAP:
    case DKIOCEJECT:
    case DKIOCSYNCHRONIZE:
    case DKIOCSYNCHRONIZECACHE:
        error = EROFS;
        break;
    default: error = ENOTTY; break;
    }
done:
    lck_mtx_unlock(&ufs_bsd_lock);
    return error;
}

static int
ufs_block_ioctl(dev_t device, u_long command, caddr_t data, __unused int flags, __unused struct proc *process)
{
    return ufs_ioctl(device, command, data, 0);
}

static int
ufs_char_ioctl(dev_t device, u_long command, caddr_t data, __unused int flags, __unused struct proc *process)
{
    return ufs_ioctl(device, command, data, 1);
}

static int
ufs_size(dev_t device)
{
    int result = -1;
    lck_mtx_lock(&ufs_bsd_lock);
    if (ufs_valid(device)) {
        /* spec_vnops.c set_blocksize() assigns d_psize to v_specsize in bytes. */
        result = (int)ufs_bsd.sector_size;
    }
    lck_mtx_unlock(&ufs_bsd_lock);
    return result;
}
#endif /* XNU_NATIVE_TB371FC_UFS */
