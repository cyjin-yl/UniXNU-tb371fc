/* SPDX-License-Identifier: MIT
 * Host-only API shims. The separate native target compile checks XNU ABI.
 */
#ifndef UFS_BSD_TEST_SHIM_H
#define UFS_BSD_TEST_SHIM_H
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/sysmacros.h>

#define __unused __attribute__((unused))
typedef int64_t daddr64_t;
typedef int64_t user_ssize_t;
struct proc { int unused; };
struct tty { int unused; };
struct buf { dev_t device; int64_t block; uint32_t count, resid; int flags, error, done; char *data; };
struct uio { int64_t offset, resid; int rw; char *destination; size_t written; };
typedef int open_close_fcn_t(dev_t, int, int, struct proc *);
typedef void strategy_fcn_t(struct buf *);
typedef int ioctl_fcn_t(dev_t, u_long, caddr_t, int, struct proc *);
typedef int psize_fcn_t(dev_t);
typedef int read_write_fcn_t(dev_t, struct uio *, int);
struct bdevsw { open_close_fcn_t *d_open, *d_close; strategy_fcn_t *d_strategy;
    ioctl_fcn_t *d_ioctl; int (*d_dump)(void); psize_fcn_t *d_psize; int d_type; };
struct cdevsw { open_close_fcn_t *d_open, *d_close; read_write_fcn_t *d_read, *d_write;
    ioctl_fcn_t *d_ioctl; int (*d_stop)(struct tty *, int); int (*d_reset)(int);
    struct tty **d_ttys; int (*d_select)(dev_t, int, void *, struct proc *);
    int (*d_mmap)(void); strategy_fcn_t *d_strategy;
    int (*d_reserved_1)(void), (*d_reserved_2)(void); int d_type; };

#define D_DISK 2
#define FREAD 1
#define FWRITE 2
#define B_READ 1
#define UIO_READ 0
#define UIO_WRITE 1
#define DEVFS_BLOCK 1
#define DEVFS_CHAR 2
#define UID_ROOT 0
#define GID_OPERATOR 5
#define DK_LOCATION_INTERNAL 0
#define IOCPARM_LEN(c) (((c) >> 16) & 0x1fff)
/* Distinct commands with the real scalar argument widths, not a host ABI claim. */
#define CMD(n, bytes) ((u_long)(n) | ((u_long)(bytes) << 16))
#define DKIOCGETBLOCKSIZE CMD(1, 4)
#define DKIOCGETPHYSICALBLOCKSIZE CMD(2, 4)
#define DKIOCGETBLOCKCOUNT CMD(3, 8)
#define DKIOCISWRITABLE CMD(4, 4)
#define DKIOCISFORMATTED CMD(5, 4)
#define DKIOCGETFEATURES CMD(6, 4)
#define DKIOCGETCOMMANDPOOLSIZE CMD(7, 4)
#define DKIOCGETLOCATION CMD(8, 8)
#define DKIOCGETBSDUNIT CMD(9, 4)
#define DKIOCGETBASE CMD(10, 8)
#define DKIOCGETMAXBLOCKCOUNTREAD CMD(11, 8)
#define DKIOCGETMAXBYTECOUNTREAD CMD(12, 8)
#define DKIOCGETMAXSEGMENTBYTECOUNTREAD CMD(13, 8)
#define DKIOCGETMAXSEGMENTCOUNTREAD CMD(14, 8)
#define DKIOCSETBLOCKSIZE CMD(15, 4)
#define DKIOCFORMAT CMD(16, 16)
#define DKIOCUNMAP CMD(17, 16)
#define DKIOCEJECT CMD(18, 0)
#define DKIOCSYNCHRONIZE CMD(19, 16)
#define DKIOCSYNCHRONIZECACHE CMD(20, 0)
#define DKIOCGETMAXBLOCKCOUNTWRITE CMD(21, 8)
#define DKIOCGETMAXBYTECOUNTWRITE CMD(22, 8)
#define DKIOCGETMAXSEGMENTCOUNTWRITE CMD(23, 8)
#define DKIOCGETMAXSEGMENTBYTECOUNTWRITE CMD(24, 8)
#define DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT CMD(25, 8)

struct test_group { const char *name; };
struct test_mutex { const struct test_group *group; int held; };
#define LCK_GRP_DECLARE(n, s) struct test_group n = {s}
#define LCK_MTX_DECLARE(n, g) struct test_mutex n = {g, 0}
static struct test_mutex *observed_mutex;
static void lck_mtx_lock(struct test_mutex *lock) { assert(!lock->held); lock->held = 1; observed_mutex = lock; }
static void lck_mtx_unlock(struct test_mutex *lock) { assert(lock->held); lock->held = 0; }
static int no_device(void) { return ENODEV; }
static int no_stop(struct tty *t __unused, int r __unused) { return ENODEV; }
static int no_reset(int r __unused) { return ENODEV; }
static int no_select(dev_t d __unused, int i __unused, void *q __unused, struct proc *p __unused) { return ENODEV; }
static void no_strategy(struct buf *b) { b->error = ENODEV; }
#define eno_dump no_device
#define eno_getc no_device
#define eno_putc no_device
#define eno_mmap no_device
#define eno_stop no_stop
#define eno_reset no_reset
#define eno_select no_select
#define eno_strat no_strategy

static int flag_present, flag_value, rd_present;
static char rd_value[16];
static int PE_parse_boot_argn(const char *name, void *out, int size) {
    if (!strcmp(name, "native-ufs-apfs-root")) {
        if (!flag_present) return 0;
        assert(size == sizeof(flag_value)); memcpy(out, &flag_value, sizeof(flag_value)); return 1;
    }
    assert(!strcmp(name, "rd"));
    if (!rd_present) return 0;
    assert(size > 0 && (size_t)size <= sizeof(rd_value)); memcpy(out, rd_value, (size_t)size); return 1;
}

static const struct bdevsw *registered_block;
static const struct cdevsw *registered_char;
static int fail_stage, block_adds, char_adds, block_removes, char_removes, node_calls, node_removes;
static int node_tokens[2];
static int bdevsw_add(int index, const struct bdevsw *table) {
    assert(index == -1); block_adds++; if (fail_stage == 1) return -1;
    registered_block = table; return 19;
}
static int bdevsw_remove(int index, const struct bdevsw *table) {
    assert(index == 19 && table == registered_block); block_removes++; registered_block = NULL; return index;
}
static int cdevsw_add_with_bdev(int index, const struct cdevsw *table, int block) {
    assert(index == -1 && block == 19); char_adds++; if (fail_stage == 2) return -1;
    registered_char = table; return 21;
}
static int cdevsw_remove(int index, const struct cdevsw *table) {
    assert(index == 21 && table == registered_char); char_removes++; registered_char = NULL; return index;
}
static void *devfs_make_node(dev_t dev, int type, int uid, int gid, int mode, const char *name, ...) {
    int stage = ++node_calls;
    assert(uid == UID_ROOT && gid == GID_OPERATOR && mode == 0400 && minor(dev) == 0);
    assert((type == DEVFS_BLOCK && !strcmp(name, "ufs0") && major(dev) == 19) ||
           (type == DEVFS_CHAR && !strcmp(name, "rufs0") && major(dev) == 21));
    if (fail_stage == stage + 2) return NULL;
    return &node_tokens[stage - 1];
}
static void devfs_remove(void *token) { assert(token == &node_tokens[0]); node_removes++; }

static int map_error, unmap_error, map_calls, unmap_calls, move_error, move_calls;
static int null_mapping;
static dev_t buf_device(struct buf *b) { return b->device; }
static daddr64_t buf_blkno(struct buf *b) { return b->block; }
static uint32_t buf_count(struct buf *b) { return b->count; }
static int buf_flags(struct buf *b) { return b->flags; }
static void buf_setresid(struct buf *b, uint32_t n) { b->resid = n; }
static void buf_seterror(struct buf *b, int n) { b->error = n; }
static int buf_map(struct buf *b, caddr_t *out) { map_calls++; if (map_error) return map_error; *out = null_mapping ? NULL : b->data; return 0; }
static int buf_unmap(struct buf *b __unused) { unmap_calls++; return unmap_error; }
static void buf_biodone(struct buf *b) { assert(!observed_mutex->held); b->done++; assert(b->done == 1); }
static off_t uio_offset(struct uio *u) { return u->offset; }
static user_ssize_t uio_resid(struct uio *u) { return u->resid; }
static int uio_rw(struct uio *u) { return u->rw; }
static int uiomove(const char *data, int size, struct uio *u) {
    assert(!observed_mutex->held); move_calls++;
    if (move_error) return move_error;
    assert(size > 0 && size <= u->resid); memcpy(u->destination + u->written, data, (size_t)size);
    u->written += (size_t)size; u->offset += size; u->resid -= size; return 0;
}
#endif
