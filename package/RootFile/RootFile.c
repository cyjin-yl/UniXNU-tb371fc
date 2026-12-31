/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include "RootFile.h"
#include <kern/kalloc.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/vnode_internal.h>

void root_file_free(void *data, size_t size)
{
    kfree_data(data, size);
}

int root_file_read(const char *path, size_t limit, void **data, size_t *size)
{
    vfs_context_t context = vfs_context_kernel();
    vnode_t file = NULLVP;
    off_t bytes = 0;
    int error = vnode_open(path, FREAD, 0, 0, &file, context);

    *data = NULL;
    *size = 0;
    if (!error) {
        error = vnode_vtype(file) == VREG ? vnode_size(file, &bytes, context) : EISDIR;
        if (!error && (bytes <= 0 || (uint64_t)bytes > limit || limit > INT_MAX)) {
            error = EFBIG;
        }
        if (!error && !(*data = kalloc_data((size_t)bytes, Z_WAITOK))) {
            error = ENOMEM;
        }
        if (!error) {
            int left = 0;
            error = vn_rdwr(UIO_READ, file, (caddr_t)*data, (int)bytes, 0, UIO_SYSSPACE, IO_NOAUTH, vfs_context_ucred(context), &left,
                vfs_context_proc(context));
            error = !error && left ? EIO : error;
        }
        vnode_close(file, FREAD, context);
    }
    if (error && *data) {
        root_file_free(*data, (size_t)bytes);
        *data = NULL;
    } else if (!error) {
        *size = (size_t)bytes;
    }
    printf("ROOT FILE: %s: %lld bytes, error %d\n", path, bytes, error);
    return error;
}
