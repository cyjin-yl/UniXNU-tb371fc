/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * Standalone macOS probe. Build with clang -fobjc-arc -framework Foundation.
 * Run each bookmark case in a fresh process to preserve first-use ordering.
 * Only fixed directory names may be printed or reopened after a reverse lookup.
 */
#import <Foundation/Foundation.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define DATA "/System/Volumes/Data"
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define FSID(id) (unsigned)(id).val[0], (unsigned)(id).val[1]
#define OBJECT(s) (unsigned)(s).st_dev, (unsigned long long)(s).st_ino

static const char *const paths[] = {
    "/", DATA, "/private", DATA "/private", "/Library", DATA "/Library",
    "/System", "/System/Volumes", "/System/Library", "/System/Library/Caches",
    DATA "/System/Library/Caches", "/usr/local"
};

static const char *known_path(const char *path) {
    if (!path) return NULL;
    size_t length = strlen(path);
    if (length > 1 && path[length - 1] == '/') --length;
    for (size_t i = 0; i < COUNT(paths); ++i) {
        if (strlen(paths[i]) == length && !memcmp(path, paths[i], length)) return paths[i];
    }
    return NULL;
}

static const char *label(const char *path) {
    const char *known = known_path(path);
    return known ? known : "other";
}

static int same_object(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static int round_trip(const char *method, const char *source, const struct stat *before, const char *result) {
    const char *safe = known_path(result);
    if (!safe) {
        printf("vc op=%s src=%s dst=other skipped=1\n", method, source);
        return 1;
    }
    struct stat after;
    if (stat(safe, &after)) {
        printf("vc op=%s src=%s dst=%s errno=%d\n", method, source, safe, errno);
        return 1;
    }
    int equal = same_object(before, &after);
    printf("vc op=%s src=%s dst=%s before=%x:%llu after=%x:%llu same=%d\n",
           method, source, safe, OBJECT(*before), OBJECT(after), equal);
    return !equal;
}

/* Darwin packs getattrlist fields on four-byte boundaries. Reserve invalid
 * fields and consult the returned masks before interpreting their contents. */
#pragma pack(push, 4)
struct file_reply {
    uint32_t length;
    attribute_set_t returned;
    dev_t device;
    fsid_t fsid;
    uint64_t file, parent;
};
struct volume_reply {
    uint32_t length;
    attribute_set_t returned;
    attrreference_t mount;
    vol_capabilities_attr_t caps;
    uint32_t ext;
    char strings[1024];
};
#pragma pack(pop)
_Static_assert(sizeof(struct file_reply) == 52, "Darwin file attributes");
_Static_assert(offsetof(struct volume_reply, strings) == 68, "Darwin volume attributes");

static const char *mount_label(const struct volume_reply *reply) {
    if (!(reply->returned.volattr & ATTR_VOL_MOUNTPOINT)) return "unavailable";
    if (reply->mount.attr_dataoffset < 0 || reply->length > sizeof(*reply)) return "invalid";
    size_t offset = offsetof(struct volume_reply, mount) + (size_t)reply->mount.attr_dataoffset;
    size_t length = reply->mount.attr_length;
    if (offset < offsetof(struct volume_reply, strings) || offset > reply->length ||
        length == 0 || length > reply->length - offset) return "invalid";
    const char *text = (const char *)reply + offset;
    if (text[length - 1] || strlen(text) != length - 1) return "invalid";
    return label(text);
}

static int volume_info(const char *path) {
    struct attrlist request = {
        .bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_RETURNED_ATTRS,
        .volattr = ATTR_VOL_INFO | ATTR_VOL_MOUNTPOINT | ATTR_VOL_CAPABILITIES | ATTR_VOL_MOUNTEXTFLAGS
    };
    struct volume_reply reply = {0};
    if (getattrlist(path, &request, &reply, sizeof(reply), FSOPT_PACK_INVAL_ATTRS)) {
        printf("vc op=volume src=%s errno=%d\n", path, errno);
        return 1;
    }
    if (reply.length < offsetof(struct volume_reply, strings) || reply.length > sizeof(reply)) {
        printf("vc op=volume src=%s invalid_size=%u\n", path, reply.length);
        return 1;
    }
    unsigned mask = reply.returned.volattr;
    int group = -1;
    if ((mask & ATTR_VOL_CAPABILITIES) && (reply.caps.valid[VOL_CAPABILITIES_FORMAT] & VOL_CAP_FMT_VOL_GROUPS)) {
        group = !!(reply.caps.capabilities[VOL_CAPABILITIES_FORMAT] & VOL_CAP_FMT_VOL_GROUPS);
    }
    const char *mount = mount_label(&reply);
    printf("vc op=volume src=%s mount=%s groups=%d ext_valid=%d ext=%x returned=%x\n",
           path, mount, group, !!(mask & ATTR_VOL_MOUNTEXTFLAGS),
           (mask & ATTR_VOL_MOUNTEXTFLAGS) ? reply.ext : 0, mask);
    return !strcmp(mount, "invalid") || !strcmp(mount, "unavailable");
}

static int file_info(const char *path, const struct stat *object, unsigned options) {
    unsigned required = ATTR_CMN_DEVID | ATTR_CMN_FSID | ATTR_CMN_FILEID;
    struct attrlist request = {
        .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_RETURNED_ATTRS | required | ATTR_CMN_PARENTID
    };
    struct file_reply reply = {0};
    int real = !!(options & FSOPT_RETURN_REALDEV);
    if (getattrlist(path, &request, &reply, sizeof(reply), options | FSOPT_PACK_INVAL_ATTRS)) {
        printf("vc op=attrs src=%s real=%d errno=%d\n", path, real, errno);
        return 1;
    }
    unsigned mask = reply.returned.commonattr;
    if (reply.length != sizeof(reply) || (mask & required) != required) {
        printf("vc op=attrs src=%s real=%d size=%u returned=%x incomplete=1\n", path, real, reply.length, mask);
        return 1;
    }
    printf("vc op=attrs src=%s real=%d fsid=%x:%x dev=%x id=%llu parent_valid=%d parent=%llu\n",
           path, real, FSID(reply.fsid), (unsigned)reply.device, (unsigned long long)reply.file,
           !!(mask & ATTR_CMN_PARENTID), (mask & ATTR_CMN_PARENTID) ? (unsigned long long)reply.parent : 0ULL);
    /* Public fsgetpath takes the logical pair. Never mix a physical FSID
     * from one query with a file ID from another. */
    if (real) return 0;
    char reverse[1024] = {0};
    if (fsgetpath(reverse, sizeof(reverse), &reply.fsid, reply.file) < 0) {
        printf("vc op=fsgetpath src=%s errno=%d\n", path, errno);
        return 1;
    }
    reverse[sizeof(reverse) - 1] = 0;
    return round_trip("fsgetpath", path, object, reverse);
}

static void print_mount(const char *method, const char *source, const struct statfs *fs) {
    printf("vc op=%s src=%s fsid=%x:%x mount=%s type=%u flags=%x ext=%x root_data=%d union=%d nobrowse=%d\n",
           method, source, FSID(fs->f_fsid), label(fs->f_mntonname), fs->f_type, fs->f_flags, fs->f_flags_ext,
           !!(fs->f_flags_ext & MNT_EXT_ROOT_DATA_VOL), !!(fs->f_flags & MNT_UNION), !!(fs->f_flags & MNT_DONTBROWSE));
}

static int inspect_path(const char *path, int root, struct statfs *fs) {
    struct stat object;
    if (stat(path, &object) || statfs(path, fs)) {
        printf("vc op=lookup src=%s errno=%d\n", path, errno);
        return 1;
    }
    printf("vc op=stat src=%s object=%x:%llu\n", path, OBJECT(object));
    print_mount("statfs", path, fs);
    int failed = 0;
    if (root) {
        failed |= volume_info(path);
        const char *aliases[] = {"2", "@"};
        for (size_t i = 0; i < COUNT(aliases); ++i) {
            char alias[64];
            snprintf(alias, sizeof(alias), "/.vol/%u/%s", (unsigned)fs->f_fsid.val[0], aliases[i]);
            struct stat result;
            if (stat(alias, &result)) {
                printf("vc op=volfs src=%s key=%s errno=%d\n", path, aliases[i], errno);
            } else {
                int equal = same_object(&object, &result);
                printf("vc op=volfs src=%s key=%s after=%x:%llu same=%d\n", path, aliases[i], OBJECT(result), equal);
                failed |= !equal;
            }
        }
    }
    failed |= file_info(path, &object, 0);
    failed |= file_info(path, &object, FSOPT_RETURN_REALDEV);
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY);
    if (fd < 0) {
        printf("vc op=open src=%s errno=%d\n", path, errno);
        return 1;
    }
    struct statfs by_fd;
    struct stat opened;
    if (fstat(fd, &opened) || fstatfs(fd, &by_fd)) {
        printf("vc op=fd src=%s errno=%d\n", path, errno);
        failed = 1;
    } else {
        print_mount("fstatfs", path, &by_fd);
        int equal = same_object(&object, &opened) && !memcmp(&fs->f_fsid, &by_fd.f_fsid, sizeof(fsid_t));
        printf("vc op=fstat src=%s object=%x:%llu same=%d\n", path, OBJECT(opened), equal);
        failed |= !equal;
    }
    const int commands[] = {F_GETPATH, F_GETPATH_NOFIRMLINK};
    for (size_t i = 0; i < COUNT(commands); ++i) {
        char result[1024] = {0};
        const char *method = i ? "fd_physical" : "fd_path";
        if (fcntl(fd, commands[i], result) < 0) {
            printf("vc op=%s src=%s errno=%d\n", method, path, errno);
            failed = 1;
        } else {
            result[sizeof(result) - 1] = 0;
            failed |= round_trip(method, path, &object, result);
        }
    }
    close(fd);
    return failed;
}

static int mount_counts(int flags, const struct statfs roots[2]) {
    const char *mode = flags == MNT_WAIT ? "wait" : "nowait";
    struct statfs *list = NULL;
    int count = getmntinfo(&list, flags);
    if (count <= 0) {
        printf("vc op=mounts mode=%s errno=%d\n", mode, errno);
        return 1;
    }
    int points[2] = {0}, devices[2] = {0}, pairs[2] = {0};
    for (int i = 0; i < count; ++i) {
        for (int j = 0; j < 2; ++j) {
            if (!strcmp(list[i].f_mntonname, paths[j])) {
                ++points[j];
                print_mount(mode, paths[j], &list[i]);
            }
            if (roots[j].f_fsid.val[0] == list[i].f_fsid.val[0]) ++devices[j];
            if (!memcmp(&roots[j].f_fsid, &list[i].f_fsid, sizeof(fsid_t))) ++pairs[j];
        }
    }
    printf("vc op=mounts mode=%s root_points=%d data_points=%d root_dev=%d data_dev=%d root_fsid=%d data_fsid=%d\n",
           mode, points[0], points[1], devices[0], devices[1], pairs[0], pairs[1]);
    return 0;
}

static int identity(void) {
    int rosp = -1;
    size_t length = sizeof(rosp);
    if (sysctlbyname("vfs.generic.apfs.rosp", &rosp, &length, NULL, 0))
        printf("vc op=rosp errno=%d\n", errno);
    int policy = getiopolicy_np(IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME, IOPOL_SCOPE_PROCESS);
    if (policy < 0) printf("vc op=policy errno=%d\n", errno);
    printf("vc op=identity rosp=%d statfs_no_data=%d\n", rosp, policy);
    struct statfs roots[2] = {0};
    int failed = inspect_path(paths[0], 1, &roots[0]);
    failed |= inspect_path(paths[1], 1, &roots[1]);
    if (roots[0].f_bsize && roots[1].f_bsize) {
        failed |= mount_counts(MNT_NOWAIT, roots);
        failed |= mount_counts(MNT_WAIT, roots);
    }
    return failed;
}

static int bookmark(const char *path, int step) {
    struct stat before;
    if (stat(path, &before)) {
        printf("vc op=stat src=%s errno=%d\n", path, errno);
        return 1;
    }
    printf("vc step=%d src=%s stage=url object=%x:%llu\n", step, path, OBJECT(before));
    fflush(stdout);
    NSURL *url = [NSURL fileURLWithFileSystemRepresentation:path isDirectory:YES relativeToURL:nil];
    NSError *error = nil;
    printf("vc step=%d src=%s stage=create\n", step, path);
    fflush(stdout);
    NSData *data = [url bookmarkDataWithOptions:NSURLBookmarkCreationWithoutImplicitSecurityScope
                includingResourceValuesForKeys:nil relativeToURL:nil error:&error];
    if (!data) {
        printf("vc step=%d create_error=%ld\n", step, (long)error.code);
        return 1;
    }
    BOOL stale = NO;
    printf("vc step=%d src=%s stage=resolve\n", step, path);
    fflush(stdout);
    __attribute__((objc_precise_lifetime)) NSURL *resolved = [NSURL URLByResolvingBookmarkData:data
                    options:NSURLBookmarkResolutionWithoutUI | NSURLBookmarkResolutionWithoutMounting
              relativeToURL:nil bookmarkDataIsStale:&stale error:&error];
    if (!resolved) {
        printf("vc step=%d resolve_error=%ld\n", step, (long)error.code);
        return 1;
    }
    printf("vc step=%d src=%s stage=compare stale=%d\n", step, path, (int)stale);
    fflush(stdout);
    const char *result = resolved.isFileURL ? resolved.fileSystemRepresentation : NULL;
    return round_trip("bookmark", path, &before, result);
}

static int bookmark_case(char test) {
    int failed = 0;
    if (test == 'E' || test == 'F') {
        printf("vc case=%c stage=enumerate\n", test);
        fflush(stdout);
        NSArray *volumes = [[NSFileManager defaultManager] mountedVolumeURLsIncludingResourceValuesForKeys:nil
                              options:test == 'F' ? NSVolumeEnumerationSkipHiddenVolumes : 0];
        printf("vc case=%c stage=enumerated ok=%d count=%lu\n", test, volumes != nil, (unsigned long)volumes.count);
        failed = volumes == nil;
    }
    const char *first = test == 'D' ? "/private" : test == 'C' ? DATA : "/";
    const char *second = test == 'D' ? DATA "/private" : (test == 'A' || test == 'C') ? "/" : DATA;
    failed |= bookmark(first, 1);
    failed |= bookmark(second, 2);
    return failed;
}

int main(int argc, const char *argv[]) {
    const char *mode = argc == 1 ? "identity" : argv[1];
    if (argc > 2 || (strcmp(mode, "identity") && strcmp(mode, "paths") &&
                     !(mode[0] >= 'A' && mode[0] <= 'F' && mode[1] == 0))) {
        puts("usage: volume_check [identity|paths|A|B|C|D|E|F]");
        return 64;
    }
    printf("vc mode=%s stage=start\n", mode);
    fflush(stdout);
    int failed = 0;
    if (!strcmp(mode, "identity")) {
        failed = identity();
    } else if (!strcmp(mode, "paths")) {
        for (size_t i = 2; i < COUNT(paths); ++i) {
            struct statfs fs;
            failed |= inspect_path(paths[i], 0, &fs);
        }
    } else {
        @autoreleasepool {
            failed = bookmark_case(mode[0]);
        }
    }
    printf("vc mode=%s stage=done rc=%d\n", mode, failed);
    return failed;
}
