/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * macOS, ARC. The resolver takes no external bookmark data. A fresh copy of
 * this executable produces a bookmark for one of the fixed system paths.
 */
#import <Foundation/Foundation.h>
#import <CoreServices/CoreServices.h>
#include <crt_externs.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define DATA "/System/Volumes/Data"
#define OBJECT(s) (unsigned)(s).st_dev, (unsigned long long)(s).st_ino
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
struct target {
    const char *name, *path, *physical_parent;
};
static const struct target targets[] = {
    {"root", "/", NULL}, {"data", DATA, NULL},
    {"private", "/private", DATA}, {"dprivate", DATA "/private", DATA},
    {"library", "/Library", DATA}, {"dlibrary", DATA "/Library", DATA},
    {"caches", "/System/Library/Caches", DATA "/System/Library"},
    {"dcaches", DATA "/System/Library/Caches", DATA "/System/Library"},
    {"systemlib", "/System/Library", NULL}, {"dparent", DATA "/System/Library", NULL},
    {"local", "/usr/local", NULL}
};

static const struct target *lookup(const char *key, int by_path) {
    if (!key) return NULL;
    size_t n = strlen(key);
    if (by_path && n > 1 && key[n - 1] == '/') --n;
    for (size_t i = 0; i < COUNT(targets); ++i) {
        const char *known = by_path ? targets[i].path : targets[i].name;
        if (strlen(known) == n && !memcmp(key, known, n)) return &targets[i];
    }
    return NULL;
}

static void stage(const char *what, const struct target *t, int round) {
    printf("vr target=%s stage=%s round=%d\n", t->name, what, round);
    fflush(stdout);
}

static int compare(const struct target *t, const char *path, const char *kind) {
    const struct target *found = lookup(path, 1);
    if (!found) {
        printf("vr op=%s target=%s dst=other skipped=1\n", kind, t->name);
        return 1;
    }
    struct stat src, dst;
    if (stat(t->path, &src) || stat(found->path, &dst)) {
        printf("vr op=%s target=%s errno=%d\n", kind, t->name, errno);
        return 1;
    }
    int same = src.st_dev == dst.st_dev && src.st_ino == dst.st_ino;
    printf("vr op=%s target=%s dst=%s before=%x:%llu after=%x:%llu same=%d\n",
           kind, t->name, found->name, OBJECT(src), OBJECT(dst), same);
    return !same;
}

static NSData *create_bookmark(NSURL *url) {
    NSError *error = nil;
    NSData *data = [url bookmarkDataWithOptions:NSURLBookmarkCreationWithoutImplicitSecurityScope
                 includingResourceValuesForKeys:nil relativeToURL:nil error:&error];
    if (!data) printf("vr create_error=%ld\n", (long)error.code);
    return data;
}

static NSData *original(const struct target *t) {
    stage("create", t, 0);
    return create_bookmark([NSURL fileURLWithFileSystemRepresentation:t->path isDirectory:YES relativeToURL:nil]);
}

enum { transfer_fd = 3, max_bytes = 65536 };

static int produce(const struct target *t) {
    struct stat output;
    if (fstat(transfer_fd, &output) || !S_ISFIFO(output.st_mode)) return 64;
    NSData *data = original(t);
    if (!data.length || data.length > max_bytes) return 1;
    size_t done = 0;
    while (done < data.length) {
        ssize_t n = write(transfer_fd, (const char *)data.bytes + done, data.length - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 1;
        done += (size_t)n;
    }
    return 0;
}

/* Start only this executable. Only the parent receives the new pipe's read
 * end. An inherited descriptor, stdin or a disk file cannot supply input. */
static int receive(const struct target *t, char *buffer, size_t *length) {
    char executable[4096];
    uint32_t capacity = sizeof(executable);
    int fds[2];
    if (_NSGetExecutablePath(executable, &capacity)) return 1;
    if (pipe(fds)) return 1;
    pid_t pid;
    char *args[] = {executable, "--produce", (char *)t->name, NULL};
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (!error) {
        error = posix_spawn_file_actions_addclose(&actions, fds[0]);
        if (!error) error = posix_spawn_file_actions_adddup2(&actions, fds[1], transfer_fd);
        if (!error && fds[1] != transfer_fd) error = posix_spawn_file_actions_addclose(&actions, fds[1]);
        if (!error) error = posix_spawn(&pid, executable, &actions, NULL, args, *_NSGetEnviron());
        posix_spawn_file_actions_destroy(&actions);
    }
    close(fds[1]);
    if (error) {
        printf("vr spawn_error=%d\n", error);
        close(fds[0]);
        return 1;
    }
    size_t used = 0;
    while (used < max_bytes + 1) {
        ssize_t n = read(fds[0], buffer + used, max_bytes + 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) error = errno;
        if (n <= 0) break;
        used += (size_t)n;
    }
    close(fds[0]);
    int status = 0;
    pid_t result;
    do {
        result = waitpid(pid, &status, 0);
    } while (result < 0 && errno == EINTR);
    if (result != pid || status || error || !used || used > max_bytes) {
        printf("vr producer_status=%d read_error=%d wait_error=%d\n", status, error, result < 0 ? errno : 0);
        return 1;
    }
    *length = used;
    return 0;
}

static int resolve(const struct target *t, NSData *data) {
    if (!data) return 1;
    for (int n = 1; n <= 3; ++n) {
        stage("resolve", t, n);
        NSError *error = nil;
        BOOL stale = NO;
        NSURL *url = [NSURL URLByResolvingBookmarkData:data
                  options:NSURLBookmarkResolutionWithoutUI | NSURLBookmarkResolutionWithoutMounting
            relativeToURL:nil bookmarkDataIsStale:&stale error:&error];
        if (!url) {
            printf("vr round=%d resolve_error=%ld\n", n, (long)error.code);
            return 1;
        }
        printf("vr round=%d stale=%d\n", n, (int)stale);
        stage("compare", t, n);
        if (!url.isFileURL || compare(t, url.fileSystemRepresentation, "bookmark")) return 1;
        if (n < 3) {
            stage("recreate", t, n);
            data = create_bookmark(url);
            if (!data) return 1;
        }
    }
    return 0;
}

/* Optional public File Manager compatibility control. Never inspect opaque
 * FSRef bytes. This branch is separate from the default Foundation test. */
static int carbon(const struct target *t) {
    if (!FSPathMakeRef || !FSRefMakePath) {
        puts("vr carbon_unavailable=1");
        return 1;
    }
    FSRef ref;
    unsigned char path[1024] = {0};
    stage("FSPathMakeRef", t, 0);
    OSStatus error = FSPathMakeRef((const unsigned char *)t->path, &ref, NULL);
    if (!error) {
        stage("FSRefMakePath", t, 0);
        error = FSRefMakePath(&ref, path, sizeof(path));
    }
    if (error) {
        printf("vr carbon_error=%d\n", (int)error);
        return 1;
    }
    path[sizeof(path)-1] = 0;
    return compare(t, (const char *)path, "carbon");
}

static int parent_check(const struct target *t) {
    if (!t->physical_parent) return 0;
    char up[128];
    snprintf(up, sizeof(up), "%s/..", t->path);
    struct stat child, logical, physical;
    struct attrlist request = {
        .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_PARENTID
    };
    struct { uint32_t size; attribute_set_t returned; uint64_t id; } reply = {0};
    if (stat(t->path, &child) || stat(up, &logical) || stat(t->physical_parent, &physical) ||
        getattrlist(t->path, &request, &reply, sizeof(reply), 0)) {
        printf("vr op=parent target=%s errno=%d\n", t->name, errno);
        return 1;
    }
    if (reply.size != sizeof(reply) || !(reply.returned.commonattr & ATTR_CMN_PARENTID)) return 1;
    printf("vr op=parent target=%s attr=%x:%llu dotdot=%x:%llu physical=%x:%llu attr_eq_physical=%d\n",
           t->name, (unsigned)child.st_dev, (unsigned long long)reply.id, OBJECT(logical), OBJECT(physical),
           child.st_dev == physical.st_dev && reply.id == physical.st_ino);
    return 0;
}

struct job {
    const struct target *target;
    char bytes[max_bytes + 1];
    size_t length;
    int rc;
};

static void *run_resolver(void *context) {
    struct job *job = context;
    @autoreleasepool {
        NSData *data = [NSData dataWithBytes:job->bytes length:job->length];
        job->rc = resolve(job->target, data);
    }
    return NULL;
}

static int run(const char *mode, const struct target *t) {
    if (!strcmp(mode, "parents")) {
        int rc = 0;
        for (size_t i = 0; i < COUNT(targets); ++i) rc |= parent_check(&targets[i]);
        return rc;
    }
    if (!strcmp(mode, "warm")) return resolve(t, original(t));
    struct job job = {.target = t, .rc = 1};
    stage("spawn", t, 0);
    if (receive(t, job.bytes, &job.length)) return 1;
    stage("received", t, 0);
    int failed = 0;
    if (!strcmp(mode, "carbon")) {
        failed |= carbon(t);
        failed |= carbon(&targets[0]);
        failed |= carbon(&targets[1]);
        failed |= carbon(t);
    }
    if (!strcmp(mode, "worker")) {
        pthread_t thread;
        int error = pthread_create(&thread, NULL, run_resolver, &job);
        if (!error) error = pthread_join(thread, NULL);
        if (error) {
            printf("vr thread_error=%d\n", error);
            return 1;
        }
    } else {
        run_resolver(&job);
    }
    return failed | job.rc;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    const struct target *t = argc == 3 ? lookup(argv[2], 0) : NULL;
    if (t && !strcmp(mode, "--produce")) {
        @autoreleasepool { return produce(t); }
    }
    int parents = argc == 2 && !strcmp(mode, "parents");
    if (!parents && (!t || (strcmp(mode, "warm") && strcmp(mode, "cold") &&
                           strcmp(mode, "worker") && strcmp(mode, "carbon")))) {
        puts("usage: volume_replay parents | {warm|cold|worker|carbon} {root|data|private|dprivate|library|dlibrary|caches|dcaches|systemlib|dparent|local}");
        return 64;
    }
    printf("vr mode=%s target=%s stage=start\n", mode, t ? t->name : "pairs");
    fflush(stdout);
    int rc;
    @autoreleasepool { rc = run(mode, t); }
    printf("vr mode=%s stage=done rc=%d\n", mode, rc);
    return rc;
}
