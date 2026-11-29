/* SPDX-License-Identifier: MIT */
#define XNU_NATIVE_TB371FC_UFS 1
#define ROUTE_A_UFS_BSD_HOST_TEST 1
#include "../source/route_a_tb371fc_ufs_bsd.c"

static int checks, open_calls, open_error, read_calls, read_error, fail_read_at;
static uint64_t last_offset;
static size_t last_length;
static struct route_a_ufs_media provided;

int RouteATb371fcUfsOpen(struct route_a_ufs_media *media) {
    assert(observed_mutex->held); open_calls++; *media = provided; return open_error;
}
int RouteATb371fcUfsRead(uint64_t offset, void *data, size_t size) {
    assert(observed_mutex->held && size && size % 512 == 0 && offset % 512 == 0);
    assert(offset <= provided.capacity_bytes && size <= provided.capacity_bytes - offset);
    read_calls++; last_offset = offset; last_length = size;
    if (read_error && (!fail_read_at || read_calls == fail_read_at)) return read_error;
    for (size_t i = 0; i < size; i++) ((unsigned char *)data)[i] = (unsigned char)((offset + i) ^ ((offset + i) >> 9));
    return 0;
}

#define CHECK(e) do { checks++; if (!(e)) { fprintf(stderr, "line %d failed: %s\n", __LINE__, #e); abort(); } } while (0)
static void reset(void) {
    memset(&ufs_bsd, 0, sizeof(ufs_bsd)); ufs_bsd_lock.held = 0;
    registered_block = NULL; registered_char = NULL;
    flag_present = rd_present = flag_value = 1; memset(rd_value, 0, sizeof(rd_value)); memcpy(rd_value, "ufs0", 4);
    fail_stage = block_adds = char_adds = block_removes = char_removes = node_calls = node_removes = 0;
    map_error = unmap_error = map_calls = unmap_calls = move_error = move_calls = null_mapping = 0;
    open_calls = open_error = read_calls = read_error = fail_read_at = 0;
    last_offset = 0; last_length = 0;
    provided = (struct route_a_ufs_media){4096, 0, 256, 1048576};
}
static dev_t attach(void) {
    char name[8] = "before"; dev_t dev = (dev_t)-1; uint32_t flags = 99;
    CHECK(RouteATb371fcUfsBsdRoot(name, sizeof(name), &dev, &flags) == 0);
    CHECK(!strcmp(name, "ufs0") && dev == makedev(19, 0) && flags == 0);
    CHECK(registered_block && registered_char && node_calls == 2);
    return dev;
}
static struct buf buffer(dev_t dev, int64_t block, uint32_t size, char *bytes) {
    return (struct buf){.device=dev,.block=block,.count=size,.flags=B_READ,.data=bytes};
}
static void expect_failure_before_open(void) {
    char name[8] = "before"; dev_t dev = 777; uint32_t flags = 99;
    CHECK(!RouteATb371fcUfsRootRequested());
    CHECK(RouteATb371fcUfsBsdRoot(name, sizeof(name), &dev, &flags) == ENXIO);
    CHECK(open_calls == 0 && !registered_block && !registered_char && !strcmp(name, "before") && dev == 777 && flags == 99);
}

int main(void) {
    char *bytes = malloc(UFS_MAX_READ + 512); CHECK(bytes != NULL);
    reset(); flag_present = 0; expect_failure_before_open();
    reset(); flag_value = 0; expect_failure_before_open();
    reset(); flag_value = 2; expect_failure_before_open();
    reset(); rd_present = 0; expect_failure_before_open();
    reset(); memcpy(rd_value, "md0", 4); expect_failure_before_open();
    reset(); memcpy(rd_value, "ufs00", 6); expect_failure_before_open();
    reset(); memcpy(rd_value, "ufs0xxxx", 8); expect_failure_before_open();
    reset(); CHECK(RouteATb371fcUfsRootRequested());

    for (int stage = 1; stage <= 4; stage++) {
        reset(); fail_stage = stage; char name[8] = "before"; dev_t dev = 77; uint32_t flags = 66;
        CHECK(RouteATb371fcUfsBsdRoot(name, sizeof(name), &dev, &flags) == ENXIO);
        CHECK(!registered_block && !registered_char && !ufs_bsd.ready);
        CHECK(!strcmp(name, "before") && dev == 77 && flags == 66);
        CHECK(block_removes == (stage > 1) && char_removes == (stage > 2) && node_removes == (stage == 4));
    }
    reset(); open_error = ETIMEDOUT;
    { char n[8]; dev_t d; uint32_t f; CHECK(RouteATb371fcUfsBsdRoot(n, sizeof(n), &d, &f) == ETIMEDOUT); CHECK(block_adds == 0); }
    for (int invalid = 0; invalid < 5; invalid++) {
        reset();
        if (invalid == 0) provided.lun = 1;
        if (invalid == 1) provided.block_size = 0;
        if (invalid == 2) provided.block_count = 0;
        if (invalid == 3) provided.capacity_bytes++;
        if (invalid == 4) provided.block_count = UINT64_MAX;
        char n[8]; dev_t d; uint32_t f;
        CHECK(RouteATb371fcUfsBsdRoot(n, sizeof(n), &d, &f) == EINVAL); CHECK(!block_adds);
    }
    reset(); dev_t dev = attach(); (void)attach(); CHECK(open_calls == 1);
    CHECK(registered_block->d_open(dev, FREAD, 0, NULL) == 0);
    CHECK(registered_block->d_open(dev, FWRITE, 0, NULL) == EROFS);
    CHECK(registered_char->d_write(makedev(21,0), NULL, 0) == EROFS);
    CHECK(registered_block->d_open(makedev(19,1), FREAD, 0, NULL) == ENXIO);
    /* XNU set_blocksize() consumes d_psize as bytes, not a partition count. */
    CHECK(registered_block->d_psize(dev) == 512);
    CHECK(registered_block->d_psize(makedev(19,1)) == -1);

    struct buf bp = buffer(dev, 1, 512, bytes); registered_block->d_strategy(&bp);
    CHECK(bp.done == 1 && !bp.error && !bp.resid && last_offset == 512 && last_length == 512);
    CHECK((unsigned char)bytes[0] == 1 && (unsigned char)bytes[511] == (unsigned char)(1023 ^ 1));
    CHECK(map_calls == 1 && unmap_calls == 1);
    bp = buffer(dev, 2047, 1024, bytes); registered_block->d_strategy(&bp);
    CHECK(!bp.error && bp.resid == 512 && last_length == 512);
    int reads = read_calls;
    bp = buffer(dev, 2048, 512, bytes); registered_block->d_strategy(&bp);
    CHECK(!bp.error && bp.resid == 512 && read_calls == reads);
    for (int mode = 0; mode < 6; mode++) {
        bp = buffer(dev, 0, 512, bytes);
        if (mode == 0) bp.block = -1;
        if (mode == 1) bp.block = INT64_MAX;
        if (mode == 2) bp.block = 2049;
        if (mode == 3) bp.count = 513;
        if (mode == 4) bp.count = UFS_MAX_READ + 512;
        if (mode == 5) bp.flags = 0;
        registered_block->d_strategy(&bp);
        CHECK(bp.error == (mode == 5 ? EROFS : EINVAL) && bp.resid == bp.count && bp.done == 1 && read_calls == reads);
    }
    read_error = EIO; bp = buffer(dev, 0, 512, bytes); registered_block->d_strategy(&bp);
    CHECK(bp.error == EIO && bp.resid == 512);
    read_error = -1; bp = buffer(dev, 0, 512, bytes); registered_block->d_strategy(&bp);
    CHECK(bp.error == EIO && bp.resid == 512); read_error = 0;
    map_error = ENOMEM; reads = read_calls; int unmaps = unmap_calls;
    bp = buffer(dev, 0, 512, bytes); registered_block->d_strategy(&bp);
    CHECK(bp.error == ENOMEM && bp.resid == 512 && read_calls == reads && unmap_calls == unmaps); map_error = 0;
    unmap_error = EINVAL; bp = buffer(dev, 0, 512, bytes); registered_block->d_strategy(&bp);
    CHECK(bp.error == EINVAL && bp.resid == 512); unmap_error = 0;
    null_mapping = 1; reads = read_calls; bp = buffer(dev,0,512,bytes); registered_block->d_strategy(&bp);
    CHECK(bp.error == EFAULT && read_calls == reads); null_mapping = 0;

    uint32_t word = 99; uint64_t wide = 99;
    CHECK(!registered_block->d_ioctl(dev, DKIOCISWRITABLE, (caddr_t)&word, 0, NULL) && word == 0);
    CHECK(!registered_block->d_ioctl(dev, DKIOCGETBLOCKCOUNT, (caddr_t)&wide, 0, NULL) && wide == 2048);
    CHECK(!registered_block->d_ioctl(dev, DKIOCGETPHYSICALBLOCKSIZE, (caddr_t)&word, 0, NULL) && word == 4096);
    /* Exact required query sequence in prepared vfs_init_io_attributes(),
     * vfs_subr.c:4519-4599. Querying write limits does not request a write.
     */
    static const struct { u_long command; uint64_t value; } queries[] = {
        {DKIOCGETBLOCKSIZE, 512}, {DKIOCGETFEATURES, 0},
        {DKIOCGETMAXBLOCKCOUNTREAD, 256}, {DKIOCGETMAXBLOCKCOUNTWRITE, 0},
        {DKIOCGETMAXBYTECOUNTREAD, 131072}, {DKIOCGETMAXBYTECOUNTWRITE, 0},
        {DKIOCGETMAXSEGMENTCOUNTREAD, 1}, {DKIOCGETMAXSEGMENTCOUNTWRITE, 0},
        {DKIOCGETMAXSEGMENTBYTECOUNTREAD, 131072}, {DKIOCGETMAXSEGMENTBYTECOUNTWRITE, 0},
        {DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT, 1}, {DKIOCGETCOMMANDPOOLSIZE, 1},
    };
    for (unsigned i = 0; i < sizeof(queries) / sizeof(queries[0]); i++) {
        uint64_t reported = UINT64_MAX;
        uint64_t expected = queries[i].value;
        if (IOCPARM_LEN(queries[i].command) == 4) expected |= UINT64_C(0xffffffff00000000);
        CHECK(!registered_block->d_ioctl(dev, queries[i].command, (caddr_t)&reported, 0, NULL) && reported == expected);
    }
    word = 4096; CHECK(!registered_block->d_ioctl(dev, DKIOCSETBLOCKSIZE, (caddr_t)&word, 0, NULL));
    CHECK(registered_block->d_psize(dev) == 4096);
    CHECK(!registered_block->d_ioctl(dev, DKIOCGETBLOCKCOUNT, (caddr_t)&wide, 0, NULL) && wide == 256);
    bp = buffer(dev, 3, 512, bytes); registered_block->d_strategy(&bp); CHECK(!bp.error && last_offset == 12288);
    for (unsigned n = 0; n < 3; n++) {
        word = (uint32_t[]){0, 513, 8192}[n];
        CHECK(registered_block->d_ioctl(dev, DKIOCSETBLOCKSIZE, (caddr_t)&word, 0, NULL) == EINVAL);
        CHECK(ufs_bsd.sector_size == 4096);
    }
    word = 512; CHECK(registered_char->d_ioctl(makedev(21,0), DKIOCSETBLOCKSIZE, (caddr_t)&word, 0, NULL) == ENODEV);
    CHECK(registered_block->d_ioctl(dev, DKIOCSYNCHRONIZECACHE, NULL, 0, NULL) == EROFS);
    CHECK(registered_block->d_ioctl(dev, 0xf0, NULL, 0, NULL) == ENOTTY);
    CHECK(registered_block->d_ioctl(dev, DKIOCGETBLOCKSIZE, NULL, 0, NULL) == EINVAL);

    struct uio u = {.offset=512,.resid=1024,.rw=UIO_READ,.destination=bytes};
    CHECK(!registered_char->d_read(makedev(21,0), &u, 0) && u.offset == 1536 && u.resid == 0 && u.written == 1024);
    CHECK((unsigned char)bytes[0] == 1 && (unsigned char)bytes[512] == 2);
    u = (struct uio){.offset=0,.resid=1024,.rw=UIO_READ,.destination=bytes};
    read_error = ETIMEDOUT; fail_read_at = read_calls + 2;
    CHECK(registered_char->d_read(makedev(21,0), &u, 0) == ETIMEDOUT && u.resid == 512 && u.offset == 512);
    read_error = fail_read_at = 0; move_error = EFAULT;
    u = (struct uio){.offset=0,.resid=512,.rw=UIO_READ,.destination=bytes};
    CHECK(registered_char->d_read(makedev(21,0), &u, 0) == EFAULT && u.resid == 512 && u.offset == 0);
    move_error = 0; reads = read_calls;
    u = (struct uio){.offset=1,.resid=512,.rw=UIO_READ,.destination=bytes};
    CHECK(registered_char->d_read(makedev(21,0), &u, 0) == EINVAL && read_calls == reads);
    CHECK(!ufs_bsd_lock.held);
    free(bytes);
    printf("{\"passed\":true,\"checks\":%d,\"guest_started\":false,\"transport_mocked\":true}\n", checks);
    return 0;
}
