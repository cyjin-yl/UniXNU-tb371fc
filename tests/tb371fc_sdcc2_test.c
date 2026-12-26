/* SPDX-License-Identifier: MIT
 * Host-only file and QTest adapters for the production SDCC2 driver.
 */
#define _FILE_OFFSET_BITS 64
#define _POSIX_C_SOURCE 200809L
#include "sdcc2.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fd, qtest;
static unsigned commands[64];
static unsigned calls;
static char reply[128];

static void receive(void)
{
    assert(fgets(reply, sizeof(reply), stdin) && !strncmp(reply, "OK", 2));
}

static uint32_t load(uint32_t address, unsigned width)
{
    printf("read%c 0x%x\n", " bw l"[width], address);
    receive();
    return (uint32_t)strtoul(reply + 3, NULL, 0);
}

static void store(uint32_t address, unsigned width, uint32_t value)
{
    if (address == 0x0880400c) {
        unsigned index = value >> 24;
        assert(index < 64 && (index == 0 || index == 2 || index == 3 || index == 7 ||
               index == 8 || index == 9 || index == 13 || index == 17 || index == 41 || index == 55));
        commands[index]++;
    }
    printf("write%c 0x%x 0x%x\n", " bw l"[width], address, value);
    receive();
}

static void delay(unsigned us)
{
    printf("clock_step %u\n", us * 1000);
    receive();
}

static struct sdcc2_host host = {load, store, delay, 0};

static int raw(void *ctx, uint64_t offset, void *dst, size_t bytes)
{
    (void)ctx;
    calls++;
    if (qtest) return sdcc2_read(&host, offset, dst, bytes);
    return pread(fd, dst, bytes, (off_t)offset) == (ssize_t)bytes ? 0 : EIO;
}

int main(int argc, char **argv)
{
    assert(argc == 4);
    setbuf(stdout, NULL);
    qtest = !strcmp(argv[1], "qtest");
    fd = open(argv[2], O_RDONLY);
    assert(fd >= 0);
    uint64_t sectors = (uint64_t)lseek(fd, 0, SEEK_END) / 512;
    if (qtest) {
        int init = sdcc2_init(&host);
        fprintf(stderr, "init=%d sectors=%" PRIu64 " ACMD41=%u status=%x present=%x response=%x\n",
                init, host.sectors, commands[41], load(0x08804030, 4), load(0x08804024, 4), load(0x08804010, 4));
        assert(!init && host.sectors == sectors);
    }
    uint8_t scratch[1024], guid[16];
    struct route_a_ufs_slice s;
    memset(&s, 0xff, sizeof(s));
    assert(!route_a_ufs_parse_uuid_to_gpt_guid(argv[3], guid));
    int err = sdcc2_slice_open(raw, NULL, sectors, guid, scratch, &s);
    if (!strcmp(argv[1], "reject")) {
        assert(err && !s.valid);
        unsigned before = calls;
        assert(sdcc2_slice_read(&s, raw, NULL, 0, scratch, 512) && calls == before);
        return 0;
    }
    assert(!err && s.valid && s.block_size == 512 && s.block_count == 8192);
    assert(!sdcc2_slice_read(&s, raw, NULL, 0, scratch, 512) && !memcmp(scratch, "SDCC2-BEGIN", 11));
    assert(!sdcc2_slice_read(&s, raw, NULL, s.byte_length - 512, scratch, 512));
    assert(!memcmp(scratch, "SDCC2-END", 9));
    unsigned before = calls;
    assert(sdcc2_slice_read(&s, raw, NULL, s.byte_length - 512, scratch, 1024) == ERANGE);
    assert(sdcc2_slice_read(&s, raw, NULL, UINT64_MAX - 511, scratch, 512) == ERANGE);
    assert(sdcc2_slice_read(&s, raw, NULL, 1, scratch, 512) == EINVAL);
    assert(sdcc2_slice_read(&s, raw, NULL, 0, scratch, 513) == EINVAL);
    s.byte_offset = 0;
    assert(sdcc2_slice_read(&s, raw, NULL, 0, scratch, 512) == EINVAL);
    assert(calls == before);
    if (qtest) {
        assert(commands[17] == calls);
        fprintf(stderr, "Verified %u CMD17 reads, zero card writes\n", commands[17]);
    }
    close(fd);
    return 0;
}
