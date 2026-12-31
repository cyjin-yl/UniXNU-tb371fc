/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The register sequence is that of scripts/route_a_first_light/rpmh_probes.h, which switched the SD card's supplies on the tablet. */
#include "Rpmh.h"
#include <stdbool.h>
#include <string.h>
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/startup.h>
#include <libkern/libkern.h>
#include <machine/machine_routines.h>
#include <sys/errno.h>
#include <sys/systm.h>

extern vm_offset_t ml_io_map(vm_offset_t physical, vm_size_t size);

enum {DB = 0x80860000, DB_SIZE = 0x20000, DB_MAGIC = 0x0c0330db, DB_DATA = 144, RSC = 0x18220000, RSC_SIZE = 0x10000};
static LCK_GRP_DECLARE(group, "rpmh");
static LCK_MTX_DECLARE(lock, &group);
static vm_offset_t db, rsc;

static uint16_t half(uint32_t at) {return *(volatile uint16_t *)(db + at);}
static uint32_t word(uint32_t at) {return *(volatile uint32_t *)(db + at);}
static uint32_t rd(uint32_t at) {return *(volatile uint32_t *)(rsc + at);}
static void wr(uint32_t at, uint32_t value) {*(volatile uint32_t *)(rsc + at) = value; __asm__ volatile("dsb sy");}

/* The command database that the boot loader leaves in memory: the resource's address and, for a rail, its list of levels. */
static int find(const char *name, uint32_t *address, uint32_t *levels, uint32_t *count)
{
    char wanted[8] = {0};
    if (!db) {
        db = ml_io_map(DB, DB_SIZE);
        rsc = ml_io_map(RSC, RSC_SIZE);
    }
    if (!db || !rsc || word(4) != DB_MAGIC) {
        return ENODEV;
    }
    for (unsigned i = 0; i < sizeof(wanted) && name[i]; ++i) {
        wanted[i] = name[i];
    }
    for (uint32_t slave = 8; slave < DB_DATA && half(slave); slave += 16) {
        const uint32_t headers = DB_DATA + half(slave + 2), data = DB_DATA + half(slave + 4), number = half(slave + 6);
        if (headers + number * 24 > DB_SIZE) {
            continue;
        }
        for (uint32_t at = headers; at < headers + number * 24; at += 24) {
            bool same = true;
            for (unsigned i = 0; i < sizeof(wanted); i += 2) {
                same = same && half(at + i) == (uint16_t)((uint8_t)wanted[i] | (uint8_t)wanted[i + 1] << 8);
            }
            if (!same) {
                continue;
            }
            *address = word(at + 16);
            *count = half(at + 20) / 2;
            *levels = data + half(at + 22);
            return *address && *levels + *count * 2 <= DB_SIZE ? 0 : EINVAL;
        }
    }
    return ENOENT;
}

/* One command in a free mailbox of the active set, and its acknowledgement. */
static int send(uint32_t address, uint32_t value)
{
    unsigned box = 0;
    uint32_t base, bit;
    while (!(rd(0xd18 + box * 0x2a0) & 1)) {
        if (++box == 2) {
            return EBUSY;
        }
    }
    base = 0xd00 + box * 0x2a0;
    bit = 1u << box;
    wr(0xd08, bit);
    wr(0xd00, rd(0xd00) | bit);
    wr(base + 0x14, 1u << 16);
    wr(base + 0x10, 1);
    wr(base + 0x30, 0x00010108);        /* a write of one word, with an answer */
    wr(base + 0x34, address);
    wr(base + 0x38, value);
    wr(base + 0x1c, 1);
    wr(base + 0x14, 1u << 16 | 1u << 24);
    int error = ETIMEDOUT;
    for (unsigned i = 0; i < 10000 && error; ++i) {
        if ((rd(base + 0x18) & 1) && (rd(0xd04) & bit)) {
            error = 0;
        } else {
            delay(10);
        }
    }
    wr(0xd08, bit);
    wr(base + 0x1c, 0);
    wr(base + 0x14, 0);
    return error;
}

int rpmh_level(const char *resource, uint32_t level)
{
    uint32_t address, levels, count, corner = 0;
    lck_mtx_lock(&lock);
    int error = find(resource, &address, &levels, &count);
    if (!error && level) {
        if (!count || count > 16) {
            error = EINVAL;
        } else {
            while (corner + 1 < count && half(levels + corner * 2) < level && half(levels + corner * 2 + 2)) {
                ++corner;
            }
        }
    }
    if (!error) {
        error = send(address, corner);
    }
    lck_mtx_unlock(&lock);
    printf("RPMH: %s level %u, corner %u: error %d\n", resource, level, corner, error);
    return error;
}

int rpmh_regulator_on(const char *resource, uint32_t millivolt)
{
    uint32_t address, levels, count;
    lck_mtx_lock(&lock);
    int error = find(resource, &address, &levels, &count);
    if (!error && !(error = send(address, millivolt)) && !(error = send(address + 8, 7))) {
        error = send(address + 4, 1);
    }
    lck_mtx_unlock(&lock);
    printf("RPMH: %s %u mV: error %d\n", resource, millivolt, error);
    return error;
}
