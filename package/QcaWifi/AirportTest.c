/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* A radio that does not exist, for QEMU only: boot-arg usb-ethernet-as-wifi=2. Three invented networks, so that what Airport.c tells macOS
 * can be seen without the tablet. Joining one only changes the state here; the frames go over the USB cable all the time. */
#include <kern/clock.h>
#include <kern/locks.h>
#include <string.h>
#include <sys/errno.h>
#include <sys/systm.h>

#include "Airport.h"
#include "TestScanFixture.h"

static LCK_GRP_DECLARE(group, "tb371fc_test_radio");
static LCK_MTX_DECLARE(mutex, &group);
static bool powered = true;
static struct tbw_test_scan scan_fixture;
static int joined_network = -1;

#define NETWORK(last, text, number, five, dbm, privacy, ...) {.address = {2, 0, 0, 0, 0, last}, .name_length = sizeof(text) - 1, .name = text, \
    .channel = number, .five_ghz = five, .high_throughput = 1, .signal = dbm, .beacon_interval = 100, .capabilities = 1 | (privacy << 4), \
    .rate_count = 8, .rates = {0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c}, __VA_ARGS__}
/* WPA2 with CCMP; the last suite is the way to authenticate: 2 a password, 8 WPA3 */
#define RSN(way) .element_length = 22, .element = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, way, 0, 0}
static const struct tbw_network networks[] = {
    NETWORK(1, "test-open", 6, 0, -48, 0),
    NETWORK(2, "test-wpa2", 36, 1, -60, 1, RSN(2)),
    NETWORK(3, "test-wpa3", 11, 0, -75, 1, RSN(8)),
};

static void lock(void) {lck_mtx_lock(&mutex);}
static void unlock(void) {lck_mtx_unlock(&mutex);}
static int network(uint32_t index, struct tbw_network *found)
{
    if (!powered || !tbw_test_scan_ready(&scan_fixture) || index >= sizeof(networks) / sizeof(networks[0])) {
        return ENOENT;
    }
    *found = networks[index];
    return 0;
}
static int current(struct tbw_network *found)
{
    if (joined_network < 0) {
        return ENXIO;
    }
    *found = networks[joined_network];
    return 0;
}
static int state(void) {return !powered ? 0 : joined_network >= 0 ? 4 : 1;}
static int is_powered(void) {return powered;}
static int up(int on)
{
    powered = on != 0;
    if (!powered) {
        tbw_test_scan_reset(&scan_fixture);
    }
    joined_network = powered ? joined_network : -1;
    return 0;
}
static int scan(void)
{
    if (!powered) {
        return ENXIO;
    }
    uint64_t deadline;
    clock_interval_to_deadline(1500, NSEC_PER_MSEC, &deadline);
    tbw_test_scan_start(&scan_fixture, deadline);
    return 0;
}
static int scanning(void)
{
    return tbw_test_scan_pending(&scan_fixture, mach_absolute_time());
}
static int leave(void)
{
    joined_network = -1;
    return 0;
}
static int joined(void) {return joined_network >= 0;}
static int join(const uint8_t *name, uint32_t length, const uint8_t key[32])
{
    for (int i = 0; i < (int)(sizeof(networks) / sizeof(networks[0])); i++) {
        if (length == networks[i].name_length && !memcmp(name, networks[i].name, length)) {
            printf("WiFi: the test radio joins network %d, %s\n", i, key ? "with a key" : "open");
            if (!key == !networks[i].element_length) {
                joined_network = i;
                tbw_airport_link();
            }
            return 0;           /* as on the air: a wrong key shows only in that it does not come up */
        }
    }
    return 0;
}
static uint32_t channel(uint32_t index, int *five_ghz, int *passive)
{
    static const uint8_t numbers[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165};
    if (index >= sizeof(numbers)) {
        return 0;
    }
    *five_ghz = numbers[index] > 14;
    *passive = numbers[index] >= 52 && numbers[index] <= 144;
    return numbers[index];
}

const struct tbw_radio tbw_test_radio = {
    .lock = lock, .unlock = unlock, .network = network, .current = current, .state = state, .powered = is_powered, .up = up, .scan = scan,
    .scanning = scanning, .leave = leave, .joined = joined, .join = join, .channel = channel};
