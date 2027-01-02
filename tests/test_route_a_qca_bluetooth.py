# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The Bluetooth chip's bring-up (package/QcaBluetooth) against a model of it."""
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class QcaBluetoothTest(unittest.TestCase):
    def test_bring_up(self):
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "test"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-g",
                            str(ROOT / "tests/qca_bluetooth_test.c"), str(ROOT / "package/QcaBluetooth/Controller.c"), "-o", str(program)],
                           check=True)
            subprocess.run([str(program)], check=True)

    def run_transport(self, exercise):
        driver = ROOT / "package/QcaBluetooth"
        source = (driver / "BluetoothHost.c").read_text()

        def section(start, end):
            first = source.index(start)
            return source[first:source.index(end, first)]

        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "transport"
            harness = program.with_suffix(".c")
            harness.write_text(STUBS + section("enum {\n    HCI_RESET", "static LCK_GRP_DECLARE")
                               + section("static LCK_MTX_DECLARE(lock", "static uint32_t get(")
                               + section("enum {HISTORY", "SYSCTL_PROC(")
                               + section("static bool new_private_address(", "static bool collect(")
                               + UART + section("static bool gather(", "static void watch(")
                               + section("static int device_open(", "static int device_read(")
                               + section("static int prepare_scan(", "static int device_select(") + SUBMIT + exercise)
            subprocess.run(["cc", "-std=c11", "-pthread", "-Wall", "-Wextra", "-Werror", "-Wno-unknown-pragmas",
                            "-fsanitize=address,undefined", "-g", "-I", str(driver), str(harness),
                            str(driver / "Controller.c"), "-o", str(program)], check=True)
            subprocess.run([str(program)], check=True, timeout=10)

    def test_h4_transport(self):
        """Drive the actual device callbacks with a synchronous UART and a deterministic clock."""
        self.run_transport(EXERCISE)

    def test_scan_address(self):
        self.run_transport(SCAN)


STUBS = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include "Controller.h"
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#define RING 16384u
#define LCK_MTX_DECLARE(name, group) pthread_mutex_t name = PTHREAD_MUTEX_INITIALIZER
#define MIN(a,b) ((a)<(b)?(a):(b))
#define SYSCTL_HANDLER_ARGS (__unused void *oidp, __unused void *arg1, __unused int arg2, char *req)
#define SYSCTL_OUT(req, text, size) (assert((size) <= 65536), memcpy(req, text, size), 0)
#define kalloc_data(size, flags) malloc(size)
#define kfree_data(ptr, size) free(ptr)
#define scnprintf snprintf
#define wakeup(arg) ((void)(arg))
#define selwakeup(arg) ((void)(arg))
#define set(offset, value) ((void)(value))
#define memset_s(ptr, size, byte, count) memset(ptr, byte, count)
static unsigned random_calls;
static uint8_t entropy = 0xd5;
static void read_random(void *out, unsigned size) {
    random_calls++;
    memset(out, entropy, size);
}
struct selinfo {int unused;};
struct termios {int unused;};
struct proc;
struct uio {const uint8_t *p; size_t left;};
static size_t uio_resid(struct uio *uio) {return uio->left;}
static int uiomove(char *part, int n, struct uio *uio) {
    memcpy(part, uio->p, n);
    uio->p += n;
    uio->left -= n;
    return 0;
}
static _Thread_local unsigned held;
static void lck_mtx_lock(pthread_mutex_t *mutex) {assert(!pthread_mutex_lock(mutex)); held++;}
static void lck_mtx_unlock(pthread_mutex_t *mutex) {held--; assert(!pthread_mutex_unlock(mutex));}
static uint64_t now = 1;
static uint64_t milliseconds(void) {return now;}
static void nap(uint32_t us) {now += (us + 999) / 1000;}
"""

UART = r"""
static uint8_t pending, sent[2048];
static size_t total;
static bool immediate, fail;
static void (*on_send)(const uint8_t *, size_t);
static void (*on_poll)(void);
static bool gather(void);
static bool collect(void) {
    assert(held);
    const uint32_t before = port.in;
    if (on_poll) on_poll();
    if (pending) {
        sort(pending);
        pending = 0;
    }
    if (immediate) {
        const uint8_t reply[] = {4, 0x0e, 4, 1, 0x0c, 0x20, 0x0c};
        for (size_t i = 0; i < sizeof(reply); i++) sort(reply[i]);
        immediate = false;
        return true;
    }
    return port.in != before;
}
static int engine_send(void *context, const uint8_t *bytes, size_t length) {
    assert(!context && held == 1 && total + length <= sizeof(sent));
    if (fail) return EIO;
    memcpy(sent + total, bytes, length);
    total += length;
    if (on_send) on_send(bytes, length);
    if (length == 1 && bytes[0] == 0xfd) pending = 0xfd; /* crossed WAKE */
    if (length == 1 && bytes[0] == 0xfc) pending = 0xfc;
    if (immediate) {
        lck_mtx_lock(&lock);
        assert(gather());
        lck_mtx_unlock(&lock);
    }
    return 0;
}
static int setup(void) {assert(held == 1 && port.starting); return 0;}
"""

SUBMIT = r"""
static int submit(const uint8_t *p, size_t n) {
    struct uio uio = {p, n};
    return device_write(0, &uio, 0);
}
"""

EXERCISE = r"""
int main(void) {
    const uint8_t start[] = {1, 0x0c, 0x20, 2, 1, 1};
    const uint8_t completed[] = {1, 0x35, 0x0c, 5, 1, 1, 0, 1, 0};
    uint8_t acl[513] = {2, 1, 0, 0xfc, 1, [512] = 1};
    char text[65536];
    assert(!device_open(0, 0, 0, NULL));
    assert(device_open(0, 0, 0, NULL) == EBUSY);
    assert(!submit(start, 2));
    assert(now < 100 && total == 4 && sent[0] == 0xfd && sent[1] == 0xfc);
    assert(!port.asked);
    lck_mtx_lock(&lock);
    sort(0xfd);
    lck_mtx_unlock(&lock);
    lck_mtx_lock(&sending);
    (void)answer_wake();
    lck_mtx_unlock(&sending);
    assert(total == 4);                                  /* never insert an ACK inside a command */
    immediate = true;
    assert(!submit(start + 2, 4));
    assert(!port.asked && total == 9 && !memcmp(sent + 2, start, 6) && sent[8] == 0xfc);
    assert(port.in == 7 && port.ring[6] == 0x0c);        /* preserve the controller's rejection */
    assert(!submit(acl, sizeof(acl)) && !port.asked);
    assert(!submit(completed, sizeof(completed)) && !port.asked);
    assert(!submit(start, sizeof(start)) && port.asked);
    fail = true;
    assert(submit(start, sizeof(start)) == EIO && !port.asked);
    assert(!device_close(0, 0, 0, NULL));
    assert(!hci_history_read(NULL, NULL, 0, text));
    assert(strstr(text, "tx op=200c len=2 data=0101\n"));
    assert(strstr(text, "rx op=200c len=4 event=0e credit=1 status=0c\n"));
    assert(strstr(text, "tx_error\n") && strstr(text, "close unread=7\n"));
    assert(!device_open(0, 0, 0, NULL) && !port.failed && !port.awake);
    const uint8_t report[] = {4, 0x3e, 5, 0x0d, 0xde, 0xad, 0xbe, 0xef};
    lck_mtx_lock(&lock);
    for (size_t i = 0; i < sizeof(report); i++) sort(report[i]);
    lck_mtx_unlock(&lock);
    assert(!hci_history_read(NULL, NULL, 0, text));
    assert(strstr(text, "ext_reports=1\n") && !strstr(text, "deadbeef"));
    const struct qca_bluetooth_record full = {.event = 0x0e, .length = 68, .opcode = 0x1002, .count = 64};
    lck_mtx_lock(&lock);
    for (unsigned i = 0; i <= HISTORY; i++) remember(RECEIVED, &full);
    lck_mtx_unlock(&lock);
    assert(!hci_history_read(NULL, NULL, 0, text));
    assert(!strstr(text, "tx_error") && strstr(text, "rx op=1002"));
    unsigned lines = 0;
    for (char *s = text; *s; s++) lines += *s == '\n';
    assert(lines == HISTORY + 1);
    assert(random_calls == 0);
    assert(!held);
    return 0;
}
"""


SCAN = r"""
static const uint8_t enable[] = {1, 0x0c, 0x20, 2, 1, 1};
static const uint8_t params[] = {1, 0x0b, 0x20, 7, 0, 0xe0, 1, 0x30, 0, 1, 0};
static const uint8_t reset[] = {1, 3, 0x0c, 0};
static unsigned private_commands, fragments;
static uint8_t address_result, address_credit;
static bool drop, delayed, immediate_address;

static void receive(const uint8_t *data, size_t size) {
    lck_mtx_lock(&lock);
    for (size_t i = 0; i < size; i++) sort(data[i]);
    lck_mtx_unlock(&lock);
}
static void reply(uint16_t opcode, uint8_t status, uint8_t credit) {
    const uint8_t event[] = {4, 0x0e, 4, credit, (uint8_t)opcode, (uint8_t)(opcode >> 8), status};
    receive(event, sizeof(event));
}
static void startup_commands(const uint16_t *commands, size_t count) {
    for (size_t i = 0; i < count; i++) {
        const uint16_t op = commands[i];
        /* Only the order and framing matter to the monitor for these intervening commands. */
        const uint8_t command[] = {1, (uint8_t)op, (uint8_t)(op >> 8), 0};
        assert(!submit(command, sizeof(command)));
        reply(op, 0, 1);
    }
}
static void init_scan(bool supported, bool distinct, uint8_t address_type, uint8_t credit) {
    on_send = NULL;
    on_poll = NULL;
    port.awake = true;
    total = private_commands = fragments = 0;
    delayed = immediate_address = drop = false;
    address_result = 0;
    address_credit = 1;
    assert(!submit(reset, sizeof(reset)));
    reply(HCI_RESET, 0, 1);
    startup_commands((const uint16_t[]){0x1001}, 1);
    const uint8_t caps[] = {1, 2, 0x10, 0};
    uint8_t bits[71] = {4, 0x0e, 68, 1, 2, 0x10, 0};
    bits[7 + 25] = supported ? 0x10 : 0;
    assert(!submit(caps, sizeof(caps)));
    receive(bits, sizeof(bits));
    const uint8_t read[] = {1, 9, 0x10, 0};
    uint8_t identity[] = {4, 0x0e, 10, 1, 9, 0x10, 0, 0xd5, 0xd5, 0xd5, 0xd5, 0xd5, 0x15};
    if (distinct) identity[12]++;
    assert(!submit(read, sizeof(read)));
    receive(identity, sizeof(identity));
    const uint16_t intervening[] = {
        0x1003, 0x1004, 0x2003, 0x0c01, 0x2001, 0x0c56, 0x0c6d, 0x2002, 0x202f, 0x2031, 0x2024, 0x201c,
        0x200f, 0x1005, 0x0c33, 0x0c31, 0x0c7a, 0x080f, 0x0c16, 0x0c18, 0x0c1c, 0x0c1e, 0x0c26, 0x0c2a,
        0x0c2c, 0x0c2f, 0x0c43, 0x0c45, 0x0c47, 0x0c49, 0x0c13, 0x0c52, 0x0c24, 0x0c24, 0x0c24, 0x0c24, 0x2007
    };
    startup_commands(intervening, sizeof(intervening)/sizeof(intervening[0]));
    uint8_t p[sizeof(params)];
    memcpy(p, params, sizeof(p));
    p[9] = address_type;
    assert(!submit(p, 3));
    assert(!submit(p + 3, sizeof(p) - 3));
    reply(LE_SCAN_PARAMETERS, 0, credit);
    port.out = port.in;
    total = 0;
}
static void next_fragment(void) {
    const uint8_t unrelated[] = {4, 0x3e, 2, 0x11, 0xfd, 4, 0x0e, 4, 1, 1, 0x10, 0};
    const uint8_t completion[] = {4, 0x0e, 4, address_credit, 5, 0x20, address_result};
    const uint8_t credit[] = {4, 0x0e, 3, 1, 0, 0};
    if (delayed && !private_commands) {
        for (size_t i = 0; i < sizeof(credit); i++) sort(credit[i]);
        delayed = false;
        return;
    }
    if (!private_commands || drop || immediate_address) return;
    if (fragments < sizeof(unrelated)) {
        sort(unrelated[fragments]);
    } else if (fragments < sizeof(unrelated) + sizeof(completion)) {
        sort(completion[fragments - sizeof(unrelated)]);
        assert(port.in - port.out == sizeof(unrelated));
    } else if (!address_credit) {
        for (size_t i = 0; i < sizeof(credit); i++) sort(credit[i]);
        on_poll = NULL;
    }
    fragments++;
}
static void transmitted(const uint8_t *p, size_t length) {
    if (length == 10 && p[1] == 5 && p[2] == 0x20) {
        assert(p[0] == 1 && p[3] == 6 && p[9] == 0x15 && !delayed);
        assert(++private_commands == 1);
        if (immediate_address) reply(LE_RANDOM_ADDRESS, address_result, address_credit);
    } else if (length == sizeof(enable) && !memcmp(p, enable, length)) {
        assert(private_commands == 1 && !port.scan.waiting);
        reply(LE_SCAN_ENABLE, address_result ? 0x12 : 0, 1);
    }
}
static pthread_t writer;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t started = PTHREAD_COND_INITIALIZER;
static bool attempting;
static void *second_writer(void *unused) {
    (void)unused;
    const uint8_t command[] = {1, 1, 0x10, 0};
    pthread_mutex_lock(&gate);
    attempting = true;
    pthread_cond_signal(&started);
    pthread_mutex_unlock(&gate);
    assert(!submit(command, sizeof(command)));
    return NULL;
}
static void *receiver(void *unused) {
    (void)unused;
    char snapshot[65536];
    assert(!hci_history_read(NULL, NULL, 0, snapshot));
    assert(strstr(snapshot, "tx op=2005 len=6 driver=1"));
    reply(LE_RANDOM_ADDRESS, 0, 1);
    return NULL;
}
static void concurrent(const uint8_t *p, size_t length) {
    if (length != 10) return;
    assert(p[1] == 5 && p[2] == 0x20);
    pthread_mutex_lock(&gate);
    assert(!pthread_create(&writer, NULL, second_writer, NULL));
    while (!attempting) pthread_cond_wait(&started, &gate);
    pthread_mutex_unlock(&gate);
    pthread_t reader;
    assert(!pthread_create(&reader, NULL, receiver, NULL));
    assert(!pthread_join(reader, NULL));
}
int main(void) {
    char text[65536];
    assert(!device_open(0, 0, 0, NULL));
    init_scan(true, true, 1, 1);
    assert(!submit(enable, sizeof(enable)) && total == 6); /* other silicon */
    assert(random_calls == 0);
    port.qca6390 = true;
    init_scan(true, true, 1, 1);
    assert(random_calls == 1);
    on_send = concurrent;
    assert(!submit(enable, sizeof(enable)));
    assert(!pthread_join(writer, NULL));
    assert(total == 20 && !memcmp(sent + 10, enable, sizeof(enable)) && sent[17] == 1 && sent[18] == 0x10);
    assert(port.in == port.out);
    for (size_t split = 1; split <= sizeof(enable); split++) {
        init_scan(true, true, 1, 1);
        on_send = transmitted;
        on_poll = next_fragment;
        address_credit = 0;
        assert(!submit(enable, split));
        if (split < sizeof(enable)) {
            assert(!total);
            assert(!submit(enable + split, sizeof(enable) - split));
        }
        assert(total == 16 && !memcmp(sent + 10, enable, 6));
        assert(port.in - port.out == 12 + 6 + 7);
        assert(port.ring[port.out % RING] == 4 && port.ring[(port.out + 4) % RING] == 0xfd);
        assert(!port.ring[(port.in - 1) % RING]);
        assert(!hci_history_read(NULL, NULL, 0, text));
        assert(strstr(text, "tx op=2005 len=6 driver=1"));
        assert(strstr(text, "rx op=2005 len=4 event=0e credit=0 status=00 driver=1"));
        assert(!strstr(text, "d5d5") && !strstr(text, "op=2005 len=6 data="));
        on_send = NULL;
        assert(!submit(enable, sizeof(enable)) && total == 22); /* once per Reset */
    }
    init_scan(true, true, 1, 0);
    on_send = transmitted;
    on_poll = next_fragment;
    delayed = immediate_address = true;
    address_result = 0x0c;
    assert(!submit(enable, sizeof(enable)));
    assert(total == 16 && port.in - port.out == 6 + 7 && port.ring[(port.in - 1) % RING] == 0x12);
    assert(!hci_history_read(NULL, NULL, 0, text));
    assert(strstr(text, "rx op=2005 len=4 event=0e credit=1 status=0c driver=1"));
    assert(strstr(text, "rx op=200c len=4 event=0e credit=1 status=12"));
    for (int mode = 0; mode < 5; mode++) {
        entropy = mode == 3 ? 0 : mode == 4 ? 0xff : 0xd5;
        random_calls = 0;
        init_scan(mode != 0, mode != 1, mode != 2, 1);
        assert(random_calls == (mode >= 3 ? 4u : 1u));
        assert(!submit(enable, sizeof(enable)));
        assert(total == sizeof(enable) && !memcmp(sent, enable, sizeof(enable)));
    }
    entropy = 0xd5;
    init_scan(true, true, 1, 1);
    const uint8_t own[] = {1, 5, 0x20, 6, 1, 2, 3, 4, 5, 6};
    assert(!submit(own, 1) && !submit(own + 1, sizeof(own) - 1));
    reply(LE_RANDOM_ADDRESS, 0, 1);
    assert(!submit(enable, sizeof(enable)));
    assert(total == 16 && !memcmp(sent, own, 10) && !memcmp(sent + 10, enable, 6));
    init_scan(true, true, 1, 1);
    assert(!submit(reset, sizeof(reset)));
    reply(HCI_RESET, 0, 1);
    assert(!submit(enable, sizeof(enable)) && total == 10);
    init_scan(true, true, 1, 1);
    const uint8_t disable[] = {1, 0x0c, 0x20, 2, 0, 1};
    assert(!submit(disable, sizeof(disable)) && total == sizeof(disable));
    assert(!memcmp(sent, disable, total));
    init_scan(true, true, 1, 1);
    const uint8_t advertise[] = {1, 0x0a, 0x20, 1, 1};
    assert(!submit(advertise, sizeof(advertise)));
    reply(0x200a, 0, 1);
    assert(!submit(enable, sizeof(enable)) && total == sizeof(advertise) + sizeof(enable));
    init_scan(true, true, 1, 1);
    assert(!submit(enable, 4) && !total);
    assert(!device_close(0, 0, 0, NULL));
    assert(!device_open(0, 0, 0, NULL));
    assert(!submit(enable, sizeof(enable)) && total == 6);
    init_scan(true, true, 1, 1);
    on_send = transmitted;
    drop = true;
    assert(submit(enable, sizeof(enable)) == ETIMEDOUT);
    assert(port.failed && total == 10);
    reply(LE_RANDOM_ADDRESS, 0, 1);
    assert(port.in == port.out);
    assert(!device_close(0, 0, 0, NULL));
    assert(!device_open(0, 0, 0, NULL) && !port.scan.waiting && !port.failed);
    init_scan(true, true, 1, 0);
    assert(submit(enable, sizeof(enable)) == ETIMEDOUT && total == 0);
    assert(!device_close(0, 0, 0, NULL));
    assert(!device_open(0, 0, 0, NULL));
    init_scan(true, true, 1, 1);
    fail = true;
    assert(submit(enable, sizeof(enable)) == EIO && port.failed && total == 0);
    assert(!held);
    return 0;
}
"""


if __name__ == "__main__":
    unittest.main()
