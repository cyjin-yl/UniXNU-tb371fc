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

    def test_h4_transport(self):
        """Drive the actual device callbacks with a synchronous UART and a deterministic clock."""
        driver = ROOT / "package/QcaBluetooth"
        source = (driver / "BluetoothHost.c").read_text()

        def section(start, end):
            first = source.index(start)
            return source[first:source.index(end, first)]

        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "transport"
            harness = program.with_suffix(".c")
            harness.write_text(STUBS + section("static LCK_MTX_DECLARE(lock", "static uint32_t get(")
                               + section("enum {HISTORY", "SYSCTL_PROC(")
                               + section("static void sort(", "static bool collect(")
                               + UART + section("static bool gather(", "static void watch(")
                               + section("static int device_open(", "static int device_read(")
                               + section("static int device_write(", "static int device_select(") + EXERCISE)
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unknown-pragmas",
                            "-fsanitize=address,undefined", "-g", "-I", str(driver), str(harness),
                            str(driver / "Controller.c"), "-o", str(program)], check=True)
            subprocess.run([str(program)], check=True, timeout=10)


STUBS = r"""
#include <assert.h>
#include <errno.h>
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
#define LCK_MTX_DECLARE(name, group) bool name
#define MIN(a,b) ((a)<(b)?(a):(b))
#define SYSCTL_HANDLER_ARGS (__unused void *oidp, __unused void *arg1, __unused int arg2, char *req)
#define SYSCTL_OUT(req, text, size) (assert((size) <= 65536), memcpy(req, text, size), 0)
#define kalloc_data(size, flags) malloc(size)
#define kfree_data(ptr, size) free(ptr)
#define scnprintf snprintf
#define wakeup(arg) ((void)(arg))
#define selwakeup(arg) ((void)(arg))
#define set(offset, value) ((void)(value))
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
static void lck_mtx_lock(bool *held) {assert(!*held); *held = true;}
static void lck_mtx_unlock(bool *held) {assert(*held); *held = false;}
static uint64_t now = 1;
static uint64_t milliseconds(void) {return now;}
static void nap(uint32_t us) {now += (us + 999) / 1000;}
"""

UART = r"""
static uint8_t pending, sent[2048];
static size_t total;
static bool immediate, fail;
static bool gather(void);
static bool collect(void) {
    assert(lock);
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
    return false;
}
static int engine_send(void *context, const uint8_t *bytes, size_t length) {
    assert(!context && sending && !lock && total + length <= sizeof(sent));
    if (fail) return EIO;
    memcpy(sent + total, bytes, length);
    total += length;
    if (length == 1 && bytes[0] == 0xfd) pending = 0xfd; /* crossed WAKE */
    if (length == 1 && bytes[0] == 0xfc) pending = 0xfc;
    if (immediate) {
        lck_mtx_lock(&lock);
        assert(gather());
        lck_mtx_unlock(&lock);
    }
    return 0;
}
static int setup(void) {assert(sending && !lock && port.starting); return 0;}
"""

EXERCISE = r"""
static int submit(const uint8_t *p, size_t n) {
    struct uio uio = {p, n};
    return device_write(0, &uio, 0);
}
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
    assert(!lock && !sending);
    return 0;
}
"""


if __name__ == "__main__":
    unittest.main()
