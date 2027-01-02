/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef TBW_TEST_SCAN_FIXTURE_H
#define TBW_TEST_SCAN_FIXTURE_H

#include <stdbool.h>
#include <stdint.h>

/* State of the invented QEMU radio, not the operating system's Wi-Fi ABI. */
enum tbw_test_scan_phase {
    TBW_TEST_SCAN_IDLE,
    TBW_TEST_SCAN_PENDING,
    TBW_TEST_SCAN_COMPLETE,
};

struct tbw_test_scan {
    enum tbw_test_scan_phase phase;
    uint64_t deadline;
};

static inline void tbw_test_scan_reset(struct tbw_test_scan *scan)
{
    scan->phase = TBW_TEST_SCAN_IDLE;
    scan->deadline = 0;
}

static inline void tbw_test_scan_start(struct tbw_test_scan *scan, uint64_t deadline)
{
    scan->phase = TBW_TEST_SCAN_PENDING;
    scan->deadline = deadline;
}

static inline bool tbw_test_scan_pending(struct tbw_test_scan *scan, uint64_t now)
{
    if (scan->phase != TBW_TEST_SCAN_PENDING) {
        return false;
    }
    if (now < scan->deadline) {
        return true;
    }
    scan->phase = TBW_TEST_SCAN_COMPLETE;
    return false;
}

static inline bool tbw_test_scan_ready(const struct tbw_test_scan *scan)
{
    return scan->phase == TBW_TEST_SCAN_COMPLETE;
}

#endif
