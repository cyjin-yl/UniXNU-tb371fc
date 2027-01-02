"""Exercise the ordinary synthetic QEMU radio scan state only.

No firmware, QEMU boot, private OS interface, radio or network is required.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
C_PROGRAM = r'''/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <assert.h>
#include "TestScanFixture.h"

int main(void)
{
    struct tbw_test_scan scan = {0};

    /* Polling before any request must not invent a completed scan. */
    assert(!tbw_test_scan_pending(&scan, 100));
    assert(!tbw_test_scan_ready(&scan));

    /* Results remain unavailable until the deadline. */
    tbw_test_scan_start(&scan, 200);
    assert(tbw_test_scan_pending(&scan, 199));
    assert(!tbw_test_scan_ready(&scan));
    assert(!tbw_test_scan_pending(&scan, 200));
    assert(tbw_test_scan_ready(&scan));
    assert(!tbw_test_scan_pending(&scan, 300));
    assert(tbw_test_scan_ready(&scan));

    /* A second scan clears the old result before becoming complete. */
    tbw_test_scan_start(&scan, 400);
    assert(!tbw_test_scan_ready(&scan));
    assert(tbw_test_scan_pending(&scan, 399));
    assert(!tbw_test_scan_pending(&scan, 400));
    assert(tbw_test_scan_ready(&scan));

    /* Reset (power down) discards both completed and pending results. */
    tbw_test_scan_reset(&scan);
    assert(!tbw_test_scan_ready(&scan));
    assert(!tbw_test_scan_pending(&scan, 500));
    tbw_test_scan_start(&scan, 600);
    tbw_test_scan_reset(&scan);
    assert(!tbw_test_scan_pending(&scan, 601));
    assert(!tbw_test_scan_ready(&scan));

    return 0;
}
'''


class TestWifiScanFixture(unittest.TestCase):
    def test_synthetic_scan_lifecycle(self):
        cc = os.environ.get("CC", "cc")
        if not shutil.which(cc):
            self.skipTest("host C compiler unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            source = path / "scan.c"
            binary = path / "scan"
            source.write_text(C_PROGRAM)
            subprocess.run(
                [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                 "-I", str(ROOT / "package/QcaWifi"), str(source),
                 "-o", str(binary)],
                check=True, timeout=30,
            )
            subprocess.run([str(binary)], check=True, timeout=5)


if __name__ == "__main__":
    unittest.main()
