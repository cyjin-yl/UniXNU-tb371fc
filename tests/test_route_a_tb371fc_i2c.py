"""Host compilation, zero-symbol guard, and protocol tests for TB371FC GENI I2C backends.

Verifies the SM8250 GENI I2C FIFO master and Mitsumi MM8013, Dual KTZ8866, and
Lenovo Keyboard Cover HID-over-I2C v1.0 translation unit on the host with
`-std=c++17 -O2 -Wall -Wextra -Werror`. Does not claim guest XNU execution or
physical I2C bus validation.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
I2C_DIR = ROOT / "scripts/route_a_tb371fc_i2c"
SOURCE = I2C_DIR / "source/route_a_tb371fc_i2c.cpp"
TEST_SRC = I2C_DIR / "tests/test_tb371fc_i2c.cpp"
MAC_INPUT = ROOT / "package/Tb371fcInput/MacHidInput.cpp"


def cover_program():
    driver = MAC_INPUT.read_text()
    helpers = driver[driver.index("int resetKeyboard("):driver.index("void keyboard(void *,")]
    return r'''
#include "route_a_tb371fc_i2c.h"
#include <cassert>
#include <deque>
static uint64_t now;
static uint64_t milliseconds() { return now; }
static void IOSleep(unsigned ms) { now += ms; }
static void IOLog(const char *, ...) {}
static std::deque<int> inputs, descriptors;
struct Keyboard {
    struct Line { unsigned read(unsigned) { return inputs.empty() || now < 10; } } line;
    struct Engine {
        unsigned active = 0, tx = 0, rx = 0, pops = 0;
        bool stuck = false, refill = false, drained = false;
        unsigned read(unsigned reg) {
            switch (reg) {
            case GENI_SE_STATUS_OFF: return active;
            case GENI_SE_TX_FIFO_STATUS_OFF: return tx;
            case GENI_SE_RX_FIFO_STATUS_OFF:
                if (drained && refill) rx = 1;
                if (pops && !rx) drained = true;
                return rx | (1u << 31);
            case GENI_SE_RX_FIFOn_OFF:
                assert(rx && !active && !tx);
                ++pops;
                if (!stuck) --rx;
                return 0xdeadbeef;
            default: assert(false); return 0;
            }
        }
    } engine;
    tb371fc_geni_i2c_t bus{};
    tb371fc_kbd_hid_desc_t descriptor{};
    uint8_t wire[256], reportDescriptor[2048];
    size_t reportLength = 0;
};
tb371fc_i2c_status_t tb371fc_geni_i2c_write(tb371fc_geni_i2c_t *, uint8_t address,
        const uint8_t *data, size_t size, int stretch) {
    assert(address == TB371FC_KBD_HID_I2C_ADDR && !stretch);
    assert(size == 4 && data[0] == 5 && !data[1] && !data[2] && data[3] == 1);
    return TB371FC_I2C_OK;
}
tb371fc_i2c_status_t tb371fc_kbd_hid_read_input(tb371fc_geni_i2c_t *, const tb371fc_kbd_hid_desc_t *d,
        uint8_t *, size_t room, size_t *length) {
    assert(!inputs.empty() && room >= d->max_input_len);
    int n = inputs.front();
    inputs.pop_front();
    if (n < 0) return TB371FC_I2C_ERR_PROTOCOL;
    *length = n;
    return TB371FC_I2C_OK;
}
tb371fc_i2c_status_t tb371fc_kbd_hid_read_report_descriptor(tb371fc_geni_i2c_t *,
        const tb371fc_kbd_hid_desc_t *, uint8_t *, size_t room, size_t *length) {
    assert(!descriptors.empty() && room >= 604);
    int status = descriptors.front();
    descriptors.pop_front();
    *length = status ? 0 : 604;
    return static_cast<tb371fc_i2c_status_t>(status);
}
''' + helpers + r'''
int main() {
    Keyboard k{};
    k.descriptor.command_reg = 5;
    k.descriptor.max_input_len = 32;
    inputs = {9, 0, 11};
    assert(!resetKeyboard(k) && now == 15 && inputs.size() == 1 && inputs.front() == 11);
    inputs = {0};
    assert(!resetKeyboard(k) && inputs.empty() && now == 15);
    assert(!resetKeyboard(k) && now == 5015);
    inputs = {-1};
    assert(resetKeyboard(k) == TB371FC_I2C_ERR_PROTOCOL);
    inputs.assign(17, 9);
    assert(resetKeyboard(k) == TB371FC_I2C_ERR_BUSY && inputs.size() == 1);
    k.descriptor.max_input_len = 257;
    assert(resetKeyboard(k) == TB371FC_I2C_ERR_RANGE && inputs.size() == 1);
    k.descriptor.max_input_len = 32;
    const auto before = now;
    descriptors = {TB371FC_I2C_ERR_TIMEOUT, TB371FC_I2C_ERR_TIMEOUT, 0};
    assert(!readKeyboardReportDescriptor(k) && k.reportLength == 604 && now == before + 60);
    descriptors.assign(4, TB371FC_I2C_ERR_TIMEOUT);
    assert(readKeyboardReportDescriptor(k) == TB371FC_I2C_ERR_TIMEOUT && descriptors.size() == 1);
    assert(!k.reportLength);
    descriptors = {TB371FC_I2C_ERR_PROTOCOL, 0};
    assert(readKeyboardReportDescriptor(k) == TB371FC_I2C_ERR_PROTOCOL && descriptors.size() == 1);
    for (unsigned words : {1u, 16u}) {
        k.engine = {};
        k.engine.rx = words;
        descriptors = {TB371FC_I2C_ERR_TIMEOUT, 0};
        assert(!readKeyboardReportDescriptor(k) && k.reportLength == 604);
        assert(k.engine.pops == words && !k.engine.rx && descriptors.empty());
    }
    auto refuse = [&](unsigned expectedPops) {
        descriptors = {TB371FC_I2C_ERR_TIMEOUT, 0};
        assert(readKeyboardReportDescriptor(k) == TB371FC_I2C_ERR_TIMEOUT && descriptors.size() == 1);
        assert(!k.reportLength && k.engine.pops == expectedPops);
    };
    k.engine = {};
    k.engine.rx = 17;
    refuse(0);
    k.engine.rx = 16;
    k.engine.active = 1;
    refuse(0);
    k.engine.active = 0;
    k.engine.tx = 1;
    refuse(0);
    k.engine.tx = 0;
    k.engine.stuck = true;
    refuse(1);
    k.engine = {};
    k.engine.rx = 16;
    k.engine.refill = true;
    refuse(16);
}
'''


class TestRouteATb371fcI2c(unittest.TestCase):
    def _run(self, argv, cwd):
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def test_disabled_guard_emits_zero_defined_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "disabled.o"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(SOURCE), "-o", str(obj),
            ], tmp)
            nm_out = self._run(["nm", "--defined-only", str(obj)], tmp)
            self.assertEqual(nm_out.strip(), "", f"Expected zero defined symbols, got:\n{nm_out}")

    def test_host_cpp_suite_passes_with_warnings_as_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_tb371fc_i2c"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_I2C=1",
                str(SOURCE), str(TEST_SRC), "-o", str(binary),
            ], tmp)
            out = self._run([str(binary)], tmp)
            self.assertIn("PASS: TB371FC GENI I2C", out)

    def test_cover_reset_and_descriptor_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "cover.cpp"
            source.write_text(cover_program())
            binary = Path(tmp) / "cover"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_I2C=1", "-I", str(SOURCE.parent), str(source), "-o", str(binary),
            ], tmp)
            self._run([str(binary)], tmp)


if __name__ == "__main__":
    unittest.main()
