"""Host compilation, zero-symbol guard, and board-probe tests for TB371FC BoardHW."""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
I2C_SRC = ROOT / "scripts/route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.cpp"
TLMM_SRC = ROOT / "scripts/route_a_tb371fc_tlmm_periph/source/route_a_tb371fc_tlmm_periph.cpp"
GENI_SPI_C = ROOT / "package/QcomGeniSpi/GeniSpi.c"
NVT_PROTO_C = ROOT / "package/NovatekProtocol/NvtProtocol.c"
BOARD_DIR = ROOT / "scripts/route_a_tb371fc_board_hw"
BOARD_CPP = BOARD_DIR / "source/route_a_tb371fc_board_hw.cpp"
BOARD_SYSCTL = BOARD_DIR / "source/route_a_tb371fc_board_sysctl.c"
TEST_CPP = BOARD_DIR / "tests/test_tb371fc_board_hw.cpp"


class TestRouteATb371fcBoardHw(unittest.TestCase):
    def _run(self, argv, cwd):
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def test_disabled_guards_emit_zero_defined_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj_cpp = Path(tmp) / "board_hw_disabled.o"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(BOARD_CPP), "-o", str(obj_cpp),
            ], tmp)
            nm_cpp = self._run(["nm", "--defined-only", str(obj_cpp)], tmp)
            self.assertEqual(nm_cpp.strip(), "", f"Expected zero defined symbols in board_hw.cpp, got:\n{nm_cpp}")

            obj_c = Path(tmp) / "board_sysctl_disabled.o"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(BOARD_SYSCTL), "-o", str(obj_c),
            ], tmp)
            nm_c = self._run(["nm", "--defined-only", str(obj_c)], tmp)
            self.assertEqual(nm_c.strip(), "", f"Expected zero defined symbols in board_sysctl.c, got:\n{nm_c}")

    def test_live_sysctls_read_private_samples_and_only_map_on_pixel_queries(self):
        # Stub registration and the sample producer. Compile the real C
        # handler and every live field offset, including the bridge flag.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "libkern").mkdir()
            (root / "sys").mkdir()
            (root / "libkern/libkern.h").write_text("#include <string.h>\n")
            (root / "sys/sysctl.h").write_text(r'''
#define __unused __attribute__((unused))
#define SYSCTL_DECL(...)
#define SYSCTL_NODE(...)
#define SYSCTL_INT(...)
#define SYSCTL_UINT(...)
#define SYSCTL_PROC(parent, num, name, type, ptr, arg, fn, fmt, desc) \
    static int read_##name(void) { return fn(NULL, ptr, arg, NULL); }
struct sysctl_oid;
struct sysctl_req;
static int sysctl_handle_int(struct sysctl_oid *o, unsigned int *v, int a, struct sysctl_req *r) {
    (void)o; (void)a; (void)r;
    return (int)*v;
}
''')
            src = root / "display.c"
            src.write_text(r'''
#include <assert.h>
#include "route_a_tb371fc_board_sysctl.c"
static int pixel_calls, calls;
void RouteATb371fcBoardHwReadDisplay(tb371fc_live_display_t *t, int pixels) {
    assert(!t->fb_width && !t->fb_sampled_pixels);
    ++calls;
    t->fb_width = 2944; t->fb_height = 1840; t->fb_rowbytes = 11776; t->fb_depth = 32;
    t->display_bridge_present = 1;
    t->apple_subsystems_mask = 0x280;
    t->apple_services_active_mask = 0x80;
    if (pixels) {
        ++pixel_calls;
        t->fb_sampled_pixels = 128;
        t->fb_nonzero_samples = 17;
    }
}
int main(void) {
    assert(read_fb_width() == 2944 && read_fb_height() == 1840);
    assert(read_fb_rowbytes() == 11776 && read_fb_depth() == 32);
    assert(read_display_bridge_present() == 1);
    assert(read_apple_subsystems_mask() == 0x280 && read_apple_services_active_mask() == 0x80);
    assert(!pixel_calls && calls == 7);
    assert(read_fb_sampled_pixels() == 128 && read_fb_nonzero_samples() == 17);
    assert(pixel_calls == 2 && calls == 9);
}
''')
            binary = root / "display"
            self._run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                       "-DXNU_ROUTE_A_TB371FC_BOARD_HW=1", "-I", tmp, "-I", str(BOARD_DIR / "source"),
                       str(src), "-o", str(binary)], tmp)
            self._run([str(binary)], tmp)

    def test_host_cpp_suite_passes_with_warnings_as_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            spi_obj = Path(tmp) / "GeniSpi.o"
            nvt_obj = Path(tmp) / "NvtProtocol.o"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(GENI_SPI_C), "-o", str(spi_obj),
            ], tmp)
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(NVT_PROTO_C), "-o", str(nvt_obj),
            ], tmp)
            binary = Path(tmp) / "test_tb371fc_board_hw"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_I2C=1",
                "-DXNU_ROUTE_A_TB371FC_TLMM_PERIPH=1",
                "-DXNU_ROUTE_A_TB371FC_BOARD_HW=1",
                "-DROUTE_A_TB371FC_BOARD_HW_HOST_TEST=1",
                str(I2C_SRC), str(TLMM_SRC), str(BOARD_CPP), str(TEST_CPP),
                str(spi_obj), str(nvt_obj),
                "-o", str(binary),
            ], tmp)
            out = self._run([str(binary)], tmp)
            self.assertIn("PASS: TB371FC BoardHW", out)


if __name__ == "__main__":
    unittest.main()
