# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The layer copy of the macOS display service, and the rules for imports bound by symbol name."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import route_a_native_display as display
import route_a_native_provider_imports as imports

COPY = r"""
#include "MobileFramebufferCopy.h"
#include <assert.h>
int main(void) {
    enum {BGRA = 0x42475241};
    uint32_t screen[4 * 3] = {0}, surface[3 * 2] = {0xff010203, 0x80400000, 0, 4, 5, 6};
    const Tb371fcRect all = {0, 0, 3, 2}, corner = {1, 1, 3, 2}, outside = {2, 1, 3, 2}, one = {1, 0, 1, 1}, scaled = {0, 0, 2, 2};
    #define COPY(format, stride, size, source, target, blend) tb371fc_copy_layer(screen, 16, 4, 3, (const uint8_t *)surface, \
        size, stride, 3, 2, format, &source, &target, blend)
    assert(COPY(BGRA, 12, 24, all, corner, false));
    assert(screen[4] == 0 && screen[5] == 0xff010203 && screen[7] == 0 && screen[9] == 4 && screen[11] == 6 && screen[3] == 0);
    /* premultiplied: half of what is below stays */
    screen[0] = 0x00806040;
    assert(COPY(BGRA, 12, 24, one, one, false) && screen[1] == 0x80400000);
    screen[1] = 0x00806040;
    assert(COPY(BGRA, 12, 24, one, one, true) && screen[1] == 0x00803020);
    assert(!COPY(BGRA, 12, 24, all, outside, false) && !COPY(BGRA, 12, 24, all, scaled, false));
    assert(!COPY(BGRA, 12, 23, all, all, false) && !COPY(BGRA, 8, 24, all, all, false) && !COPY(BGRA + 1, 12, 24, all, all, false));
    /* half floats, red first: 0, 0.5, 1 and 2 */
    const uint64_t half[1] = {0x3c00400038000000ull};
    const Tb371fcRect pixel = {0, 0, 1, 1};
    assert(tb371fc_copy_layer(screen, 16, 4, 3, (const uint8_t *)half, 8, 8, 1, 1, 0x52476841, &pixel, &pixel, false));
    assert(screen[0] == 0xff0080ff && tb371fc_half(0x3bff) == 255 && tb371fc_half(0x1c04) == 1 && tb371fc_half(0xbc00) == 0);
    return 0;
}
"""


class Display(unittest.TestCase):
    def test_layer_copy(self):
        compiler = shutil.which("cc")
        if not compiler:
            self.skipTest("no C compiler")
        with tempfile.TemporaryDirectory() as directory:
            source, program = Path(directory, "copy.c"), Path(directory, "copy")
            source.write_text(COPY)
            subprocess.run([compiler, "-std=c11", "-Wall", "-Werror", "-I", str(ROOT / Path(display.HEADER).parent), str(source),
                            "-o", str(program)], check=True)
            subprocess.run([str(program)], check=True)

    def test_method_names(self):
        self.assertEqual(display.method_name("__ZN25IOMobileFramebufferLegacy5startEP9IOService"), "start")
        self.assertEqual(display.method_name("__ZNK25IOMobileFramebufferLegacy12getMetaClassEv"), "getMetaClass")
        self.assertEqual(display.method_name("___cxa_pure_virtual"), "?")

    def test_named_contract_needs_functions_of_a_stated_provider(self):
        def contract(**changes):
            binding = dict(kind="function", provider="a.kext", target="0x1000", function_bytes=4, function_sha256="0" * 64,
                           evidence=dict(symbol="_f"))
            binding.update(changes)
            return json.dumps(dict(schema=imports.NAMED_SCHEMA, source_sha256="0" * 64, provider="a.kext",
                                   bindings={"_f": binding})).encode()
        self.assertEqual(imports.read_contract(contract())[0]["bindings"]["_f"]["provider"], "a.kext")
        for changes in (dict(provider=None), dict(kind="vtable", data_bytes=24, data_sha256="0" * 64), dict(evidence={})):
            with self.assertRaises(ValueError):
                imports.read_contract(contract(**changes))
        reviewed = json.loads(contract())
        reviewed["schema"] = "route-a-native-provider-imports-v1"
        with self.assertRaises(ValueError):
            imports.read_contract(json.dumps(reviewed).encode())


if __name__ == "__main__":
    unittest.main()
