"""Host protocol checks for the actual two native API patches.

These tests exercise wire layout, error propagation and ownership. They do not
qualify XNU virtual dispatch, OSMetaClass, PPL, TXM or guest execution.
"""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/route_a_native_api"
COMMAND_TIMEOUT_SECONDS = int(os.environ.get("UNIXNU_NATIVE_API_TEST_TIMEOUT", "120"))


class NativeApiProtocolTests(unittest.TestCase):
    def command(self, argv, cwd):
        result = subprocess.run(
            argv,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_image4_provider_dispatch(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            source = work / "libkern/image4/image4_v2.c"
            source.parent.mkdir(parents=True)
            shutil.copyfile(FIXTURES / "image4/base.c", source)
            self.command(["git", "apply", str(ROOT / "patches/xnu-image4-v2-native-dispatch.patch")], work)
            binary = work / "image4-test"
            self.command(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                          "-Wno-unknown-pragmas", "-fno-strict-aliasing",
                          "-I", str(FIXTURES / "image4/include"), str(source),
                          str(FIXTURES / "image4/test_image4_v2.c"), "-o", str(binary)], work)
            for case in ("unregistered", "absent-callbacks", "ordinary-context",
                         "protected-dispatch", "invalid-input", "invalid-before-registration",
                         "arguments-and-status", "duplicate-registration"):
                with self.subTest(case=case):
                    self.assertIn("passed", self.command([str(binary), case], work))

    def test_ioservice_rpc_protocol(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            self.command(["git", "apply", "--include=iokit/Kernel/IOServiceRPC27.cpp",
                          str(ROOT / "patches/xnu-ioservice-rpc27.patch")], work)
            source = work / "iokit/Kernel/IOServiceRPC27.cpp"
            self.assertTrue(source.is_file())
            test = source.parent / "test_rpc.cpp"
            shutil.copyfile(FIXTURES / "rpc/test_rpc.cpp", test)
            binary = work / "rpc-test"
            self.command(["c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                          "-I", str(FIXTURES / "rpc/include"), str(test), "-o", str(binary)], work)
            self.assertIn("11", self.command([str(binary)], work))


if __name__ == "__main__":
    unittest.main()
