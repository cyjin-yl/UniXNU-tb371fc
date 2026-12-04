"""Headless firmware/CLI contracts only; no guest or provider is executed."""
import importlib.util
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "corecrypto_headless_test", ROOT / "scripts/probe_route_a_corecrypto.py")
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)


class StopBeforeRuntime(Exception):
    pass


class HeadlessBootContract(unittest.TestCase):
    def parse(self, options=()):
        argv = ["probe", "--build-report=/unused/build-report.json",
                "--seed-file=/unused/seed", "--output=/unused/output", *options]
        with patch.object(sys, "argv", argv), patch.object(P.signal, "signal"), \
                patch.object(P, "run", side_effect=StopBeforeRuntime) as run:
            with self.assertRaises(StopBeforeRuntime):
                P.main()
        return run.call_args.args[0]

    def prepare_command_line(self, **options):
        args = SimpleNamespace(machine="tb371fc", native_gicv3=True, **options)
        with patch.object(P.platforms, "boot_command_line", side_effect=StopBeforeRuntime) as line:
            with self.assertRaises(StopBeforeRuntime):
                P.prepare(args, None, None, {})
        return line.call_args.args[1]

    def firmware_command_line(self, command_line, *, native_gicv3):
        profile = P.runtime_platform("tb371fc", native_gicv3=native_gicv3)
        effective = P.platforms.boot_command_line(profile, command_line)
        contract = {"virtual_base": 0xfffffff007004000, "memory_span": 0x20000,
                    "entry_offset": 0}
        boot, _ = P.entry.make_boot_args(
            contract, profile["physical_base"], profile["boot_args_pa"], b"", effective,
            ram_base=profile["ram_base"], ram_size=profile["ram_size"],
            stub_limit=profile["stub_limit"])
        self.assertEqual(struct.unpack_from("<6Q", boot, 0x28), (0,) * 6)
        return boot[0x6c:0x46c].split(b"\0", 1)[0].decode("ascii")

    def test_cli_and_programmatic_defaults_disable_progress_for_zero_video(self):
        parsed = self.parse()
        fallback = self.prepare_command_line()
        self.assertEqual(parsed.command_line, fallback)
        for source, command_line in (("cli", parsed.command_line), ("programmatic", fallback)):
            with self.subTest(source=source):
                encoded = self.firmware_command_line(command_line, native_gicv3=True)
                self.assertEqual(encoded.split().count("-noprogress"), 1)
                self.assertEqual(encoded.split().count("armcpu-skip-gic=1"), 1)
                self.assertNotIn("-progress", encoded.split())

    def test_explicit_command_line_replaces_default_without_injected_progress_policy(self):
        for command_line in ("", "-v serial=3 debug=0x14e", "-v -progress",
                             "-v -noprogressonce", "-v -noprogress"):
            with self.subTest(command_line=command_line):
                parsed = self.parse(["--command-line=" + command_line])
                selected = self.prepare_command_line(command_line=command_line)
                self.assertEqual(parsed.command_line, command_line)
                self.assertEqual(selected, command_line)
                self.assertEqual(self.firmware_command_line(selected, native_gicv3=False), command_line)
                self.assertEqual(self.firmware_command_line(selected, native_gicv3=True),
                                 (command_line.rstrip() + " armcpu-skip-gic=1").lstrip())


if __name__ == "__main__":
    unittest.main()
