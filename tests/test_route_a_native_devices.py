"""Native TB371FC firmware opt-in and bounded heartbeat observation contracts."""
from pathlib import Path
import copy
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import probe_route_a_fileset_entry as adapter
import probe_route_a_qemu_entry as entry
import route_a_qemu_platform as platforms
import route_a_tb371fc_boot as board
from test_route_a_tb371fc_boot import decode_adt


class NativeDeviceFirmware(unittest.TestCase):
    def test_opt_in_selects_one_gic_owner_and_matching_console_phandle(self):
        profile = platforms.select("tb371fc", native_devices=True)
        self.assertTrue(profile["native_gicv3"])
        self.assertTrue(profile["native_devices"])
        adt = platforms.make_adt(profile, bytes(range(256)))
        tree, consumed = decode_adt(adt)
        self.assertEqual(consumed, len(adt))
        nodes = tree["children"]
        self.assertEqual(nodes["chosen"]["properties"]["kernel-ctrr-to-be-enabled"],
                         struct.pack("<I", 0))
        self.assertEqual(nodes["defaults"]["properties"]["serial-device"],
                         nodes["arm-io"]["children"]["uart"]["properties"]["AAPL,phandle"])
        self.assertEqual(nodes["defaults"]["properties"]["serial-device"], struct.pack("<I", 1))
        self.assertNotIn("intc", nodes["arm-io"]["children"])
        self.assertEqual(nodes["arm-io"]["children"]["gic"]["properties"]["interrupt-controller"],
                         b"master\0")
        command = platforms.boot_command_line(profile, "-v rd=md0")
        self.assertEqual(command, "-v rd=md0 armcpu-skip-gic=1")

    def test_default_and_gic_only_do_not_claim_native_console_or_ctrr_contract(self):
        for native in (False, True):
            tree, _ = decode_adt(platforms.make_adt(
                platforms.select("tb371fc", native_gicv3=native), bytes(256)))
            nodes = tree["children"]
            self.assertNotIn("serial-device", nodes["defaults"]["properties"])
            self.assertNotIn("AAPL,phandle", nodes["arm-io"]["children"]["uart"]["properties"])
            self.assertNotIn("kernel-ctrr-to-be-enabled", nodes["chosen"]["properties"])

    def test_wrong_machine_non_boolean_and_inconsistent_profile_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "requires? --machine|require --machine"):
            platforms.select("virt", native_devices=True)
        for wrong in (0, 1, "yes", None):
            with self.subTest(value=wrong), self.assertRaisesRegex(ValueError, "boolean"):
                platforms.select("tb371fc", native_devices=wrong)
        with self.assertRaisesRegex(entry.EntryError, "native GIC"):
            board.make_adt(bytes(256), native_devices=True)
        profile = platforms.select("tb371fc", native_devices=True)
        profile["native_gicv3"] = False
        with self.assertRaisesRegex(ValueError, "native GIC"):
            platforms.make_adt(profile, bytes(256))

    def test_public_adapter_forwards_explicit_profile_and_retains_default_timeout(self):
        required = [f"--{name}=/unused/{name}" for name in
                    ("kernel", "loaded-image", "loader-report", "seed-file", "output")]
        args = adapter.parse_args(required + ["--machine=tb371fc", "--tb371fc-native-devices"])
        self.assertEqual(args.timeout, 55)
        self.assertFalse(args.heartbeat_window)
        options = adapter.runtime_options(args, dict(virtual_base=0xfffffff007004000,
            memory_span=95010816, entry_offset=0x2000))
        self.assertTrue(options["native_gicv3"])
        self.assertTrue(options["native_devices"])
        self.assertEqual(options["boot_args_pa"], 0x95c00000)


class NativeCandidateEligibility(unittest.TestCase):
    def candidate(self):
        names = ("_geni_uart_init", "_geni_uart_transmit_data", "_geni_uart_serial_functions",
                 "__unsafe_kernel_text_initialized", "__unsafe_kernel_text")
        return {"metadata": {"symbols": {"records": [
            dict(name=name, n_type=0xe, n_sect=18, value=0xfffffff007004000 + index*4)
            for index, name in enumerate(names)]}}}

    def test_required_definitions_are_eligible_without_claiming_execution(self):
        entry.validate_native_device_candidate(self.candidate())

    def test_missing_undefined_duplicate_and_debug_records_are_rejected(self):
        for mode in ("missing", "undefined", "duplicate", "debug"):
            candidate = self.candidate()
            records = candidate["metadata"]["symbols"]["records"]
            if mode == "missing":
                records.pop(0)
            elif mode == "undefined":
                records[0].update(n_type=1, n_sect=0)
            elif mode == "duplicate":
                records.append(copy.deepcopy(records[0]))
            else:
                records[0]["n_type"] = 0xee
            with self.subTest(mode=mode), self.assertRaisesRegex(entry.EntryError, "unique section"):
                entry.validate_native_device_candidate(candidate)


class ObservationBudget(unittest.TestCase):
    def test_default_budget_remains_sixty_seconds(self):
        for value in (0.5, 55, 60):
            entry.validate_observation_timeout(value)
        for value in (0.499, 60.001, 300, 720, float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(entry.EntryError):
                entry.validate_observation_timeout(value)

    def test_userspace_budget_preserves_the_separate_three_hundred_second_limit(self):
        for value in (0.5, 55, 300):
            entry.validate_observation_timeout(value, 300)
        for value in (0.499, 300.001, 720, float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(entry.EntryError):
                entry.validate_observation_timeout(value, 300)

    def test_explicit_heartbeat_budget_is_bounded(self):
        for value in (0.5, 300, 720):
            entry.validate_observation_timeout(value, 720)
        for value in (0.499, 720.001, float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(entry.EntryError):
                entry.validate_observation_timeout(value, 720)
        for limit in (0, 61, 301, 721, None):
            with self.subTest(limit=limit), self.assertRaises(entry.EntryError):
                entry.validate_observation_timeout(1, limit)


if __name__ == "__main__":
    unittest.main()
