"""Public fileset platform/payload contracts; no native guest is executed."""
from pathlib import Path
import hashlib
import contextlib
import io
import json
from types import SimpleNamespace
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import probe_route_a_fileset_entry as adapter
import probe_route_a_qemu_entry as entry
import route_a_qemu_platform as platforms
from test_route_a_tb371fc_boot import decode_adt


class FilesetPlatforms(unittest.TestCase):
    CONTRACT = dict(virtual_base=0xfffffff007004000, memory_span=0x5400000,
                    entry_offset=0x2000)
    SEED = bytes(range(256))

    def options(self, *extra, contract=None):
        required = [f"--{name}=/unused/{name}" for name in
                    ("kernel", "loaded-image", "loader-report", "seed-file", "output")]
        args = adapter.parse_args(required + list(extra))
        return adapter.runtime_options(args, contract or self.CONTRACT)

    def test_default_virt_retains_recorded_geometry_and_complete_firmware_bytes(self):
        options = self.options()
        self.assertEqual(options, dict(machine="virt", native_gicv3=False, native_devices=False, cpu="cortex-a76",
            physical_base=0x50004000, boot_args_pa=0x55600000, adt="qemu-virt",
            clock_mode="instruction-1ns", command_line="-v serial=3 debug=0x14e"))
        adt = platforms.make_adt(platforms.select("virt"), self.SEED)
        boot, _ = entry.make_boot_args(self.CONTRACT, options["physical_base"],
                                      options["boot_args_pa"], adt, options["command_line"])
        # Recorded from the unmodified PR39 + PR44 merge before this change.
        self.assertEqual(hashlib.sha256(adt).hexdigest(),
                         "48801cd00981ff046d2eb4a44ee7ed2b5e6adf6142a1788c19eea1c16c710c68")
        self.assertEqual(hashlib.sha256(boot).hexdigest(),
                         "909440ad89604bbd5fbe7aae3aff88f87dc7b6959daf3c72c9edbcec85ae35be")

    def test_small_virt_fileset_keeps_legacy_size_derived_boot_args(self):
        options = self.options("--cpu=cortex-a53", contract=dict(self.CONTRACT, memory_span=0x1000))
        self.assertEqual(options["boot_args_pa"], 0x50200000)
        self.assertEqual(options["cpu"], "cortex-a53")

    def test_native_board_forwards_layout_clock_and_single_gic_owner(self):
        options = self.options("--machine=tb371fc", "--native-gicv3",
                               "--clock-mode=host-virtual",
                               "--command-line=-v rd=md0 armcpu-skip-gic=1")
        self.assertEqual((options["machine"], options["cpu"], options["adt"]),
                         ("tb371fc", None, "tb371fc"))
        self.assertEqual((options["physical_base"], options["boot_args_pa"]),
                         (0x90004000, 0x95600000))
        self.assertTrue(options["native_gicv3"])
        self.assertEqual(options["clock_mode"], "host-virtual")
        self.assertEqual(options["command_line"], "-v rd=md0 armcpu-skip-gic=1")
        self.assertEqual(self.options("--machine=tb371fc", "--native-gicv3")
                         ["command_line"].split().count("armcpu-skip-gic=1"), 1)

    def test_conflicting_cpu_machine_and_gic_ownership_are_rejected(self):
        for extra in (("--native-gicv3",),
                      ("--machine=tb371fc", "--cpu=cortex-a76"),
                      ("--machine=tb371fc", "--native-gicv3",
                       "--command-line=armcpu-skip-gic=0")):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.options(*extra)

    def test_empty_board_adt_bytes_remain_unchanged_in_both_modes(self):
        for native, expected in (
            (False, "c0dd67531edcd8aff63180f93bc608ebb65ea61753ab6766b8fe9c680a580767"),
            (True, "736ea06b5b508537f4a6fd9583a14973d7394a49779387210da2cc083af953e7"),
        ):
            with self.subTest(native=native):
                profile = platforms.select("tb371fc", native_gicv3=native)
                self.assertEqual(hashlib.sha256(platforms.make_adt(profile, self.SEED)).hexdigest(),
                                 expected)

    def test_board_payload_descriptors_match_full_boot_reservations(self):
        profile = platforms.select("tb371fc", native_gicv3=True)
        payloads = [dict(name="TrustCache", physical_address=0x95604000, size=85214),
                    dict(name="RAMDisk", physical_address=0x9561c000, size=0x4000000)]
        memory_map = [(p["name"], struct.pack("<QQ", p["physical_address"], p["size"]))
                      for p in payloads]
        adt = platforms.make_adt(profile, self.SEED, memory_map=memory_map)
        tree, consumed = decode_adt(adt)
        self.assertEqual(consumed, len(adt))
        chosen = tree["children"]["chosen"]
        self.assertEqual(chosen["children"]["memory-map"]["properties"],
                         dict(name=b"memory-map\0", **dict(memory_map)))
        armio = tree["children"]["arm-io"]["children"]
        self.assertIn("gic", armio)
        self.assertNotIn("intc", armio)
        self.assertEqual(struct.unpack("<4Q", armio["gic"]["properties"]["reg"]),
                         (0x17900000, 0x10000, 0x17960000, 0x100000))
        boot, layout = entry.make_boot_args(self.CONTRACT, 0x90004000, 0x95600000,
            adt, "-v rd=md0 armcpu-skip-gic=1", ram_base=profile["ram_base"],
            ram_size=profile["ram_size"], stub_limit=profile["stub_limit"], payloads=payloads)
        self.assertEqual(layout["top_of_kernel_data"], 0x9961c000)
        self.assertEqual(struct.unpack_from("<Q", boot, 32), (0x9961c000,))
        self.assertEqual(layout["firmware_payloads"], payloads)
        self.assertLessEqual(layout["top_of_kernel_data"], 0x9fe00000)

    def test_large_native_ufs_profile_retains_its_ram_window_and_single_gic_owner(self):
        options = self.options("--machine=tb371fc", "--tb371fc-native-devices",
                               "--tb371fc-memory-profile=896m", "--clock-mode=instruction-4ns",
                               "--userspace-window",
                               "--command-line=-v rd=ufs0 native-ufs-apfs-root=1")
        self.assertEqual(options["tb371fc_memory_profile"], "896m")
        self.assertEqual(options["clock_mode"], "instruction-4ns")
        self.assertTrue(options["native_devices"])
        self.assertTrue(options["native_gicv3"])
        self.assertEqual(options["command_line"].split().count("armcpu-skip-gic=1"), 1)
        profile = platforms.select("tb371fc", native_devices=True, memory_profile="896m")
        adt = platforms.make_adt(profile, self.SEED)
        tree, _ = decode_adt(adt)
        self.assertEqual(struct.unpack("<Q", tree["children"]["chosen"]["properties"]["dram-size"]),
                         (0x38000000,))
        self.assertIn("gic", tree["children"]["arm-io"]["children"])
        payload = dict(name="OwnerRootManifest", physical_address=0x95604000, size=0xc000220)
        _, layout = entry.make_boot_args(self.CONTRACT, options["physical_base"],
            options["boot_args_pa"], adt, options["command_line"],
            ram_base=profile["ram_base"], ram_size=profile["ram_size"],
            stub_limit=profile["stub_limit"], payloads=[payload])
        self.assertLess(layout["top_of_kernel_data"], 0xb8000000)
        with self.assertRaisesRegex(entry.EntryError, "OwnerRootManifest exceeds its boot memory"):
            entry.make_boot_args(self.CONTRACT, options["physical_base"],
                options["boot_args_pa"], adt, options["command_line"],
                ram_base=profile["ram_base"], ram_size=0x20000000,
                stub_limit=profile["stub_limit"], payloads=[payload])

    def video_inputs(self):
        options = self.options("--machine=tb371fc", "--tb371fc-native-devices",
                               "--tb371fc-memory-profile=896m-fb", "--userspace-window")
        profile = platforms.select(options["machine"], memory_profile=options["tb371fc_memory_profile"],
                                   native_devices=options["native_devices"])
        adt = platforms.make_adt(profile, self.SEED)
        boot, layout = entry.make_boot_args(self.CONTRACT, options["physical_base"],
            options["boot_args_pa"], adt, options["command_line"],
            ram_base=profile["ram_base"], ram_size=profile["ram_size"],
            stub_limit=profile["stub_limit"], boot_video=profile["boot_video"])
        return options, profile, adt, boot, layout

    def test_video_profile_keeps_ram_bounds_and_encodes_physical_boot_video(self):
        options, profile, adt, boot, layout = self.video_inputs()
        plain = platforms.select("tb371fc", native_devices=True, memory_profile="896m")
        self.assertEqual(adt, platforms.make_adt(plain, self.SEED))
        self.assertEqual(layout["ram_size"], 0x38000000)
        self.assertEqual(struct.unpack_from("<Q", boot, 0x18)[0], 0x27ffc000)
        self.assertEqual(struct.unpack_from("<Q", boot, 0x478)[0], 0x27ffc000)
        self.assertEqual(struct.unpack_from("<6Q", boot, 0x28),
                         (0xbe000001, 1, 11776, 2944, 1840, 32))
        self.assertEqual(layout["boot_args_pa"], 0x95600000)
        self.assertEqual(boot[0x58:0x60], bytes(8))
        self.assertEqual(options["command_line"].split().count("vc-text=1"), 1)
        self.assertEqual(platforms.boot_command_line(profile, options["command_line"]),
                         options["command_line"])
        self.assertEqual(boot[0x6c:].split(b"\0", 1)[0], options["command_line"].encode())
        self.assertNotIn("boot_video", plain)
        self.assertNotIn("firmware-framebuffer", ",".join(plain["qemu_args"]))
        with self.assertRaisesRegex(entry.EntryError, "mapped fixture RAM"):
            entry.make_boot_args(self.CONTRACT, options["physical_base"], options["boot_args_pa"],
                adt, "", ram_base=profile["ram_base"], ram_size=profile["ram_size"],
                stub_limit=profile["stub_limit"], boot_video=profile["boot_video"],
                payloads=[dict(name="TrustCache", physical_address=0xb8000000, size=16)])

    def test_video_preserves_reference_devices_for_board_kernel(self):
        options = self.options("--machine=tb371fc", "--tb371fc-native-devices",
                               "--tb371fc-board-references", "--tb371fc-memory-profile=896m-fb")
        profile = platforms.select(options["machine"], memory_profile=options["tb371fc_memory_profile"],
                                   native_devices=options["native_devices"],
                                   board_references=options["board_references"])
        machine = profile["qemu_args"][1].split(",")
        for option in (*platforms.BOARD_REFERENCE_OPTIONS, "firmware-framebuffer=on",
                       "firmware-framebuffer-base=0xbe000000"):
            self.assertEqual(machine.count(option), 1)

    def test_early_video_without_geni_keeps_serial_undeclared(self):
        options = self.options("--machine=tb371fc", "--native-gicv3",
                               "--tb371fc-memory-profile=896m-fb")
        self.assertFalse(options["native_devices"])
        profile = platforms.select(options["machine"], native_gicv3=options["native_gicv3"],
                                   memory_profile=options["tb371fc_memory_profile"])
        adt = platforms.make_adt(profile, self.SEED)
        plain = platforms.select("tb371fc", native_gicv3=True, memory_profile="896m")
        self.assertEqual(adt, platforms.make_adt(plain, self.SEED))
        tree, _ = decode_adt(adt)
        self.assertNotIn("serial-device", tree["children"]["defaults"]["properties"])
        self.assertIn("boot_video", profile)

    def test_video_conflicts_rejected(self):
        fixed = ("--machine=tb371fc", "--tb371fc-native-devices")
        for args in ((), ("--machine=tb371fc",), (*fixed, "--paravirt-pcie"),
                     (*fixed, "--command-line=vc-text=0"),
                     (*fixed, "--command-line=vc-text=1 vc-text=1")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.options("--tb371fc-memory-profile=896m-fb", *args)
        options, profile, adt, _, _ = self.video_inputs()
        with self.assertRaisesRegex(entry.EntryError, "reserved TB371FC"):
            entry.make_boot_args(self.CONTRACT, options["physical_base"], options["boot_args_pa"],
                adt, "", ram_base=profile["ram_base"], ram_size=profile["ram_size"],
                stub_limit=profile["stub_limit"], boot_video=(0x90004001, 1, 11776, 2944, 1840, 32))

    def test_video_launch_separates_machine_ram_and_rechecks_boot_bytes(self):
        options, profile, _, boot, layout = self.video_inputs()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            args = SimpleNamespace(**options, qemu="test-tool", loaded_image=root / "kernel", timeout=1)
            process = SimpleNamespace(pid=1234, returncode=1, poll=lambda: 1)
            path = root / "boot-args.bin"
            path.write_bytes(boot)
            with patch.object(entry.subprocess, "Popen", return_value=process) as launch, \
                    patch.object(entry.socket, "socket", return_value=SimpleNamespace(close=lambda: None)):
                with self.assertRaisesRegex(entry.EntryError, "exited before debugger attachment"):
                    entry.run_qemu(args, root, layout, {}, b"", {}, {})
                argv = launch.call_args.args[0]
                self.assertEqual(argv[argv.index("-m") + 1], "1027")
                self.assertEqual(0x80000000 + profile["qemu_ram_size"], 0xbe000000 + 0x02300000)
                self.assertEqual(argv[argv.index("-M") + 1],
                    "tb371fc,kernel-load-base=0x80000000,firmware-framebuffer=on,"
                    "firmware-framebuffer-base=0xbe000000")
                self.assertEqual(argv[argv.index("-accel") + 1], "tcg")
                for offset in (0x18, 0x28, 0x478):
                    corrupt = bytearray(boot)
                    corrupt[offset] ^= 1
                    path.write_bytes(corrupt)
                    with self.assertRaisesRegex(entry.EntryError, "before QEMU launch"):
                        entry.run_qemu(args, root, layout, {}, b"", {}, {})
                launch.assert_called_once()

    def test_launchd_session_requires_its_own_native_userspace_window(self):
        options = ["--launchd-session", "--userspace-window", "--machine=tb371fc",
                   "--tb371fc-native-devices", "--ufs-lun0=/unused/lun0",
                   "--owner-root-manifest=/unused/manifest"]
        profile = self.options(*options)
        self.assertTrue(profile["native_devices"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.options(*options[1:], "--require-syslog-reply")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.options(*options, "--session-scanout")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.options(*options[1:], "--session-scanout", "--tb371fc-memory-profile=896m-fb")
        for args in ([x for x in options if x != drop] for drop in options[1:]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.options(*args)
        for conflict in ("--observe-lifecycle", "--read-msgbuf", "--observe-userspace-handoff",
                         "--observe-security-registration", "--observe-pthread-registration",
                         "--observe-vm-finalize", "--paravirt-pcie", "--ramdisk=/unused/ramdisk"):
            with self.subTest(conflict=conflict), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.options(*options, conflict)

    def test_observation_windows_are_explicit_and_mutually_exclusive(self):
        required = [f"--{name}=/unused/{name}" for name in
                    ("kernel", "loaded-image", "loader-report", "seed-file", "output")]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            adapter.parse_args(required + ["--userspace-window", "--heartbeat-window"])

    def test_host_budget_parser_is_bounded_and_preserves_guest_defaults(self):
        required = [f"--{name}=/unused/{name}" for name in
                    ("kernel", "loaded-image", "loader-report", "seed-file", "output")]
        args = adapter.parse_args(required)
        self.assertEqual((args.host_tool_timeout, args.timeout), (30, 55))
        for value in ("0.5", "600"):
            args = adapter.parse_args(required + ["--host-tool-timeout=" + value])
            self.assertEqual(args.host_tool_timeout, float(value))
            self.assertEqual(args.timeout, 55)
            self.assertFalse(args.userspace_window or args.heartbeat_window)
        for value in ("0", "0.499", "600.001", "nan", "inf", "-inf", "invalid"):
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                adapter.parse_args(required + ["--host-tool-timeout=" + value])

    def test_fileset_main_forwards_host_budget_without_extending_guest_window(self):
        import load_route_a_fileset as fileset_loader

        # Only the adapter invocation is exercised. No collection validation,
        # host command or guest is represented as having succeeded.
        for selected, session in ((None, False), (600, False), (None, True)):
            with self.subTest(selected=selected, session=session), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                candidate = root / "authored-collection"
                candidate.write_bytes(b"authored adapter invocation fixture")
                output = root / "output"
                output.mkdir()
                arguments = ["--kernel", str(candidate), "--output", str(output),
                             "--loaded-image", "/unused/image", "--loader-report", "/unused/report",
                             "--seed-file", "/unused/seed", "--timeout", "55"]
                if session:
                    arguments += ["--launchd-session", "--require-syslog-reply", "--machine=tb371fc", "--tb371fc-native-devices",
                                  "--userspace-window", "--ufs-lun0=/unused/lun0",
                                  "--owner-root-manifest=/unused/manifest", "--tb371fc-memory-profile=896m-fb", "--session-scanout",
                                  "--command-line=-v serial=3 rd=ufs0 native-ufs-apfs-root=1"]
                if selected is not None:
                    arguments += ["--host-tool-timeout", str(selected)]
                strict = {"metadata": {"load_contract": self.CONTRACT}}
                report = dict(status="failed", qemu_kernel_entry_executed=False,
                              input_recheck={"unchanged": True})
                with patch.object(fileset_loader, "collection", return_value=(strict, [])), \
                        patch.object(entry, "run", return_value=report) as run, \
                        patch.object(entry, "validate_inputs"), patch.object(entry, "debugger_target"), \
                        patch.object(entry, "observe_debugger"), patch.object(entry, "STRING_LIMIT", entry.STRING_LIMIT), \
                        patch.object(sys, "argv", ["fileset-entry", *arguments]), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(adapter.main(), 1)
                invoked = run.call_args.args[0]
                self.assertEqual(invoked.host_tool_timeout, 30 if selected is None else selected)
                self.assertEqual(invoked.timeout, 55)
                self.assertEqual(run.call_args.kwargs["timeout_limit"], 300 if session else 60)
                self.assertIs(invoked.debugger_snapshot, not session)
                self.assertIs(invoked.launchd_session, session)
                self.assertIs(invoked.require_syslog_reply, session)
                self.assertIs(invoked.defer_report, session)
                self.assertIs(invoked.session_scanout, session)
                if session:
                    for token in ("rd=ufs0", "native-ufs-apfs-root=1", "serial=3", "vc-text=1"):
                        self.assertEqual(invoked.command_line.split().count(token), 1)
                    self.assertEqual(invoked.tb371fc_memory_profile, "896m-fb")

    def test_missing_adapter_input_invalidates_session_sample(self):
        import load_route_a_fileset as fileset_loader

        real_identity = entry.identity
        def identity(path):
            if finished:
                raise FileNotFoundError("fixture")
            return real_identity(path)

        finished = []
        def run(*_args, **_kwargs):
            finished.append(True)
            return dict(status="launchd_session_sample_observed", launchd_session={"probe_pid": 28},
                        input_recheck={"unchanged": True})

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            candidate = root / "kernel"
            candidate.write_bytes(b"authored")
            argv = ["fileset-entry", "--kernel", str(candidate), "--output", str(root),
                    "--loaded-image=/unused/image", "--loader-report=/unused/report",
                    "--seed-file=/unused/seed", "--machine=tb371fc", "--tb371fc-native-devices",
                    "--launchd-session", "--userspace-window", "--ufs-lun0=/unused/lun0",
                    "--owner-root-manifest=/unused/manifest"]
            strict = {"metadata": {"load_contract": self.CONTRACT}}
            with patch.object(fileset_loader, "collection", return_value=(strict, [])), \
                    patch.object(entry, "run", side_effect=run), patch.object(entry, "identity", identity), \
                    patch.object(entry, "validate_inputs"), patch.object(entry, "debugger_target"), \
                    patch.object(entry, "observe_debugger"), patch.object(entry, "STRING_LIMIT", entry.STRING_LIMIT), \
                    patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(adapter.main(), 1)
            report = json.loads((root / "report.json").read_text())
        self.assertNotIn("launchd_session", report)
        self.assertEqual(report["adapter_recheck_error"], "FileNotFoundError")
        self.assertFalse(report["adapter_inputs_unchanged"])

    def test_paravirt_adt_helper_is_bound_and_a_change_to_it_is_detected(self):
        import load_route_a_fileset as fileset_loader

        # route_a_tb371fc_boot builds /pv-io through route_a_macos_adt for
        # --paravirt-pcie, so both the ordinary entry's recorded inputs and
        # this adapter's protected inputs must name that helper.
        helper = (ROOT / "scripts/route_a_macos_adt.py").resolve()
        self.assertIn(helper, platforms.source_files("tb371fc"))
        real_identity, changed = entry.identity, []

        def identity(path):
            record = real_identity(path)
            return dict(record, sha256="0" * 64) if changed and Path(path).resolve() == helper else record

        def run(*_args, **_kwargs):
            changed.append(True)
            return dict(status="qemu_debugger_snapshot_observed", qemu_kernel_entry_executed=True,
                        input_recheck={"unchanged": True})

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            candidate = root / "authored-collection"
            candidate.write_bytes(b"authored adapter invocation fixture")
            output = root / "output"
            output.mkdir()
            arguments = ["--kernel", str(candidate), "--output", str(output),
                         "--loaded-image", "/unused/image", "--loader-report", "/unused/report",
                         "--seed-file", "/unused/seed", "--machine=tb371fc", "--native-gicv3",
                         "--paravirt-pcie"]
            strict = {"metadata": {"load_contract": self.CONTRACT}}
            with patch.object(fileset_loader, "collection", return_value=(strict, [])), \
                    patch.object(entry, "run", side_effect=run), patch.object(entry, "identity", identity), \
                    patch.object(entry, "validate_inputs"), patch.object(entry, "debugger_target"), \
                    patch.object(entry, "observe_debugger"), patch.object(entry, "STRING_LIMIT", entry.STRING_LIMIT), \
                    patch.object(sys, "argv", ["fileset-entry", *arguments]), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(adapter.main(), 1)
            report = json.loads((output / "report.json").read_text())
        self.assertIn(str(helper), [record["path"] for record in report["adapter_inputs"]])
        self.assertFalse(report["adapter_inputs_unchanged"])
        self.assertEqual(report["error"], "collection adapter inputs changed during observation")

    def test_message_buffer_is_read_oldest_first_and_its_header_is_checked(self):
        pointer, header, ring = 0xfffffff007100000, 0xfffffff007200000, 0xfffffff007300ff0
        text = b"first line\nsecond line\n"
        size, write = 0x1800, 5  # wrapped: the oldest byte sits at the write index
        data = bytearray(size)
        data[write:] = (text[:-write].rjust(size - write, b"\0"))
        data[:write] = text[-write:]
        memory = {pointer: header.to_bytes(8, "little"),
                  header: struct.pack("<iiiiQ", adapter.MSGBUF_MAGIC, size, write, 0, ring),
                  ring: bytes(data)}

        class Remote:
            deadline = float("inf")
            requests = []

            def request(self, command):
                at, count = (int(part, 16) for part in command[1:].split(","))
                self.requests.append((at, count))
                base = max(start for start in memory if start <= at)
                return memory[base][at - base:at - base + count].hex()

        remote = Remote()
        read, evidence = adapter.read_message_buffer(remote, pointer, entry.require)
        self.assertEqual(read, text)
        self.assertEqual((evidence["size"], evidence["write_index"], evidence["bytes"]), (size, write, len(text)))
        self.assertEqual(evidence["sha256"], hashlib.sha256(text).hexdigest())
        # Chunks never cross a page and never exceed the fixed chunk size.
        self.assertTrue(all(count <= adapter.MSGBUF_CHUNK and at // 0x1000 == (at + count - 1) // 0x1000
                            for at, count in remote.requests))
        memory[header] = struct.pack("<iiiiQ", 0x1234, size, write, 0, ring)
        with self.assertRaisesRegex(entry.EntryError, "struct msgbuf"):
            adapter.read_message_buffer(Remote(), pointer, entry.require)

    def test_direct_entry_cli_passes_host_budget_and_rejects_invalid_values_before_run(self):
        required = ["--kernel", "/unused/kernel", "--loaded-image", "/unused/image",
                    "--loader-report", "/unused/report", "--output", "/unused/output"]
        for extra, expected in (([], 30), (["--host-tool-timeout", "600"], 600)):
            with self.subTest(extra=extra), patch.object(entry, "run", return_value={"status": "qemu_entry_observed"}) as run, \
                    patch.object(sys, "argv", ["entry", *required, *extra]), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(entry.main(), 0)
                args = run.call_args.args[0]
                self.assertEqual((args.host_tool_timeout, args.timeout), (expected, 10))
        for value in ("0", "600.001", "nan", "inf", "-inf", "invalid"):
            with self.subTest(value=value), patch.object(entry, "run") as run, \
                    patch.object(sys, "argv", ["entry", *required, "--host-tool-timeout=" + value]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                try:
                    entry.main()
                finally:
                    run.assert_not_called()

    def test_native_device_flag_spellings_cannot_disagree_or_coerce_values(self):
        self.assertTrue(entry.native_device_option(SimpleNamespace(tb371fc_native_devices=True)))
        self.assertTrue(entry.native_device_option(SimpleNamespace(native_devices=True)))
        self.assertFalse(entry.native_device_option(SimpleNamespace()))
        for args in (SimpleNamespace(native_devices=True, tb371fc_native_devices=False),
                     SimpleNamespace(native_devices=1),
                     SimpleNamespace(tb371fc_native_devices="yes")):
            with self.subTest(args=args), self.assertRaises(entry.EntryError):
                entry.native_device_option(args)

    def test_board_payload_cannot_escape_the_conservative_mapping(self):
        payload = dict(name="RAMDisk", physical_address=0x95604000, size=0x10000000)
        with self.assertRaisesRegex(entry.EntryError, "exceeds mapped fixture RAM"):
            entry.make_boot_args(self.CONTRACT, 0x90004000, 0x95600000, b"", "-v",
                ram_base=0x80000000, ram_size=0x20000000, stub_limit=0x80090000,
                payloads=[payload])


if __name__ == "__main__":
    unittest.main()
