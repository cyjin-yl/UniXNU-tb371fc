"""TB371FC firmware input contracts; these tests do not qualify a guest boot."""
from pathlib import Path
import struct
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import probe_route_a_corecrypto as probe
import probe_route_a_qemu_entry as entry
import route_a_tb371fc_boot as board
import route_a_qemu_platform as platforms


def decode_adt(data, cursor=0):
    """Decode emitted bytes independently of the ADT construction helper."""
    property_count, child_count = struct.unpack_from("<II", data, cursor)
    cursor += 8
    properties = {}
    for _ in range(property_count):
        name, size = struct.unpack_from("<32sI", data, cursor)
        cursor += 36
        name = name.split(b"\0", 1)[0].decode("ascii")
        if name in properties or cursor + size > len(data):
            raise ValueError("duplicate property or truncated ADT")
        properties[name] = data[cursor:cursor + size]
        cursor += (size + 3) & ~3
    children = {}
    for _ in range(child_count):
        child, cursor = decode_adt(data, cursor)
        name = child["properties"]["name"].rstrip(b"\0").decode("ascii")
        if name in children:
            raise ValueError("duplicate child")
        children[name] = child
    return {"properties": properties, "children": children}, cursor


class TB371FCDeviceTree(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(256))
        self.encoded = board.make_adt(self.seed)
        self.root, consumed = decode_adt(self.encoded)
        self.assertEqual(consumed, len(self.encoded))
        self.nodes = self.root["children"]

    def test_ram_entropy_and_identity_are_encoded_in_the_tree(self):
        props = self.nodes["chosen"]["properties"]
        self.assertEqual(struct.unpack("<Q", props["dram-base"]), (0x80000000,))
        self.assertEqual(struct.unpack("<Q", props["dram-size"]), (0x20000000,))
        self.assertEqual(props["random-seed"], self.seed)
        self.assertEqual(props["crypto-hash-method"], b"sha2-384\0")
        self.assertEqual(props["amfi-only-platform-code"], struct.pack("<I", 1))
        self.assertEqual(self.root["properties"]["compatible"],
                         b"lenovo,tb371fc\0qcom,sm8250\0")
        self.assertEqual(set(self.nodes["chosen"]["children"]),
                         {"memory-map", "manifest-properties"})

    def test_only_boot_primary_is_advertised_with_actual_counter_frequency(self):
        cpus = self.nodes["cpus"]["children"]
        self.assertEqual(set(cpus), {"cpu0"})
        primary = cpus["cpu0"]["properties"]
        self.assertEqual(primary["compatible"], b"arm,cortex-a55\0")
        self.assertEqual(primary["state"], b"running\0")
        self.assertEqual(struct.unpack("<I", primary["reg"]), (0,))
        self.assertEqual(struct.unpack("<I", primary["timebase-frequency"]), (19200000,))

    def test_gic_and_geni_map_to_the_sm8250_addresses(self):
        armio = self.nodes["arm-io"]
        bus, physical, length = struct.unpack("<3Q", armio["properties"]["ranges"])
        self.assertEqual((bus, physical, length), (0, 0x00100000, 0x17F00000))
        self.assertNotEqual(physical, 0, "XNU rejects a zero SoC base during machine identification")
        intc = armio["children"]["intc"]["properties"]
        self.assertEqual(intc["compatible"], b"arm,gic-v3\0")
        distributor, dist_size, redistributors, redist_size = struct.unpack("<4Q", intc["reg"])
        self.assertEqual((physical + distributor - bus, dist_size), (0x17A00000, 0x10000))
        self.assertEqual((physical + redistributors - bus, redist_size), (0x17A60000, 0x100000))
        self.assertEqual(struct.unpack("<Q", intc["redistributor-stride"]), (0x20000,))
        self.assertLessEqual(redistributors + redist_size, bus + length)
        uart = armio["children"]["uart"]["properties"]
        self.assertEqual(uart["compatible"], b"qcom,geni-debug-uart\0")
        offset, size = struct.unpack("<2Q", uart["reg"])
        self.assertEqual((physical + offset - bus, size), (0x00A90000, 0x4000))
        self.assertNotIn("serial-device", self.nodes["defaults"]["properties"])

    def test_wrong_entropy_length_is_rejected(self):
        for size in (0, 255, 257):
            with self.subTest(size=size), self.assertRaises(entry.EntryError):
                board.make_adt(bytes(size))

    def test_the_tablet_gets_vnodes_for_its_memory(self):
        self.assertNotIn("kern.maxvnodes", self.nodes["defaults"]["properties"])
        for ram_size, vnodes in ((0x120000000, 74752), (0x8000000, 3072)):
            root, _ = decode_adt(board.make_adt(self.seed, native_gicv3=True, ram_size=ram_size, hardware_ram_base=0xC0000000))
            self.assertEqual(root["children"]["defaults"]["properties"]["kern.maxvnodes"], struct.pack("<I", vnodes))

    def test_native_profile_binds_console_and_gic_without_changing_ram(self):
        encoded = board.make_adt(self.seed, native_gicv3=True, native_devices=True)
        root, consumed = decode_adt(encoded)
        self.assertEqual(consumed, len(encoded))
        nodes = root["children"]
        uart = nodes["arm-io"]["children"]["uart"]["properties"]
        phandle = nodes["defaults"]["properties"]["serial-device"]
        self.assertEqual(phandle, struct.pack("<I", 1))
        self.assertEqual(uart["AAPL,phandle"], phandle)
        self.assertEqual(uart["reg"], self.nodes["arm-io"]["children"]["uart"]["properties"]["reg"])
        self.assertNotIn("intc", nodes["arm-io"]["children"])
        gic = nodes["arm-io"]["children"]["gic"]["properties"]
        self.assertEqual(gic["interrupt-controller"], b"master\0")
        self.assertEqual(gic["reg"], self.nodes["arm-io"]["children"]["intc"]["properties"]["reg"])
        self.assertEqual(nodes["chosen"]["properties"]["kernel-ctrr-to-be-enabled"], struct.pack("<I", 0))
        self.assertNotIn("kernel-ctrr-to-be-enabled", self.nodes["chosen"]["properties"])
        for name in ("dram-base", "dram-size", "random-seed", "amfi-only-platform-code"):
            self.assertEqual(nodes["chosen"]["properties"][name], self.nodes["chosen"]["properties"][name])

    def test_board_references_and_paravirt_pcie_are_explicit_tb371fc_options(self):
        profile = platforms.select("tb371fc", native_gicv3=True, board_references=True, paravirt_pcie=True)
        self.assertEqual(profile["qemu_args"][1].split(","), [
            *board.MACHINE.split(","), *platforms.BOARD_REFERENCE_OPTIONS, "paravirt-pcie=on"])
        self.assertEqual(platforms.select("tb371fc")["qemu_args"][1], board.MACHINE)
        encoded = platforms.make_adt(profile, self.seed)
        root, consumed = decode_adt(encoded)
        self.assertEqual(consumed, len(encoded))
        lane = root["children"]["pv-io"]["children"]
        self.assertEqual(set(lane), {"gic", "pcie"})
        self.assertEqual(lane["gic"]["properties"]["interrupt-controller"], b"pv-msi\0")
        self.assertNotIn("InterruptControllerName", lane["gic"]["properties"])
        self.assertNotIn("pv-io", self.nodes)
        with self.assertRaisesRegex(ValueError, "native GICv3"):
            platforms.select("tb371fc", paravirt_pcie=True)
        # An endpoint rides only on the lane, at its fixed slot.
        endpoint = platforms.select("tb371fc", native_gicv3=True, paravirt_pcie=True, pcie_endpoint="edu")
        self.assertEqual(endpoint["qemu_args"][-2:], ["-device", "edu,addr=01.0"])
        self.assertEqual(endpoint["pcie_endpoint"], "edu")
        with self.assertRaisesRegex(ValueError, "needs the paravirt PCIe lane"):
            platforms.select("tb371fc", native_gicv3=True, pcie_endpoint="edu")
        with self.assertRaisesRegex(ValueError, "unsupported paravirt PCIe endpoint"):
            platforms.select("tb371fc", native_gicv3=True, paravirt_pcie=True, pcie_endpoint="virtio-gpu")
        with self.assertRaisesRegex(ValueError, "requires --machine tb371fc"):
            platforms.select("virt", board_references=True)
        with self.assertRaisesRegex(ValueError, "explicit boolean"):
            platforms.select("tb371fc", board_references=1)

    def test_payload_descriptors_survive_shared_profile_and_binary_encoding(self):
        descriptors = [("TrustCache", struct.pack("<QQ", 0x95c04000, 0x1000)),
                       ("RAMDisk", struct.pack("<QQ", 0x95c08000, 0x4000000))]
        encoded = platforms.make_adt(platforms.select("tb371fc", native_devices=True), self.seed,
                                     memory_map=descriptors)
        root, consumed = decode_adt(encoded)
        self.assertEqual(consumed, len(encoded))
        actual = root["children"]["chosen"]["children"]["memory-map"]["properties"]
        for name, value in descriptors:
            self.assertEqual(actual[name], value)
        with self.assertRaisesRegex(ValueError, "require --machine tb371fc"):
            platforms.make_adt(platforms.select("virt", native_devices=True), self.seed)


class TB371FCBootArgs(unittest.TestCase):
    CONTRACT = {"virtual_base": 0xFFFFFFF007004000,
                "memory_span": 0x01800000, "entry_offset": 0x2000}

    def boot(self, physical=0x90004000, args=0x92000000, **overrides):
        options = {"ram_base": 0x80000000, "ram_size": 0x20000000,
                   "stub_limit": 0x80090000, **overrides}
        adt = board.make_adt(bytes(range(256)))
        return entry.make_boot_args(self.CONTRACT, physical, args, adt,
                                    "-v serial=3 debug=0x14e", **options)

    def test_abi_fields_and_adt_pointer_use_tb371fc_ram(self):
        boot, layout = self.boot()
        self.assertEqual(len(boot), 0x4000)
        self.assertEqual(struct.unpack_from("<HH4xQQQQ", boot),
                         (2, 2, 0xFFFFFFF007004000, 0x90004000, 0x0FFFC000, 0x92004000))
        self.assertEqual(struct.unpack_from("<Q", boot, 0x478), (0x0FFFC000,))
        tree_va, tree_size = struct.unpack_from("<QI", boot, 0x60)
        self.assertEqual(tree_va, 0xFFFFFFF009001000)
        encoded = board.make_adt(bytes(range(256)))
        self.assertEqual(tree_size, len(encoded))
        self.assertEqual(boot[0x1000:0x1000 + tree_size], encoded)
        self.assertEqual(boot[0x6C:].split(b"\0", 1)[0], b"-v serial=3 debug=0x14e")
        self.assertEqual(layout["entry_pa"], 0x90006000)
        self.assertEqual(layout["device_tree_pa"], 0x92001000)
        self.assertEqual(layout["bootstrap_prefix_start"], 0x90000000)
        self.assertEqual(layout["conservative_bootstrap_mapped_end"], 0x9FE00000)
        self.assertLessEqual(layout["top_of_kernel_data"], layout["conservative_bootstrap_mapped_end"])

    def test_virt_defaults_keep_the_previous_address_translation(self):
        boot, layout = entry.make_boot_args(self.CONTRACT, 0x50004000, 0x52000000, b"adt", "-v")
        self.assertEqual(struct.unpack_from("<HH4xQQQQ", boot),
                         (2, 2, 0xFFFFFFF007004000, 0x50004000, 0x0FFFC000, 0x52004000))
        self.assertEqual((layout["ram_base"], layout["ram_size"]), (0x40000000, 0x20000000))
        self.assertEqual(struct.unpack_from("<QI", boot, 0x60), (0xFFFFFFF009001000, 3))

    def test_board_addresses_are_rejected_without_board_ram(self):
        with self.assertRaisesRegex(entry.EntryError, "physical base is outside"):
            entry.make_boot_args(self.CONTRACT, 0x90004000, 0x92000000, b"", "")

    def test_low_bits_and_reserved_trampoline_are_not_overlapped(self):
        with self.assertRaisesRegex(entry.EntryError, "identical low 21 bits"):
            self.boot(physical=0x90000000)
        with self.assertRaisesRegex(entry.EntryError, "kernel overlaps"):
            self.boot(physical=0x80004000)

    def test_boot_args_cannot_overlap_kernel_or_escape_initial_mapping(self):
        for args, reason in ((0x91000000, "follow the complete kernel"),
                             (0x92000001, "16 KiB aligned"),
                             (0xA0000000, "exceeds fixture RAM"),
                             (0x9FE00000, "conservative initial block mapping")):
            with self.subTest(args=hex(args)), self.assertRaisesRegex(entry.EntryError, reason):
                self.boot(args=args)

    def test_invalid_ram_intervals_and_trampoline_limit_are_rejected(self):
        for changes in ({"ram_size": 0}, {"ram_size": -1}, {"ram_base": -1},
                        {"ram_size": 1 << 64}, {"stub_limit": 0x70090000},
                        {"stub_limit": 0xA0010000}):
            with self.subTest(changes=changes), self.assertRaises(entry.EntryError):
                self.boot(**changes)


class RuntimeMachineSelection(unittest.TestCase):
    def test_tb371fc_profile_keeps_board_cpu_topology_and_source_directory(self):
        profile = probe.runtime_platform("tb371fc")
        self.assertEqual(profile["qemu_args"],
                         ["-M", "tb371fc,kernel-load-base=0x80000000", "-smp", "8"])
        self.assertNotIn("-cpu", profile["qemu_args"])
        self.assertEqual((profile["modeled_cpus"], profile["boot_cpus"]), (8, 1))
        self.assertEqual(profile["counter_frequency"], 19200000)
        self.assertEqual(profile["sources"], ROOT / "scripts/route_a_tb371fc_entry")
        self.assertEqual((profile["physical_base"], profile["boot_args_pa"]), (0x90004000, 0x92000000))
        self.assertEqual((profile["stub_base"], profile["stub_limit"]), (0x80080000, 0x80090000))

    def test_virt_profile_and_unknown_machine(self):
        profile = probe.runtime_platform("virt")
        self.assertEqual(profile["qemu_args"],
                         ["-M", "virt,virtualization=off,secure=off,gic-version=3",
                          "-cpu", "cortex-a76", "-smp", "1"])
        self.assertEqual(profile["counter_frequency"], 62500000)
        self.assertEqual(profile["sources"], ROOT / "scripts/route_a_qemu_entry")
        with self.assertRaises(probe.build.BuildError):
            probe.runtime_platform("tb371fc,unreviewed-property=on")

    def test_boot_el_is_observed_separately_from_kernel_entry_el(self):
        serial = ("ENTRY-PROBE: BootEL=0x0000000000000008\r\n"
                  "ENTRY-PROBE: CurrentEL=0x0000000000000004\r\n"
                  "ENTRY-PROBE: CNTFRQ=0x000000000124f800\r\n")
        summary = entry.exception_summary("", serial, {}, b"", {})
        self.assertEqual((summary["BootEL"], summary["CurrentEL"], summary["CNTFRQ"]),
                         (8, 4, 19200000))
        without_boot = entry.exception_summary("", serial.split("\r\n", 1)[1], {}, b"", {})
        self.assertNotIn("BootEL", without_boot)


if __name__ == "__main__":
    unittest.main()
