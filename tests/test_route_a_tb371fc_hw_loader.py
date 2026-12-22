"""Hardware loader packing contracts; a synthetic Mach-O never counts as XNU boot."""
import importlib.util
from pathlib import Path
import shutil
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/route_a_tb371fc_hw_loader"))
import pack
from test_route_a_tb371fc_boot import decode_adt

SPEC = importlib.util.spec_from_file_location("loader_fixture", ROOT / "tests/test_route_a_loader.py")
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)
SEED = bytes(range(256))


class HardwarePayload(unittest.TestCase):
    def setUp(self):
        self.kernel = bytes(FIXTURE.fixture())
        self.payload, self.layout = pack.build_payload(self.kernel, SEED)

    def test_boot_args_describe_only_the_real_ram_block_and_panel(self):
        layout = self.layout
        self.assertEqual(layout["physical_base"], 0xC0004000)
        self.assertEqual(layout["entry_pa"], 0xC0006000)
        boot = self.payload[layout["boot_args_pa"] - layout["physical_base"]:]
        self.assertEqual(len(boot), 0x4000)
        virtual, physical, memory, top = struct.unpack_from("<QQQQ", boot, 8)
        self.assertEqual((virtual, physical), (FIXTURE.BASE, 0xC0004000))
        self.assertEqual(physical + memory, 0xC0000000 + pack.DEFAULT_RAM_SIZE)
        self.assertEqual(top, layout["boot_args_pa"] + 0x4000)
        self.assertEqual(struct.unpack_from("<6Q", boot, 0x28),
                         (0x9C000001, 1, 11776, 2944, 1840, 32))
        self.assertEqual(boot[0x6C:boot.index(b"\0", 0x6C)].decode().split(),
                         ["-v", "debug=0x14e", "-noprogress", "armcpu-skip-gic=1", "vc-text=1"])
        # The image is the kernel's own segments at their link-time offsets.
        self.assertEqual(self.payload[0x2000:0x3000], self.kernel[0x1000:0x2000])

    def test_device_tree_has_no_uart_and_names_the_same_ram(self):
        boot = self.payload[self.layout["boot_args_pa"] - self.layout["physical_base"]:]
        root, used = decode_adt(boot[0x1000:0x1000 + self.layout["adt_bytes"]])
        self.assertEqual(used, self.layout["adt_bytes"])
        chosen = root["children"]["chosen"]["properties"]
        self.assertEqual(struct.unpack("<QQ", chosen["dram-base"] + chosen["dram-size"]),
                         (0xC0000000, pack.DEFAULT_RAM_SIZE))
        # Without it DTrace's sdt_init asserts in ml_unsafe_kernel_text.
        self.assertEqual(chosen["kernel-ctrr-to-be-enabled"], bytes(4))
        self.assertEqual(set(root["children"]["arm-io"]["children"]), {"gic"})
        # Not "lenovo,tb371fc": the board layer must not match on first light.
        self.assertEqual(root["properties"]["compatible"],
                         b"lenovo,tb371fc-first-light\0qcom,sm8250\0")
        self.assertNotIn("serial-device", root["children"]["defaults"]["properties"])
        with self.assertRaises(Exception):  # RAM beyond the real block's end
            pack.build_payload(self.kernel, SEED, ram_size=0x200000000)

    def test_collection_keeps_its_own_placement_and_encoded_fixups(self):
        import test_route_a_fileset_collection as COLLECTION  # needs capstone and numpy
        data = bytes(COLLECTION.fixture())
        payload, layout = pack.build_payload(data, SEED)
        self.assertEqual(payload[:0x5000], data)
        # The one chained pointer stays encoded; XNU's arm_init owns the fixups.
        self.assertEqual(struct.unpack_from("<Q", payload, 0x3000)[0], 0x2000)
        self.assertEqual(layout["entry_pa"], layout["physical_base"] + 0x2000)
        # An arm64e collection cannot run on cores without pointer authentication.
        original = bytearray(data)
        root = COLLECTION.image.header(data)
        for at in (0, *(COLLECTION.image.member(data, root, name).at for name in root.entries)):
            struct.pack_into("<I", original, at + 8, 0xC0000002)
        with self.assertRaisesRegex(Exception, "ordinary-pointer collection"):
            pack.build_payload(bytes(original), SEED)

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc"), "needs the aarch64 GNU toolchain")
    def test_packed_file_is_an_arm64_image_with_a_consistent_descriptor(self):
        image, layout = pack.pack(self.kernel, SEED, "aarch64-linux-gnu-")
        self.assertEqual(image[56:60], b"ARM\x64")
        self.assertEqual(struct.unpack_from("<QQ", image, 16), (len(image), 0xA))
        fields = struct.unpack_from("<8s11Q", image, pack.STUB_SLOT)
        payload = image[pack.STUB_SLOT + pack.DESCRIPTOR_SIZE:]
        self.assertEqual(payload, self.payload)
        self.assertEqual(fields[:7], (b"TBHWLDR1", layout["physical_base"], len(payload),
                                      layout["entry_pa"], layout["boot_args_pa"],
                                      0xC0000000, pack.DEFAULT_RAM_SIZE))
        words = struct.unpack(f"<{len(payload) // 8}Q", payload)
        self.assertEqual(fields[7], sum(words) % 2 ** 64)
        self.assertEqual(fields[8:], (0x9C000000, 11776, 1840, len(image)))


if __name__ == "__main__":
    unittest.main()
