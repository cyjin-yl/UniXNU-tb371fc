"""Hardware loader packing contracts; a synthetic Mach-O never counts as XNU boot."""
import importlib.util
from pathlib import Path
import shutil
import struct
import sys
import unittest
import unittest.mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/route_a_tb371fc_hw_loader"))
sys.path.insert(0, str(ROOT / "scripts/route_a_userspace_init"))
import build_static_macho
import pack
import qemu_check
import verify_static_macho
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

    def test_root_and_trust_cache_follow_boot_args_where_the_device_tree_says(self):
        cache, disk = b"trust cache" * 3, bytes(range(256)) * 32
        payload, layout = pack.build_payload(self.kernel, SEED, trust_cache=cache, ramdisk=disk)
        at = layout["boot_args_pa"] - layout["physical_base"]
        root, _ = decode_adt(payload[at + 0x1000:at + 0x1000 + layout["adt_bytes"]])
        described = root["children"]["chosen"]["children"]["memory-map"]["properties"]
        end = layout["boot_args_pa"] + 0x4000
        for name, data in (("TrustCache", cache), ("RAMDisk", disk)):
            address, size = struct.unpack("<QQ", described[name])
            self.assertEqual((address, size), (end, len(data)))
            start = address - layout["physical_base"]
            self.assertEqual(payload[start:start + size], data)
            end = (address + size + 0x3fff) & -0x4000
        # XNU frees everything above this address.
        self.assertEqual(struct.unpack_from("<Q", payload, at + 0x20)[0], end)
        self.assertEqual(len(payload) % 8, 0)

    def test_load_window_is_above_xnu_and_misses_every_reserved_range(self):
        # A 142 MB collection with a 64 MiB root does not fit below the panel.
        total = 142 * 10 ** 6 + (64 << 20)
        start, end = pack.load_window(total)
        self.assertEqual((start, end), (0x140000000, 0x1F8C00000))
        self.assertIsNone(pack.reserved_overlap(start, end))
        self.assertEqual(pack.reserved_overlap(0x93200000, 0x93200000 + total),
                         (0x9C000000, 0x9E400000))
        with self.assertRaisesRegex(Exception, "reduce --ram-size"):
            pack.load_window(total, 0x138000000)  # would reach the reserved top

    def test_boot_policy_is_declared_only_on_request(self):
        for digest in (None, pack.PLACEHOLDER_MANIFEST_HASH):
            payload, layout = pack.build_payload(self.kernel, SEED, manifest_hash=digest)
            at = layout["boot_args_pa"] - layout["physical_base"] + 0x1000
            chosen = decode_adt(payload[at:at + layout["adt_bytes"]])[0]["children"]["chosen"]
            self.assertEqual(chosen["properties"].get("boot-manifest-hash"), digest)
            self.assertEqual("asmb" in chosen["children"], digest is not None)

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


class OwnedInit(unittest.TestCase):
    def test_each_kernel_gets_its_own_build_version_and_seals(self):
        with unittest.mock.patch.object(build_static_macho, "text_from_object",
                                        return_value=(b"\x1f\x20\x03\xd5" * 4, 16)):
            for name, version in build_static_macho.PLATFORMS.items():
                image, _ = build_static_macho.build(b"", "org.example.init", name)
                facts = verify_static_macho.verify(image, version, "org.example.init")
                self.assertTrue(facts["passed"])
                other = next(v for v in build_static_macho.PLATFORMS.values() if v != version)
                with self.assertRaisesRegex(ValueError, "build version"):
                    verify_static_macho.verify(image, other, "org.example.init")


class PanelText(unittest.TestCase):
    def test_exact_glyphs_become_text_and_anything_else_a_question_mark(self):
        glyphs = {bytes(16): " ", bytes([0x81] * 16): "H", bytes([0x01] * 16): "l"}
        raw = bytearray(qemu_check.HEIGHT * qemu_check.STRIDE)

        def draw(column, row, bits):
            for y in range(16):
                for x in range(8):
                    if bits >> x & 1:
                        at = (row * 16 + y) * qemu_check.STRIDE + (column * 8 + x) * 4
                        raw[at:at + 4] = b"\xff\xff\xff\0"
        for column, bits in ((0, 0x81), (1, 0x01), (3, 0xff)):
            draw(column, 2, bits)
        self.assertEqual(qemu_check.console_text(bytes(raw), glyphs), "Hl ?\n")


if __name__ == "__main__":
    unittest.main()
