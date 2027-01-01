"""Hardware loader packing contracts; a synthetic Mach-O never counts as XNU boot."""
import importlib.util
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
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
        self.assertEqual(len(boot), pack.platforms.HW_BOOT_BYTES)
        virtual, physical, memory, top = struct.unpack_from("<QQQQ", boot, 8)
        self.assertEqual((virtual, physical), (FIXTURE.BASE, 0xC0004000))
        self.assertEqual(physical + memory, 0xC0000000 + pack.DEFAULT_RAM_SIZE)
        self.assertEqual(top, layout["boot_args_pa"] + pack.platforms.HW_BOOT_BYTES)
        self.assertEqual(struct.unpack_from("<6Q", boot, 0x28),
                         (0x9C000001, 1, 11776, 2944, 1840, 32))
        self.assertEqual(boot[0x6C:boot.index(b"\0", 0x6C)].decode().split(),
                         ["-v", "debug=0x14e", "-noprogress", "sched_preemption_disable_debug_mode=0",
                          "armcpu-skip-gic=1", "vc-text=1"])
        # The image is the kernel's own segments at their link-time offsets.
        self.assertEqual(self.payload[0x2000:0x3000], self.kernel[0x1000:0x2000])

    def test_device_tree_has_no_uart_and_names_the_same_ram(self):
        boot = self.payload[self.layout["boot_args_pa"] - self.layout["physical_base"]:]
        root, used = decode_adt(boot[0x1000:0x1000 + self.layout["adt_bytes"]])
        self.assertEqual(used, self.layout["adt_bytes"])
        chosen = root["children"]["chosen"]["properties"]
        self.assertEqual(struct.unpack("<QQ", chosen["dram-base"] + chosen["dram-size"]),
                         (0x80000000, 0x40000000 + pack.DEFAULT_RAM_SIZE))  # the DSPs' memory is DRAM as well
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
        end = layout["boot_args_pa"] + pack.platforms.HW_BOOT_BYTES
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
        # Phase 2A >140 MiB collection with 640 MiB XNU RAM skips the 32 MiB [0xe8000000, 0xea000000) gap.
        self.assertEqual(pack.load_window(145 * 10 ** 6, 0x28000000), (0x100000000, 0x1F8C00000))

    def test_device_tree_names_every_processor_by_its_affinity(self):
        at = self.layout["boot_args_pa"] - self.layout["physical_base"] + 0x1000
        cpus = decode_adt(self.payload[at:at + self.layout["adt_bytes"]])[0]["children"]["cpus"]["children"]
        self.assertEqual({name: struct.unpack("<I", cpu["properties"]["reg"])[0] for name, cpu in cpus.items()},
                         {"cpu%d" % index: index << 8 for index in range(8)})
        self.assertEqual([name for name, cpu in cpus.items() if cpu["properties"]["state"] == b"running\0"], ["cpu0"])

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


class ProgressBands(unittest.TestCase):
    def test_chunk_coverage_and_stage_completion(self):
        # Compile the production scheduling functions, recording their drawing,
        # watchdog and log calls without executing EL1 register accesses on the host.
        source = (pack.HERE / "loader.c").read_text()
        declarations = source[:source.index("static int add_overflow(")]
        functions = source[source.index("static void mark("):source.index("static void copy(")]
        harness = r"""
#include <assert.h>
static u64 next, feeds, paints, logs, expected;
static void watchdog(const struct descriptor *d) { feeds++; }
static void log_stage(const struct descriptor *d, u32 stage) {
    assert(stage == expected);
    logs++;
}
static void band(const struct descriptor *d, u32 stage, u32 colour) {
    assert(stage == expected);
    paints++;
}
static void rectangle(const struct descriptor *d, u64 left, u64 right,
                      u64 top, u64 rows, u32 colour) {
    assert(top == expected * BAND_ROWS && rows == BAND_ROWS);
    assert(left == next && right >= left && right <= d->fb_stride / 4);
    next = right;
}
"""
        checks = r"""
int main(void) {
    const u64 sizes[] = {8, CHUNK - 8, CHUNK, CHUNK + 8, 3 * CHUNK + 24};
    const u64 widths[] = {1, 7, 2944};
    for (u32 i = 0; i < sizeof(sizes) / sizeof(*sizes); i++) {
        for (u32 j = 0; j < sizeof(widths) / sizeof(*widths); j++) {
            struct descriptor d = {.size = sizes[i], .fb_stride = 4 * widths[j]};
            for (expected = ENTERED; expected <= FAILED; expected++) {
                next = feeds = paints = logs = 0;
                int fills = expected == COPIED || expected == VERIFIED;
                if (fills) {
                    for (u64 at = 0; at < d.size; at += CHUNK) {
                        u64 step = d.size - at < CHUNK ? d.size - at : CHUNK;
                        progress(&d, expected, at, step, 0);
                    }
                    assert(next == widths[j] && logs == 0);
                }
                mark(&d, expected, 0);
                assert(paints == !fills && logs == 1);
                assert(feeds == 1 + (fills ? (d.size + CHUNK - 1) / CHUNK : 0));
            }
        }
    }
    struct descriptor large = {.size = ~7UL, .fb_stride = 11776};
    expected = COPIED;
    paints = 0;
    mark(&large, expected, 0);
    assert(paints == 1);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "progress"
            subprocess.run(["cc", "-std=c11", "-O2", "-x", "c", "-", "-o", str(binary)],
                           input=declarations + harness + functions + checks, text=True, check=True)
            subprocess.run([binary], check=True)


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

    def test_incomplete_monitor_sample_does_not_publish_a_prompt(self):
        glyphs = {bytes(16): " ", bytes([1] * 16): "#"}
        raw = bytearray(qemu_check.HEIGHT * qemu_check.STRIDE)
        for y in range(qemu_check.GLYPH_HEIGHT):
            raw[y * qemu_check.STRIDE] = 1
        known = {}
        self.assertEqual(qemu_check.console_text(memoryview(raw)[:-4], glyphs, known), "")
        self.assertEqual(qemu_check.console_text(raw, glyphs, known), "#\n")


class UfsRootHardwareLoader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kernel = bytes(FIXTURE.fixture())

    @staticmethod
    def make_vroot(block_count, generation=1):
        header = bytearray(160)
        header[:8] = b"VROOT01\0"
        struct.pack_into("<4I", header, 8, 1, 160, 4096, 0)
        struct.pack_into("<2Q", header, 24, block_count * 4096, block_count)
        struct.pack_into("<Q", header, 152, generation)
        return bytes(header) + bytes(384) + bytes(block_count * 32)

    def test_ufs_root_packs_owner_manifest_without_ramdisk_and_fits_tablet_load_window(self):
        cache = b"trust cache" * 3
        manifest = self.make_vroot(16384, generation=2)
        payload, layout = pack.build_payload(self.kernel, SEED, trust_cache=cache,
                                             owner_manifest=manifest, ufs_root=True)
        self.assertEqual(layout["root_medium"], "ufs")
        self.assertIn("native-ufs-apfs-root=1", layout["command_line"])
        self.assertIn("rd=ufs0", layout["command_line"])
        self.assertEqual(layout["ufs_owner_manifest"]["image_bytes"], 64 << 20)
        self.assertEqual(layout["ufs_owner_manifest"]["block_count"], 16384)
        at = layout["boot_args_pa"] - layout["physical_base"]
        root, _ = decode_adt(payload[at + 0x1000:at + 0x1000 + layout["adt_bytes"]])
        # UFS transport selectedBoard() requires exact "lenovo,tb371fc" + "qcom,sm8250" root compatible.
        self.assertEqual(root["properties"]["compatible"], b"lenovo,tb371fc\0qcom,sm8250\0")
        # Default non-UFS payload keeps safe "lenovo,tb371fc-first-light" compatible.
        default_payload, default_layout = pack.build_payload(self.kernel, SEED)
        dat = default_layout["boot_args_pa"] - default_layout["physical_base"]
        default_root, _ = decode_adt(default_payload[dat + 0x1000:dat + 0x1000 + default_layout["adt_bytes"]])
        self.assertEqual(default_root["properties"]["compatible"], b"lenovo,tb371fc-first-light\0qcom,sm8250\0")
        described = root["children"]["chosen"]["children"]["memory-map"]["properties"]
        self.assertIn("TrustCache", described)
        self.assertIn("OwnerRootManifest", described)
        self.assertNotIn("RAMDisk", described)
        # A 2.3 GiB UFS root OwnerRootManifest (~18.4 MiB) + 150 MiB kernel fits tablet load_window.
        manifest_2300m = 544 + ((2300 << 20) // 4096) * 32
        start, end = pack.load_window(150 * 10 ** 6 + manifest_2300m)
        self.assertIsNone(pack.reserved_overlap(start, end))

    def test_ufs_root_rejects_ramdisk_conflict_and_invalid_manifest(self):
        manifest = self.make_vroot(64)
        with self.assertRaisesRegex(Exception, "cannot be combined"):
            pack.build_payload(self.kernel, SEED, ramdisk=bytes(4096), owner_manifest=manifest, ufs_root=True)
        with self.assertRaisesRegex(Exception, "RAM disk or a --ufs-root"):
            pack.build_payload(self.kernel, SEED, owner_manifest=manifest, ufs_root=False)
        with self.assertRaisesRegex(Exception, "VROOT01"):
            pack.build_payload(self.kernel, SEED, owner_manifest=b"BAD!" * 200, ufs_root=True)
        with self.assertRaisesRegex(Exception, "hash table length"):
            pack.build_payload(self.kernel, SEED, owner_manifest=manifest[:-32], ufs_root=True)

    def test_ufs_normal_boot_scripts_and_qemu_ufs_lun0_argv(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "make_launchd_root",
            Path(__file__).resolve().parents[1] / "scripts/route_a_tb371fc_hw_loader/make_launchd_root.py",
        )
        mlr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mlr)
        self.assertEqual(mlr.root_scripts_for_medium("ram"), mlr.RAM_ROOT_SCRIPTS)
        self.assertEqual(mlr.root_scripts_for_medium("ufs"), mlr.UFS_ROOT_SCRIPTS)
        self.assertEqual(mlr.root_scripts_for_medium("sdcc2"), mlr.UFS_ROOT_SCRIPTS)
        hw_dir = Path(__file__).resolve().parents[1] / "scripts/route_a_tb371fc_hw_loader"
        for script_name in mlr.UFS_ROOT_SCRIPTS.values():
            script_path = hw_dir / script_name
            self.assertTrue(script_path.is_file())
            subprocess.run(["bash", "-n", str(script_path)], check=True)
        argv = qemu_check.build_qemu_argv(
            "qemu-system-aarch64", 0x140000000, 4096, Path("/tmp/xnu.img"), Path("/tmp/out"),
            ufs_lun0=Path("/tmp/root.raw"),
        )
        self.assertIn("ufs-embedded-ref-clock=on", argv[2])
        self.assertIn("if=none,id=ufs0,file=/tmp/root.raw,format=raw,readonly=on", argv)
        self.assertIn("scsi-hd,drive=ufs0,bus=ufs-bus.0,lun=0,logical_block_size=4096,physical_block_size=4096", argv)


    def test_sdcc2_normal_boot(self):
        guid = "5CD1555B-A220-45AD-B220-EF2D4E99CCD1"
        manifest = bytearray(self.make_vroot(1024))
        manifest[40:56] = bytes.fromhex(guid.replace("-", ""))
        options = dict(sd_root=True, owner_manifest=bytes(manifest), boot_uuid=guid)
        for value in (guid.lower(), "boot-uuid"):
            payload, layout = pack.build_payload(self.kernel, SEED, sd_part_guid=value, **options)
            self.assertEqual(layout["root_medium"], "sdcc2")
            tokens = layout["command_line"].split()
            self.assertIn("rootdev=sd0", tokens)
            self.assertIn("root-transport=sdcc2", tokens)
            self.assertFalse(any(t.startswith("rd=") for t in tokens))
            at = layout["boot_args_pa"] - layout["physical_base"] + 0x1000
            tree, _ = decode_adt(payload[at:at + layout["adt_bytes"]])
            chosen = tree["children"]["chosen"]
            self.assertEqual(chosen["properties"]["sd-root-part-guid"], guid.encode() + b"\0")
            self.assertNotIn("RAMDisk", chosen["children"]["memory-map"]["properties"])
            self.assertEqual(tree["properties"]["compatible"], b"lenovo,tb371fc\0qcom,sm8250\0")
        fl_payload, fl_layout = pack.build_payload(self.kernel, SEED, sd_part_guid=guid, first_light=True, **options)
        fl_at = fl_layout["boot_args_pa"] - fl_layout["physical_base"] + 0x1000
        fl_tree, _ = decode_adt(fl_payload[fl_at:fl_at + fl_layout["adt_bytes"]])
        self.assertEqual(fl_tree["properties"]["compatible"], b"lenovo,tb371fc-first-light\0qcom,sm8250\0")
        _, layout = pack.build_payload(self.kernel, SEED, sd_part_guid=guid, sd_lba_range="300008:8192", **options)
        self.assertIn("sd-root-lba=300008:8192", layout["command_line"].split())
        # 1024 blocks of a hash table are for a root of up to 1023 * 128 blocks
        _, layout = pack.build_payload(self.kernel, SEED, sd_part_guid=guid, sd_lba_range="300008:1056768", sd_hash_table=True, **options)
        self.assertIn("sd-root-lba=300008:1056768", layout["command_line"].split())
        for extra in (dict(sd_lba_range="300008:8192", sd_hash_table=True), dict(sd_lba_range="300008:2105344", sd_hash_table=True),
                      dict(sd_lba_range="300008:1056768"), dict(sd_hash_table=True), dict(sd_lba_range="300008:8191"), dict(sd_lba_range="300001:8192"), dict(sd_lba_range="x"),
                      dict(command_line="sd-root-lba=300008:8192"),
                      dict(sd_part_guid=None), dict(boot_uuid=None, sd_part_guid="boot-uuid"),
                      dict(boot_uuid=guid.replace("5C", "6C")), dict(owner_manifest=self.make_vroot(1024)),
                      dict(ufs_root=True), dict(ramdisk=b"x"), dict(owner_manifest=None),
                      dict(owner_manifest=self.make_vroot(16)), dict(command_line="rd=md0"),
                      dict(command_line="rootdev=sd0 rootdev=ufs0"), dict(command_line="root-transport=ufs"),
                      dict(command_line="sd-root-part-guid=" + guid.replace("5C", "6C")),
                      dict(command_line="native-ufs-apfs-root=1")):
            with self.subTest(extra=list(extra)), self.assertRaises(pack.entry.EntryError):
                pack.build_payload(self.kernel, SEED, **(options | {"sd_part_guid": guid} | extra))

    def test_ufs_normal_boot_and_gpt_part_guid_flags(self):
        manifest = self.make_vroot(64)
        guid = "5CD1555B-A220-45AD-B220-EF2D4E99CCD1"
        payload, layout = pack.build_payload(
            self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
            ufs_normal_boot=True, ufs_part_guid=guid,
        )
        self.assertTrue(layout["ufs_normal_boot"])
        self.assertEqual(layout["ufs_part_guid"], guid)
        self.assertIn("rootdev=ufs0", layout["command_line"])
        self.assertNotIn("rd=", layout["command_line"])
        self.assertIn(f"ufs-root-part-guid={guid}", layout["command_line"])
        at = layout["boot_args_pa"] - layout["physical_base"]
        root, _ = decode_adt(payload[at + 0x1000:at + 0x1000 + layout["adt_bytes"]])
        self.assertEqual(root["children"]["chosen"]["properties"]["ufs-root-part-guid"], guid.encode() + b"\0")
        self.assertEqual(root["properties"]["compatible"], b"lenovo,tb371fc\0qcom,sm8250\0")
        # Frozen Stage 6A UFS transport selectedBoard() requires lenovo,tb371fc even when --first-light is set.
        fl_payload, fl_layout = pack.build_payload(
            self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
            ufs_normal_boot=True, ufs_part_guid=guid, first_light=True,
        )
        fl_at = fl_layout["boot_args_pa"] - fl_layout["physical_base"]
        fl_root, _ = decode_adt(fl_payload[fl_at + 0x1000:fl_at + 0x1000 + fl_layout["adt_bytes"]])
        self.assertEqual(fl_root["properties"]["compatible"], b"lenovo,tb371fc\0qcom,sm8250\0")
        with self.assertRaisesRegex(Exception, "requires --ufs-root"):
            pack.build_payload(self.kernel, SEED, ufs_normal_boot=True)

    def test_ufs_part_guid_cmdline_canonicalization_and_fail_closed(self):
        manifest = self.make_vroot(64)
        upper = "5CD1555B-A220-45AD-B220-EF2D4E99CCD1"
        lower = upper.lower()
        mixed = "5Cd1555b-A220-45aD-b220-Ef2d4E99cCd1"
        other = "66666666-7777-8888-9999-AAAAAAAAAAAA"

        # Lowercase and mixed-case ufs-root-part-guid= in --command-line WITH --ufs-part-guid
        for raw_cmdline_guid, flag_guid in ((lower, upper), (mixed, lower), (lower, mixed)):
            payload, layout = pack.build_payload(
                self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
                ufs_normal_boot=True, ufs_part_guid=flag_guid,
                command_line=f"-v ufs-root-part-guid={raw_cmdline_guid}",
            )
            tokens = layout["command_line"].split()
            self.assertEqual(tokens.count(f"ufs-root-part-guid={upper}"), 1)
            self.assertNotIn(f"ufs-root-part-guid={raw_cmdline_guid}", tokens)
            self.assertEqual(layout["ufs_part_guid"], upper)
            at = layout["boot_args_pa"] - layout["physical_base"]
            root, _ = decode_adt(payload[at + 0x1000:at + 0x1000 + layout["adt_bytes"]])
            self.assertEqual(root["children"]["chosen"]["properties"]["ufs-root-part-guid"], upper.encode() + b"\0")

        # Lowercase and mixed-case ufs-root-part-guid= in --command-line WITHOUT --ufs-part-guid
        for raw_cmdline_guid in (lower, mixed):
            payload, layout = pack.build_payload(
                self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
                ufs_normal_boot=True,
                command_line=f"ufs-root-part-guid={raw_cmdline_guid} -v",
            )
            tokens = layout["command_line"].split()
            self.assertEqual(tokens.count(f"ufs-root-part-guid={upper}"), 1)
            self.assertNotIn(f"ufs-root-part-guid={raw_cmdline_guid}", tokens)
            self.assertEqual(layout["ufs_part_guid"], upper)
            at = layout["boot_args_pa"] - layout["physical_base"]
            root, _ = decode_adt(payload[at + 0x1000:at + 0x1000 + layout["adt_bytes"]])
            self.assertEqual(root["children"]["chosen"]["properties"]["ufs-root-part-guid"], upper.encode() + b"\0")

        # Documented ufs-root-part-guid=boot-uuid alias resolves against --boot-uuid and preserves alias
        payload, layout = pack.build_payload(
            self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
            ufs_normal_boot=True, boot_uuid=upper,
            command_line="-v ufs-root-part-guid=boot-uuid",
        )
        self.assertIn("ufs-root-part-guid=boot-uuid", layout["command_line"].split())
        self.assertEqual(layout["ufs_part_guid"], upper)
        at = layout["boot_args_pa"] - layout["physical_base"]
        root, _ = decode_adt(payload[at + 0x1000:at + 0x1000 + layout["adt_bytes"]])
        self.assertEqual(root["children"]["chosen"]["properties"]["ufs-root-part-guid"], upper.encode() + b"\0")
        self.assertEqual(root["children"]["chosen"]["properties"]["boot-uuid"], upper.encode() + b"\0")

        # ufs-root-part-guid=boot-uuid with matching --ufs-part-guid succeeds; conflicting or missing --boot-uuid fails
        payload2, layout2 = pack.build_payload(
            self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
            ufs_normal_boot=True, boot_uuid=upper, ufs_part_guid=lower,
            command_line="-v ufs-root-part-guid=boot-uuid",
        )
        self.assertIn("ufs-root-part-guid=boot-uuid", layout2["command_line"].split())
        self.assertEqual(layout2["ufs_part_guid"], upper)
        with self.assertRaisesRegex(Exception, "requires --boot-uuid"):
            pack.build_payload(
                self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
                ufs_normal_boot=True, command_line="-v ufs-root-part-guid=boot-uuid",
            )
        with self.assertRaisesRegex(Exception, "conflicts"):
            pack.build_payload(
                self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
                ufs_normal_boot=True, boot_uuid=upper, ufs_part_guid=other,
                command_line="-v ufs-root-part-guid=boot-uuid",
            )

        # Mismatched GUID between --command-line and --ufs-part-guid fails closed
        with self.assertRaisesRegex(Exception, "conflicts"):
            pack.build_payload(
                self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
                ufs_normal_boot=True, ufs_part_guid=upper,
                command_line=f"-v ufs-root-part-guid={other.lower()}",
            )

        # Conflicting duplicate ufs-root-part-guid= entries in --command-line fail closed
        with self.assertRaisesRegex(Exception, "conflicting"):
            pack.build_payload(
                self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
                ufs_normal_boot=True,
                command_line=f"-v ufs-root-part-guid={lower} ufs-root-part-guid={other.lower()}",
            )

        # Malformed, empty, bare, non-hyphenated, braced, or all-zero GUIDs fail closed
        for bad_cmdline in (
            "-v ufs-root-part-guid=not-a-guid",
            "-v ufs-root-part-guid=",
            "-v ufs-root-part-guid",
            "-v ufs-root-part-guid=5cd1555ba22045adb220ef2d4e99ccd1",
            "-v ufs-root-part-guid={5cd1555b-a220-45ad-b220-ef2d4e99ccd1}",
            "-v ufs-root-part-guid=00000000-0000-0000-0000-000000000000",
        ):
            with self.assertRaises(Exception, msg=f"should reject {bad_cmdline!r}"):
                pack.build_payload(
                    self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
                    ufs_normal_boot=True, command_line=bad_cmdline,
                )

        for bad_flag in (
            "not-a-guid",
            "5cd1555ba22045adb220ef2d4e99ccd1",
            "{5cd1555b-a220-45ad-b220-ef2d4e99ccd1}",
            "00000000-0000-0000-0000-000000000000",
        ):
            with self.assertRaises(Exception, msg=f"should reject --ufs-part-guid={bad_flag!r}"):
                pack.build_payload(
                    self.kernel, SEED, owner_manifest=manifest, ufs_root=True,
                    ufs_normal_boot=True, ufs_part_guid=bad_flag,
                )

    def test_card_root_keeps_looking_for_one_run(self) -> None:
        from route_a_tb371fc_hw_loader import card_root

        with tempfile.TemporaryDirectory() as d:
            name = d + "/root.img"
            answers, kept, written = iter([(0, 4096), (8192, 512), (16384, 8192)]), [], []

            def look(_):
                self.assertEqual(len(written), len(kept) + 1)   # the data comes before the look
                kept.append(sorted(p.stat().st_size for p in Path(d).iterdir()))
                return next(answers)
            self.assertEqual(card_root.allocate(name, 8192, written.append, look), (16384, 8192))
            self.assertEqual(kept, [[8192], [4096, 8192], [512, 4096, 8192]])  # only the short pieces stay taken
            self.assertEqual([p.name for p in Path(d).iterdir()], ["root.img"])
            Path(name).unlink()

            def full(_):
                raise OSError("no space")
            with self.assertRaises(SystemExit):
                card_root.allocate(name, 8192, written.append, full)
            with self.assertRaises(SystemExit):         # no answer is no reason to try for ever
                card_root.allocate(name, 8192, written.append, lambda _: (0, 0))
            self.assertEqual(list(Path(d).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
