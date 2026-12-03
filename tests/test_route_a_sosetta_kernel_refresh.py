"""Regress real genassym parsing and source-bound PACGA admission failures."""
import hashlib
import importlib.util
from pathlib import Path
import shutil
import struct
import tempfile
import unittest


PATH = Path(__file__).resolve().parents[1] / "scripts/refresh_route_a_sosetta_kernel.py"
SPEC = importlib.util.spec_from_file_location("sosetta_kernel_refresh", PATH)
REFRESH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFRESH)
ROOT = PATH.parents[1]


class GenassymTests(unittest.TestCase):
    def test_clang_inline_and_split_ascii_labels_agree(self):
        inline = 'DEFINITION__define__AST_URGENT:    .ascii "4"\nDEFINITION__define__TH_RECOVER:\t.ascii "1209"\n'
        split = 'DEFINITION__define__AST_URGENT:\n\t.ascii "4"\nDEFINITION__define__TH_RECOVER:\n\t.ascii "1209"\n'
        expected = '#define AST_URGENT 4\n#define AST_URGENT_NUM 4\n#define TH_RECOVER 1209\n#define TH_RECOVER_NUM 1209\n'
        self.assertEqual(REFRESH.assym_definitions(inline), (expected, {"AST_URGENT": "4", "TH_RECOVER": "1209"}))
        self.assertEqual(REFRESH.assym_definitions(inline), REFRESH.assym_definitions(split))

    def test_missing_assembly_definitions_fail(self):
        with self.assertRaisesRegex(ValueError, "missing or duplicate"):
            REFRESH.assym_definitions('.text\nret\n')

    def test_duplicate_definitions_fail_instead_of_overwriting(self):
        with self.assertRaisesRegex(ValueError, "missing or duplicate"):
            REFRESH.assym_definitions('DEFINITION__define__TH_RECOVER: .ascii "1209"\n'
                                       'DEFINITION__define__TH_RECOVER: .ascii "1217"\n')


class FrozenPacgaIdentityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.snapshot = Path(self.directory.name) / "snapshot"
        for name in REFRESH.PACGA_IDENTITY_FILES:
            destination = self.snapshot / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, destination)

    @staticmethod
    def synthetic_kernel(implementation_sha256):
        """Small Mach-O parser fixture, never an executable kernel or boot proof."""
        descriptor = ("UNIXNU-PACGA-SVC-QARMA5-V1\nimpl-sha256:" + implementation_sha256 +
                      "\nkey:boot/read_random\nresult:hi32/zero32\n"
                      "return:handled-marker/x18/non-protect\n\0").encode()
        base = 0xFFFFFFF007004000
        data = bytearray(0x3000)
        commands = []
        for name, vmaddr, fileoff, size, prot, section, offset, section_size, flags in (
            ("__TEXT", base, 0, 0x2000, 5, "__text", 0x1000, 4, 0x80000400),
            ("__DATA_CONST", base + 0x2000, 0x2000, 0x1000, 1,
             "__unixnu_pacga", 0x2000, len(descriptor), 0),
        ):
            command = struct.pack("<2I16s4Q4I", 0x19, 152, name.encode(), vmaddr, size,
                                  fileoff, size, prot, prot, 1, 0)
            command += struct.pack("<16s16s2Q8I", section.encode(), name.encode(),
                                   vmaddr + offset - fileoff, section_size, offset,
                                   0, 0, 0, flags, 0, 0, 0)
            commands.append(command)
        struct.pack_into("<8I", data, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 2, 304, 0, 0)
        data[32:336] = b"".join(commands)
        struct.pack_into("<I", data, 0x1000, 0xD65F03C0)
        data[0x2000:0x2000 + len(descriptor)] = descriptor
        return bytes(data)

    def test_header_only_descriptor_rejected_and_composite_admitted(self):
        implementation = REFRESH.frozen_pacga_identity(self.snapshot)
        header = self.snapshot / "scripts/arm64_lowering/runtime/pacga_qarma5.h"
        header_sha256 = hashlib.sha256(header.read_bytes()).hexdigest()
        self.assertNotEqual(implementation["sha256"], header_sha256)
        kernel = Path(self.directory.name) / "synthetic-kernel.macho"
        kernel.write_bytes(self.synthetic_kernel(header_sha256))
        with self.assertRaisesRegex(ValueError, "PACGA runtime implementation identity differs"):
            REFRESH.frozen_pacga_identity(self.snapshot, kernel)
        kernel.write_bytes(self.synthetic_kernel(implementation["sha256"]))
        binding = REFRESH.frozen_pacga_identity(self.snapshot, kernel)
        self.assertEqual(binding["implementation"], implementation)
        self.assertEqual(binding["kernel"]["sha256"], hashlib.sha256(kernel.read_bytes()).hexdigest())
        self.assertFalse(binding["runtime_boot_verified"])

    def test_identity_reads_frozen_patch_instead_of_current_checkout(self):
        before = REFRESH.frozen_pacga_identity(self.snapshot)
        patch = self.snapshot / "patches/route-a-pacga-svc-12377.patch"
        patch.write_bytes(patch.read_bytes() + b"\n")
        after = REFRESH.frozen_pacga_identity(self.snapshot)
        self.assertNotEqual(before["sha256"], after["sha256"])
        header = "scripts/arm64_lowering/runtime/pacga_qarma5.h"
        self.assertEqual(before["sources"][header], after["sources"][header])
        self.assertEqual(before, REFRESH.frozen_pacga_identity(ROOT))


if __name__ == "__main__":
    unittest.main()
