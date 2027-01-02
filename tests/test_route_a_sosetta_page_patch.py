"""SOSP replay and the XNU signed-vnode consumer on authored Mach-O fixtures."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from test_route_a_pipeline import signed_fixture
import test_route_a_sosetta as translation

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import sosetta_cli

GLUE = ROOT / "scripts/route_a_page_patch"
PATCH = ROOT / "patches/route-a-sosetta-transparent-hooks-12377.patch"
XNU_INPUTS = {
    "bsd/conf/files": "aaf15a435a6a1fbdd84ef26339615fefb4531fefabdf9077b2684fdc0783de28",
    "bsd/kern/ubc_subr.c": "b6523751b1e96da78148fb8dbf81012ce940bc3b3324309798f43f6b57a64059",
    "osfmk/kern/cs_blobs.h": "71179676100bab2b321abd888237d4a6eda0088489f9930a77559c517d8c7c80",
}
KEY = b"authored-page-patch-test-key-only"
SLICE = 0x8000


def fixture(page_shift):
    """Move the authored text to page 1 so the standalone header is on a different page."""
    page = 1 << page_shift
    limit = 3 * page
    image = bytearray(signed_fixture(words=[translation.SB, translation.CNTVCTSS_X8, 0xD65F03C0],
                                     version=0x20500, page_shift=page_shift, pages=3))
    # Relocate __text and __const and the LC_MAIN entry in this fixture only.
    for section, offset, size in ((104, 0x400, 12), (184, 0x500, 16)):
        struct.pack_into("<Q", image, section + 32, 0x100000000 + offset + page)
        struct.pack_into("<I", image, section + 48, offset + page)
        image[page + offset:page + offset + size] = image[offset:offset + size]
        image[offset:offset + size] = bytes(size)
    struct.pack_into("<Q", image, 344, 0x400 + page)
    directory = limit + 20
    struct.pack_into(">QQQ", image, directory + 64, 0, limit, 1)
    slots = directory + struct.unpack_from(">I", image, directory + 16)[0]
    for i in range(3):
        start = slots + i * 32
        image[start:start + 32] = hashlib.sha256(image[i * page:(i + 1) * page]).digest()
    return bytes(image)


def bundle(cdhash, page, edits, *, cpu=0x585, abi=1, limit=None, slice_offset=SLICE):
    prefix = struct.pack("<4sIIQII20sQIQ", b"SOSP", 1, page, limit or 3 * page, cpu, abi,
                         cdhash, slice_offset, len(edits), 0)
    entries = b"".join(struct.pack("<4I", *edit) for edit in edits)
    return prefix + hmac.digest(KEY, prefix + entries, "sha256") + entries


def section(source, start, end):
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


def patched_xnu(folder):
    """Use exact pinned sources and apply to a private copy, never the input tree."""
    xnu = Path(os.environ["ROUTE_A_PAGE_PATCH_XNU"])
    tree = folder / "xnu"
    for name, expected in XNU_INPUTS.items():
        data = (xnu / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"expected unmodified xnu-12377.121.6 {name}")
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for flags in ([], ["--reverse"], []):
        subprocess.run(["git", "apply", *flags, PATCH], cwd=tree, check=True)
        if flags:
            for name, expected in XNU_INPUTS.items():
                if hashlib.sha256((tree / name).read_bytes()).hexdigest() != expected:
                    raise ValueError(f"patch reverse differs for {name}")
    if (tree / "bsd/conf/files").read_text().count("bsd/kern/sosetta_page_patch_cache.c\tstandard") != 1:
        raise ValueError("missing XNU cache compilation unit")
    ubc = (tree / "bsd/kern/ubc_subr.c").read_text()
    blobs = (tree / "osfmk/kern/cs_blobs.h").read_text()
    # Include the real CodeDirectory layout, slot lookup, hashing and bit-mask
    # decisions. The shim supplies the vnode and SHA256 callback environment.
    return "\n".join((
        section(blobs, "typedef struct __CodeDirectory", "/*\n * Structure of an embedded-signature"),
        section(blobs, "typedef struct __SC_Scatter", "/*\n * Defined launch types"),
        section(ubc, "static boolean_t\ncs_valid_range(", "uint8_t\ncs_hash_type("),
        section(ubc, "static const unsigned char *\nhashes(", "/*\n * cs_validate_codedirectory"),
        section(ubc, "unsigned long cs_validate_page_no_hash", "boolean_t\ncs_validate_range("),
        section(ubc, "#if CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH", "int\nubc_cs_getcdhash("),
    ))


class PagePatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="sosp-host-")
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name)
        subprocess.run(["cargo", "rustc", "--locked", "--offline", "--release", "-p", "sosetta-rt",
                        "--features", "require-mem-ops,c-staticlib", "--crate-type", "staticlib",
                        "--target-dir", cls.folder], cwd=sosetta_cli.sosetta_root(), check=True, timeout=180)
        cls.archive = cls.folder / "release/libsosetta_rt.a"

    def compile_program(self, name, *sources):
        binary = self.folder / name
        subprocess.run(["clang", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=undefined", "-fno-sanitize-recover=all", "-I", GLUE,
                        *sources, "-o", binary], check=True, timeout=60)
        return binary

    def test_abi_and_glue(self):
        subprocess.run([self.compile_program("abi", GLUE / "test_abi_layout.c")], check=True)
        binary = self.compile_program("glue", GLUE / "test_cache_glue.c",
                                      GLUE / "sosetta_page_patch_cache.c", self.archive)
        subprocess.run([binary], check=True)

    def test_arm64_kernel_build_gates(self):
        obj = self.folder / "cache.o"
        flags = ["clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
                 "--target=arm64-apple-ios", "-mgeneral-regs-only", "-DKERNEL=1",
                 "-c", GLUE / "sosetta_page_patch_cache.c", "-o", obj]
        subprocess.run(flags, check=True)
        disabled = sosetta_cli.inspect_macho_object(obj.name, obj.read_bytes())
        self.assertEqual(disabled["defined_external"], [])
        self.assertEqual(disabled["undefined_external"], [])
        subprocess.run([*flags, "-DCONFIG_ROUTE_A_SOSETTA_PAGE_PATCH=1"], check=True)
        enabled = sosetta_cli.inspect_macho_object(obj.name, obj.read_bytes())
        self.assertEqual(enabled["fp_simd_instruction_count"], 0)
        self.assertIn("_sosetta_page_patch_cache_validate_hit", enabled["defined_external"])
        self.assertIn("_sosetta_page_patch_cache_register", enabled["defined_external"])
        self.assertIn("_sosetta_page_patch_verify_bundle_rs", enabled["undefined_external"])
        self.assertIn("_sosetta_page_patch_apply_page_rs", enabled["undefined_external"])

    def write_vectors(self, folder, shift):
        page = 1 << shift
        original = fixture(shift)
        report = translation.PostRiirUpgradeContractTests()._translate(folder, "sample", original)
        self.assertEqual(report["lowered"]["by_rule"], {"sb": 1, "cntvctss": 1})
        translated = (folder / "sample.out").read_bytes()
        metadata = json.loads((folder / "sample.json").read_bytes())
        self.assertEqual((folder / "sample.macho").read_bytes(), original)
        self.assertEqual(hashlib.sha256(original).hexdigest(), metadata["input_sha256"])
        self.assertEqual(hashlib.sha256(translated).hexdigest(), metadata["output_sha256"])
        cdhash = hashlib.sha256(original[3 * page + 20:]).digest()[:20]
        self.assertEqual(cdhash.hex(), metadata["original_cdhash"])
        self.assertEqual(metadata["original_signature"]["code_pages_verified"], 3)
        # Derive edits from the verified lowering report. Never infer an edit
        # by diffing a reference buffer against the bytes being checked.
        edits = []
        for island in report["lowered"]["islands"]:
            site = island["fileoff"] - page
            edits.append((1, site, int(island["original"], 16), int(island["site_word"], 16)))
            for i, word in enumerate(island["words"]):
                offset = island["island_fileoff"] + i * 4 - page
                edits.append((1, offset, 0, int(word, 16)))
        edits.sort()
        self.assertEqual([e[1] for e in edits], [0x400, 0x404, *range(0x520, 0x538, 4)])
        self.assertEqual(translated[2 * page:3 * page], original[2 * page:3 * page])
        self.assertNotEqual(translated[8:12], original[8:12])
        (folder / "key").write_bytes(KEY)
        (folder / "cdhash").write_bytes(cdhash)
        (folder / "valid").write_bytes(bundle(cdhash, page, edits))
        for name, field in (("cpu", {"cpu": 0x586}), ("abi", {"abi": 2}), ("slice", {"slice_offset": 0})):
            (folder / name).write_bytes(bundle(cdhash, page, edits, **field))
        for name, edit in (("gap", (1, 0x500, 0xDAC143E0, 0)), ("header", (0, 8, 0x80000002, 0)),
                           ("outside", (3, 0, 0, 1)), ("duplicate", edits[-1])):
            (folder / name).write_bytes(bundle(cdhash, page, sorted(edits + [edit])))

    def run_vectors(self, kernel):
        inputs = [GLUE / "test_cache_hit.c", GLUE / "sosetta_page_patch_cache.c", self.archive]
        if kernel:
            (self.folder / "xnu_functions.h").write_text(patched_xnu(self.folder))
            for header in ("kern/startup.h", "mach/machine.h"):
                path = self.folder / header
                path.parent.mkdir(exist_ok=True)
                path.touch()
            inputs.extend(["-I", self.folder, "-DTEST_XNU=1", "-DKERNEL=1",
                           "-DCONFIG_ROUTE_A_SOSETTA_PAGE_PATCH=1", "-lcrypto"])
        for shift in (12, 14):
            with self.subTest(page_size=1 << shift):
                folder = self.folder / f"vectors-{kernel}-{shift}"
                folder.mkdir()
                self.write_vectors(folder, shift)
                binary = self.compile_program(f"hit-{kernel}-{shift}", f"-DTEST_SHIFT={shift}", *inputs)
                subprocess.run([binary], cwd=folder, check=True, timeout=20)

    def test_verified_translation(self):
        self.run_vectors(False)

    @unittest.skipUnless(os.environ.get("ROUTE_A_PAGE_PATCH_XNU"), "set ROUTE_A_PAGE_PATCH_XNU to fixed XNU 12377")
    def test_signed_vnode_consumer(self):
        self.run_vectors(True)
