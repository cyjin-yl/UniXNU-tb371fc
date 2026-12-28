"""Execute the XNU exception glue against the pinned Rust static library."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import sosetta_cli
from test_route_a_sosetta_thread_state import HOST_TYPES, production


class TransparentRuntime(unittest.TestCase):
    def test_signed_aot_path(self):
        cdhash = "A1b2" * 10
        digest = hashlib.sha256(b"sosetta-aot-cache-key-v1\0")
        for field in (b"sm8250-kryo585", b"v1", b"plain-pointer-abi", cdhash.lower().encode()):
            digest.update(len(field).to_bytes(8, "big"))
            digest.update(field)
        key = digest.hexdigest()
        expected = Path(f"/var/db/sosetta/{key[:2]}/{key[2:4]}/{key}.aot")
        for value in (cdhash, cdhash.lower()):
            self.assertEqual(sosetta_cli.aot_cache_path(value), expected)
        for invalid in ("a" * 64, "../" + "1" * 37, "0" * 39, "x" * 40):
            with self.assertRaises(sosetta_cli.SosettaError):
                sosetta_cli.aot_cache_path(invalid)

    def test_ubsan_exception_glue(self):
        images, mask, field, *_ = production()
        sleh = images["osfmk/arm64/sleh.c"]
        block = sleh.split("#include <kern/locks.h>\n", 1)[1].split(
            "#endif /* CONFIG_ROUTE_A_SOSETTA_RUST_FFI */", 1)[0]
        # The last hunk includes the function body up to and including return ret.
        align = sleh[sleh.index("{\n\tint ret = -1;"):].split("\treturn ret;", 1)[0]
        source = mask + "\n" + HOST_TYPES.replace("@FIELD@", field)
        source += (ROOT / "tests/sosetta_transparent.c").read_text().replace(
            "/* XNU_GLUE */", block + "\nstatic int align_fault(arm_saved_state_t *state, "
            "kern_return_t *vmfr)\n" + align + "\treturn ret;\n}\n")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "trap.c").write_text(source)
            subprocess.run(["cargo", "rustc", "--offline", "--release", "-p", "sosetta-rt",
                            "--features", "require-mem-ops,c-staticlib", "--crate-type", "staticlib",
                            "--target-dir", tmp], cwd=sosetta_cli.sosetta_root(), check=True, timeout=180)
            for mode in ([], ["-DCONFIG_ROUTE_A_SOSETTA_JIT_FCMA=1"]):
                with self.subTest(flags=mode):
                    subprocess.run(["clang", *mode, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                                    "-fsanitize=undefined", "-fno-sanitize-recover=all", "-I", sosetta_cli.include_dir(),
                                    out / "trap.c", out / "release/libsosetta_rt.a", "-o", out / "trap"],
                                   check=True, timeout=60)
                    subprocess.run([out / "trap"], check=True, timeout=10)
