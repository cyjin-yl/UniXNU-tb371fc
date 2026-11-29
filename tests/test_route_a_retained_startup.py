"""Retained provider ownership gates; synthetic objects are not guest evidence."""
import copy
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("retained_startup_build", ROOT / "scripts/build_route_a_corecrypto.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


def object_fixture():
    """A 16-byte owner with two independently specified Mach-O relocations."""
    names = [B.STARTUP_OWNER, *B.STARTUP_HELPERS]
    strings = b"\0"; offsets = []
    for name in names:
        offsets.append(len(strings)); strings += name.encode() + b"\0"
    code, relocations, symoff, stroff = 208, 224, 240, 288
    data = bytearray(stroff + len(strings))
    struct.pack_into("<8I", data, 0, 0xfeedfacf, 0x100000c, 0, 1, 2, 176, 0, 0)
    struct.pack_into("<II16sQQQQiiII", data, 32, 0x19, 152, b"", 0, 16, code, 16, 7, 7, 1, 0)
    struct.pack_into("<16s16sQQ8I", data, 104, b"__text", b"__TEXT", 0, 16, code, 2,
                     relocations, 2, 0x80000400, 0, 0, 0)
    struct.pack_into("<6I", data, 184, 2, 24, symoff, 3, stroff, len(strings))
    struct.pack_into("<4I", data, code, 0x94000000, 0x94000000, 0xd65f03c0, 0xd503201f)
    struct.pack_into("<4I", data, relocations, 0, 0x2d000001, 4, 0x2d000002)
    for index, name in enumerate(offsets):
        struct.pack_into("<IBBHQ", data, symoff + 16 * index, name, 0xf if index == 0 else 1,
                         1 if index == 0 else 0, 0, 0)
    data[stroff:] = strings
    return data


class RetainedStartup(unittest.TestCase):
    def test_pinned_recipe_only_adds_owner_define_and_explicit_output(self):
        root = Path("/verified/kernel-build")
        source = root / ".cache/xnu-work/libkern/c++/OSKext.cpp"
        recipe = {"file": str(source), "output": "OSKext.cpo", "directory": str(root / "objects"),
                  "arguments": ["/fixed/clang", "-xc++", str(source), "-c", "-mcpu=generic",
                                "-I", ".", "-o", "OSKext.cpo"]}
        command = B.replay_retained_startup(recipe, root, Path("/new/owner"))
        self.assertEqual(command.count("-DXNU_SOURCE_CORECRYPTO14=1"), 1)
        self.assertEqual(command[command.index("-o") + 1], "/new/owner/OSKext.cpo")
        self.assertEqual(command[command.index("-I") + 1], str(root / "objects"))
        for extra in (["-UXNU_SOURCE_CORECRYPTO14"], ["-D", "XNU_SOURCE_CORECRYPTO14=0"],
                      ["@ambient.cfg"], ["-MF", "side.d"]):
            changed = copy.deepcopy(recipe); changed["arguments"].extend(extra)
            with self.subTest(extra=extra), self.assertRaises(B.BuildError):
                B.replay_retained_startup(changed, root, Path("/new/owner"))

    def test_actual_owner_relocations_are_required(self):
        data = object_fixture()
        result = B.startup_object_calls(data)
        self.assertEqual({call["symbol"] for call in result["calls"]}, set(B.STARTUP_HELPERS))
        self.assertEqual(result["function_bytes"], 16)
        mutations = ((208, 0xd503201f), (228, 0x2d000002), (228, 0x29000001),
                     (228, 0x2d000100), (232, 12), (240 + 8, 8))
        for offset, word in mutations:
            changed = bytearray(data); struct.pack_into("<I", changed, offset, word)
            with self.subTest(offset=offset, word=word), self.assertRaises(B.BuildError):
                B.startup_object_calls(changed)

    def test_final_kernel_gate_reads_real_branch_targets(self):
        base = 0xfffffff007004000
        data = bytearray(128)
        struct.pack_into("<4I", data, 0, 0x94000010, 0xd503201f, 0xd503201f, 0x94000015)
        symbols = [{"name": name, "n_type": 15, "n_desc": 0, "n_sect": 1, "value": base + offset}
                   for name, offset in ((B.STARTUP_OWNER, 0), (B.STARTUP_HELPERS[0], 64),
                                        (B.STARTUP_HELPERS[1], 96))]
        strict = {"metadata": {"symbols": {"records": symbols}, "sections": [
            {"name": "__text", "segment": "__TEXT_EXEC", "addr": base, "offset": 0,
             "size": len(data), "flags": 0x80000000}]}, "segments": [
            {"name": "__TEXT_EXEC", "vmaddr": base, "vmsize": len(data), "fileoff": 0,
             "filesize": len(data), "initprot": 5}]}
        self.assertEqual(len(B.retained_startup_kernel_calls(strict, data)["calls"]), 2)
        for word in (0xd503201f, 0x94000010):
            changed = bytearray(data); struct.pack_into("<I", changed, 12, word)
            with self.assertRaises(B.BuildError): B.retained_startup_kernel_calls(strict, changed)

    def test_retained_build_replaces_owner_without_changing_default_filelist(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); old = root / "old"; old.mkdir(); out = root / "out"; out.mkdir()
            members = []
            for name in ("first.o", "OSKext.cpo", "prng_random.o", "last.o"):
                path = old / name; path.write_bytes(name.encode()); members.append(B.loader.identity(path))
            baseline = old / "report"; baseline.write_text("{}")
            listing = old / "filelist"; listing.write_text("".join(item["path"] + "\n" for item in members))
            plan = {"original_members": members, "baseline_report": B.loader.identity(baseline),
                    "baseline_filelist": B.loader.identity(listing)}
            bootstrap = out / "prng_random.o"; bootstrap.write_bytes(b"bootstrap")
            archive = out / "provider.a"; archive.write_bytes(b"archive")
            journal = B.Journal(out)
            default = B.write_link_filelist(journal, plan, bootstrap, archive)
            self.assertEqual(default["ordered_members"][1], members[1])
            # Each real build owns a fresh directory; use a separate journal for
            # the explicitly selected retained-provider configuration too.
            selected = root / "selected"; selected.mkdir(); journal = B.Journal(selected)
            owner = selected / "OSKext.cpo"; owner.write_bytes(object_fixture())
            stage = {"object": B.loader.identity(owner), "calls": B.startup_object_calls(owner.read_bytes())}
            result = B.write_link_filelist(journal, plan, bootstrap, archive, retained_startup=stage)
            self.assertEqual([item["path"] for item in result["ordered_members"]],
                             [members[0]["path"], str(owner), str(bootstrap), members[3]["path"]])
            self.assertEqual([item["kind"] for item in result["substitutions"]], ["bootstrap", "retained-startup"])

    @unittest.skipUnless(os.environ.get("ROUTE_A_RETAINED_STARTUP_SOURCE"),
                         "requires the separately prepared pinned bootstrap source")
    def test_unchanged_real_once_body_keeps_failure_and_wrong_provider_checks(self):
        self.assertIsNotNone(shutil.which("cc"), "the selected real-source test requires a host C compiler")
        source = Path(os.environ["ROUTE_A_RETAINED_STARTUP_SOURCE"])
        text = B.pin(source, B.PINS["bootstrap_source"]).decode()
        first = text.index("kern_return_t\nsource_corecrypto14_start_once(")
        last = text.index("\nstatic void\nsource_corecrypto14_bootstrap", first)
        body = text[first:last]
        harness = r'''
#include <stdbool.h>
#include <setjmp.h>
#include <stdlib.h>
typedef int kern_return_t;
typedef struct module { int (*start)(struct module *, void *); } kmod_info_t;
#define KERN_SUCCESS 0
static kmod_info_t original, wrong;
static unsigned source_corecrypto14_original_state;
static int source_corecrypto14_status = 5, calls, desired;
static jmp_buf trap;
static _Noreturn void panic(const char *message, ...) { (void)message; longjmp(trap, 1); }
static kmod_info_t *source_corecrypto14_original(void) { return &original; }
'''
        harness += body + r'''
static int start(kmod_info_t *module, void *data) {
    (void)data; ++calls;
    if (desired == -1) return source_corecrypto14_start_once(module, NULL);
    return desired;
}
int main(int argc, char **argv) {
    if (argc != 2) return 90;
    int mode = atoi(argv[1]); original.start = start; wrong.start = start;
    if (mode == 0 || mode == 1) {
        desired = mode == 0 ? 0 : 37;
        if (source_corecrypto14_start_once(&original, NULL) != desired) return 1;
        if (source_corecrypto14_start_once(&original, NULL) != desired || calls != 1) return 2;
        return source_corecrypto14_original_state != (mode == 0 ? 2U : 3U);
    }
    if (setjmp(trap) == 0) {
        desired = mode == 4 ? -1 : 0;
        source_corecrypto14_start_once(mode == 2 ? NULL : mode == 3 ? &wrong : &original, NULL);
        return 3;
    }
    return calls != (mode == 4 ? 1 : 0);
}
'''
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary); src = directory / "once.c"; src.write_text(harness)
            output = directory / "once"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(output)], check=True)
            for mode in range(5):
                with self.subTest(mode=mode): subprocess.run([str(output), str(mode)], check=True)


if __name__ == "__main__":
    unittest.main()
