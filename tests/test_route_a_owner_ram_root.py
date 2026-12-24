"""The owner-verified RAM root (rootdev=md0) and the QEMU serial console, host side only.

Whether a kernel accepts or refuses a root is shown by QEMU runs, not here.
"""
import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/route_a_tb371fc_hw_loader"))
import make_launchd_root as launchd_root
import pack
import qemu_check
import route_a_owner_ram_root as owner
from route_a_owner_ram_root import sign_root
from test_route_a_tb371fc_boot import decode_adt
from test_route_a_tb371fc_hw_loader import FIXTURE, SEED

VOLUME = uuid.UUID("01234567-89AB-CDEF-0123-456789ABCDEF")


class OwnerRamRoot(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_manifest_covers_every_block_and_is_signed_by_the_owner(self):
        image = bytes(range(256)) * 48  # three blocks
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            private = work / "owner.pem"
            subprocess.run(["openssl", "genrsa", "-out", str(private), "3072"], check=True, capture_output=True)
            key = sign_root.public_key(private)
            manifest = sign_root.sign(image, VOLUME, 7, private)
            signed, signature, hashes = manifest[:160], manifest[160:544], manifest[544:]
            (work / "signature").write_bytes(signature)
            public = subprocess.run(["openssl", "rsa", "-in", str(private), "-pubout"], check=True, capture_output=True)
            (work / "public.pem").write_bytes(public.stdout)
            subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(work / "public.pem"), "-signature",
                            str(work / "signature")], input=signed, check=True, capture_output=True)
        self.assertEqual(len(key), owner.KEY_BYTES)
        self.assertEqual(struct.unpack_from("<8s4I2Q", signed),
                         (b"VROOT01\0", 1, 160, 4096, 0, len(image), 3))
        self.assertEqual(signed[40:56], VOLUME.bytes)
        self.assertEqual(struct.unpack_from("<Q", signed, 152)[0], 7)
        sha = lambda data: hashlib.sha256(data).digest()
        self.assertEqual(signed[56:152], sha(image) + sha(hashes) + sha(key))
        self.assertEqual(hashes, b"".join(sha(image[at:at + 4096]) for at in range(0, len(image), 4096)))
        with self.assertRaises(SystemExit):
            sign_root.header(image[:-1], VOLUME, 1, key)

    def test_only_the_gate_source_and_output_change_in_a_recorded_command(self):
        source = Path("/tree/bsd/kern/bsd_init.c")
        arguments = ["clang", "-D", "XNU_OWNER_ROOT_AUDIT=0", "-D", "XNU_OWNER_ROOT_TRUST=0", "-c", str(source), "-o", "old.o"]
        command = owner.unit_command({"arguments": arguments}, source, "/new.c", "/new.o", ("/inc",), True)
        self.assertEqual(command, ["clang", "--no-default-config", "-iquote", "/tree/bsd/kern",
                                   "-D", "XNU_OWNER_ROOT_AUDIT=1", "-D", "XNU_OWNER_ROOT_TRUST=1",
                                   "-c", "/new.c", "-o", "/new.o", "-I/inc"])
        already = [item.replace("TRUST=0", "TRUST=1") for item in arguments]
        with self.assertRaisesRegex(Exception, "not off by default"):
            owner.unit_command({"arguments": already}, source, "/new.c", "/new.o", (), True)

    def test_loader_passes_the_manifest_and_adds_the_uart_only_on_request(self):
        kernel, disk, manifest = bytes(FIXTURE.fixture()), bytes(8192), bytes(608)

        def tree(**options):
            payload, layout = pack.build_payload(kernel, SEED, ramdisk=disk, **options)
            at = layout["boot_args_pa"] - layout["physical_base"]
            return payload, layout, decode_adt(payload[at + 0x1000:at + 0x1000 + layout["adt_bytes"]])[0], at

        payload, layout, root, _ = tree(owner_manifest=manifest)
        ranges = root["children"]["chosen"]["children"]["memory-map"]["properties"]
        address, size = struct.unpack("<QQ", ranges["OwnerRootManifest"])
        self.assertEqual(size, len(manifest))
        self.assertGreaterEqual(struct.unpack("<QQ", ranges["RAMDisk"])[0], address + size)
        self.assertNotIn("uart", root["children"]["arm-io"]["children"])
        with self.assertRaisesRegex(Exception, "signs a RAM disk"):
            pack.build_payload(kernel, SEED, owner_manifest=manifest)

        payload, layout, root, at = tree(qemu_serial=True)
        self.assertNotIn("OwnerRootManifest", root["children"]["chosen"]["children"]["memory-map"]["properties"])
        self.assertIn(b"geni", root["children"]["arm-io"]["children"]["uart"]["properties"]["compatible"])
        self.assertIn("serial-device", root["children"]["defaults"]["properties"])
        self.assertIn(b" serial=3", payload[at + 0x6C:payload.index(b"\0", at + 0x6C)])

    def test_the_longest_path_in_the_sip_list_decides_what_is_protected(self):
        rules = "# comment\n\t\t\t\t/System\n*\t\t\t\t/System/Library/Caches\nKernel\t\t\t\t/System/Library/Kernels\n"
        for name, expected in (("/System/Library/LaunchDaemons/a.plist", True), ("/System/Library/Caches/a", False),
                               ("/System/Library/Kernels/k", False), ("/SystemX", False), ("/usr/local/a", False)):
            self.assertEqual(launchd_root.protected(rules, name), expected, name)

    def test_a_framework_keeps_the_short_path_that_programs_open(self):
        real = "/F/A.framework/Versions/A/Frameworks/B.framework/Versions/A/B"
        tree = launchd_root.Image("unused", "unused")
        tree.targets = {"/F/A.framework/Frameworks": "Versions/Current/Frameworks",
                        "/F/A.framework/Versions/Current": "A",
                        "/F/A.framework/Versions/A/Frameworks/B.framework/B": "Versions/Current/B",
                        "/F/A.framework/Versions/A/Frameworks/B.framework/Versions/Current": "A", "/usr/lib/none": None}
        links = dict(tree.targets)
        links.pop("/usr/lib/none")
        for path in (real, "/usr/lib/libz.1.dylib"):
            for name in (path, *map(str, Path(path).parents)):
                tree.targets.setdefault(name, "")
        self.assertEqual(launchd_root.framework_links(tree, real), links)
        self.assertEqual(launchd_root.framework_links(tree, "/usr/lib/libz.1.dylib"), {})
        self.assertIsNone(tree.links("/usr/lib/none"))

    def test_guest_output_is_read_while_a_long_line_is_typed(self):
        with tempfile.TemporaryDirectory() as directory:
            path, log = Path(directory) / "serial", Path(directory) / "serial.log"
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(str(path))
                server.listen()
                server.settimeout(10)
                serial = qemu_check.Serial(path, log, [["# ", "x" * 100 + "\n"]])
                serial.start()
                guest, _ = server.accept()
                with guest:
                    guest.sendall(b"# ")
                    guest.settimeout(1)  # the line takes two seconds
                    for _ in range(3000):  # XNU sends byte by byte
                        guest.sendall(b".")
                serial.join(10)
            self.assertEqual(log.read_bytes(), b"# " + b"." * 3000)

    def test_dialogue_types_each_line_only_after_its_prompt(self):
        with tempfile.TemporaryDirectory() as directory:
            path, log = Path(directory) / "serial", Path(directory) / "serial.log"
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(str(path))
                server.listen()
                server.settimeout(10)
                serial = qemu_check.Serial(path, log, json.loads('[["# ", "one\\n"], ["# ", "two\\n"]]'))
                serial.start()
                guest, _ = server.accept()
                with guest:
                    guest.settimeout(10)
                    read = lambda count: b"".join(guest.recv(1) for _ in range(count))
                    guest.sendall(b"boot\nsh# ")
                    self.assertEqual(read(4), b"one\n")
                    self.assertEqual(serial.waiting, [["# ", "two\n"]])  # one prompt answers one line
                    guest.sendall(b"one\nsh# ")
                    self.assertEqual(read(4), b"two\n")
                serial.join(10)
            self.assertEqual(serial.typed, 2)
            self.assertEqual(log.read_bytes(), b"boot\nsh# one\nsh# ")


if __name__ == "__main__":
    unittest.main()
