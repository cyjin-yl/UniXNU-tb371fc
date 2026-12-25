import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/route_a_tb371fc_hw_loader"))
import make_launchd_root
import trim_dyld_cache as trim


class TrimTest(unittest.TestCase):
    def test_a_range_that_a_kept_image_touches_stays(self):
        dropped = trim.merged([(0x5000, 0x9000), (0, 0x3000), (0x3000, 0x4000)])
        self.assertEqual(dropped, [[0, 0x4000], [0x5000, 0x9000]])
        kept = [(0x1000, 0x1800), (0x3800, 0x5400), (0x8fff, 0xa000)]
        left = trim.subtract(dropped, kept)
        self.assertEqual(left, [(0, 0x1000), (0x1800, 0x3800), (0x5400, 0x8fff)])
        self.assertEqual(list(trim.whole(left, 0x1000)), [(0, 0x1000), (0x2000, 0x3000), (0x6000, 0x8000)])

    def test_the_signature_covers_every_page_and_the_holes(self):
        data = b"a" * 0x1000 + bytes(0x2000) + b"b" * 0x234
        with tempfile.TemporaryFile() as stream:
            stream.write(data)
            stream.flush()
            blob, cdhash = trim.signature(stream.fileno(), len(data), b"org.route-a.test")
        _, size, count, slot, at = struct.unpack_from(">5I", blob)
        directory = blob[at:]
        self.assertEqual((size, count, slot), (len(blob), 1, 0))
        self.assertEqual(cdhash, hashlib.sha256(directory).digest()[:20].hex())
        table, = struct.unpack_from(">I", directory, 16)
        pages = [hashlib.sha256(data[i:i + 0x1000]).digest() for i in range(0, len(data), 0x1000)]
        self.assertEqual(directory[table:], b"".join(pages))

    def test_the_library_of_a_lazy_load_command(self):
        data = struct.pack("<8I", 0x20, 0, 0, 1, 0x18, 0x40, 0, 0) + b"/usr/lib/libz.1.dylib\0_inflate\0\0\0"
        self.assertEqual(trim.lazy_library(data), "/usr/lib/libz.1.dylib")

    def test_punched_pages_read_as_zeros(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "file"
            path.write_bytes(b"x" * 0x4000)
            try:
                trim.punch(path, [(0x1000, 0x3000)])
            except OSError as error:
                self.skipTest(os.strerror(error.errno))
            self.assertEqual(path.read_bytes(), b"x" * 0x1000 + bytes(0x2000) + b"x" * 0x1000)

    def test_the_kernel_gets_each_directory_of_the_data_volume_before_its_files(self):
        base = make_launchd_root.DATA_TEMPLATE + "private/var/db/"
        text = make_launchd_root.data_list({base + "dslocal/nodes/Default/users/root.plist": b"", "/etc/hosts": b"",
                                            base + "other": b""})
        self.assertEqual(text.decode().splitlines(), [
            "555 private/var/empty/", "755 private/var/db/", "700 private/var/db/dslocal/", "700 private/var/db/dslocal/nodes/",
            "700 private/var/db/dslocal/nodes/Default/", "700 private/var/db/dslocal/nodes/Default/users/",
            "600 private/var/db/dslocal/nodes/Default/users/root.plist", "644 private/var/db/other"])

    def test_a_framework_whose_library_is_in_the_cache_keeps_its_links(self):
        base = "/System/Library/Frameworks/Security.framework"
        self.assertEqual(make_launchd_root.cached_links([f"{base}/Versions/A/Security", "/usr/lib/libz.1.dylib"],
                                                        [f"{base}/Versions/A/Resources/csp.mdsinfo",
                                                         f"{base}/Versions/A/PlugIns/csparser.bundle/Contents/Info.plist",
                                                         f"{base}/Versions/A/XPCServices/authd.xpc/Contents/MacOS/authd"]),
                         {f"{base}/Security": "Versions/Current/Security", f"{base}/Versions/Current": "A",
                          f"{base}/PlugIns": "Versions/Current/PlugIns",
                          f"{base}/Resources": "Versions/Current/Resources",
                          f"{base}/XPCServices": "Versions/Current/XPCServices"})


if __name__ == "__main__":
    unittest.main()
