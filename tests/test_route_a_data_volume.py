# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The first contents of the Data volume (data_seed.py), without apfs-tool."""
import io
import struct
import sys
import tarfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "scripts/route_a_tb371fc_hw_loader"
sys.path.insert(0, str(HERE))
import data_seed  # noqa: E402

TEMPLATE, ACCOUNTS = "/System/Library/Templates/Data/", "private/var/db/dslocal"


class DataVolumeTest(unittest.TestCase):
    def test_pack_keeps_only_blocks_with_content(self):
        block = bytes(range(256)) * 16
        seed = data_seed.pack(io.BytesIO(bytes(4096) + block + bytes(8192) + block))
        self.assertEqual(seed[:8], b"TBDATA01")
        self.assertEqual(struct.unpack_from("<4I", seed, 8), (5, 2, 1, 4))
        self.assertEqual(seed[4096:], block * 2)
        with self.assertRaises(ValueError):
            data_seed.pack(io.BytesIO(b"x" * 100))

    def test_tree_has_every_firmlink_and_owner(self):
        plain = {TEMPLATE + "Users/test/Library/Preferences/a.plist": b"a", TEMPLATE + ACCOUNTS + "/nodes/Default/users/test.plist": b"b",
                 "/private/etc/hosts": b"c", "/System/Library/x": b"d"}
        archive = data_seed.data_tar({}, {"/private/etc/link": "hosts"}, plain, TEMPLATE, ACCOUNTS, [(278, 278, "db/biome")])
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            entries = {item.name.removeprefix("./"): item for item in tar}
        for line in data_seed.firmlinks().decode().splitlines():
            source, target = line.split("\t")
            self.assertEqual(source, "/" + target)
            self.assertTrue(entries[target].isdir(), target)
        self.assertEqual((entries["Users/test"].uid, entries["Users/test"].mode), (501, 0o700))
        self.assertEqual(entries["Users/test/Library/Preferences/a.plist"].uid, 501)
        self.assertEqual(entries[ACCOUNTS + "/nodes/Default/users/test.plist"].mode, 0o600)
        self.assertEqual(entries["private/var/db/biome"].uid, 278)
        self.assertEqual(entries["private/etc/link"].linkname, "hosts")
        self.assertNotIn("System/Library/x", entries)


if __name__ == "__main__":
    unittest.main()
