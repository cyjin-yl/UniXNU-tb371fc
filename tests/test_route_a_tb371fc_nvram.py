"""CHRP firmware bytes against the pinned upstream fixture and XNU layout.

These are format checks, not evidence that IODTNVRAM has executed in a guest.
The expected fixture hash/headers were obtained independently from
UniXNU/UniXNU 8542980d scripts/unixnu/devicetree.py::empty_nvram_proxy.
"""
import hashlib
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import route_a_tb371fc_nvram as nvram


class Tb371fcNvramTests(unittest.TestCase):
    def setUp(self):
        self.properties = dict(nvram.empty_nvram_proxy())
        self.bank = self.properties["nvram-proxy-data"]

    def test_exact_pinned_upstream_firmware_fixture(self):
        self.assertEqual(hashlib.sha256(self.bank).hexdigest(),
                         "3c6e675b2f28d917c292a325131c6c868d6ddb82ed8a74fd90c607cdb7fb3525")

    def test_required_handler_properties(self):
        self.assertEqual(set(self.properties), {"nvram-bank-size", "nvram-bank-count",
                                               "nvram-current-bank", "nvram-proxy-data"})
        self.assertEqual(self.properties["nvram-bank-size"], b"\x00\x20\x00\x00")
        self.assertEqual(self.properties["nvram-bank-count"], b"\x01\x00\x00\x00")
        self.assertEqual(self.properties["nvram-current-bank"], b"\x00\x00\x00\x00")
        self.assertEqual(len(self.bank), 8192)

    def test_apple_header_and_xnu_adler_region(self):
        self.assertEqual(self.bank[:32].hex(),
                         "709802006e7672616d000000000000001a07dc09000000000000000000000000")
        # Independent bytewise formulation of IONVRAMCHRPHandler::adler32.
        low, high = 1, 0
        for byte in self.bank[20:]:
            low = (low + byte) % 65521
            high = (high + low) % 65521
        self.assertEqual(struct.unpack_from("<I", self.bank, 16)[0], (high << 16) | low)
        self.assertEqual(struct.unpack_from("<I", self.bank, 20)[0], 0)

    def test_xnu_partition_walk_and_empty_common_variables(self):
        offset, partitions = 0, []
        while offset < len(self.bank):
            signature, checksum, blocks, name = struct.unpack_from("<BBH12s", self.bank, offset)
            length = blocks * 16
            self.assertGreaterEqual(length, 16)
            self.assertLessEqual(offset + length, len(self.bank))
            raw_sum = signature + sum(self.bank[offset + 2:offset + 16])
            self.assertEqual(checksum, 1 + ((raw_sum - 1) % 255))
            partitions.append((name.rstrip(b"\0"), offset + 16, length - 16))
            offset += length
        self.assertEqual(offset, len(self.bank))
        self.assertEqual(partitions, [(b"nvram", 16, 16), (b"common", 48, 2048),
                                      (b"free", 2112, 6080)])
        # XNU stops variable decoding at the first zero name byte.
        self.assertEqual(self.bank[48:2096], bytes(2048))
        self.assertEqual(self.bank[2112:], bytes(6080))


if __name__ == "__main__":
    unittest.main()
