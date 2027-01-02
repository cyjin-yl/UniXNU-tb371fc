#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""A Bluetooth controller for tests in QEMU: the program at the other end of the tablet's serial engine 6 (-serial unix:PATH).

It behaves as a QCA6390 does while package/QcaBluetooth brings it up, and afterwards as a plain Bluetooth 5.2 controller with nobody in range.
Nothing goes on the air. What it does not know it refuses as a real one does (Unknown HCI Command) and prints, so that a missing answer is seen.
"""
import argparse
import socket
import struct
import sys

COMMAND, EVENT = 1, 4
LMP = 0x0b                                          # 5.2
FEATURES = (bytes.fromhex("bffecffedbff7b87"), bytes.fromhex("0f00000000000000"), bytes.fromhex("300b000000000000"))
LE_FEATURES = bytes.fromhex("ff59000000000000")
STATES = bytes.fromhex("ffffffffff030000")
# Commands that only store something: the answer is their success.
STORE = {
    0x0c01, 0x0c05, 0x0c13, 0x0c16, 0x0c18, 0x0c1a, 0x0c1c, 0x0c1e, 0x0c20, 0x0c22, 0x0c24, 0x0c26, 0x0c28, 0x0c2f, 0x0c31, 0x0c33, 0x0c35,
    0x0c3a, 0x0c3f, 0x0c43, 0x0c45, 0x0c47, 0x0c49, 0x0c52, 0x0c56, 0x0c59, 0x0c5b, 0x0c5e, 0x0c63, 0x0c6d, 0x0c7a, 0x0c7c, 0x0c80, 0x0c84,
    0x080f, 0x0402, 0x0403, 0x2001, 0x2006, 0x2008, 0x2009, 0x200a, 0x2010, 0x2011, 0x2012, 0x2024, 0x2027,
    0x2028, 0x2029, 0x202d, 0x202e, 0x2031, 0x2035, 0x2036, 0x2037, 0x2038, 0x2039, 0x203c, 0x203d, 0x2040, 0x2041, 0x2042, 0x204e, 0x2055,
    0x2074,
}
# Reads with a fixed answer.
FIXED = {
    0x1001: struct.pack("<BHBHH", LMP, 0x0100, LMP, 0x1d, 0x0100),
    0x1005: struct.pack("<HBHH", 1021, 120, 8, 8),
    0x1003: FEATURES[0],
    0x0c12: struct.pack("<HH", 0, 0), 0x0c15: struct.pack("<H", 0x2000), 0x0c17: struct.pack("<H", 0x2000), 0x0c19: b"\0",
    0x0c1b: struct.pack("<HH", 0x800, 0x12), 0x0c1d: struct.pack("<HH", 0x1000, 0x12), 0x0c1f: b"\0", 0x0c23: bytes(3), 0x0c25: b"\x60\0",
    0x0c2e: b"\0", 0x0c38: b"\2", 0x0c39: struct.pack("<B", 1) + bytes.fromhex("338b9e"), 0x0c42: b"\0", 0x0c44: b"\0", 0x0c46: b"\0",
    0x0c51: bytes(241), 0x0c55: b"\1", 0x0c58: b"\4", 0x0c5a: b"\0", 0x0c6c: b"\0\0", 0x0c79: b"\0", 0x0c7b: b"\0\0",
    0x0c57: bytes(32), 0x080e: b"\0\0",
    0x2002: struct.pack("<HB", 251, 8), 0x2060: struct.pack("<HBHB", 251, 8, 251, 8), 0x2003: LE_FEATURES, 0x2007: b"\0", 0x200f: b"\x10",
    0x201c: STATES, 0x202a: b"\x40", 0x202f: struct.pack("<HHHH", 251, 17040, 251, 17040), 0x2023: struct.pack("<HH", 27, 328),
    0x203a: struct.pack("<H", 251), 0x203b: b"\4", 0x204a: b"\x10", 0x204b: struct.pack("<bb", -20, 20), 0x204c: struct.pack("<hh", 0, 0),
}

# The bit of each of these commands in the answer to Read Local Supported Commands (Core Specification, Vol 4, Part E, 6.27). bluetoothd ends
# its start with "HCI initialization failed" if one that it needs is missing there.
BITS = {
    0x0401: 0, 0x0402: 1, 0x0403: 2, 0x0405: 4, 0x0419: 19, 0x041b: 21, 0x041d: 23, 0x080e: 43, 0x080f: 44, 0x0c01: 46, 0x0c03: 47,
    0x0c05: 48, 0x0c12: 55, 0x0c13: 56, 0x0c14: 57, 0x0c15: 58, 0x0c16: 59, 0x0c17: 60, 0x0c18: 61, 0x0c19: 62, 0x0c1a: 63, 0x0c1b: 64,
    0x0c1c: 65, 0x0c1d: 66, 0x0c1e: 67, 0x0c1f: 68, 0x0c20: 69, 0x0c22: 71, 0x0c23: 72, 0x0c24: 73, 0x0c25: 74, 0x0c26: 75, 0x0c28: 77,
    0x0c2e: 83, 0x0c2f: 84, 0x0c31: 85, 0x0c33: 86, 0x0c35: 87, 0x0c38: 90, 0x0c39: 91, 0x0c3a: 92, 0x0c3f: 97, 0x0c42: 100, 0x0c43: 101,
    0x0c44: 102, 0x0c45: 103, 0x0c46: 104, 0x0c47: 105, 0x0c49: 107, 0x0c51: 136, 0x0c52: 137, 0x0c55: 141, 0x0c56: 142, 0x0c57: 143,
    0x0c58: 144, 0x0c59: 145, 0x0c5a: 146, 0x0c5b: 147, 0x0c63: 178, 0x0c6c: 197, 0x0c6d: 198, 0x0c79: 258, 0x0c7a: 259, 0x0c7b: 260,
    0x0c7c: 261, 0x0c80: 266, 0x0c84: 367, 0x1001: 115, 0x1002: 116, 0x1003: 117, 0x1004: 118, 0x1005: 119, 0x1009: 121, 0x2001: 200,
    0x2002: 201, 0x2003: 202, 0x2005: 204, 0x2006: 205, 0x2007: 206, 0x2008: 207, 0x2009: 208, 0x200a: 209, 0x200b: 210, 0x200c: 211,
    0x200f: 214, 0x2010: 215, 0x2011: 216, 0x2012: 217, 0x2018: 223, 0x201c: 227, 0x2023: 271, 0x2024: 272, 0x2027: 275, 0x2028: 276,
    0x2029: 277, 0x202a: 278, 0x202d: 281, 0x202e: 282, 0x202f: 283, 0x2031: 285, 0x2035: 289, 0x2036: 290, 0x2037: 291, 0x2038: 292,
    0x2039: 293, 0x203a: 294, 0x203b: 295, 0x203c: 296, 0x203d: 297, 0x2040: 300, 0x2041: 301, 0x2042: 302, 0x204a: 310, 0x204b: 311,
    0x204c: 312, 0x204e: 314, 0x2055: 321,
}
# The same for the commands about a connection, which a host needs to see although nobody is in range.
CONNECTION = (*range(3, 23), *range(33, 43), *range(48, 54), 80, 88, 89, *range(120, 128), 138, 140, *range(152, 160), 164, 212, 213, *range(218, 223),
              *range(224, 227), *range(228, 231), 268, 269, 270, 273, 274, 279, 280, 284, 286, 287, 288)


class Controller:
    def __init__(self, stream, verbose):
        self.stream, self.verbose, self.data = stream, verbose, b""
        self.address, self.patched, self.file, self.unknown = bytes.fromhex("ad5a00000000"), 0, b"", set()
        self.reset_scan()

    def reset_scan(self):
        self.random_address_set = False
        self.scan_address_type = 0
        self.scanning = False

    def legacy_scan(self, code, data):
        """Legacy HCI scan state observed on QCA6390. Keep no random address bytes."""
        if code == 0x2005:
            if len(data) != 6:
                return 0x12
            if self.scanning:
                return 0x0c
            self.random_address_set = True
        elif code == 0x200b:
            if len(data) != 7:
                return 0x12
            if self.scanning:
                return 0x0c
            kind, interval, window, own, policy = struct.unpack("<BHHBB", data)
            if kind > 1 or not 4 <= window <= interval <= 0x4000 or own > 3 or policy > 3:
                return 0x12
            self.scan_address_type = own
        else:  # LE Set Scan Enable, Core Vol 4 Part E section 7.8.11
            if len(data) != 2 or data[0] > 1 or data[1] > 1:
                return 0x12
            if data[0] and self.scan_address_type in (1, 3) and not self.random_address_set:
                return 0x12
            self.scanning = bool(data[0])
        return 0

    def read(self, size):
        while len(self.data) < size:
            more = self.stream.recv(4096)
            if not more:
                raise EOFError
            self.data += more
        value, self.data = self.data[:size], self.data[size:]
        return value

    def event(self, code, data):
        self.stream.sendall(bytes((EVENT, code, len(data))) + data)

    def complete(self, code, data=b"\0"):
        self.event(0x0e, struct.pack("<BH", 1, code) + data)

    def segment(self, data):
        """The two files of the bring-up. Only the last segment of the patch is answered."""
        self.file += data
        kind, length = self.file[0], int.from_bytes(self.file[1:4], "little") + 4
        last = len(self.file) >= length
        if last:
            print(f"bluetooth: file of type {kind}, {len(self.file)} bytes", flush=True)
            self.patched |= kind
        silent = kind == 1 and self.file[14] & 1 if len(self.file) > 14 else False
        if last or not silent:
            self.complete(0xfc00, b"\0\x1e")
        if last:
            self.file = b""

    def command(self, code, data):
        if self.verbose:
            print(f"bluetooth: command {code:#06x}, {len(data)} bytes", flush=True)
        if code == 0xfc48:
            return                                  # the real one's answer is lost while the speed changes
        if code == 0xfc00 and data[0] == 0x19:
            self.complete(code, bytes((0, 0x19, 12)) + struct.pack("<IHHI", 0x10, 0x37, 0x200, 0x400a0200))
        elif code == 0xfc00 and data[0] == 0x1e:
            self.segment(data[2:])
        elif code == 0xfc17:
            self.complete(code)
        elif code == 0xfc14:
            self.address = data[::-1]
            self.complete(code)
        elif code == 0x0c03:
            if data:
                return self.complete(code, b"\x12")
            self.reset_scan()
            self.complete(code)
        elif code in (0x2005, 0x200b, 0x200c):
            self.complete(code, bytes((self.legacy_scan(code, data),)))
        elif code == 0x1002:
            self.complete(code, b"\0" + self.supported())
        elif code == 0x1004:
            page = min(data[0], len(FEATURES) - 1)
            self.complete(code, bytes((0, page, len(FEATURES) - 1)) + FEATURES[page])
        elif code == 0x1009:
            self.complete(code, b"\0" + self.address)
        elif code == 0x0c14:
            self.complete(code, b"\0" + bytes(248))
        elif code == 0x2018:
            with open("/dev/urandom", "rb") as source:
                self.complete(code, b"\0" + source.read(8))
        elif code in (0x0401, 0x0405, 0x0419, 0x041b, 0x041d):
            self.event(0x0f, struct.pack("<BBH", 0, 1, code))
            if code == 0x0401:
                self.event(0x01, b"\0")             # an inquiry that finds nobody
        elif code in FIXED:
            self.complete(code, b"\0" + FIXED[code])
        elif code in STORE:
            self.complete(code)
        else:
            if code not in self.unknown:
                print(f"bluetooth: command {code:#06x} is not known: {data.hex()}", flush=True)
                self.unknown.add(code)
            self.complete(code, b"\1")

    def supported(self):
        bits = bytearray(64)
        for bit in (*BITS.values(), *CONNECTION):
            bits[bit // 8] |= 1 << bit % 8
        return bytes(bits)

    def run(self):
        while True:
            kind = self.read(1)[0]
            if kind == COMMAND:
                code, size = struct.unpack("<HB", self.read(3))
                self.command(code, self.read(size))
            elif kind == 2:
                _, size = struct.unpack("<HH", self.read(4))
                self.read(size)
            elif kind == 0xfd:                      # in-band sleep: the host asks if the chip listens
                self.stream.sendall(b"\xfc")
            elif kind in (0xfc, 0xfe):              # it does itself; it sleeps
                pass
            else:
                print(f"bluetooth: byte {kind:#x} where a packet begins", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("socket", help="where QEMU listens: -serial unix:PATH,server=on,wait=off")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    with socket.socket(socket.AF_UNIX) as stream:
        stream.connect(args.socket)
        try:
            Controller(stream, args.verbose).run()
        except EOFError:
            return 0


if __name__ == "__main__":
    sys.exit(main())
