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
    0x080f, 0x0402, 0x0403, 0x2001, 0x2005, 0x2006, 0x2008, 0x2009, 0x200a, 0x200b, 0x200c, 0x2010, 0x2011, 0x2012, 0x2024, 0x2027,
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


class Controller:
    def __init__(self, stream, verbose):
        self.stream, self.verbose, self.data = stream, verbose, b""
        self.address, self.patched, self.file, self.unknown = bytes.fromhex("ad5a00000000"), 0, b"", set()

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
            self.complete(code)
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
        """The bit map of the commands above, by the numbers of the Core Specification (Vol 4, Part E, 6.27)."""
        bits = bytearray(b"\xff" * 12 + bytes(52))
        for octet, value in ((14, 0xe8), (15, 0xfe), (17, 0x3f), (18, 0x3f), (19, 0xe0), (20, 0x1f), (22, 0xe4), (24, 0x40), (25, 0xf7), (26, 0xff),
                             (27, 0xff), (28, 0x7f), (30, 0x3c), (32, 0x03), (33, 0xe0), (34, 0xff), (35, 0xff), (36, 0xff), (37, 0x03), (39, 0x04)):
            bits[octet] = value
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
