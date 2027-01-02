# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The Bluetooth controller for QEMU tests: the bring-up of package/QcaBluetooth and the first commands of a stack."""
import importlib.util
import socket
import threading
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "scripts/route_a_first_light/bluetooth_model.py"
SPEC = importlib.util.spec_from_file_location("bluetooth_model", SOURCE)
model = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(model)


class BluetoothModelTest(unittest.TestCase):
    def setUp(self):
        self.host, other = socket.socketpair()
        self.host.settimeout(5)
        self.controller = model.Controller(other, False)

        def run():
            with other:
                try:
                    self.controller.run()
                except EOFError:
                    pass
        self.thread = threading.Thread(target=run)
        self.thread.start()

    def tearDown(self):
        self.host.close()
        self.thread.join(5)

    def ask(self, code, data=b""):
        self.host.sendall(b"\1" + code.to_bytes(2, "little") + bytes((len(data),)) + data)
        head = self.host.recv(3, socket.MSG_WAITALL)
        reply = self.host.recv(head[2], socket.MSG_WAITALL)
        self.assertEqual((head[:2], reply[1:3]), (b"\4\x0e", code.to_bytes(2, "little")))
        return reply[3:]

    def test_bring_up_and_stack(self):
        self.host.sendall(b"\1\x48\xfc\1\x11")                  # the speed has no answer
        self.assertEqual(self.ask(0xfc00, b"\x19")[1:3], b"\x19\x0c")
        patch = bytes((1, 252, 1, 0)) + bytes(10) + b"\3" + bytes(512 - 15)
        for at in range(0, len(patch), 243):
            part = patch[at:at + 243]
            packet = bytes((0x1e, len(part))) + part
            if at + 243 < len(patch):
                self.host.sendall(b"\1\0\xfc" + bytes((len(packet),)) + packet)
            else:
                self.assertEqual(self.ask(0xfc00, packet), b"\0\x1e")
        self.assertEqual(self.ask(0x0c03), b"\0")
        self.assertEqual(self.ask(0xfc14, bytes.fromhex("021122334455")), b"\0")
        self.assertEqual(self.ask(0x1009), b"\0" + bytes.fromhex("554433221102"))
        self.assertEqual(len(self.ask(0x1002)), 65)
        self.assertEqual(self.ask(0x1004, b"\1")[:3], b"\0\1\2")
        self.assertEqual(self.ask(0xfcff), b"\1")               # Unknown HCI Command

    def test_scan_commands(self):
        supported = self.ask(0x1002)[1:]
        self.assertEqual(supported[26] & 0x0c, 0x0c)
        self.assertEqual(supported[37] & 0x60, 0x60)
        self.assertEqual(self.ask(0x2003)[1:3], bytes.fromhex("ff59"))
        for parameters, config, enable, start in (
            (0x200b, "01100010000000", 0x200c, "0101"),
            (0x2041, "0000010110001000", 0x2042, "010100000000"),
        ):
            with self.subTest(parameters=hex(parameters)):
                self.assertEqual(self.ask(0x0c03), b"\0")
                self.assertEqual(self.ask(parameters, bytes.fromhex(config)), b"\0")
                self.assertEqual(self.ask(enable, bytes.fromhex(start)), b"\0")

    def test_tablet_passive_scan_after_reset(self):
        parameters = bytes.fromhex("00e00130000100")
        for initialize in (False, True, True, False):
            self.assertEqual(self.ask(0x0c03), b"\0")
            self.assertEqual(self.ask(0x2001, bytes(8)), b"\0")
            if initialize:
                self.assertEqual(self.ask(0x2005, bytes(range(6))), b"\0")
            self.assertEqual(self.ask(0x200b, parameters), b"\0")
            self.assertEqual(self.ask(0x200c, b"\1\1"), b"\0" if initialize else b"\x12")
            if initialize:
                self.assertEqual(self.ask(0x2005, bytes(range(6))), b"\x0c")
                self.assertEqual(self.ask(0x200b, parameters), b"\x0c")
            self.assertEqual(self.ask(0x200c, b"\0\0"), b"\0")

    def test_rejected_scan_commands_leave_address_state_intact(self):
        self.assertEqual(self.ask(0x200b, bytes.fromhex("00100008000300")), b"\0")
        self.assertEqual(self.ask(0x2005, bytes(5)), b"\x12")
        self.assertEqual(self.ask(0x200b, b""), b"\x12")
        self.assertEqual(self.ask(0x200b, bytes.fromhex("00080010000000")), b"\x12")
        self.assertEqual(self.ask(0x200c, b"\1\0"), b"\x12")
        self.assertEqual(self.ask(0x2005, bytes(range(6))), b"\0")
        self.assertEqual(self.ask(0x200c, b"\1\2"), b"\x12")
        self.assertEqual(self.ask(0x0c03, b"\0"), b"\x12")
        self.assertEqual(self.ask(0x200c, b"\1\0"), b"\0")
        self.assertEqual(self.ask(0x0c03), b"\0")
        self.assertEqual(self.ask(0x200b, bytes.fromhex("00100008000200")), b"\0")
        self.assertEqual(self.ask(0x200c, b"\1\0"), b"\0")


if __name__ == "__main__":
    unittest.main()
