# SPDX-License-Identifier: MIT
"""Test the native SDCC2 card profile on synthetic data only."""
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from route_a_owner_ram_root import sign_root
from route_a_rootfs import prepare_microsd as sd

GUID = uuid.UUID("fee10243-520c-4982-9810-bd83ed7d4114")
SIZE = 4 << 30


class MicroSD(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.path = Path(cls.tmp.name)
        cls.reader = cls.path / "reader"
        src = ROOT / "scripts/route_a_owner_ufs_root"
        regions = re.search(r"static Region regions\[\] = \{(.*?)\};", (src / "sdcc2_transport.cpp").read_text())[1]
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=undefined",
                        "-DSDCC2_PAGES=" + ",".join(re.findall(r"0x[0-9a-f]+", regions)),
                        "-fno-sanitize-recover=all", "-I", src, src / "sdcc2.c", src / "sdcc2_gpt.c",
                        src / "route_a_tb371fc_ufs_gpt_slice.c", ROOT / "tests/tb371fc_sdcc2_test.c",
                        "-o", cls.reader], check=True)

    def setUp(self):
        self.image = self.path / self._testMethodName
        self.parts = sd.layout(SIZE, sd.ALIGN, GUID)
        self.cli = [sys.executable, sd.__file__, "--image", self.image, "--size-bytes", str(SIZE),
                    "--part-guid", str(GUID), "--fixture"]

    def read(self, mode, guid=GUID, *lba):
        subprocess.run([self.reader, mode, self.image, str(guid), *lba], check=True, timeout=10)

    def _build_synthetic_gpt_image(self, size, root_size):
        parts = sd.layout(size, root_size, GUID)
        with self.image.open("w+b", buffering=0) as disk:
            disk.truncate(size)
            root = parts[2]["start"] * 512
            # Populate deterministic pattern spanning > 128 blocks at head and tail for CMD18 multi-block verification.
            head_block = bytearray(132 * 512)
            head_block[:11] = b"SDCC2-BEGIN"
            for i in range(11, len(head_block)):
                head_block[i] = (i * 37 + 13) & 0xff
            os.pwrite(disk.fileno(), head_block, root)
            tail_block = bytearray(65536)
            for i in range(len(tail_block)):
                tail_block[i] = (i * 53 + 7) & 0xff
            tail_block[-512:-503] = b"SDCC2-END"
            os.pwrite(disk.fileno(), tail_block, root + root_size - len(tail_block))
            for offset, data in sd.gpt(size, parts):
                sd.write_at(disk.fileno(), offset, data)
        return parts

    def test_plan_and_safety(self):
        plan = json.loads(subprocess.check_output(self.cli + ["--dry-run"]))
        self.assertTrue(plan["dry_run"])
        self.assertFalse(self.image.exists())
        self.assertEqual([p["start"] for p in plan["partitions"]], [8192, 2105344, 2629632])
        self.image.write_bytes(b"keep")
        self.assertNotEqual(subprocess.run(self.cli + ["--apply"], capture_output=True).returncode, 0)
        self.assertEqual(self.image.read_bytes(), b"keep")
        for size in (1, sd.ALIGN + 512, SIZE):
            with self.assertRaises(ValueError):
                sd.layout(SIZE, size, GUID)
        with self.image.open("rb") as stream, self.assertRaisesRegex(ValueError, "whole-disk"):
            sd.check_device(self.image, stream.fileno())

    def test_cmd18_multiblock_fallback_and_high_lba_mock(self):
        res = subprocess.run([self.reader, "mock"], capture_output=True, text=True, check=True, timeout=10)
        self.assertIn("PASS: sdcc2 mock CMD18+CMD12, fallback, and >4GiB LBA suite", res.stderr)
        self.assertIn("PASS: SDCC2 shutdown", res.stderr)

    def test_transport_halt_and_partial_rail_failure(self):
        """Exercise the actual late-halt gate without an XNU scheduler or real RPMh."""
        source = (ROOT / "scripts/route_a_owner_ufs_root/sdcc2_transport.cpp").read_text()
        rails = source[source.index("static int releaseRails()"):source.index("static int io_1v8(")]
        gate = source[source.index("static constexpr unsigned kReady"):source.index("} // namespace")]
        halt = source[source.index('extern "C" int RouteASdcc2Shutdown('):]
        program = r"""
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstring>
static uintptr_t railBase = 1;
static uint32_t railAddress[] = {0x100, 0x200};
static unsigned calls, failAt, delays, finishAt, shutdowns, slept;
static constexpr unsigned failBoth = ~0u;
static uint32_t addresses[10], values[10];
static int sdcc2Host;
static const char *messages[3];
static unsigned count;
static void boot_progress_stage(const char *text) {
    assert(count < 3);
    messages[count++] = text;
}
static int rpmh_amc_write(uintptr_t base, uint32_t addr, uint32_t value) {
    assert(base == 1 && calls < 10);
    addresses[calls] = addr;
    values[calls] = value;
    ++calls;
    return calls == failAt || failAt == failBoth ? EIO : 0;
}
static void IOSleep(unsigned ms) { slept += ms; }
""" + rails + gate + r"""
static void IODelay(unsigned us) {
    assert(us == 10 && !beginOperation());
    if (++delays == finishAt) endOperation();
}
static int sdcc2_shutdown(int *host, int (*release)()) {
    assert(host == &sdcc2Host && transportState == (kReady | kStopping));
    ++shutdowns;
    return release();
}
""" + halt + r"""
int main() {
    assert(!beginOperation() && !RouteASdcc2Shutdown());
    assert(!publishTransport() && !calls && !count); // late open cannot revive the host
    transportState = 0;
    assert(publishTransport() && beginOperation() && !beginOperation());
    assert(RouteASdcc2Shutdown() == EBUSY && delays == 10000 && !calls);
    endOperation();
    assert(!beginOperation() && !RouteASdcc2Shutdown() && !calls);
    assert(count == 1 && strstr(messages[0], "shutdown busy"));
    const unsigned failures[] = {0, 1, 2, failBoth};
    for (unsigned failure : failures) {
        calls = delays = transportState = count = 0;
        failAt = failure;
        finishAt = 3;
        assert(publishTransport() && beginOperation());
        assert(RouteASdcc2Shutdown() == (failure ? EIO : 0));
        assert(delays == 3 && !beginOperation() && !RouteASdcc2Shutdown());
        assert(calls == 2 && addresses[0] == 0x104 && addresses[1] == 0x204);
        assert(!values[0] && !values[1] && !slept);
        unsigned expected = 0;
        if (failure == 1 || failure == failBoth) assert(strstr(messages[expected++], "ldoc9 release failed"));
        if (failure == 2 || failure == failBoth) assert(strstr(messages[expected++], "ldoc6 release failed"));
        assert(count == expected + 1);
        assert(strstr(messages[expected], failure ? "shutdown incomplete" : "shutdown isolated"));
    }
    assert(shutdowns == 4);
    count = 0;
    for (failAt = 1; failAt <= 6; ++failAt) {
        calls = 0;
        assert(enableRails() == EIO && !slept && calls == failAt + 2);
        assert(addresses[failAt] == 0x104 && addresses[failAt+1] == 0x204);
        assert(!values[failAt] && !values[failAt+1]);
    }
    calls = failAt = 0;
    assert(!enableRails() && calls == 6 && slept == 20);
    assert(values[0] == 2960 && values[3] == 2960 && values[2] == 1 && values[5] == 1);
    railBase = 0;
    assert(releaseRails() == ENODEV && calls == 6);
    assert(count == 1 && strstr(messages[0], "no RPMh mapping"));
}
"""
        binary = self.path / "halt"
        subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-fsanitize=undefined",
                        "-fno-sanitize-recover=all", "-x", "c++", "-", "-o", binary],
                       input=program, text=True, check=True)
        subprocess.run([binary], check=True, timeout=10)

    def test_large_256gib_multi_gb_root_slice_above_4gib(self):
        # 256 GiB nominal SDXC card with an 8 GiB APFS rootfs extending well past LBA 0x00800000 (4 GiB).
        card_size = 256 << 30
        root_size = 8 << 30
        parts = self._build_synthetic_gpt_image(card_size, root_size)
        end_lba = parts[2]["start"] + parts[2]["sectors"] - 1
        self.assertGreater(end_lba, 0x00800000)
        self.assertGreater((parts[2]["start"] * 512) + root_size, 4 << 30)
        self.read("valid")

    def test_sign_root_streaming_matches_in_memory(self):
        payload = bytes((i * 29 + 5) & 0xff for i in range(3 * 1024 * 1024 + 4096))
        img = self.path / "stream_root.raw"
        img.write_bytes(payload)
        fake_key = b"VROOTKEY" + b"\x80" + bytes(383) + b"\x01\x00\x01"
        h_mem, t_mem = sign_root.header(payload, GUID, 3, fake_key)
        h_str, t_str = sign_root.header_file(img, GUID, 3, fake_key)
        self.assertEqual(h_mem, h_str)
        self.assertEqual(t_mem, t_str)

    def test_sign_root_streaming_rejects_growing_file_immediately(self):
        # Verify header_file() stops immediately on seen > size instead of extending hashes bytearray.
        img = self.path / "growing_root.raw"
        img.write_bytes(b"\x11" * 4096)
        fake_key = b"VROOTKEY" + b"\x80" + bytes(383) + b"\x01\x00\x01"

        class GrowingStream:
            def __init__(self):
                self.calls = 0

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n):
                self.calls += 1
                if self.calls == 1:
                    return b"\x11" * 4096
                if self.calls == 2:
                    return b"\x22" * 4096
                raise AssertionError("header_file continued reading past seen > size")

        stream = GrowingStream()
        with mock.patch.object(Path, "open", return_value=stream):
            with self.assertRaisesRegex(SystemExit, "changed size"):
                sign_root.header_file(img, GUID, 1, fake_key)
        self.assertEqual(stream.calls, 2)

    def test_corruption_and_wrong_partition(self):
        with self.image.open("w+b", buffering=0) as disk:
            disk.truncate(SIZE)
            root = self.parts[2]["start"] * 512
            os.pwrite(disk.fileno(), b"SDCC2-BEGIN", root)
            os.pwrite(disk.fileno(), b"SDCC2-END", root + sd.ALIGN - 512)

            def install(parts):
                for offset, data in sd.gpt(SIZE, parts):
                    sd.write_at(disk.fileno(), offset, data)

            install(self.parts)
            self.read("valid")
            self.read("reject", uuid.uuid4())
            for at in (510, 512 + 16, 1024 + 80, SIZE - 1024, SIZE - 512 + 16):
                original = os.pread(disk.fileno(), 1, at)
                os.pwrite(disk.fileno(), bytes([original[0] ^ 1]), at)
                self.read("reject")
                os.pwrite(disk.fileno(), original, at)
            for changes in (dict(start=8192), dict(start=self.parts[2]["start"] + 1),
                            dict(type=sd.TYPES[0]), dict(sectors=SIZE // 512), dict(sectors=8191)):
                install([*self.parts[:2], dict(self.parts[2], **changes)])
                self.read("reject")
            install([dict(self.parts[0], guid=str(GUID)), *self.parts[1:]])
            self.read("reject")

    def test_file_inside_the_data_partition(self):
        # The Fedora card: exFAT, then a Linux partition that must stay out of reach.
        linux = "0fc63daf-8483-4772-8e79-3d69d8477de4"
        card, fedora = str(GUID), str(uuid.uuid4())
        parts = [dict(self.parts[0], start=2048, sectors=1 << 21, guid=card),
                 dict(self.parts[1], type=linux, start=2048 + (1 << 21), sectors=1 << 20, guid=fedora)]
        first, count = 300008, 8192
        with self.image.open("w+b", buffering=0) as disk:
            disk.truncate(SIZE)
            os.pwrite(disk.fileno(), b"SDCC2-BEGIN", first * 512)
            os.pwrite(disk.fileno(), b"SDCC2-END", (first + count - 1) * 512)
            for offset, data in sd.gpt(SIZE, parts):
                sd.write_at(disk.fileno(), offset, data)
        end = parts[1]["start"]
        self.read("valid", card, f"{first}:{count}")
        self.read("reject", card)
        # sfdisk writes 2048 as the first usable sector; the card of 2027-01-02 was refused for it. Both copies must say the same.
        with self.image.open("r+b", buffering=0) as disk:
            for place, result in ((1, "reject"), (SIZE // 512 - 1, "valid")):
                header = bytearray(os.pread(disk.fileno(), 92, place * 512))
                header[40:48] = (2048).to_bytes(8, "little")
                header[16:20] = bytes(4)
                header[16:20] = zlib.crc32(header).to_bytes(4, "little")
                os.pwrite(disk.fileno(), header, place * 512)
                self.read(result, card, f"{first}:{count}")
        for guid, lba in ((fedora, f"{end}:8192"), (card, f"{end}:8192"), (card, f"{end - 8}:16"),
                          (card, "2040:16"), (card, f"{first + 1}:8192"), (card, f"{first}:8191"),
                          (card, f"{first}:{SIZE}"), (str(uuid.uuid4()), f"{first}:{count}")):
            with self.subTest(guid=guid, lba=lba):
                self.read("reject", guid, lba)

    @unittest.skipUnless(shutil.which("mkfs.exfat") and shutil.which("mkfs.fat"), "needs exfatprogs and dosfstools")
    def test_formatted_card(self):
        subprocess.run(self.cli + ["--apply"], check=True, stdout=subprocess.PIPE)
        self.read("valid")
        if shutil.which("sgdisk"):
            result = subprocess.check_output(["sgdisk", "-v", self.image], text=True)
            self.assertIn("No problems found", result)

    @unittest.skipUnless(os.environ.get("TB371FC_SD_QEMU"), "set TB371FC_SD_QEMU to a tb371fc QEMU binary")
    def test_board_multiblock_qtest(self):
        self._build_synthetic_gpt_image(256 << 30, 8 << 30)
        command = [os.environ["TB371FC_SD_QEMU"], "-M",
                   "tb371fc,ufs-enabled=off,gcc-boot-configured=on,sdcc2-reference=on",
                   "-accel", "qtest", "-display", "none", "-serial", "null", "-monitor", "none",
                   "-m", "128M", "-S", "-qtest", "stdio", "-qtest-log", "/dev/null",
                   "-drive", f"if=none,id=card,file={self.image},format=raw,snapshot=on",
                   "-device", "sd-card,drive=card,bus=sd-bus"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as qemu:
            try:
                subprocess.run([self.reader, "qtest", self.image, str(GUID)], stdin=qemu.stdout,
                               stdout=qemu.stdin, check=True, timeout=45)
            finally:
                qemu.terminate()
                qemu.wait(timeout=10)

    @unittest.skipUnless(os.environ.get("TB371FC_SD_QEMU") and shutil.which("mkfs.exfat") and shutil.which("mkfs.fat"),
                         "set TB371FC_SD_QEMU and install exfatprogs/dosfstools")
    def test_board(self):
        subprocess.run(self.cli + ["--apply"], check=True, stdout=subprocess.PIPE)
        command = [os.environ["TB371FC_SD_QEMU"], "-M",
                   "tb371fc,ufs-enabled=off,gcc-boot-configured=off,sdcc2-reference=on",
                   "-accel", "qtest", "-display", "none", "-serial", "null", "-monitor", "none",
                   "-m", "128M", "-S", "-qtest", "stdio", "-qtest-log", "/dev/null",
                   "-drive", f"if=none,id=card,file={self.image},format=raw,snapshot=on",
                   "-device", "sd-card,drive=card,bus=sd-bus"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as qemu:
            try:
                subprocess.run([self.reader, "qtest", self.image, str(GUID)], stdin=qemu.stdout,
                               stdout=qemu.stdin, check=True, timeout=45)
            finally:
                qemu.terminate()
                qemu.wait(timeout=10)
