#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Start a first-light recovery image on QEMU's tb371fc board, tablet style.

The kernel is taken out of the finished boot image, so the bytes that would be
flashed are the bytes that run. qemu_firmware.S enters it at EL1 at 0xa0080000
below a GIC with two Security states and records every access that a hypervisor
or EL3 may refuse. The watchdog bite resets the machine; the firmware then
notes the time and stops, and the evidence is read as the next boot would find
it. Without a bite the run ends with the time budget. The optional pause profile
captures the WATCHDOG event before device reset and cannot verify reboot.

The report holds the RAM log, the last level, the recorded traps and the
guest time of the bite. QEMU models no caches, no secure firmware of the
tablet, and no loss of RAM across a reset. A result here is not a hardware
result.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "route_a_tb371fc_hw_loader")]
import pack  # noqa: E402
import qemu_check as panel  # noqa: E402
import recovery_image  # noqa: E402

LOAD, REPORT, SECURE_RAM = 0xa0080000, 0x80001000, 0x14680000
REPORT_BYTES, COUNTER_HZ = 0x820, 19200000
RAM_MIB = 6144  # up to 0x200000000, so that the RAM log exists
CLASSES = {0x07: "FP/SIMD", 0x15: "SVC", 0x16: "HVC", 0x17: "SMC", 0x18: "system register", 0x20: "instruction abort",
           0x24: "data abort"}


class Monitor:
    def __init__(self, path, process):
        self.socket = socket.socket(socket.AF_UNIX)
        for _ in range(200):
            try:
                self.socket.connect(str(path))
                break
            except OSError:
                if process.poll() is not None:
                    raise SystemExit("QEMU did not start: " + process.stderr.read())
                time.sleep(0.05)
        self.stream, self.events = self.socket.makefile("rwb", buffering=0), []
        self.read()
        self.call("qmp_capabilities")

    def read(self):
        return json.loads(self.stream.readline() or b'{"event": "CLOSED"}')

    def call(self, command, **arguments):
        self.stream.write(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
        while True:
            message = self.read()
            if "event" in message:
                self.events.append(message)
                if message["event"] == "CLOSED":
                    raise SystemExit("QEMU closed its monitor")
            else:
                if "error" in message:
                    raise SystemExit(f"{command}: {message['error']}")
                return message["return"]


def ram_log(data):
    """The text of a persistent_ram console zone, oldest byte first."""
    signature, start, size = struct.unpack_from("<3I", data)
    text = data[12:12 + size]
    if signature != 0x43474244 or start > size or size > len(data) - 12:
        return None
    return (text[start:] + text[:start]).decode("ascii", "replace")


def traps(data):
    magic, count = struct.unpack_from("<2Q", data)
    if magic != 0x54524150:
        return None
    found = {}
    for at in range(16, 16 + 32 * min(count, 64), 32):
        esr, elr, _, x0 = struct.unpack_from("<4Q", data, at)
        kind = CLASSES.get(esr >> 26, hex(esr >> 26))
        if esr >> 26 == 0x17:
            what = f"SMC x0={x0 & 0xffffffff:#x}"
        elif esr >> 26 == 0x18:
            iss = esr & 0x1ffffff
            what = "%s S%d_%d_C%d_C%d_%d" % ("MRS" if iss & 1 else "MSR", iss >> 20 & 3, iss >> 14 & 7,
                                              iss >> 10 & 15, iss >> 1 & 15, iss >> 17 & 7)
        else:
            what = f"{kind} esr={esr:#x}"
        found.setdefault(what, []).append(hex(elr))
    return {"count": count, "seen": {what: sorted(set(where)) for what, where in found.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--recovery-image", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory for results")
    parser.add_argument("--load-address", type=lambda v: int(v, 0), default=LOAD, choices=(LOAD,), help=argparse.SUPPRESS)
    parser.add_argument("--seconds", type=int, default=600, help="host time budget")
    parser.add_argument("--pcie-gpu", action="store_true",
                        help="enable the TB371FC PCIe, RPMh, USB and GPU reference devices")
    parser.add_argument("--pause-at-watchdog", action="store_true",
                        help="capture the bite before device reset (no reboot claim)")
    parser.add_argument("--snapshot", type=int, nargs="*", default=[], help="host seconds at which to save the panel")
    parser.add_argument("--hang", type=int, choices=range(8), help="ask the kernel to hang at this level; changes one "
                                                                   "command-line word in memory, not the image file")
    parser.add_argument("--corrupt", action="store_true", help="flip one payload byte in memory; the loader must refuse")
    parser.add_argument("--cross", default="aarch64-linux-gnu-")
    args = parser.parse_args()
    facts = recovery_image.check(boot := args.recovery_image.read_bytes())
    image = bytearray(recovery_image.gzip.decompress(boot[4096:4096 + facts["kernel_gzip_bytes"]]))
    slot = pack.STUB_SLOT
    if args.hang is not None:
        old, new = b"first-light-hang=-", b"first-light-hang=%d" % args.hang
        if image.count(old) != 1:
            raise SystemExit("the image has no first-light-hang=- placeholder")
        at = image.index(old)
        image[at:at + len(old)] = new
        words = lambda data: sum(struct.unpack(f"<{len(data) // 8}Q", data)) & (2 ** 64 - 1)
        struct.pack_into("<Q", image, slot + 56, words(bytes(image[slot + 4096:])))
    if args.corrupt:
        image[slot + 4096 + 0x100000] ^= 1
    args.output.mkdir(parents=True)
    out = args.output.resolve()
    with tempfile.TemporaryDirectory() as work:
        run = lambda *argv: subprocess.run(argv, check=True)
        run(args.cross + "as", "-o", f"{work}/fw.o", str(HERE / "qemu_firmware.S"))
        run(args.cross + "ld", "-T", str(HERE / "qemu_firmware.ld"), "-o", str(out / "firmware.elf"), f"{work}/fw.o")
        kernel = Path(work) / "Image"
        kernel.write_bytes(image)
        firmware = hashlib.sha256((out / "firmware.elf").read_bytes()).hexdigest()
        machine = ("tb371fc,secure-el3=on,secure-release-all=on,firmware-framebuffer=on,firmware-framebuffer-base=0x9c000000,"
                   f"secure-ram-regions={SECURE_RAM:#x}/0x10000,secure-firmware-sha256={firmware},"
                   "secure-reset-x0=0x0,secure-reset-x1=0x0")
        extra = []
        if args.pcie_gpu:
            machine += (",pcie-reference=on,spmi-profile=reference,usb-reference=on,rpmh-profile=reference,"
                        "gpu-smmuv500-reference=on,adreno-3d-g1=on")
            # Set the same initial CX state as the power trace profile, without
            # enabling its per-access diagnostic stream in the guest-error log.
            extra = ["-global", "qcom-sm8250-gpucc.enabled-reference=on",
                     "-global", "qcom-gpu-cx-gdsc.boot-collapsed-reference=on"]
        argv = [args.qemu, "-icount", panel.INSTRUCTION_CLOCK, *extra, "-M", machine, "-smp", "8", "-m", str(RAM_MIB),
                "-accel", "tcg", "-display", "none", "-nic", "none", "-serial", "none", "-monitor", "none",
                "-bios", str(out / "firmware.elf"),
                "-device", f"loader,file={kernel},addr={args.load_address:#x},force-raw=on",
                "-action", "watchdog=pause" if args.pause_at_watchdog else "watchdog=reset,reboot=reset",
                "-d", "guest_errors,unimp", "-D", str(out / "guest-errors.log"),
                "-qmp", f"unix:{work}/qmp,server=on,wait=off"]
        process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            qmp, started, bitten = Monitor(Path(work) / "qmp", process), time.monotonic(), False
            save = lambda name, base, size: qmp.call("pmemsave", val=base, size=size, filename=str(out / name))
            pending = sorted(args.snapshot)
            while not bitten and (elapsed := time.monotonic() - started) < args.seconds:
                time.sleep(0.5)
                if pending and elapsed >= pending[0]:
                    save("panel.raw", panel.FB_BASE, panel.HEIGHT * panel.STRIDE)
                    (out / f"panel-{pending.pop(0):03}s.png").write_bytes(panel.png((out / "panel.raw").read_bytes(), 2))
                save("traps.bin", REPORT, REPORT_BYTES)
                bitten = struct.unpack_from("<Q", (out / "traps.bin").read_bytes(), 0x810)[0] == 1
                if args.pause_at_watchdog and any(event["event"] == "WATCHDOG" for event in qmp.events):
                    break
            qmp.call("stop")
            save("panel.raw", panel.FB_BASE, panel.HEIGHT * panel.STRIDE)
            save("ram-log.bin", pack.RAM_LOG, pack.RAM_LOG_BYTES)
            save("traps.bin", REPORT, REPORT_BYTES)
            registers = qmp.call("human-monitor-command", **{"command-line": "info registers"})
            qmp.call("quit")
        finally:
            if process.poll() is None:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.terminate()
    (out / "panel.png").write_bytes(panel.png((out / "panel.raw").read_bytes(), 2))
    (out / "panel.raw").unlink()
    text = ram_log((out / "ram-log.bin").read_bytes())
    (out / "ram-log.txt").write_text(text or "")
    record = (out / "traps.bin").read_bytes()
    levels = [int(value) for value in re.findall(r"LEVEL (\d)", text or "")]
    report = {"schema": "route-a-first-light-qemu-check-v1", "argv": [str(value) for value in argv],
              "recovery_image": facts, "hang_level": args.hang, "corrupted": args.corrupt,
              "host_seconds": round(time.monotonic() - started, 1), "watchdog_reset": bitten and "WATCHDOG" in [event["event"] for event in qmp.events],
              "watchdog_event": any(event["event"] == "WATCHDOG" for event in qmp.events),
              "guest_seconds_at_next_boot": None if args.pause_at_watchdog else round(struct.unpack_from("<Q", record, 0x818)[0] / COUNTER_HZ, 3),
              "events": [event["event"] for event in qmp.events],
              "loader_stages": re.findall(r"^S(\d)$", text or "", re.M), "levels": levels,
              "last_log_time": (re.findall(r"^\[(\d+\.\d+)\]", text or "", re.M) or [None])[-1],
              "panic": (re.findall(r"^panic\(.*", text or "", re.M) or [None])[0],
              "refusable_accesses": traps(record),
              "guest_error_lines": len((out / "guest-errors.log").read_text().splitlines()),
              "pc": (re.findall(r"PC=([0-9a-f]{16})", registers) or [None])[0], "hardware_boot_verified": False}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key != "argv"}, indent=2))


if __name__ == "__main__":
    main()
