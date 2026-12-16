#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Start a packed hardware-loader file on QEMU's tb371fc board the way kexec would.

QEMU loads the arm64 Image at a chosen 2 MiB-aligned address with x0 = FDT,
RAM from 0x80000000 and the firmware framebuffer at 0x9c000000. After the
time budget the CPU state and the framebuffer are saved. Differences from the
tablet: QEMU enters at EL2 (the stub drops to EL1), models no caches, exposes
no hypervisor or secure firmware, and its devices answer where the tablet's
may be unclocked. A result here is not a hardware result.

--clock-mode instruction-1ns adds the same fixed -icount setting the other
Route A QEMU probes use (one guest instruction = 1 ns). With the default host
clock, TCG is slow enough that the development kernel's "interrupts/preemption
disabled for too long" checks can panic before or right after EARLY_BOOT; the
stop then depends on host speed and says nothing about the kernel.
"""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import zlib

INSTRUCTION_CLOCK = "shift=0,align=off,sleep=on"  # same value as probe_route_a_qemu_entry
WIDTH, HEIGHT, STRIDE, FB_BASE, FB_REGION = 2944, 1840, 11776, 0x9c000000, 0x2300000


def png(raw, scale):
    rows = bytearray()
    for y in range(0, HEIGHT, scale):
        line = raw[y * STRIDE:y * STRIDE + WIDTH * 4]
        rows += b"\0"
        for x in range(0, WIDTH * 4, scale * 4):
            rows += bytes((line[x + 2], line[x + 1], line[x]))  # XRGB8888 little endian
    chunk = lambda kind, data: (struct.pack(">I", len(data)) + kind + data
                                + struct.pack(">I", zlib.crc32(kind + data)))
    header = struct.pack(">IIBBBBB", len(range(0, WIDTH, scale)), len(range(0, HEIGHT, scale)),
                         8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(bytes(rows), 6)) + chunk(b"IEND", b""))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--qemu", required=True, help="qemu-system-aarch64 with the tb371fc board")
    parser.add_argument("--image", type=Path, required=True, help="file produced by pack.py")
    parser.add_argument("--output", type=Path, required=True, help="new directory for results")
    parser.add_argument("--load-address", type=lambda v: int(v, 0), default=0x93200000)
    parser.add_argument("--ram-mib", type=int, default=3072, help="RAM from 0x80000000")
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--clock-mode", choices=("host-virtual", "instruction-1ns"),
                        default="host-virtual")
    parser.add_argument("--scale", type=int, default=2, help="PNG downscale factor")
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    raw = args.output / "framebuffer.raw"
    argv = [args.qemu, "-M", f"tb371fc,kernel-load-base={args.load_address:#x},"
            f"firmware-framebuffer=on,firmware-framebuffer-base={FB_BASE:#x}",
            "-smp", "8", "-m", str(args.ram_mib), "-accel", "tcg", "-display", "none",
            "-nic", "none", "-no-reboot", "-serial", f"file:{args.output / 'serial.log'}",
            "-d", "int,guest_errors", "-D", str(args.output / "exceptions.log"),
            "-monitor", "stdio", "-kernel", str(args.image)]
    if args.clock_mode == "instruction-1ns":
        argv[1:1] = ["-icount", INSTRUCTION_CLOCK]
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    try:
        process.wait(timeout=args.seconds)
        exited = True
    except subprocess.TimeoutExpired:
        exited = False
    commands = f"stop\ninfo registers\npmemsave {FB_BASE:#x} {FB_REGION:#x} \"{raw}\"\nquit\n"
    monitor = process.communicate(commands if not exited else None, timeout=120)[0]
    (args.output / "monitor.log").write_text(monitor)
    report = {"schema": "route-a-tb371fc-hw-loader-qemu-check-v1", "argv": argv,
              "seconds": args.seconds, "clock_mode": args.clock_mode,
              "qemu_exited_early": exited,
              "hardware_boot_verified": False}
    for name, pattern in (("pc", r"PC=([0-9a-f]{16})"), ("x0", r"X00=([0-9a-f]{16})"),
                          ("pstate", r"PSTATE=([0-9a-f]+) \S+ (\S+)")):
        match = re.search(pattern, monitor)
        report[name] = match.group(match.lastindex) if match else None
    if raw.exists():
        data = raw.read_bytes()
        (args.output / "framebuffer.png").write_bytes(png(data, args.scale))
        report["framebuffer_nonzero_pixels"] = sum(
            1 for (pixel,) in struct.iter_unpack("<I", data[:HEIGHT * STRIDE]) if pixel & 0xffffff)
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
