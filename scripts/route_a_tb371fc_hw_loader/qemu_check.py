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

--dialogue is for files packed with --qemu-serial, whose console is the board's
GENI UART. It is a JSON list of [text to wait for, text to type then]. What the
guest prints goes to serial.log either way; the typed text is only there if the
guest echoes it.

--kernel decodes the panel back into text: the board has no UART in the
first-light tree, so XNU's video console is the only place where kernel and
user output appear together. The glyphs come from that kernel's own iso_font.
"""
import argparse
import codecs
import hashlib
import json
from pathlib import Path
import queue
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pack  # noqa: E402  also puts scripts/ on the path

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


GLYPH_WIDTH, GLYPH_HEIGHT = 8, 16
# hw/arm/boot.c puts its own boot code at the load base and, because pack.py's
# header has text_offset 0, moves the Image up by 2 MiB.
QEMU_IMAGE_OFFSET = 0x200000


def console_font(kernel):
    """Map each iso_font glyph (16 rows of 8 bits, bit 0 leftmost) to its character."""
    import route_a_fileset_image as images
    root = images.header(kernel)
    native = images.member(kernel, root, "com.apple.kernel") if root.entries else root
    symbols, count, strings, size = struct.unpack_from("<4I", kernel, native.commands[2][0][0] + 8)
    name = kernel.find(b"\0_iso_font\0", strings, strings + size) + 1 - strings
    found = [value for string, kind, value in
             ((*struct.unpack_from("<IB", kernel, at), struct.unpack_from("<Q", kernel, at + 8)[0])
              for at in range(symbols, symbols + 16 * count, 16))
             if name > 0 and string == name and not kind & 0xe0]
    if len(found) != 1:
        raise SystemExit("the kernel has no unique iso_font symbol")
    at = root.offset(found[0], 256 * GLYPH_HEIGHT)
    glyphs = {}
    for code in range(32, 127):
        rows = kernel[at + code * GLYPH_HEIGHT:at + (code + 1) * GLYPH_HEIGHT]
        glyphs.setdefault(bytes(rows), chr(code))
    return glyphs


def console_text(raw, glyphs, known=None):
    """Read the unscaled text console; a cell that is no exact glyph becomes '?'.

    known keeps decoded rows between calls, because scrolling only moves them."""
    # A delayed pmemsave can truncate the previous sample between stat and read.
    # Never report a partial prompt or cache its incomplete glyph rows.
    if len(raw) < HEIGHT * STRIDE:
        return ""
    lines, known = [], {} if known is None else known
    for top in range(0, HEIGHT - GLYPH_HEIGHT + 1, GLYPH_HEIGHT):
        slab = hashlib.sha256(raw[top * STRIDE:(top + GLYPH_HEIGHT) * STRIDE]).digest()
        if slab in known:
            lines.append(known[slab])
            continue
        rows = [raw[(top + y) * STRIDE:(top + y) * STRIDE + WIDTH * 4] for y in range(GLYPH_HEIGHT)]
        if not any(any(row) for row in rows):
            lines.append("")
            known[slab] = ""
            continue
        lit = [[pixel & 0xffffff != 0 for (pixel,) in struct.iter_unpack("<I", row)] for row in rows]
        line = ""
        for left in range(0, WIDTH, GLYPH_WIDTH):
            cell = bytes(sum(row[left + bit] << bit for bit in range(GLYPH_WIDTH)) for row in lit)
            line += glyphs.get(cell, "?")
        lines.append(line.rstrip())
        known[slab] = lines[-1]
    return "\n".join(lines).strip("\n") + "\n"


def received(link):
    try:
        return link.recv(4096)
    except ConnectionResetError:  # QEMU ended with typed bytes still unread
        return b""


class Serial(threading.Thread):
    """Keep the UART's output, and type each line once its prompt has appeared.

    Reading never waits for typing. The guest sends single bytes, so the socket is full after
    a few hundred of them; the UART then reports no completed byte, and XNU panics while it
    waits for one with interrupts off."""

    def __init__(self, path, log, dialogue, until=None):
        super().__init__(daemon=True)
        self.path, self.log, self.waiting, self.typed = path, log, list(dialogue), 0
        self.until, self.until_seen = until, False
        self.prompt_tail = self.until_tail = ""
        self.lines = queue.Queue()

    def match(self, chunk):
        # The full transcript lives on disk. A match spanning two reads can
        # start at most len(needle) - 1 characters before the new chunk.
        # Stop markers may overlap a consumed prompt, so keep separate tails.
        if self.until and not self.until_seen:
            text = self.until_tail + chunk
            self.until_seen = self.until in text
            self.until_tail = text[max(0, len(text) - len(self.until) + 1):]
        if self.waiting:
            text = self.prompt_tail + chunk
            while self.waiting:
                prompt, line = self.waiting[0]
                at = text.find(prompt)
                if at < 0:
                    self.prompt_tail = text[max(0, len(text) - len(prompt) + 1):]
                    return
                self.waiting.pop(0)
                self.lines.put(line)
                text = text[at + len(prompt):]
            self.prompt_tail = ""

    def type_lines(self, link):
        # XNU polls the UART; a line typed at once would overrun its FIFO.
        while (line := self.lines.get()) is not None:
            try:
                for byte in line.encode():
                    link.send(bytes([byte]))
                    time.sleep(0.02)
            except OSError:  # the guest has stopped
                return
            self.typed += 1

    def run(self):
        while True:
            try:
                link = socket.socket(socket.AF_UNIX)
                link.connect(str(self.path))
                break
            except OSError:
                time.sleep(0.05)
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        typist = threading.Thread(target=self.type_lines, args=(link,), daemon=True)
        typist.start()
        with link, self.log.open("wb") as log:
            while data := received(link):
                log.write(data)
                log.flush()
                self.match(decoder.decode(data))
            self.lines.put(None)
            typist.join()



def build_qemu_argv(qemu, load_address, ram_mib, image, output, *,
                    serial_socket=None, clock_mode="host", ufs_lun0=None, extra_args=()):
    """Construct the QEMU command line for the hardware-loader check, with optional read-only UFS LUN0."""
    machine = (f"tb371fc,kernel-load-base={load_address - QEMU_IMAGE_OFFSET:#x},"
               f"firmware-framebuffer=on,firmware-framebuffer-base={FB_BASE:#x}")
    if ufs_lun0 is not None:
        machine += ",ufs-embedded-ref-clock=on"
    serial_log = Path(output) / "serial.log"
    serial_target = f"unix:{serial_socket},server=on,wait=on" if serial_socket else f"file:{serial_log}"
    argv = [str(qemu), "-M", machine,
            "-smp", "8", "-m", str(ram_mib), "-accel", "tcg", "-display", "none",
            "-nic", "none", "-no-reboot",
            "-serial", serial_target,
            "-d", "int,guest_errors", "-D", str(Path(output) / "exceptions.log"),
            "-monitor", "stdio", "-kernel", str(image)]
    if ufs_lun0 is not None:
        argv.extend([
            "-drive", f"if=none,id=ufs0,file={ufs_lun0},format=raw,readonly=on",
            "-device", "scsi-hd,drive=ufs0,bus=ufs-bus.0,lun=0,logical_block_size=4096,physical_block_size=4096",
        ])
    argv.extend(extra_args)
    if clock_mode == "instruction-1ns":
        argv[1:1] = ["-icount", INSTRUCTION_CLOCK]
    return argv


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--qemu", required=True, help="qemu-system-aarch64 with the tb371fc board")
    parser.add_argument("--image", type=Path, required=True, help="file produced by pack.py")
    parser.add_argument("--output", type=Path, required=True, help="new directory for results")
    parser.add_argument("--load-address", type=lambda v: int(v, 0), default=0x140000000,
                        help="where the file itself starts; default: above XNU's 2 GiB window, "
                             "where kexec --mem-min puts it on the tablet")
    parser.add_argument("--ram-mib", type=int, default=4096, help="RAM from 0x80000000")
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--clock-mode", choices=("host-virtual", "instruction-1ns"),
                        default="host-virtual")
    parser.add_argument("--kernel", type=Path,
                        help="the packed kernel; writes the decoded panel text to console.txt")
    parser.add_argument("--until", help="with --kernel: stop early once the panel shows this text")
    parser.add_argument("--panel-history", type=int, metavar="SECONDS",
                        help="with --kernel: read the panel this often and keep every line that was "
                             "ever on it in history.txt, because the console scrolls")
    parser.add_argument("--dialogue", type=Path, help="JSON list of [wait for, type] for the serial console")
    parser.add_argument("--ufs-lun0", type=Path,
                        help="attach a read-only 4 KiB-sector raw UFS LUN0 image to the tb371fc board")
    parser.add_argument("--ufs-part-guid",
                        help="with --ufs-lun0: pre-validate that the attached raw LUN0 image contains a valid 4 KiB-sector "
                             "GPT with this unique partition GUID (fail-closed, read-only) before launching QEMU")
    parser.add_argument("--qemu-arg", action="append", default=[], metavar="ARG",
                        help="one more QEMU argument, e.g. --qemu-arg=-global --qemu-arg=DEVICE.PROPERTY=on")
    parser.add_argument("--scale", type=int, default=2, help="PNG downscale factor")
    args = parser.parse_args()
    if args.panel_history and not args.kernel or args.until and not (args.kernel or args.dialogue):
        parser.error("--panel-history needs --kernel; --until needs --kernel or --dialogue")
    glyphs = console_font(args.kernel.read_bytes()) if args.kernel else None
    # The stub refuses this too; say so before spending the time budget.
    end = args.load_address + args.image.stat().st_size
    if (hit := pack.reserved_overlap(args.load_address, end)) is not None:
        parser.error(f"the file would occupy {args.load_address:#x}..{end:#x}, over "
                     f"{hit[0]:#x}..{hit[1]:#x}, which the tablet reserves")
    if end > 0x80000000 + (args.ram_mib << 20):
        parser.error("the file would end above the emulated RAM")
    args.output.mkdir(parents=True)
    raw = args.output / "framebuffer.raw"
    serial, socket_path = None, args.output / "serial.socket"
    if args.dialogue:
        serial = Serial(socket_path, args.output / "serial.log", json.loads(args.dialogue.read_text()), args.until)
    ufs_gpt_slice = None
    if args.ufs_part_guid is not None and args.ufs_lun0 is None:
        parser.error("--ufs-part-guid requires --ufs-lun0")
    if args.ufs_lun0 is not None:
        if not args.ufs_lun0.is_file() or args.ufs_lun0.stat().st_size == 0 or args.ufs_lun0.stat().st_size % 4096 != 0:
            parser.error("--ufs-lun0 must be a non-empty regular file whose size is a multiple of 4096 bytes")
        if args.ufs_part_guid is not None:
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            from route_a_owner_ufs_root.gpt_image import inspect_gpt_partition
            try:
                ufs_gpt_slice = inspect_gpt_partition(args.ufs_lun0, args.ufs_part_guid)
            except ValueError as exc:
                parser.error(f"--ufs-part-guid validation failed: {exc}")
    argv = build_qemu_argv(args.qemu, args.load_address, args.ram_mib, args.image, args.output,
                           serial_socket=socket_path if serial else None, clock_mode=args.clock_mode,
                           ufs_lun0=args.ufs_lun0, extra_args=args.qemu_arg)
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    if serial:
        serial.start()
    started, exited, seen = time.monotonic(), False, False
    interval, history = args.panel_history or (15 if args.until else args.seconds), {}
    known = {}
    peek = args.output / "peek.raw"
    while not (exited or seen) and (left := args.seconds - (time.monotonic() - started)) > 0:
        try:
            process.wait(timeout=min(left, interval))
            exited = True
        except subprocess.TimeoutExpired:
            if serial and serial.until_seen:
                seen = True
            elif glyphs and (args.until or args.panel_history):  # the guest keeps running while the monitor copies the panel
                process.stdin.write(f"pmemsave {FB_BASE:#x} {HEIGHT * STRIDE:#x} \"{peek}\"\n")
                process.stdin.flush()
                time.sleep(0.5)
                if peek.exists() and peek.stat().st_size == HEIGHT * STRIDE:
                    text = console_text(peek.read_bytes(), glyphs, known)
                    history.update(dict.fromkeys(text.splitlines()))
                    seen = not serial and bool(args.until) and args.until in text
    elapsed = time.monotonic() - started
    commands = f"stop\ninfo registers\npmemsave {FB_BASE:#x} {FB_REGION:#x} \"{raw}\"\nquit\n"
    monitor = process.communicate(commands if not exited else None, timeout=120)[0]
    (args.output / "monitor.log").write_text(monitor)
    report = {"schema": "route-a-tb371fc-hw-loader-qemu-check-v1", "argv": argv,
              "seconds": args.seconds, "elapsed_seconds": round(elapsed, 1),
              "until": args.until, "until_seen": seen if args.until else None, "clock_mode": args.clock_mode,
              "qemu_exited_early": exited, "lines_typed": serial.typed if serial else None,
              "ufs_lun0": str(args.ufs_lun0) if args.ufs_lun0 is not None else None,
              "ufs_gpt_slice": ufs_gpt_slice,
              "hardware_boot_verified": False}
    for name, pattern in (("pc", r"PC=([0-9a-f]{16})"), ("x0", r"X00=([0-9a-f]{16})"),
                          ("pstate", r"PSTATE=([0-9a-f]+) \S+ (\S+)")):
        match = re.search(pattern, monitor)
        report[name] = match.group(match.lastindex) if match else None
    if raw.exists():
        data = raw.read_bytes()
        (args.output / "framebuffer.png").write_bytes(png(data, args.scale))
        if glyphs:
            text = console_text(data, glyphs)
            (args.output / "console.txt").write_text(text)
            if args.panel_history:  # each distinct line once, in the order first seen
                history.update(dict.fromkeys(text.splitlines()))
                (args.output / "history.txt").write_text("\n".join(history) + "\n")
        report["framebuffer_nonzero_pixels"] = sum(
            1 for (pixel,) in struct.iter_unpack("<I", data[:HEIGHT * STRIDE]) if pixel & 0xffffff)
    peek.unlink(missing_ok=True)
    socket_path.unlink(missing_ok=True)
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
