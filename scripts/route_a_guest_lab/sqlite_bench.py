#!/usr/bin/env python3
"""Time fresh SQLite processes on a guarded TB371FC serial console."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "route_a_tb371fc_hw_loader"))
import qemu_check as board

SETUP = """PRAGMA temp_store=MEMORY;
CREATE TABLE account(id INTEGER PRIMARY KEY);
CREATE TABLE ledger(id INTEGER PRIMARY KEY, account_id INTEGER, cents INTEGER);
WITH RECURSIVE s(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM s WHERE i<256)
INSERT INTO account SELECT i FROM s;
WITH RECURSIVE s(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM s WHERE i<16384)
INSERT INTO ledger SELECT i, 1+(i*73)%256, (i*7919)%10001-5000 FROM s;"""
QUERY = {
    "A": """SELECT count(*),sum(id*balance),min(balance),max(balance) FROM
(SELECT id,(SELECT sum(cents) FROM ledger WHERE account_id=account.id) AS balance FROM account);""",
    "B": """SELECT count(*),sum(id*balance),min(balance),max(balance) FROM account
LEFT JOIN (SELECT account_id,sum(cents) AS balance FROM ledger GROUP BY account_id) ON account_id=id;""",
}
EXPECTED = "256|1116406|-20491|19851"


def commands(tag, order, linux):
    # Keep lines short for the console. Markers are formed by bash at runtime,
    # so echoing the command (even on a dumb terminal) cannot finish a run.
    build = "/usr/bin/uname -r" if linux else "/usr/bin/sw_vers -buildVersion"
    yield f"t={tag}; export LC_ALL=C"
    yield f"""o=$(/usr/bin/uname -sm) && b=$({build}) && printf '\\n%s os %s %s\\n' "$t" "$o" "$b" """
    for name, sql in (("s", SETUP), *QUERY.items()):
        yield f"{name}='{sql.splitlines()[0]}'"
        for line in sql.splitlines()[1:]:
            yield f"{name}+=' {line}'"
    yield 'db() { /usr/bin/sqlite3 -batch -bail -noheader -init /dev/null :memory: "$1"; }'
    yield """run() { printf '\\n%s start %s\\n' "$t" "$1"; r=$(db "$s $2"); printf '%s end %s %s %s\\n' "$t" "$1" "$?" "$r"; }"""
    for i, plan in enumerate(order):
        yield f'run {i}{plan} "${plan}"'
    yield """v=$(db 'SELECT sqlite_version();') && printf '\\n%s version %s\\n' "$t" "$v" """


def job(tag, order, linux):
    return "\n".join(commands(tag, order, linux)) + "\n"


def job_tag(text, order, linux):
    match = re.match(r"t=([0-9a-f]{20});", text)
    if not match or text != job(match[1], order, linux):
        raise ValueError("job differs from the expected guest, order or workload")
    return match[1]


class Samples:
    def __init__(self, tag, order, linux, start):
        self.prefix = tag.encode() + b" "
        self.order, self.linux, self.start = order, linux, start
        self.os = self.version = self.begin = None
        self.rows = []

    def read(self, line, now):
        if not line.startswith(self.prefix):
            return
        message = line[len(self.prefix):].decode("ascii")
        i = len(self.rows)
        if self.os is None:
            identity = r"Linux aarch64 [\w.+-]+" if self.linux else r"Darwin arm64 26C5035r"
            if re.fullmatch("os " + identity, message):
                self.os = message[3:]
                return
        elif i == len(self.order):
            if not self.version and re.fullmatch(r"version [0-9]+\.[0-9]+\.[0-9]+", message):
                self.version = message.split()[1]
                return
        else:
            key = f"{i}{self.order[i]}"
            if self.begin is None and message == f"start {key}":
                self.begin = now
                return
            if self.begin is not None and message == f"end {key} 0 {EXPECTED}" and now > self.begin:
                self.rows.append(dict(plan=self.order[i], row=EXPECTED, exit_status=0,
                                      command_ns=now - self.begin, from_launch_ns=now - self.start))
                self.begin = None
                return
        raise ValueError("unexpected guest identity, sample sequence, status or result")


def launch(args):
    linux = args.initrd is not None
    machine = "tb371fc"
    options = []
    if linux:
        options = ["-initrd", str(args.initrd), "-append",
                   "console=ttyMSM0,115200n8 rdinit=/init loglevel=3 panic=-1"]
    else:
        # r16 QEMU-only packed RAM root at 0x1c0000000, with a 4 GiB kernel window.
        # Android's physical reservations are not a layout for this model.
        load = 0x1c0000000
        if not 0 < args.image.stat().st_size <= 0x280000000 - load:
            raise ValueError("empty image or exceeds the 8 GiB model")
        machine += (f",kernel-load-base={load-board.QEMU_IMAGE_OFFSET:#x},"
                    f"firmware-framebuffer=on,firmware-framebuffer-base={board.FB_BASE:#x}")
        options = ["-icount", board.INSTRUCTION_CLOCK]
        for prop in ("event-ts-reference", "ib-submit-reference", *(f"extended-3d-g{i}" for i in range(1, 7))):
            options += ["-global", f"qcom-adreno-a650.{prop}=on"]
    return [sys.executable, str(args.guard), str(args.qemu.resolve()), "-M", machine,
            "-accel", "tcg", "-m", "8192", "-smp", "8", "-display", "none",
            "-global", "qcom-adreno-a650.sp-backend=cpu", "-monitor", "none",
            "-serial", "stdio", "-no-reboot", "-kernel", str(args.image), *options]


def collect(process, log, samples, limit, interactive, line_input=False):
    data = bytearray()
    lines = commands(samples.prefix.decode().strip(), samples.order, samples.linux)
    pending, due = b"", 0.0
    first_prompt = None
    with selectors.DefaultSelector() as poll:
        poll.register(process.stdout, selectors.EVENT_READ)
        while not samples.version:
            left = limit - time.monotonic()
            if left <= 0:
                raise TimeoutError("guest did not finish within the boot and workload budget")
            if pending and time.monotonic() >= due:
                size = len(pending) if line_input else 1
                if process.stdin.write(pending[:size]) != size:
                    raise OSError("short write to model serial input")
                pending = pending[size:]
                due = 0 if line_input else time.monotonic() + 0.020
            if not poll.select(min(left, max(0, due - time.monotonic())) if pending else left):
                continue
            chunk = os.read(process.stdout.fileno(), 65536)
            now = time.monotonic_ns()
            if not chunk:
                raise RuntimeError("model exited before guest completion")
            log.write(chunk)
            if b"\n" in chunk:
                log.flush()
            data.extend(chunk)
            while (end := data.find(b"\n")) >= 0:
                samples.read(bytes(data[:end]).rstrip(b"\r"), now)
                del data[:end+1]
            # Wait for the next prompt. Type-ahead echoes can otherwise
            # split a result in the middle of a line or overrun the FIFO.
            if interactive and not pending and data.endswith(b"route-a# "):
                if first_prompt is None:
                    first_prompt = now - samples.start
                line = next(lines, None)
                if line is None and not samples.version:
                    raise ValueError("guest returned to the shell without a complete sample")
                if line:
                    pending = (line + "\n").encode()
                data.clear()
            if len(data) > 65536:
                raise ValueError("unterminated serial record")
    return first_prompt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--order", choices=("A", "B", "AB", "BA", "ABBA", "BAAB"), default="ABBA")
    action = parser.add_subparsers(required=True, dest="action")
    emit = action.add_parser("job", help="emit a script for the root builder's --script option")
    emit.add_argument("--linux", action="store_true", help="emit the control for a Linux initramfs")
    run = action.add_parser("run", help="boot the board and collect serial results")
    delivery = run.add_mutually_exclusive_group()
    delivery.add_argument("--line-input", action="store_true", help="send one complete command per prompt")
    delivery.add_argument("--job", type=Path, help="expect this exact pre-installed job instead of typing")
    run.add_argument("--guard", type=Path, required=True, help="qemu-tb371fc/tb371fc/scripts/model_only.py")
    run.add_argument("--qemu", type=Path, required=True)
    run.add_argument("--image", type=Path, required=True, help="packed r16 Image, or Linux Image with --initrd")
    run.add_argument("--initrd", type=Path, help="select the separate Linux control with a console bash")
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--seconds", type=int, default=900)
    args = parser.parse_args()
    if args.action == "job":
        print(job(secrets.token_hex(10), args.order, args.linux), end="")
        return
    if args.seconds <= 0 or args.output.resolve().is_relative_to(Path(__file__).resolve().parents[2]):
        parser.error("use a positive timeout and a new private directory outside the repository")
    if any(not path.is_file() for path in (args.guard, args.qemu, args.image, args.initrd, args.job) if path):
        parser.error("all inputs must be regular files")
    tag = job_tag(args.job.read_text(), args.order, bool(args.initrd)) if args.job else secrets.token_hex(10)
    argv = launch(args)
    files = {}
    for key in ("guard", "qemu", "image", "initrd", "job"):
        path = getattr(args, key)
        if path:
            with path.open("rb") as source:
                files[key] = hashlib.file_digest(source, "sha256").hexdigest()
    args.output.mkdir(mode=0o700, parents=True)
    files["runner"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    with (args.output / "serial.log").open("xb") as log, (args.output / "qemu.log").open("xb") as err:
        start = time.monotonic_ns()
        samples = Samples(tag, args.order, bool(args.initrd), start)
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, bufsize=0) as proc:
            try:
                prompt = collect(proc, log, samples, start / 1e9 + args.seconds, not args.job, args.line_input)
            finally:
                proc.kill()
    delivery_mode = "job" if args.job else ("interactive-line" if args.line_input else "interactive")
    result = dict(delivery=delivery_mode, guest=samples.os,
                  sqlite=samples.version, sha256=files, samples=samples.rows,
                  model="tb371fc", clock="host-virtual" if samples.linux else "instruction-1ns",
                  timing="host monotonic, UART line receipt", hardware_verified=False, desktop_verified=False)
    if prompt is not None:
        result["first_prompt_ns"] = prompt
    (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
