#!/usr/bin/env python3
"""Execute original and repaired commpage FIFO routines in small QEMU guests.

The guest is self-owned. Source-body changes for the ELF harness are recorded
explicitly; the Mach trap is a counter substitute, not an XNU scheduling test.
The third run injects CLREX before STXR to exercise reservation-loss paths.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

SOURCE_SHA256 = "25645c7ee8e6c6c3319f12e593409a63af03488bf7e8e9b312b77cbb49cae860"
PATCH_SHA256 = "a53cd058d2516987b1d44a5f7182f6870e8ba7bd3c37b142bd3a5280180ca188"
HERE = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def need(value, message):
    if not value:
        raise ValueError(message)


def adapt(source, inject):
    source = re.sub(r"^#include[^\n]*\n", "", source, flags=re.M)
    need(source.count(".section __TEXT_EXEC,__commpage_text,regular,pure_instructions") == 1,
         "unexpected source section")
    source = source.replace(".section __TEXT_EXEC,__commpage_text,regular,pure_instructions",
                            '.section .text.pfz,"ax"').replace(".private_extern", ".global")
    source, count = re.subn(r"\tmov\s+x16, #-58[^\n]*\n\tsvc\s+#0x80", """
    adrp x16, pfz_preempt_count
    add x16, x16, :lo12:pfz_preempt_count
    ldr x17, [x16]
    add x17, x17, #1
    str x17, [x16]""", source)
    need(count == 1, "expected exactly one pfz_exit trap")
    if inject:
        for register, label in (("x3", "enq"), ("x2", "deq")):
            pattern = r"(\tstxr\s+w10, w11, \[" + register + r"\])"
            hook = f"""
    adrp x12, pfz_loss_budget
    add x12, x12, :lo12:pfz_loss_budget
    ldr w13, [x12]
    cbz w13, Linject_resume_{label}
    sub w13, w13, #1
    str w13, [x12]
    clrex
    adrp x12, pfz_inject_preemption
    add x12, x12, :lo12:pfz_inject_preemption
    ldr w13, [x12]
    cbz w13, Linject_resume_{label}
    mov x15, #1
Linject_resume_{label}:
"""
            source, count = re.subn(pattern, lambda m: hook + m[1], source)
            need(count == 1, "expected one STXR per helper")
    return """.equ MACHDEP_TPIDR_CPU_DATA_COUNT, 12
.equ MACHDEP_TPIDR_THREAD_DATA_COUNT, 52
.macro ARM64_STACK_PROLOG
.endm
.macro ARM64_STACK_EPILOG name
    ret
.endm
.macro PUSH_FRAME
    stp x29, x30, [sp, #-16]!
    mov x29, sp
.endm
.macro POP_FRAME
    mov sp, x29
    ldp x29, x30, [sp], #16
.endm
""" + source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--patch", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--lld", default="ld.lld")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    args = parser.parse_args()
    args.lld = shutil.which(args.lld) or args.lld
    need(sha(args.source) == SOURCE_SHA256, "unqualified commpage source")
    need(sha(args.patch) == PATCH_SHA256, "unqualified PFZ repair")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    target = out / "tree/osfmk/arm/commpage/commpage_asm.s"
    target.parent.mkdir(parents=True)
    shutil.copyfile(args.source, target)
    subprocess.run(["git", "apply", "--check", str(args.patch.resolve())],
                   cwd=out / "tree", check=True)
    subprocess.run(["git", "apply", str(args.patch.resolve())], cwd=out / "tree", check=True)
    linker = out / "guest.ld"
    linker.write_text("""ENTRY(_start)
SECTIONS {
 . = 0x40080000;
 .text : { *(.text.boot) *(.text*) }
 .rodata : { *(.rodata*) }
 .data : { *(.data*) }
 .bss (NOLOAD) : { . = ALIGN(16); bss_start = .; *(.bss*) *(COMMON)
                  . = ALIGN(16); bss_end = .; . += 65536; stack_top = .; }
 /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
""")
    report = dict(schema="route-a-macos-pfz-execution-v1", complete=False, passed=False,
                  source_sha256=SOURCE_SHA256, patch_sha256=PATCH_SHA256,
                  patched_source_sha256=sha(target), runner_sha256=sha(__file__),
                  guest_sha256=sha(HERE / "guest.c"), entry_sha256=sha(HERE / "entry.S"),
                  scope="Extracted FIFO helpers and public retry loops in bare-metal QEMU",
                  adapters=["Mach-O section/export directives to ELF",
                            "ordinary ARM64 stack macros",
                            "pfz_exit Mach trap replaced by observable counter",
                            "CLREX and delayed-preemption marker injection in the loss run"],
                  real_scheduler_verified=False, concurrent_stress_verified=False,
                  physical_execution_verified=False, xnu_boot_verified=False,
                  apple_userspace_verified=False, os_boot_verified=False, runs=[])
    for tool in ("clang", "lld", "qemu"):
        value = getattr(args, tool)
        report[tool] = subprocess.check_output([value, "--version"], text=True).splitlines()[0]
    try:
        for name, cpu, arch, text, inject in (
            ("original-lse", "cortex-a76", "armv8.2-a+lse", args.source.read_text(), False),
            ("ordinary-armv8", "cortex-a57", "armv8-a", target.read_text(), False),
            ("forced-reservation-loss", "cortex-a57", "armv8-a", target.read_text(), True),
        ):
            work = out / name
            work.mkdir()
            assembly = work / "commpage.S"
            assembly.write_text(adapt(text, inject))
            binary = work / "guest.elf"
            command = [args.clang, "--target=aarch64-none-elf", "-march=" + arch,
                       "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mgeneral-regs-only",
                       "-nostdlib", "-O2", "-fuse-ld=" + args.lld, "-DINJECT_LOSS=" + str(int(inject)),
                       str(HERE / "entry.S"), str(HERE / "guest.c"), str(assembly),
                       "-Wl,-T," + str(linker), "-Wl,--build-id=none", "-o", str(binary)]
            print("BUILD", name, flush=True)
            with (work / "build.log").open("w") as log:
                subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=60)
            run = [args.qemu, "-M", "virt", "-cpu", cpu, "-m", "64M", "-smp", "1", "-nic", "none",
                   "-display", "none", "-serial", "none", "-monitor", "none",
                   "-semihosting-config", "enable=on,target=native", "-kernel", str(binary)]
            started = time.monotonic()
            result = subprocess.run(run, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=30)
            (work / "run.log").write_text(result.stdout)
            match = re.fullmatch(r"PFZ_CHECKS=(\d+) PASS\s*", result.stdout)
            row = dict(name=name, cpu=cpu, arch=arch, exit_code=result.returncode,
                       checks=int(match[1]) if match else None, seconds=time.monotonic() - started,
                       passed=result.returncode == 0 and bool(match), elf_sha256=sha(binary),
                       adapted_assembly_sha256=sha(assembly), build_command=command, command=run)
            report["runs"].append(row)
            print(name, result.returncode, result.stdout.strip(), flush=True)
            need(row["passed"], name + " failed")
        need(report["runs"][0]["checks"] == report["runs"][1]["checks"], "baseline check counts differ")
        report.update(complete=True, passed=True)
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
