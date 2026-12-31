# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The A650 driver as an increment of the Route A macOS kernel.

The driver is linked into the kernel: Route A adds only Apple's kexts as fileset
members. Its units take the recorded compile commands of the board hardware
archive (one C, one C++). The N2 encoder is one Rust object taken from the
static library that

    RUSTFLAGS="-C no-redzone=yes" cargo build --release --target aarch64-apple-ios

makes in drivers/a650-pm4/ffi; no-redzone because XNU pushes an exception frame
on the interrupted kernel stack. The SQE firmware is a local file and stays in
the private output. Without the tb371fc-gpu boot-arg the driver does nothing.
"""
import json
from pathlib import Path
import subprocess

import build_route_a_corecrypto as crypto
import build_route_a_macos_corecrypto as macos

require = crypto.require
RECIPES = {".cpp": "route_a_tb371fc_board_hw.cpp.json", ".c": "GeniSpi.c.json"}
RECIPE_DIRECTORY = "build/route-a-tb371fc-board-hw"
INCLUDES = ("drivers/Adreno650", "drivers/ArmSmmu4K", "drivers/AdrenoFirmware", "drivers/AdrenoPM4",
            "drivers/A650Gmu", "drivers/a650-pm4/ffi", "package/Tb371fcGpu", "package/QcomDsp", "scripts/route_a_first_light")
SOURCES = ("drivers/Adreno650/*.cpp", "drivers/ArmSmmu4K/*.c", "drivers/AdrenoFirmware/*.c",
           "drivers/AdrenoPM4/AdrenoPM4.c", "drivers/A650Gmu/A650Gmu.c", "package/Tb371fcGpu/*.cpp",
           "package/Tb371fcGpu/RouteAGlue.c")
# linux-firmware qcom/a650_sqe.fw, the version the QEMU model was run with
SQE_SHA256 = "c863ceac3a823af215205d7803776bfdc68098c2c2a5d2fd05b4aa77cd336b4b"
# What only the tablet needs: the GMU image (linux-firmware's and the tablet's are the same file) and the tablet's own zap
# shader, signed for it. The model starts without either.
BOARD_FIRMWARE = {
    "gmu": ("a650_gmu.bin", "df79fa8482fcc7587bb239b9c9e2b24bce4729893b990fe3f82b30da8175b01c"),
    "zap": ("a650_zap.elf", "9fa3242134d6070c4facba48bb5c5ef2206d92995035aec7daff01198e853299"),
}
SYMBOLS = ("_native_gpu_probe", "_native_gpu_n2_test", "_a650_n2_encode", "_native_gpu_sqe_firmware")
MEMBER = "a650_pm4_ffi-"


def sources(root=crypto.ROOT):
    found = [path for pattern in SOURCES for path in sorted(root.glob(pattern))]
    require(len(found) == len({path.name for path in found}) and len(found) > len(SOURCES),
            "driver sources are missing or two have the same name")
    return found


def unit_command(record, source, output, includes):
    """The recorded command with this source and output, and the driver's headers."""
    argv, original = list(record["arguments"]), record["file"]
    require(argv.count(original) == argv.count("-o") == argv.count("-c") == 1, "ambiguous driver compile recipe")
    argv[argv.index(original)] = str(source)
    argv[argv.index("-o") + 1] = str(output)
    # The driver is not written for the kernel's -Weverything.
    return argv + ["-w", *("-I" + str(path) for path in includes)]


def sqe_source(firmware):
    return ("    .section __DATA,__const\n    .p2align 4\n    .globl _native_gpu_sqe_firmware, _native_gpu_sqe_firmware_size\n"
            f'_native_gpu_sqe_firmware:\n    .incbin "{firmware}"\n    .p2align 2\n'
            f"_native_gpu_sqe_firmware_size:\n    .long {Path(firmware).stat().st_size}\n")


def board_source(directory):
    """The two images under the names the driver looks for."""
    lines = ["    .section __DATA,__const"]
    for kind, (name, _) in BOARD_FIRMWARE.items():
        symbol = f"_native_gpu_{kind}_firmware"
        lines += ["    .p2align 4", f"    .globl {symbol}, {symbol}_size", f"{symbol}:",
                  f'    .incbin "{directory / name}"', "    .p2align 2", f"{symbol}_size:",
                  f"    .long {(directory / name).stat().st_size}"]
    return "\n".join(lines) + "\n"


def compile_units(journal, root, environment, compiler_sha256, sqe, encoder, archiver, rows, board=None):
    out = journal.out / "native-adreno"
    out.mkdir()
    includes = [crypto.ROOT / directory for directory in INCLUDES]
    for directory in includes:
        for header in sorted(directory.glob("*.h")):
            journal.protect(header)
    journal.protect(Path(__file__))
    recipes = {}
    for suffix, name in RECIPES.items():
        path = root / RECIPE_DIRECTORY / name
        journal.protect(path)
        recipes[suffix] = json.JSONDecoder().raw_decode(path.read_text())[0]
    units = {}
    for source in sources():
        record, output = recipes[source.suffix], out / (source.stem + ".adreno.o")
        argv = unit_command(record, source, output, includes)
        if board is not None:
            argv.append("-DTB371FC_BOARD_GPU_FIRMWARE=1")
        require(journal.protect(argv[0], tool=True)["sha256"] == compiler_sha256, "driver compiler identity differs")
        identity = journal.protect(source)
        macos.compile_command(journal, argv, "adreno-" + source.stem, cwd=Path(record["directory"]),
                              env=environment, timeout=300)
        units[source.name] = dict(source=identity, object=journal.protect(output))
        rows = [*rows, str(output)]

    images = None
    if board is not None:
        board = board.resolve(strict=True)
        require(not board.is_relative_to(crypto.ROOT), "board firmware must stay outside the repository")
        files = {}
        for name, digest in BOARD_FIRMWARE.values():
            files[name] = journal.protect(board / name)
            require(files[name]["sha256"] == digest, "unexpected board firmware: " + name)
        assembly, output = out / "board.S", out / "board.adreno.o"
        assembly.write_text(board_source(board))
        journal.protect(assembly)
        journal.execute([recipes[".c"]["arguments"][0], "--no-default-config", "--target=arm64-apple-ios27.0", "-c",
                         str(assembly), "-o", str(output)], "adreno-board", env=environment)
        images = dict(firmware=files, object=journal.protect(output))
        rows = [*rows, str(output)]
    firmware = journal.protect(sqe.resolve())
    require(firmware["sha256"] == SQE_SHA256, "this is not the reviewed public a650_sqe.fw")
    assembly, output = out / "sqe.S", out / "sqe.adreno.o"
    assembly.write_text(sqe_source(firmware["path"]))
    journal.protect(assembly)
    journal.execute([recipes[".c"]["arguments"][0], "--no-default-config", "--target=arm64-apple-ios27.0", "-c",
                     str(assembly), "-o", str(output)], "adreno-sqe", env=environment)
    library = journal.protect(encoder.resolve())
    members = [name for name in subprocess.run([str(archiver), "t", library["path"]], check=True, text=True,
                                               capture_output=True).stdout.splitlines() if name.startswith(MEMBER)]
    require(len(members) == 1, "the encoder library does not have exactly one own object")
    data = journal.execute([str(archiver), "p", library["path"], members[0]], "adreno-encoder")
    rust = out / "encoder.adreno.o"
    rust.write_bytes(data)
    rows = [*rows, str(output), str(rust)]
    return dict(units=units, sqe=dict(firmware=firmware, object=journal.protect(output)),
                **(dict(board=images) if images else {}),
                encoder=dict(library=library, object=journal.protect(rust)),
                runs_only_with="tb371fc-gpu boot-arg", guest_execution_verified=False), rows


def kernel_contract(data):
    strict = crypto.loader.strict_kernel(data)
    return {name: crypto.symbol_span(strict, data, name, 1)["segment"] for name in SYMBOLS}


def verify(source, checked):
    """Admit the driver objects during relinking."""
    native = source["native_adreno"]
    records = [unit["object"] for unit in native["units"].values()] + [native["sqe"]["object"], native["encoder"]["object"]]
    if "board" in native:
        records.append(native["board"]["object"])
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    for record in records:
        checked(record)
    require(sorted(row for row in rows if row.endswith(".adreno.o")) == sorted(record["path"] for record in records),
            "macOS final link does not select exactly the recorded driver objects")
    require(kernel_contract(Path(source["kernel"]["path"]).read_bytes()) == source["native_adreno_kernel"],
            "linked kernel differs from the driver receipt")
