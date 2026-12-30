"""Shared, reviewed QEMU firmware profiles for the two real-XNU probes.

The TB371FC profile describes one boot CPU on an eight-CPU model. It does not
qualify SMP, kernel device drivers, a complete OS boot, or physical hardware.
"""
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent
MACHINES = ("virt", "tb371fc")
TB371FC_PROFILES = ("512m", "896m", "896m-fb")
# hw/display/tb371fc-firmware-fb.c validates all 35 MiB, not just one frame.
# This reservation belongs to QEMU. It never expands XNU's allocator window.
FB_BASE, FB_REGION = 0xbe000000, 0x02300000
# arm64 Boot_Video, with bit zero marking a physical address (video_console.c).
BOOT_VIDEO = (FB_BASE | 1, 1, 11776, 2944, 1840, 32)
# Physical TB371FC, as read from Linux 6.12 on the tablet (docs/evidence/
# tb371fc-kexec-entry-probe-20261216.json and docs/ROUTE_A_TB371FC_HW_LOADER.md).
# The bootloader framebuffer lies below the only RAM block handed to XNU, so
# it is never part of XNU's allocator window. scripts/route_a_tb371fc_hw_loader
# is the only consumer; no QEMU profile above selects these.
HW_RAM_BASE, HW_RAM_LIMIT = 0xc0000000, 0x280000000
HW_FB_BASE = 0x9c000000
# Ranges a file for kexec must not occupy, from the tablet's /proc/iomem and its
# 6.12 device tree: firmware and holes, panel and ramdump, Android's kernel, the
# end of the first RAM block with the hole after it, a CMA pool, and the top of
# RAM that Android reserves at boot.
HW_RESERVED = ((0, 0x90500000), (0x9c000000, 0x9e400000), (0xa0080000, 0xa2b36000),
               (0xafcc1000, 0xb0080000), (0xbbaff000, 0xc0000000),
               (0xea000000, 0xffc20000), (0x1f8c00000, 0x200000000),
               (HW_RAM_LIMIT, 1 << 64))
HW_BOOT_BYTES = 0x8000  # boot_args and a device tree with eight processors
HW_BOOT_VIDEO = (HW_FB_BASE | 1, 1, 11776, 2944, 1840, 32)
VIRT_CPUS = ("cortex-a53", "cortex-a57", "cortex-a72", "cortex-a76", "cortex-a710")
VIRT_SOURCES = SCRIPTS / "route_a_qemu_entry"
VIRT_RAM_BASE, VIRT_RAM_SIZE = 0x40000000, 0x20000000
VIRT_STUB_BASE, VIRT_STUB_LIMIT = 0x40080000, 0x40090000
# The QEMU reference devices the Stage 6B-6F board hardware layer probes. A
# kernel built with XNU_ROUTE_A_TB371FC_BOARD_HW reaches GENI I2C, SPMI, the
# GENI SPI14 wrapper and the QFPROM GPU speed bin on any TB371FC ADT. Without
# these models its first access is a synchronous external abort. The speed
# bin is Stage 6E's synthetic reference word, not a fuse reading.
BOARD_REFERENCE_OPTIONS = (
    "spmi-profile=reference", "usb-reference=on", "geni-i2c-enabled=on", "mm8013-reference=on",
    "pmic-io-reference=on", "adc5-reference=on", "geni-spi-reference=on", "nt36532-reference=on",
    "qfprom-gpu-enabled=on", "qfprom-gpu-speed-bin-word=0x00000020",
)


def source_files(machine):
    """Bind every local helper used to select or construct firmware inputs."""
    if machine not in MACHINES:
        raise ValueError("unsupported QEMU machine")
    paths = [Path(__file__).resolve()]
    if machine == "tb371fc":
        # route_a_macos_adt.py encodes the paravirt-pcie /pv-io node.
        paths += [SCRIPTS / "route_a_tb371fc_boot.py", SCRIPTS / "route_a_tb371fc_nvram.py",
                  SCRIPTS / "route_a_macos_adt.py"]
    return paths


def _native_gicv3(machine, value):
    if type(value) is not bool:
        raise ValueError("native_gicv3 must be an explicit boolean")
    if value and machine != "tb371fc":
        raise ValueError("native GICv3 requires --machine tb371fc")
    return value


def _native_devices(machine, value):
    if type(value) is not bool:
        raise ValueError("native_devices must be an explicit boolean")
    if value and machine != "tb371fc":
        raise ValueError("native devices require --machine tb371fc")
    return value


def _tb371fc_option(machine, name, value):
    if type(value) is not bool:
        raise ValueError(name + " must be an explicit boolean")
    if value and machine != "tb371fc":
        raise ValueError(name + " requires --machine tb371fc")
    return value


# PCI endpoints the paravirt PCIe lane can carry, at a fixed slot so that the
# guest's bus numbering is reproducible. QEMU's edu device has MSI and one
# 1 MiB memory BAR; it is the smallest endpoint that exercises BAR allocation
# from the lane's windows and the v2m MSI path.
PCIE_ENDPOINTS = {"edu": ("-device", "edu,addr=01.0")}


def select(machine, *, cpu=None, native_gicv3=False, native_devices=False, memory_profile=None,
           board_references=False, paravirt_pcie=False, pcie_endpoint=None):
    if machine not in MACHINES:
        raise ValueError("unsupported QEMU machine")
    if pcie_endpoint is not None and pcie_endpoint not in PCIE_ENDPOINTS:
        raise ValueError("unsupported paravirt PCIe endpoint")
    if pcie_endpoint is not None and paravirt_pcie is not True:
        raise ValueError("a PCIe endpoint needs the paravirt PCIe lane")
    native_gicv3 = _native_gicv3(machine, native_gicv3)
    native_devices = _native_devices(machine, native_devices)
    native_gicv3 = native_gicv3 or native_devices
    board_references = _tb371fc_option(machine, "board_references", board_references)
    paravirt_pcie = _tb371fc_option(machine, "paravirt_pcie", paravirt_pcie)
    if machine == "tb371fc":
        if cpu is not None:
            raise ValueError("TB371FC fixes its CPU topology; --cpu is only supported with --machine virt")
        # Import only when selected: the board's ADT encoder uses entry helpers.
        import route_a_tb371fc_boot as board
        video = memory_profile == "896m-fb"
        ram_size = board.memory_size("896m" if video else memory_profile)
        if video and (not native_gicv3 or paravirt_pcie):
            raise ValueError("896m-fb requires native GICv3 and excludes paravirt PCIe")
        if paravirt_pcie and not (native_gicv3 and ram_size <= board.PV_PCIE_RAM_LIMIT):
            raise ValueError("paravirt PCIe needs the native GICv3 and RAM of at most 1 GiB")
        options = [board.MACHINE, *(BOARD_REFERENCE_OPTIONS if board_references else ()),
                   *(("paravirt-pcie=on",) if paravirt_pcie else ())]
        if video:
            options.extend(("firmware-framebuffer=on", f"firmware-framebuffer-base={FB_BASE:#x}"))
        return {"machine": machine, "sources": board.SOURCES, "cpu": "cortex-a55",
                "native_gicv3": native_gicv3, "native_devices": native_devices,
                "board_references": board_references, "paravirt_pcie": paravirt_pcie,
                "pcie_endpoint": pcie_endpoint,
                "ram_base": board.RAM_BASE, "ram_size": ram_size,
                **({"qemu_ram_size": FB_BASE + FB_REGION - board.RAM_BASE,
                    "boot_video": BOOT_VIDEO} if video else {}),
                "stub_base": board.STUB_BASE, "stub_limit": board.STUB_LIMIT,
                "physical_base": board.KERNEL_PA, "boot_args_pa": board.BOOT_ARGS_PA,
                "counter_frequency": board.COUNTER_FREQUENCY, "boot_el": 8,
                "modeled_cpus": board.MODELED_CPUS, "boot_cpus": board.BOOT_CPUS,
                "adt_kind": "tb371fc", "fixed_layout": True,
                "qemu_args": ["-M", ",".join(options), "-smp", str(board.MODELED_CPUS),
                              *PCIE_ENDPOINTS.get(pcie_endpoint, ())]}
    if memory_profile is not None:
        raise ValueError("TB371FC memory profile requires --machine tb371fc")
    cpu = "cortex-a76" if cpu is None else cpu
    if cpu not in VIRT_CPUS:
        raise ValueError("unsupported virt CPU")
    return {"machine": machine, "sources": VIRT_SOURCES, "cpu": cpu, "native_gicv3": False, "native_devices": False,
            "ram_base": VIRT_RAM_BASE, "ram_size": VIRT_RAM_SIZE,
            "stub_base": VIRT_STUB_BASE, "stub_limit": VIRT_STUB_LIMIT,
            "physical_base": 0x50004000, "boot_args_pa": 0x52000000,
            "counter_frequency": 62500000, "boot_el": None,
            "modeled_cpus": 1, "boot_cpus": 1, "adt_kind": "qemu-virt", "fixed_layout": False,
            "qemu_args": ["-M", "virt,virtualization=off,secure=off,gic-version=3",
                          "-cpu", cpu, "-smp", "1"]}


def make_adt(profile, seed, *, memory_map=()):
    native_gicv3 = _native_gicv3(profile["machine"], profile.get("native_gicv3", False))
    native_devices = _native_devices(profile["machine"], profile.get("native_devices", False))
    if native_devices and not native_gicv3:
        raise ValueError("native devices require the native GICv3 profile")
    if profile["machine"] == "tb371fc":
        import route_a_tb371fc_boot as board
        return board.make_adt(seed, native_gicv3=native_gicv3,
                              native_devices=native_devices, memory_map=memory_map,
                              ram_size=profile["ram_size"],
                              paravirt_pcie=profile.get("paravirt_pcie", False))
    import probe_route_a_qemu_entry as entry
    return entry.make_adt(profile["cpu"], seed, memory_map=memory_map)


def boot_command_line(profile, command_line):
    """Keep the native Group 0 timer and the retained ArmCpu provider compatible."""
    if not _native_gicv3(profile["machine"], profile.get("native_gicv3", False)):
        return command_line
    if not isinstance(command_line, str):
        raise ValueError("boot command line must be a string")
    options = [value for value in command_line.split()
               if value.lstrip("-").split("=", 1)[0] == "armcpu-skip-gic"]
    if options and options != ["armcpu-skip-gic=1"]:
        raise ValueError("native GICv3 requires exactly one armcpu-skip-gic=1 boot argument")
    if not options:
        command_line = (command_line.rstrip() + " armcpu-skip-gic=1").lstrip()
    if "boot_video" in profile:
        console = [v for v in command_line.split() if v.lstrip("-").split("=", 1)[0] == "vc-text"]
        if console and console != ["vc-text=1"]:
            raise ValueError("896m-fb requires exactly one vc-text=1 boot argument")
        if not console:
            command_line = command_line.rstrip() + " vc-text=1"
    return command_line


def boot_addresses(profile, memory_span):
    """Keep the board kernel fixed and place boot_args after the whole image.

    The original small-kernel location remains the minimum. Larger ordinary
    collections advance boot_args to the next 2 MiB boundary in the same RAM
    window; make_boot_args still checks the conservative initial mapping.
    """
    if isinstance(memory_span, bool) or not isinstance(memory_span, int) or memory_span <= 0:
        raise ValueError("kernel memory span must be a positive integer")
    physical = profile["physical_base"]
    block = 0x200000
    end = physical + memory_span
    arguments = max(profile["boot_args_pa"], (end + block - 1) & -block)
    if arguments + 0x4000 > profile["ram_base"] + profile["ram_size"]:
        raise ValueError("kernel and boot_args exceed the selected RAM window")
    return physical, arguments
