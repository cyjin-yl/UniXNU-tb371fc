"""Shared, reviewed QEMU firmware profiles for the two real-XNU probes.

The TB371FC profile describes one boot CPU on an eight-CPU model. It does not
qualify SMP, kernel device drivers, a complete OS boot, or physical hardware.
"""
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent
MACHINES = ("virt", "tb371fc")
VIRT_CPUS = ("cortex-a53", "cortex-a57", "cortex-a72", "cortex-a76", "cortex-a710")
VIRT_SOURCES = SCRIPTS / "route_a_qemu_entry"
VIRT_RAM_BASE, VIRT_RAM_SIZE = 0x40000000, 0x20000000
VIRT_STUB_BASE, VIRT_STUB_LIMIT = 0x40080000, 0x40090000


def source_files(machine):
    """Bind every local helper used to select or construct firmware inputs."""
    if machine not in MACHINES:
        raise ValueError("unsupported QEMU machine")
    paths = [Path(__file__).resolve()]
    if machine == "tb371fc":
        paths += [SCRIPTS / "route_a_tb371fc_boot.py", SCRIPTS / "route_a_tb371fc_nvram.py"]
    return paths


def select(machine, *, cpu=None, memory_profile=None):
    if machine not in MACHINES:
        raise ValueError("unsupported QEMU machine")
    if machine == "tb371fc":
        if cpu is not None:
            raise ValueError("TB371FC fixes its CPU topology; --cpu is only supported with --machine virt")
        # Import only when selected: the board's ADT encoder uses entry helpers.
        import route_a_tb371fc_boot as board
        return {"machine": machine, "sources": board.SOURCES, "cpu": "cortex-a55",
                "ram_base": board.RAM_BASE, "ram_size": board.memory_size(memory_profile),
                "stub_base": board.STUB_BASE, "stub_limit": board.STUB_LIMIT,
                "physical_base": board.KERNEL_PA, "boot_args_pa": board.BOOT_ARGS_PA,
                "counter_frequency": board.COUNTER_FREQUENCY, "boot_el": 8,
                "modeled_cpus": board.MODELED_CPUS, "boot_cpus": board.BOOT_CPUS,
                "adt_kind": "tb371fc", "fixed_layout": True,
                "qemu_args": ["-M", board.MACHINE, "-smp", str(board.MODELED_CPUS)]}
    if memory_profile is not None:
        raise ValueError("TB371FC memory profile requires --machine tb371fc")
    cpu = "cortex-a76" if cpu is None else cpu
    if cpu not in VIRT_CPUS:
        raise ValueError("unsupported virt CPU")
    return {"machine": machine, "sources": VIRT_SOURCES, "cpu": cpu,
            "ram_base": VIRT_RAM_BASE, "ram_size": VIRT_RAM_SIZE,
            "stub_base": VIRT_STUB_BASE, "stub_limit": VIRT_STUB_LIMIT,
            "physical_base": 0x50004000, "boot_args_pa": 0x52000000,
            "counter_frequency": 62500000, "boot_el": None,
            "modeled_cpus": 1, "boot_cpus": 1, "adt_kind": "qemu-virt", "fixed_layout": False,
            "qemu_args": ["-M", "virt,virtualization=off,secure=off,gic-version=3",
                          "-cpu", cpu, "-smp", "1"]}


def make_adt(profile, seed, *, memory_map=(), native_devices=False):
    if profile["machine"] == "tb371fc":
        import route_a_tb371fc_boot as board
        return board.make_adt(seed, memory_map=memory_map, native_devices=native_devices,
                              ram_size=profile["ram_size"])
    if native_devices:
        raise ValueError("native GENI/GIC firmware requires TB371FC")
    import probe_route_a_qemu_entry as entry
    return entry.make_adt(profile["cpu"], seed, memory_map=memory_map)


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
