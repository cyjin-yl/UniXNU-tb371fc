"""Firmware inputs for primary-CPU XNU bring-up on QEMU's TB371FC board.

The modeled hardware follows cyjin-yl/qemu-tb371fc, hw/arm/lenovo-tb371fc.c.
This describes a fixed 512 or 896 MiB diagnostic machine below the reserved SM8250 region,
not the physical tablet's complete memory map or an Apple device identity.
"""
from pathlib import Path
import struct
import uuid

import probe_route_a_qemu_entry as entry
import route_a_qemu_platform as platforms
import route_a_tb371fc_nvram as nvram


SOURCES = Path(__file__).resolve().parent / "route_a_tb371fc_entry"
RAM_BASE, RAM_SIZE = 0x80000000, 0x20000000
RAM_HOLE_BASE = 0xBBB00000
RAM_PROFILES = {"512m": RAM_SIZE, "896m": 0x38000000}
# The QEMU-only paravirtual PCIe lane's 1 GiB window starts at 0xc0000000, so
# RAM from 0x80000000 must stay below it (qemu-tb371fc paravirt-pcie=on).
PV_PCIE_RAM_LIMIT = 0x40000000
STUB_BASE, STUB_LIMIT = 0x80080000, 0x80090000
KERNEL_PA, BOOT_ARGS_PA = 0x90004000, 0x92000000
COUNTER_FREQUENCY = 19200000
UART_BASE = 0x00A90000
GIC_DISTRIBUTOR, GIC_REDISTRIBUTOR = 0x17A00000, 0x17A60000
SOC_BASE, SOC_SIZE = 0x00100000, 0x17F00000
MODELED_CPUS, BOOT_CPUS = 8, 1
MACHINE = "tb371fc,kernel-load-base=0x80000000"


def memory_size(profile=None):
    """Admit only two reviewed contiguous windows below the firmware hole."""
    selected = "512m" if profile is None else profile
    if type(selected) is not str or selected not in RAM_PROFILES:
        raise ValueError("unsupported TB371FC memory profile")
    size = RAM_PROFILES[selected]
    if RAM_BASE + size > RAM_HOLE_BASE:
        raise ValueError("TB371FC memory profile intersects the firmware hole")
    return size


def make_adt(seed, *, native_gicv3=False, native_devices=False, memory_map=(), ram_size=RAM_SIZE,
             paravirt_pcie=False, hardware_ram_base=None, boot_manifest_hash=None,
             boot_uuid=None, qemu_serial=False, display=False, ufs=False,
             ufs_part_guid=None, ufs_lba_range=None, sd_part_guid=None, first_light=False):
    """Describe CPU0 and actual MMIO while the other seven CPUs remain off.

    The default and GIC-only profiles do not advertise an XNU serial device.
    native_devices additionally selects a GENI-capable candidate and declares
    that this model has no Apple CTRR engine. These firmware declarations do
    not establish successful driver initialization, a console or SMP support.
    ArmCpu adds the arm-io physical base to child register offsets. A nonzero
    base is also required by pe_identify_machine before it reads CPU frequency.

    hardware_ram_base selects the physical tablet's first-light tree for
    scripts/route_a_tb371fc_hw_loader: RAM is the caller's window inside the
    real 0xc0000000 block, and the GENI UART node is left out because its QUP
    clock state after Linux kexec is unknown and an unclocked access can hang.
    The root compatible is "lenovo,tb371fc-first-light": the Stage 6 board
    layer matches "lenovo,tb371fc" exactly and would otherwise write the real
    GCC clocks, TLMM pins and I2C devices, which no hardware run has reviewed.
    kernel-ctrr-to-be-enabled = 0 is also declared: the SoC has no Apple CTRR
    engine, and ml_unsafe_kernel_text_init needs the value before sdt_init.
    Everything else stays the QEMU-reviewed synthetic tree; it is not a
    complete description of the tablet.

    boot_manifest_hash (48 bytes, hardware tree only) also declares the local
    boot policy of route_a_macos_adt.py: SIP on, unauthenticated root allowed.
    Apple's Image4 kext needs both before it finishes AppleImage4's start.

    boot_uuid (hardware tree only) names the root volume. kern.bootuuid reads it,
    and launchd and syslogd ask for that value. rd= still selects the root.

    qemu_serial (hardware tree only) adds the GENI UART as the console. It is for
    QEMU, where the block always answers; the tablet must not get this tree.

    display (hardware tree only) states that there is a display. WindowServer waits
    for as many IOMobileFramebuffer services as /arm-io has children with the device
    type display-subsystem, and makes a virtual display when there is none. The node
    has no registers: the service (package/Tb371fcDisplay/MobileFramebuffer.cpp)
    writes to the framebuffer of the boot loader.
    """
    hardware = hardware_ram_base is not None
    ram_base = hardware_ram_base if hardware else RAM_BASE
    entry.require(type(native_gicv3) is bool, "native_gicv3 must be an explicit boolean")
    entry.require(type(native_devices) is bool, "native_devices must be an explicit boolean")
    entry.require(not native_devices or native_gicv3,
                  "native devices require the native GICv3 profile")
    entry.require(type(paravirt_pcie) is bool, "paravirt_pcie must be an explicit boolean")
    entry.require(not paravirt_pcie or (native_gicv3 and ram_size <= PV_PCIE_RAM_LIMIT),
                  "paravirt PCIe needs the native GICv3 and RAM of at most 1 GiB")
    entry.require(len(seed) == 256, "unsupported entropy length")
    entry.require(boot_manifest_hash is None or hardware and len(boot_manifest_hash) == 48,
                  "a boot manifest hash is 48 bytes and belongs to the hardware tree")
    entry.require(boot_uuid is None or hardware and str(uuid.UUID(boot_uuid)).upper() == boot_uuid,
                  "a boot UUID is upper case and belongs to the hardware tree")
    entry.require(not qemu_serial or hardware, "qemu_serial extends the hardware tree")
    entry.require(not display or hardware, "display extends the hardware tree")
    entry.require(type(ufs) is bool, "ufs must be an explicit boolean")
    entry.require(not ufs or hardware, "ufs extends the hardware tree")
    if sd_part_guid is not None:
        entry.require(hardware and not ufs and uuid.UUID(sd_part_guid).int and
                      str(uuid.UUID(sd_part_guid)).upper() == sd_part_guid,
                      "SDCC2 requires an exclusive hardware root and canonical partition GUID")
    if ufs_part_guid is not None:
        entry.require(ufs, "ufs_part_guid requires ufs=True")
        parsed_guid = uuid.UUID(ufs_part_guid)
        entry.require(parsed_guid.int != 0 and str(parsed_guid).upper() == ufs_part_guid,
                      "ufs_part_guid must be a non-zero upper-case canonical UUID")
    if ufs_lba_range is not None:
        entry.require(ufs, "ufs_lba_range requires ufs=True")
        parts = ufs_lba_range.split(":") if isinstance(ufs_lba_range, str) else []
        entry.require(len(parts) == 2 and all(item.isascii() and item.isdigit() for item in parts),
                      "ufs_lba_range must be <start_lba>:<block_count> in base-10")
        start_lba, block_count = int(parts[0]), int(parts[1])
        entry.require(start_lba >= 2 and block_count >= 1 and start_lba + block_count < (1 << 64),
                      "ufs_lba_range must have start_lba >= 2 and block_count >= 1")
    serial = native_devices or qemu_serial
    if hardware:
        entry.require(not (native_devices or paravirt_pcie) and native_gicv3 and
                      ram_base == platforms.HW_RAM_BASE and type(ram_size) is int and
                      ram_size > 0 and ram_size % 0x200000 == 0 and
                      ram_base + ram_size <= platforms.HW_RAM_LIMIT,
                      "hardware ADT needs native GICv3 only and RAM inside the real 0xc0000000 block")
    else:
        entry.require(type(ram_size) is int and ram_size in RAM_PROFILES.values() and
                      RAM_BASE + ram_size <= RAM_HOLE_BASE,
                      "ADT RAM must use a reviewed TB371FC memory profile below the firmware hole")
    u32 = lambda value: struct.pack("<I", value)
    u64 = lambda value: struct.pack("<Q", value)
    node = entry.adt_node
    # The tablet's own name, written as macOS expects one ("NAMEn,n"): without the numbers MobileGestalt has no ProductType, and apsd
    # ends with an exception. It is not the name of any Mac.
    return node("device-tree", [("model", b"TB371FC1,1\0" if hardware
                                 else b"route-a-tb371fc-primary-probe\0"),
                ("compatible", (b"lenovo,tb371fc-first-light" if hardware and not ufs and (first_light or not sd_part_guid) else b"lenovo,tb371fc")
                 + b"\0qcom,sm8250\0")], [
        # XNU gives memory outside this range Device attributes, also where a driver asks for write-combined.
        # The memory shared with the DSPs lies below XNU's own block, and an unaligned store there then faults.
        node("chosen", [("random-seed", seed), ("dram-base", u64(RAM_BASE)),
                        ("dram-size", u64(ram_base + ram_size - RAM_BASE)),
                        ("crypto-hash-method", b"sha2-384\0"),
                        ("amfi-only-platform-code", u32(1)),
                        *([("kernel-ctrr-to-be-enabled", u32(0))]
                          if native_devices or hardware else []),
                        *([("boot-manifest-hash", boot_manifest_hash)] if boot_manifest_hash else []),
                        *([("boot-uuid", boot_uuid.encode() + b"\0")] if boot_uuid else []),
                        *([("sd-root-part-guid", sd_part_guid.encode() + b"\0")] if sd_part_guid else []),
                        *([("ufs-root-part-guid", ufs_part_guid.encode() + b"\0")] if ufs_part_guid else []),
                        *([("ufs-root-lba", ufs_lba_range.encode() + b"\0")] if ufs_lba_range else []),
                        *nvram.empty_nvram_proxy()],
             [node("memory-map", memory_map), node("manifest-properties"),
              *([node("asmb", [("lp-sip0", u64(0)), ("lp-sip1", u32(1))])]
                if boot_manifest_hash else [])]),
        # "reg" is MPIDR_EL1's affinity. The kernel starts the others through PSCI; the boot argument cpus=N bounds it.
        node("cpus", children=[node("cpu%d" % index, [
            ("state", b"waiting\0" if index else b"running\0"), ("reg", u32(index << 8)), ("device_type", b"cpu\0"),
            ("compatible", b"arm,cortex-a77\0" if index >= 4 else b"arm,cortex-a55\0"),
            ("timebase-frequency", u32(COUNTER_FREQUENCY))]) for index in range(MODELED_CPUS if hardware else 1)]),
        # kern.hv_vmm_present: in a virtual machine bluetoothd leaves its chip alone, among others.
        node("defaults", [("vmm-present", u32(0 if hardware else 1)),
                          *([("serial-device", u32(1))] if serial else []),
                          # Without it the kernel, built for small devices, has 1024 for the whole system: it reads files again and
                          # again and kills processes to get vnodes. This is the kernel's own formula for a Mac.
                          *([("kern.maxvnodes", u32(min(ram_size // 65536 + 1024, 263168)))] if hardware else [])]),
        # The kernel is built with the iPhone's limit for one interrupt, 625 us here. This is the one XNU has for a Mac, in picoseconds as it
        # wants it from outside. "-b" is the value for after the start, which machine_timeout_bsd_init() otherwise sets back to the built-in one.
        *([node("machine-timeouts", [("interrupt-masked", u64(35500000000)), ("interrupt-masked-b", u64(35500000000))])] if hardware else []),
        node("options"),
        node("product", [("product-name", b"Lenovo TB371FC\0" if hardware
                          else b"QEMU TB371FC primary CPU probe\0"),
                         ("model", b"lenovo,tb371fc\0"),
                         # MobileGestalt's descriptions of the product and the board. Without "sub-product-type" apsd ends with an
                         # exception again and again, and Setup Assistant waits for it forever. Names of our own, as above.
                         *([("product-description", b"Lenovo TB371FC\0"), ("sub-product-type", b"TB371FC1,1\0"),
                            ("unique-model", b"TB371FCAP\0")] if hardware else [])]),
        node("arm-io", [("device_type", b"qcom,sm8250\0"),
                        ("ranges", struct.pack("<QQQ", 0, SOC_BASE, SOC_SIZE))], [
            # The legacy ArmCpu provider owns /intc. Native XNU owns /gic and
            # requires armcpu-skip-gic=1 so the provider does not switch PPI27
            # from the native Group 0/FIQ route to its Group 1/IRQ route.
            node("gic" if native_gicv3 else "intc", [("compatible", b"arm,gic-v3\0"),
                          *([("interrupt-controller", b"master\0")] if native_gicv3 else []),
                          ("reg", struct.pack("<4Q", GIC_DISTRIBUTOR - SOC_BASE, 0x10000,
                                              GIC_REDISTRIBUTOR - SOC_BASE, 0x100000)),
                          ("redistributor-stride", u64(0x20000))]),
            *([] if hardware and not serial else [node("uart", [
                ("compatible", b"qcom,geni-debug-uart\0"),
                ("reg", struct.pack("<QQ", UART_BASE - SOC_BASE, 0x4000)),
                *([("AAPL,phandle", u32(1))] if serial else [])])]),
            *([node("disp0", [("device_type", b"display-subsystem\0"),
                              ("compatible", b"tb371fc,boot-framebuffer\0")])] if display else []),
        ]),
        *([paravirt_pcie_node()] if paravirt_pcie else []),
    ])


def paravirt_pcie_node():
    """The QEMU-only /pv-io lane, encoded once by the macOS ADT builder."""
    import route_a_macos_adt as macos_adt
    return macos_adt.paravirt_pcie_node(entry.adt_node)
