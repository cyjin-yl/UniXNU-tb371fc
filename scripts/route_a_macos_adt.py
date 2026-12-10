#!/usr/bin/env python3
"""Opt-in macOS 27.3 / 26C5035r ADT builder, parser, validator, and staged closures.

Constructs and validates an Apple flattened Device Tree (ADT) pairing the
TB371FC QEMU SM8250 MMIO topology (`route_a_tb371fc_boot.py`) with the pinned
macOS 27.3 (`Mac17,11` / `K114cAP`) identity, SIP local boot policy
(`/chosen/asmb/lp-sip0`, `lp-sip1`), boot/preboot volume UUIDs, and optional
opt-in UFS and PM8150 SPMI RTC hardware declarations.

Does not alter default TB371FC primary-probe ADTs, does not modify XNU boot
policy or security enforcement, and does not claim root-volume mount, Apple
userspace execution, or physical device boot.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import probe_route_a_qemu_entry as entry
import route_a_tb371fc_boot as board
import route_a_tb371fc_nvram as nvram


# Pinned upstream UniXNU profile metadata (profiles/os/macos-27.3-26C5035r/profile.toml).
MACOS_27_3_PROFILE_COMMIT = "8542980d02b4d2cc5c32ee3542de1760b2562aac"
MACOS_27_3_VERSION = "27.3"
MACOS_27_3_BUILD = "26C5035r"
MACOS_27_3_PRODUCT = "Mac17,11"
MACOS_27_3_DEVICE_CLASS = "K114cAP"
MACOS_27_3_KERNELCACHE_SHA256 = "d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9"

OS_VOLUME_UUID = "84581E99-85BE-4957-AC53-2947E887B3E4"
SYSTEMOS_VOLUME_UUID = "6678E466-2F88-4C56-9408-DC7361BAA0BA"
APP_VOLUME_UUID = "F2AEA010-C8EB-4AF8-92A9-4B90781CD668"

OS_IMAGE_SHA256 = "40d8282eb8650da9b4d7437a981764c48d47ee4bdc5b8b362248f25ecbce0e70"
SYSTEMOS_IMAGE_SHA256 = "14330ed990fe7022114b10718f4defe3049d49b6e5d52fd3ac71a487541cd1f3"
APP_IMAGE_SHA256 = "797bb1e07e354e80e75d3be2658d8f586b343dbdc05cb93cb880e772ab0d23d1"

# SM8250 physical MMIO addresses aligned with cyjin-yl/qemu-tb371fc and TB371FC-6.12 DTS.
UFSHC_BASE = 0x01D84000
UFSHC_SIZE = 0x3000
SPMI_PMIC_ARB_BASE = 0x0C440000
SPMI_PMIC_ARB_CORE_SIZE = 0x1100
SPMI_PMIC_ARB_CHNLS_BASE = 0x0C600000
SPMI_PMIC_ARB_CHNLS_SIZE = 0x2000000
SPMI_PMIC_ARB_OBSRVR_BASE = 0x0E600000
SPMI_PMIC_ARB_OBSRVR_SIZE = 0x100000
SPMI_PMIC_ARB_CNFG_BASE = 0x0C40A000
SPMI_PMIC_ARB_CNFG_SIZE = 0x26000
SPMI_PMIC_ARB_APPS_EE = 0
PM8150_RTC_SID = 0
PM8150_RTC_RW_BASE = 0x6000
PM8150_RTC_ALARM_BASE = 0x6100
PM8150_RTC_SPAN = 0x100

# QEMU-only paravirtual PCIe lane (qemu-tb371fc paravirt-pcie=on, see its
# hw/arm/tb371fc-paravirt-pcie.h). Not SM8250 hardware; the tablet never has
# it. Shaped for macOS's own AppleVirtualPlatformIO / AppleVirtualPlatformPCIE
# / AppleARMGICv3 (VirtualMac2,1), whose ADT contract is recorded in
# docs/evidence/route-a-macos27-vma2-pcie-msi-20261210.json.
PV_PCIE_ECAM_BASE, PV_PCIE_ECAM_SIZE = 0x6C000000, 0x01000000
PV_PCIE_V2M_BASE, PV_PCIE_V2M_SIZE = 0x6FFF0000, 0x1000
PV_PCIE_MMIO_WINDOWS = ((0x70000000, 0x10000000), (0xC0000000, 0x40000000))
PV_PCIE_RAM_LIMIT = board.PV_PCIE_RAM_LIMIT
PV_GIC_PHANDLE = 0x200
PV_GIC_V2M_REG_INDEX = 2  # reg[0] GICD, reg[1] GICR, reg[2] v2m frame
# "interrupt-controller" makes the platform expert publish the node's
# InterruptControllerName as an OSSymbol (IOInterruptController00000200), as
# AppleARMPE does; route-a-dt-interrupt-controller-name-12377.patch gives
# ArmDTPlatform the same step. Not "master": /arm-io/gic is the master the
# native kernel owns.
PV_GIC_INTERRUPT_CONTROLLER = "pv-msi"
PCI_SPACE_MEM32 = 0x02000000

UUID_RE = re.compile(r"^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$")

# Staged macOS 27.3 kext root closures for incremental bring-up.
STAGE1_SECURITY_ROOTS = (
    "com.apple.security.AppleImage4",
    "com.apple.driver.AppleMobileFileIntegrity",
)
STAGE2_BSD_PTHREAD_ROOTS = (
    *STAGE1_SECURITY_ROOTS,
    "com.apple.kec.pthread",
)
STAGE3_STORAGE_APFS_ROOTS = (
    *STAGE2_BSD_PTHREAD_ROOTS,
    "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib",
    "com.apple.AppleFSCompression.AppleFSCompressionTypeDataless",
    "com.apple.iokit.IOStorageFamily",
    "com.apple.filesystems.apfs",
    "com.apple.kext.CoreTrust",
    "com.apple.kext.AppleMatch",
    "com.apple.security.sandbox",
    "com.apple.security.quarantine",
    "com.apple.AppleSystemPolicy",
    "com.apple.kec.Libm",
    "com.apple.kec.corecrypto",
)
STAGE4_FULL_STARTUP_ROOTS = (
    "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib",
    "com.apple.AppleFSCompression.AppleFSCompressionTypeDataless",
    "com.apple.driver.AppleARMPlatform",
    "com.apple.driver.AppleARMWatchdogTimer",
    "com.apple.driver.AppleAudioClockLibs",
    "com.apple.driver.AppleEffaceableStorage",
    "com.apple.driver.AppleIISController",
    "com.apple.driver.AppleM2ScalerCSCDriver",
    "com.apple.driver.AppleMobileFileIntegrity",
    "com.apple.driver.ApplePMGR",
    "com.apple.driver.IODARTFamily",
    "com.apple.filesystems.apfs",
    "com.apple.filesystems.hfs.kext",
    "com.apple.iokit.CoreAnalyticsFamily",
    "com.apple.iokit.IOAVFamily",
    "com.apple.iokit.IOAudio2Family",
    "com.apple.iokit.IOCECFamily",
    "com.apple.iokit.IOCryptoAcceleratorFamily",
    "com.apple.iokit.IOGPUFamily",
    "com.apple.iokit.IOHDCPFamily",
    "com.apple.iokit.IOMobileGraphicsFamily",
    "com.apple.iokit.IOReportFamily",
    "com.apple.iokit.IOSlowAdaptiveClockingFamily",
    "com.apple.iokit.IOStorageFamily",
    "com.apple.iokit.IOSurface",
    "com.apple.kec.Libm",
    "com.apple.kec.corecrypto",
    "com.apple.kec.pthread",
    "com.apple.kext.AppleMatch",
    "com.apple.kext.CoreTrust",
    "com.apple.security.AppleImage4",
    "com.apple.security.sandbox",
    "com.apple.security.quarantine",
    "com.apple.AppleSystemPolicy",
    "com.apple.iokit.IOHIDFamily",
    "com.apple.iokit.IOTimeSyncFamily",
    "com.apple.plugin.IOgPTPPlugin",
    "com.apple.driver.AppleDiskImages2",
    "com.apple.driver.DiskImages",
    "com.apple.driver.DiskImages.FileBackingStore",
    "com.apple.driver.DiskImages.KernelBacked",
    "com.apple.driver.DiskImages.RAMBackingStore",
    "com.apple.driver.DiskImages.ReadWriteDiskImage",
    "com.apple.driver.DiskImages.UDIFDiskImage",
    "com.apple.driver.AppleMultitouchDriver",
    "com.apple.iokit.IONetworkingFamily",
    "com.apple.iokit.IOUSBDeviceFamily",
    "com.apple.driver.AppleUSBXDCI",
    "com.apple.driver.AppleUSBDeviceMux",
    "com.apple.iokit.IOUSBHostFamily",
    "com.apple.driver.usb.AppleUSBXHCI",
    "com.apple.driver.usb.AppleUSBHub",
    "com.apple.driver.usb.AppleUSBHostCompositeDevice",
    "com.apple.driver.usb.IOUSBHostHIDDevice",
    "com.apple.iokit.IOUSBMassStorageDriver",
    "com.apple.iokit.IOSCSIArchitectureModelFamily",
    "com.apple.iokit.IOSCSIBlockCommandsDevice",
    "com.apple.iokit.IOBluetoothFamily",
    "com.apple.iokit.IO80211Family",
    "com.apple.iokit.EndpointSecurity",
    "com.apple.driver.AppleHIDKeyboard",
    "com.apple.driver.AppleTopCaseHIDEventDriver",
    "com.apple.driver.AppleInputDeviceSupport",
    "com.apple.iokit.IOGraphicsFamily",
    "com.apple.driver.driverkit.serial",
    "com.apple.UVCService",
    "com.apple.driver.AppleFDEKeyStore",
    "com.apple.filesystems.lifs",
    "!com.apple.driver.AppleOnboardSerial",
    "!com.apple.driver.AppleSMC",
)

MACOS_CLOSURES = {
    "stage1_security": STAGE1_SECURITY_ROOTS,
    "stage2_bsd_pthread": STAGE2_BSD_PTHREAD_ROOTS,
    "stage3_storage_apfs": STAGE3_STORAGE_APFS_ROOTS,
    "stage4_full_startup": STAGE4_FULL_STARTUP_ROOTS,
}


def _cstr(text: str) -> bytes:
    raw = text.encode("ascii")
    entry.require(b"\0" not in raw, "ADT string property contains embedded NUL")
    return raw + b"\0"


def _uuid_cstr(value: str, label: str) -> bytes:
    entry.require(isinstance(value, str) and bool(UUID_RE.fullmatch(value)),
                  f"{label} must be an uppercase canonical UUID: {value!r}")
    return value.encode("ascii") + b"\0"


def root_matching_dict(volume_uuid: str = OS_VOLUME_UUID) -> bytes:
    """Return the XNU /chosen/root-matching XML dictionary for the APFS System volume."""
    _uuid_cstr(volume_uuid, "root_matching volume_uuid")
    xml = (
        "<dict>"
        "<key>IOProviderClass</key><string>IOMedia</string>"
        "<key>IOPropertyMatch</key><dict>"
        "<key>UUID</key><string>" + volume_uuid + "</string>"
        "</dict>"
        "</dict>"
    )
    return _cstr(xml)


def make_macos_tb371fc_adt(
    seed: bytes,
    *,
    native_gicv3: bool = True,
    native_devices: bool = True,
    memory_map=(),
    ram_size: int = board.RAM_PROFILES["896m"],
    boot_uuid: str = OS_VOLUME_UUID,
    apfs_preboot_uuid: str = OS_VOLUME_UUID,
    include_root_matching: bool = True,
    allow_unauthenticated_root: bool = True,
    include_ufs: bool = False,
    include_pm8150_rtc: bool = False,
    paravirt_pcie: bool = False,
    boot_manifest_hash: bytes | None = None,
) -> bytes:
    """Build an opt-in macOS 27.3 / 26C5035r ADT targeting the TB371FC QEMU board."""
    for flag_name, flag_val in (
        ("native_gicv3", native_gicv3),
        ("native_devices", native_devices),
        ("include_root_matching", include_root_matching),
        ("allow_unauthenticated_root", allow_unauthenticated_root),
        ("include_ufs", include_ufs),
        ("include_pm8150_rtc", include_pm8150_rtc),
        ("paravirt_pcie", paravirt_pcie),
    ):
        entry.require(type(flag_val) is bool, f"{flag_name} must be an explicit boolean")
    entry.require(not paravirt_pcie or (native_gicv3 and ram_size <= PV_PCIE_RAM_LIMIT),
                  "paravirt PCIe needs the native GICv3 and RAM of at most 1 GiB")
    entry.require(not native_devices or native_gicv3,
                  "native devices require the native GICv3 profile")
    entry.require(isinstance(seed, (bytes, bytearray)) and len(seed) == 256,
                  "unsupported entropy length; expected 256 bytes")
    entry.require(type(ram_size) is int and ram_size in board.RAM_PROFILES.values()
                  and board.RAM_BASE + ram_size <= board.RAM_HOLE_BASE,
                  "ADT RAM must use a reviewed TB371FC memory profile below the firmware hole")
    if boot_manifest_hash is not None:
        entry.require(
            isinstance(boot_manifest_hash, (bytes, bytearray)) and len(boot_manifest_hash) == 48,
            "boot_manifest_hash must be a 48-byte SHA-384 digest",
        )

    u32 = lambda v: struct.pack("<I", v)
    u64 = lambda v: struct.pack("<Q", v)
    node = entry.adt_node

    boot_uuid_bytes = _uuid_cstr(boot_uuid, "boot_uuid")
    preboot_uuid_bytes = _uuid_cstr(apfs_preboot_uuid, "apfs_preboot_uuid")

    chosen_props = [
        ("random-seed", bytes(seed)),
        ("dram-base", u64(board.RAM_BASE)),
        ("dram-size", u64(ram_size)),
        ("osenvironment", _cstr("main")),
        ("crypto-hash-method", _cstr("sha2-384")),
        ("cryptex1-certificate-format", _cstr("x509")),
        ("boot-uuid", boot_uuid_bytes),
        ("apfs-preboot-uuid", preboot_uuid_bytes),
        ("board-id", u32(4)),
        ("security-domain", u32(1)),
        ("certificate-production-status", u32(0)),
        ("effective-production-status-ap", u32(0)),
        ("certificate-security-mode", u32(1)),
        ("effective-security-mode-sep", u32(1)),
        ("amfi-only-platform-code", u32(1)),
    ]
    if native_devices:
        chosen_props.append(("kernel-ctrr-to-be-enabled", u32(0)))
    if boot_manifest_hash is not None:
        chosen_props.append(("boot-manifest-hash", bytes(boot_manifest_hash)))
    if include_root_matching:
        chosen_props.append(("root-matching", root_matching_dict(boot_uuid)))
    chosen_props.extend(nvram.empty_nvram_proxy())

    # Local boot policy read by XNU csr_bootstrap (kern_csr.c):
    # lp-sip0=0 keeps SIP protections enabled; lp-sip1=1 sets CSR_ALLOW_UNAUTHENTICATED_ROOT.
    asmb_node = node("asmb", [
        ("lp-sip0", u64(0)),
        ("lp-sip1", u32(1 if allow_unauthenticated_root else 0)),
    ])

    arm_io_children = [
        node(
            "gic" if native_gicv3 else "intc",
            [
                ("compatible", _cstr("arm,gic-v3")),
                *([("interrupt-controller", _cstr("master"))] if native_gicv3 else []),
                ("reg", struct.pack(
                    "<4Q",
                    board.GIC_DISTRIBUTOR - board.SOC_BASE, 0x10000,
                    board.GIC_REDISTRIBUTOR - board.SOC_BASE, 0x100000,
                )),
                ("redistributor-stride", u64(0x20000)),
            ],
        ),
        node(
            "uart",
            [
                ("compatible", _cstr("qcom,geni-debug-uart")),
                ("reg", struct.pack("<QQ", board.UART_BASE - board.SOC_BASE, 0x4000)),
                *([("AAPL,phandle", u32(1))] if native_devices else []),
            ],
        ),
    ]
    if include_ufs:
        arm_io_children.append(
            node(
                "ufshc@1d84000",
                [
                    ("compatible", b"qcom,sm8250-ufshc\0jedec,ufs-2.0\0"),
                    ("reg", struct.pack("<QQ", UFSHC_BASE - board.SOC_BASE, UFSHC_SIZE)),
                ],
            )
        )
    if include_pm8150_rtc:
        arm_io_children.append(
            node(
                "spmi-pmic-arb@c440000",
                [
                    ("compatible", b"qcom,spmi-pmic-arb\0"),
                    ("qcom,ee", u32(SPMI_PMIC_ARB_APPS_EE)),
                    ("reg", struct.pack(
                        "<8Q",
                        SPMI_PMIC_ARB_BASE - board.SOC_BASE, SPMI_PMIC_ARB_CORE_SIZE,
                        SPMI_PMIC_ARB_CHNLS_BASE - board.SOC_BASE, SPMI_PMIC_ARB_CHNLS_SIZE,
                        SPMI_PMIC_ARB_OBSRVR_BASE - board.SOC_BASE, SPMI_PMIC_ARB_OBSRVR_SIZE,
                        SPMI_PMIC_ARB_CNFG_BASE - board.SOC_BASE, SPMI_PMIC_ARB_CNFG_SIZE,
                    )),
                ],
                children=[
                    node(
                        "pm8150-rtc@6000",
                        [
                            ("compatible", b"qcom,pm8941-rtc\0qcom,pm8150-rtc\0"),
                            ("spmi-sid", u32(PM8150_RTC_SID)),
                            ("reg", struct.pack(
                                "<4Q",
                                PM8150_RTC_RW_BASE, PM8150_RTC_SPAN,
                                PM8150_RTC_ALARM_BASE, PM8150_RTC_SPAN,
                            )),
                        ],
                    )
                ],
            )
        )

    product_props = [
        ("product-name", _cstr("MacBook Pro (14-inch PROLED XDR Display)")),
        ("product-description", _cstr("MacBook Pro (14-inch PROLED XDR Display)")),
        ("fdr-product-type", _cstr(MACOS_27_3_PRODUCT)),
        ("sub-product-type", _cstr(MACOS_27_3_PRODUCT)),
        ("unique-model", _cstr(MACOS_27_3_DEVICE_CLASS)),
        ("partition-style", _cstr("macOS")),
        ("compatible-device-fallback", _cstr("Mac17,7")),
        ("compatible-app-variant", _cstr("MacFamily20,1")),
        ("app-macho-architecture", _cstr("arm64")),
        ("artwork-device-idiom", _cstr("mac")),
        ("artwork-scale-factor", u32(2)),
        ("artwork-device-subtype", u32(1986)),
        ("single-stage-boot", u32(1)),
        ("dual-iboot-support", u32(1)),
        ("has-virtualization", u32(1)),
        ("upgradeable-memory", u32(0)),
    ]

    root_children = [
            node(
                "chosen",
                chosen_props,
                [
                    node("memory-map", memory_map),
                    node("manifest-properties"),
                    asmb_node,
                ],
            ),
            node(
                "cpus",
                children=[
                    node(
                        "cpu0",
                        [
                            ("state", _cstr("running")),
                            ("reg", u32(0)),
                            ("device_type", _cstr("cpu")),
                            ("compatible", _cstr("arm,cortex-a55")),
                            ("timebase-frequency", u32(board.COUNTER_FREQUENCY)),
                        ],
                    )
                ],
            ),
            node(
                "defaults",
                [
                    ("vmm-present", u32(1)),
                    *([("serial-device", u32(1))] if native_devices else []),
                ],
            ),
            node("options"),
            node("product", product_props),
            node(
                "arm-io",
                [
                    ("device_type", _cstr("qcom,sm8250")),
                    ("ranges", struct.pack("<QQQ", 0, board.SOC_BASE, board.SOC_SIZE)),
                ],
                arm_io_children,
            ),
    ]
    if paravirt_pcie:
        root_children.append(paravirt_pcie_node(node))

    return node(
        "device-tree",
        [
            ("model", _cstr(MACOS_27_3_PRODUCT)),
            ("target-type", _cstr("K114c")),
            ("target-sub-type", _cstr(MACOS_27_3_DEVICE_CLASS)),
            ("compatible", b"K114cAP\0lenovo,tb371fc\0qcom,sm8250\0"),
            ("manufacturer", _cstr("Apple Inc.")),
            ("secure-root-prefix", _cstr("md")),
        ],
        root_children,
    )


def paravirt_pcie_node(node):
    """The QEMU-only lane as macOS's VirtualMac drivers read it.

    A root child of its own, so /arm-io and the SM8250 drivers are untouched.
    AppleVirtualPlatformIO (an AppleARMIO) takes it by its compatible and
    publishes an AppleARMIODevice per child, all at 1:1 addresses:
    - gic: AppleARMGICv3 registers as an interrupt controller under the
      OSSymbol InterruptControllerName that the platform expert derives from
      "interrupt-controller" and the phandle (raw ADT data would fail its
      OSDynamicCast). Its reg also lists the v2m frame, since the MSI
      controller maps reg[msi-frame-index] of the interrupt parent.
    - pcie: AppleVirtualPlatformPCIE maps ECAM from reg, finds the GIC by
      device-interrupt-parent (its AAPL,phandle), wants 3 address and 2 size
      cells, and uses only the PCI address and size of each 28-byte ranges
      entry, so the windows are 1:1 and memory only. MSI only: no INTx
      (interrupt-base) is declared, as the reims kexts take no INTx.
    """
    cells = [("#address-cells", struct.pack("<I", 2)), ("#size-cells", struct.pack("<I", 2))]
    gic = node("gic", [
        ("compatible", _cstr("ARM,gicv3")),
        ("AAPL,phandle", struct.pack("<I", PV_GIC_PHANDLE)),
        ("interrupt-controller", _cstr(PV_GIC_INTERRUPT_CONTROLLER)),
        ("reg", struct.pack("<6Q", board.GIC_DISTRIBUTOR, 0x10000, board.GIC_REDISTRIBUTOR, 0x100000,
                            PV_PCIE_V2M_BASE, PV_PCIE_V2M_SIZE)),
    ])
    ranges = b"".join(struct.pack("<IQQQ", PCI_SPACE_MEM32, base, base, size)
                      for base, size in PV_PCIE_MMIO_WINDOWS)
    pcie = node("pcie", [
        ("compatible", _cstr("pcie,vmapple1")),
        ("device_type", _cstr("pci")),
        ("reg", struct.pack("<QQ", PV_PCIE_ECAM_BASE, PV_PCIE_ECAM_SIZE)),
        ("#address-cells", struct.pack("<I", 3)),
        ("#size-cells", struct.pack("<I", 2)),
        ("ranges", ranges),
        ("device-interrupt-parent", struct.pack("<I", PV_GIC_PHANDLE)),
        ("msi-frame-index", struct.pack("<I", PV_GIC_V2M_REG_INDEX)),
    ])
    return node("pv-io", [
        ("compatible", _cstr("arm-io,vmapple1")),
        ("device_type", _cstr("qemu,paravirt")),
        *cells,
        ("ranges", struct.pack("<QQQ", 0, 0, 1 << 32)),
    ], [gic, pcie])


def validate_paravirt_pcie(root, dram_base, dram_size):
    """Check the lane against the contract read from AppleVirtualPlatform."""
    pv = root["children"].get("pv-io")
    entry.require(pv is not None, "ADT missing /pv-io")
    pp = pv["properties"]
    entry.require(pp.get("compatible") == _cstr("arm-io,vmapple1")
                  and struct.unpack("<QQQ", pp["ranges"]) == (0, 0, 1 << 32),
                  "/pv-io must be an arm-io,vmapple1 bus with 1:1 ranges")
    gic, pcie = pv["children"].get("gic"), pv["children"].get("pcie")
    entry.require(gic is not None and pcie is not None, "/pv-io needs gic and pcie")
    gp, cp = gic["properties"], pcie["properties"]
    regs = struct.unpack("<6Q", gp["reg"])
    entry.require(gp.get("compatible") == _cstr("ARM,gicv3") and
                  regs[2 * PV_GIC_V2M_REG_INDEX:2 * PV_GIC_V2M_REG_INDEX + 2] ==
                  (PV_PCIE_V2M_BASE, PV_PCIE_V2M_SIZE) and
                  regs[0] == board.GIC_DISTRIBUTOR and regs[2] == board.GIC_REDISTRIBUTOR,
                  "/pv-io/gic must list GICD, GICR and the v2m frame")
    entry.require(gp.get("interrupt-controller") == _cstr(PV_GIC_INTERRUPT_CONTROLLER) and
                  "InterruptControllerName" not in gp,
                  "/pv-io/gic must be a non-master interrupt controller the platform expert names")
    entry.require(cp.get("compatible") == _cstr("pcie,vmapple1") and
                  struct.unpack("<QQ", cp["reg"]) == (PV_PCIE_ECAM_BASE, PV_PCIE_ECAM_SIZE),
                  "/pv-io/pcie must be pcie,vmapple1 over the lane's ECAM")
    entry.require(cp["device-interrupt-parent"] == gp["AAPL,phandle"] and
                  struct.unpack("<I", cp["msi-frame-index"])[0] == PV_GIC_V2M_REG_INDEX,
                  "/pv-io/pcie must point at the gic and its v2m reg entry")
    entry.require(struct.unpack("<I", cp["#address-cells"])[0] == 3 and
                  struct.unpack("<I", cp["#size-cells"])[0] == 2, "/pv-io/pcie needs 3/2 cells")
    raw = cp["ranges"]
    entry.require(len(raw) and len(raw) % 28 == 0, "/pv-io/pcie ranges must be 28-byte entries")
    windows = []
    for at in range(0, len(raw), 28):
        flags, pci, cpu, size = struct.unpack_from("<IQQQ", raw, at)
        entry.require(pci == cpu and (flags & 0x03000000) in (0x02000000, 0x03000000),
                      "macOS uses only the PCI address of a ranges entry: memory windows must be 1:1")
        entry.require(pci + size <= 1 << 32 and not (pci < dram_base + dram_size and dram_base < pci + size),
                      "a PCI window overlaps RAM or leaves 4 GiB")
        windows.append((hex(pci), hex(size)))
    return {"ecam": hex(PV_PCIE_ECAM_BASE), "msi_frame": hex(PV_PCIE_V2M_BASE), "windows": windows}


def parse_adt(blob: bytes) -> dict:
    """Strictly parse a flattened Apple Device Tree binary back into a node dict."""
    entry.require(isinstance(blob, (bytes, bytearray)) and len(blob) >= 8, "ADT blob is truncated")

    def parse_node(offset: int, depth: int):
        entry.require(depth <= 16, "ADT nesting depth exceeded")
        entry.require(offset + 8 <= len(blob), "ADT node header truncated")
        nprops, nchildren = struct.unpack_from("<II", blob, offset)
        cursor = offset + 8
        entry.require(1 <= nprops <= 256 and nchildren <= 64, "ADT property/child counts out of bounds")
        props = {}
        for _ in range(nprops):
            entry.require(cursor + 36 <= len(blob), "ADT property header truncated")
            raw_name = blob[cursor:cursor + 32]
            size, = struct.unpack_from("<I", blob, cursor + 32)
            cursor += 36
            entry.require(b"\0" in raw_name, "ADT property name lacks NUL terminator")
            name_bytes, _, tail = raw_name.partition(b"\0")
            entry.require(bool(name_bytes) and not tail.strip(b"\0"), "ADT property name has invalid padding")
            name = name_bytes.decode("ascii")
            entry.require(name not in props, "duplicate ADT property: " + name)
            padded = size + (-size % 4)
            entry.require(cursor + padded <= len(blob), "ADT property payload leaves blob: " + name)
            val = bytes(blob[cursor:cursor + size])
            pad_bytes = blob[cursor + size:cursor + padded]
            entry.require(not any(pad_bytes), "nonzero ADT 4-byte alignment padding on: " + name)
            props[name] = val
            cursor += padded
        entry.require("name" in props and props["name"].endswith(b"\0"), "ADT node lacks NUL-terminated name")
        node_name = props["name"][:-1].decode("ascii")
        children = {}
        for _ in range(nchildren):
            child, cursor = parse_node(cursor, depth + 1)
            cname = child["name"]
            entry.require(cname not in children, "duplicate ADT child node: " + cname)
            children[cname] = child
        return {"name": node_name, "properties": props, "children": children}, cursor

    root, consumed = parse_node(0, 0)
    entry.require(consumed == len(blob), f"trailing bytes after ADT root: {len(blob) - consumed}")
    return root


def validate_macos_tb371fc_adt(
    blob: bytes,
    *,
    expect_pm8150_rtc: bool = False,
    expect_ufs: bool = False,
    expect_paravirt_pcie: bool = False,
) -> dict:
    """Validate that an ADT satisfies both TB371FC MMIO and macOS 27.3 boot contracts."""
    root = parse_adt(blob)
    entry.require(root["name"] == "device-tree", "ADT root node must be device-tree")
    rp = root["properties"]
    entry.require(rp.get("model") == _cstr(MACOS_27_3_PRODUCT), "ADT model must be Mac17,11")
    entry.require(rp.get("target-sub-type") == _cstr(MACOS_27_3_DEVICE_CLASS), "ADT target-sub-type mismatch")
    entry.require(b"lenovo,tb371fc\0" in rp.get("compatible", b""), "ADT compatible missing lenovo,tb371fc")

    chosen = root["children"].get("chosen")
    entry.require(chosen is not None, "ADT missing /chosen")
    cp = chosen["properties"]
    entry.require(len(cp.get("random-seed", b"")) == 256, "/chosen/random-seed must be 256 bytes")
    dram_base, = struct.unpack("<Q", cp["dram-base"])
    dram_size, = struct.unpack("<Q", cp["dram-size"])
    entry.require(dram_base == board.RAM_BASE and dram_size in board.RAM_PROFILES.values()
                  and dram_base + dram_size <= board.RAM_HOLE_BASE,
                  "/chosen DRAM geometry leaves reviewed TB371FC window")
    entry.require(cp.get("osenvironment") == _cstr("main"), "/chosen/osenvironment must be main")
    entry.require(cp.get("crypto-hash-method") == _cstr("sha2-384"), "/chosen/crypto-hash-method must be sha2-384")
    boot_uuid = cp["boot-uuid"][:-1].decode("ascii")
    preboot_uuid = cp["apfs-preboot-uuid"][:-1].decode("ascii")
    _uuid_cstr(boot_uuid, "boot-uuid")
    _uuid_cstr(preboot_uuid, "apfs-preboot-uuid")
    entry.require(struct.unpack("<I", cp["board-id"])[0] == 4, "/chosen/board-id must be 4")

    asmb = chosen["children"].get("asmb")
    entry.require(asmb is not None, "ADT missing /chosen/asmb local boot policy node")
    lp_sip0, = struct.unpack("<Q", asmb["properties"]["lp-sip0"])
    lp_sip1, = struct.unpack("<I", asmb["properties"]["lp-sip1"])
    entry.require(lp_sip0 == 0 and lp_sip1 in (0, 1), "invalid /chosen/asmb SIP policy values")

    product = root["children"].get("product")
    entry.require(product is not None and product["properties"].get("partition-style") == _cstr("macOS"),
                  "/product/partition-style must be macOS")

    arm_io = root["children"].get("arm-io")
    entry.require(arm_io is not None, "ADT missing /arm-io")
    child_base, parent_base, span = struct.unpack("<QQQ", arm_io["properties"]["ranges"])
    entry.require((child_base, parent_base, span) == (0, board.SOC_BASE, board.SOC_SIZE),
                  "/arm-io ranges differ from TB371FC SM8250 SOC window")

    def resolve_reg(node_dict, expected_pa, expected_size):
        bus_off, reg_size = struct.unpack_from("<QQ", node_dict["properties"]["reg"], 0)
        entry.require(bus_off + reg_size <= span, "child reg overflows /arm-io ranges")
        pa = parent_base + bus_off
        entry.require(pa == expected_pa and reg_size == expected_size,
                      f"child physical mapping mismatch: got ({hex(pa)}, {hex(reg_size)})")
        return pa

    uart = arm_io["children"].get("uart")
    entry.require(uart is not None, "ADT missing /arm-io/uart")
    uart_pa = resolve_reg(uart, board.UART_BASE, 0x4000)

    ufs_present = "ufshc@1d84000" in arm_io["children"]
    if expect_ufs:
        entry.require(ufs_present, "ADT missing expected /arm-io/ufshc@1d84000")
    if ufs_present:
        resolve_reg(arm_io["children"]["ufshc@1d84000"], UFSHC_BASE, UFSHC_SIZE)

    spmi = arm_io["children"].get("spmi-pmic-arb@c440000")
    rtc_present = spmi is not None and "pm8150-rtc@6000" in spmi["children"]
    if expect_pm8150_rtc:
        entry.require(rtc_present, "ADT missing expected /arm-io/spmi-pmic-arb@c440000/pm8150-rtc@6000")
    if rtc_present:
        expected_spmi_regs = (
            (SPMI_PMIC_ARB_BASE, SPMI_PMIC_ARB_CORE_SIZE),
            (SPMI_PMIC_ARB_CHNLS_BASE, SPMI_PMIC_ARB_CHNLS_SIZE),
            (SPMI_PMIC_ARB_OBSRVR_BASE, SPMI_PMIC_ARB_OBSRVR_SIZE),
            (SPMI_PMIC_ARB_CNFG_BASE, SPMI_PMIC_ARB_CNFG_SIZE),
        )
        spmi_reg_raw = spmi["properties"]["reg"]
        entry.require(len(spmi_reg_raw) == 64, "SPMI PMIC arbiter must declare all 4 v5 apertures")
        entry.require(struct.unpack("<I", spmi["properties"]["qcom,ee"])[0] == SPMI_PMIC_ARB_APPS_EE,
                      "SPMI PMIC arbiter qcom,ee must be APPS EE 0")
        for idx, (exp_pa, exp_sz) in enumerate(expected_spmi_regs):
            bus_off, reg_size = struct.unpack_from("<QQ", spmi_reg_raw, idx * 16)
            entry.require(bus_off + reg_size <= span, "SPMI aperture overflows /arm-io ranges")
            pa = parent_base + bus_off
            entry.require(pa == exp_pa and reg_size == exp_sz,
                          f"SPMI aperture {idx} mismatch: got ({hex(pa)}, {hex(reg_size)})")
        rtc_node = spmi["children"]["pm8150-rtc@6000"]
        entry.require(struct.unpack("<I", rtc_node["properties"]["spmi-sid"])[0] == PM8150_RTC_SID,
                      "PM8150 RTC SPMI SID must be 0")
        rw_b, rw_s, al_b, al_s = struct.unpack("<4Q", rtc_node["properties"]["reg"])
        entry.require((rw_b, rw_s, al_b, al_s) == (PM8150_RTC_RW_BASE, PM8150_RTC_SPAN,
                                                   PM8150_RTC_ALARM_BASE, PM8150_RTC_SPAN),
                      "PM8150 RTC register offsets differ from 0x6000/0x6100")

    pv_present = "pv-io" in root["children"]
    entry.require(pv_present == expect_paravirt_pcie,
                  "paravirt PCIe lane presence differs from what was expected")
    paravirt = validate_paravirt_pcie(root, dram_base, dram_size) if pv_present else None

    return {
        "schema": "route-a-macos-tb371fc-adt-v1",
        "target_profile": f"macos-{MACOS_27_3_VERSION}-{MACOS_27_3_BUILD}",
        "profile_commit": MACOS_27_3_PROFILE_COMMIT,
        "adt_size": len(blob),
        "adt_sha256": hashlib.sha256(blob).hexdigest(),
        "dram_base": hex(dram_base),
        "dram_size": hex(dram_size),
        "boot_uuid": boot_uuid,
        "apfs_preboot_uuid": preboot_uuid,
        "lp_sip0": lp_sip0,
        "lp_sip1": lp_sip1,
        "root_matching_present": "root-matching" in cp,
        "uart_pa": hex(uart_pa),
        "ufs_present": ufs_present,
        "pm8150_rtc_present": rtc_present,
        "paravirt_pcie": paravirt,
        "scope": "opt-in macOS 27.3 ADT binary structure and TB371FC MMIO contract; does not claim root-volume mount or OS boot",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build-adt", help="Emit and validate an opt-in macOS 27.3 TB371FC ADT binary")
    b.add_argument("--seed-file", type=Path, required=True)
    b.add_argument("--output", type=Path, required=True)
    b.add_argument("--ram-profile", choices=tuple(board.RAM_PROFILES), default="896m")
    b.add_argument("--boot-uuid", default=OS_VOLUME_UUID)
    b.add_argument("--include-ufs", action="store_true")
    b.add_argument("--include-pm8150-rtc", action="store_true")
    b.add_argument("--paravirt-pcie", action="store_true",
                   help="QEMU-only lane for qemu-tb371fc paravirt-pcie=on; needs --ram-profile 512m or 896m")

    v = sub.add_parser("validate-adt", help="Validate an existing macOS 27.3 TB371FC ADT binary")
    v.add_argument("--adt", type=Path, required=True)
    v.add_argument("--expect-ufs", action="store_true")
    v.add_argument("--expect-pm8150-rtc", action="store_true")
    v.add_argument("--expect-paravirt-pcie", action="store_true")

    c = sub.add_parser("closure", help="Print a staged macOS 27.3 kext root closure")
    c.add_argument("--stage", choices=tuple(MACOS_CLOSURES), required=True)

    args = parser.parse_args(argv)
    if args.command == "build-adt":
        seed, _ = entry.read_seed(args.seed_file)
        blob = make_macos_tb371fc_adt(
            seed,
            ram_size=board.RAM_PROFILES[args.ram_profile],
            boot_uuid=args.boot_uuid,
            apfs_preboot_uuid=args.boot_uuid,
            include_ufs=args.include_ufs,
            include_pm8150_rtc=args.include_pm8150_rtc,
            paravirt_pcie=args.paravirt_pcie,
        )
        summary = validate_macos_tb371fc_adt(
            blob, expect_ufs=args.include_ufs, expect_pm8150_rtc=args.include_pm8150_rtc,
            expect_paravirt_pcie=args.paravirt_pcie,
        )
        args.output.write_bytes(blob)
        print(json.dumps(summary, indent=2))
        return 0
    if args.command == "validate-adt":
        summary = validate_macos_tb371fc_adt(
            args.adt.read_bytes(),
            expect_ufs=args.expect_ufs,
            expect_pm8150_rtc=args.expect_pm8150_rtc,
            expect_paravirt_pcie=args.expect_paravirt_pcie,
        )
        print(json.dumps(summary, indent=2))
        return 0
    if args.command == "closure":
        print(json.dumps({
            "stage": args.stage,
            "profile_commit": MACOS_27_3_PROFILE_COMMIT,
            "kernelcache_sha256": MACOS_27_3_KERNELCACHE_SHA256,
            "count": len(MACOS_CLOSURES[args.stage]),
            "roots": list(MACOS_CLOSURES[args.stage]),
        }, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
