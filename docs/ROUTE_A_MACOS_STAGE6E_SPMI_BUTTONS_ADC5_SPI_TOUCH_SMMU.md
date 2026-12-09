# Route A macOS 27.3 (`26C5035r`) Stage 6E — Live PM8150 SPMI Buttons & 3× ADC5, Real `QcomGeniSpi` SE14 + `NovatekProtocol` NT36532 Touch, SM8250 Apps SMMUv500 & QFPROM, & 5 Active Apple Subsystems

## Summary

Stage 6E extends our zero-GDB, zero-RAMDisk macOS 27.3 (`26C5035r`, XNU `12377.121.6`) VerifiedRoot UFS LUN0 kernel on `cyjin-yl/qemu-tb371fc` (PR #123 `29716314`) far beyond I2C to bring up **five additional SM8250 / TB371FC hardware domains live inside XNU**, compiling and linking the repository's real native **`package/QcomGeniSpi/GeniSpi.c`** and **`package/NovatekProtocol/NvtProtocol.c`** drivers directly into macOS 27.3 alongside our 9-bus GENI I2C engine, 19 Apple kext roots, `2944x1840x32` `PE_Video` framebuffer, and 189 translated Apple macOS 27.3 Mach-Os:

1. **SM8250 SPMI PMIC Arbiter v5 (`0x50000000`) & PM8150 Buttons (100% Read-Only Observer)**:
   - Discovers `PON` (`PPID 0x008`, live APID `59`) and `GPIO6` (`PPID 0x0c5`, live APID `26`) dynamically via SPMI mapping (`0x0c440900`) and ownership (`0x0c40a700`) tables.
   - Verifies `GPIO6` peripheral `TYPE=0x10`, input mode, enabled bit, and samples live `RT_STS` (`0x10`) for Power / Vol-Up / Vol-Down strictly via the read-only EE0 observer channel (`0x0e600000`, stride `0x80`): `btn_status = 0`, `btn_mask = 0x0`.
2. **PM8150 (`0x031`), PM8150B (`0x231`), & PM8150L (`0x431`) SPMI ADC5 Board Thermistors**:
   - Discovers all 3 PMIC ADC5 peripherals via observer REVID (`TYPE=0x08`, `SUBTYPE=0x09`): **`adc5_present_mask = 0x7` (3/3 PMICs present)**.
   - Under opt-in `tb371fc-board-power-enable=1` on EE0 RW channels (`0x0c600000`, exact SM8250 `ARB_RW_STRIDE = 0x10000` per APID), performs live single-shot ADC5 conversions on PM8150:
     - Channel `0x06` (`DIE_TEMP`): raw **`0x24bf` (`9407`)** (`32,007 mdegC` synthetic QEMU calibration reference)
     - Channel `0x83` (`VPH_PWR`): raw **`0x4c44` (`19524`)** (`3,800 mV` synthetic QEMU calibration reference)
3. **Real `package/QcomGeniSpi/GeniSpi.c` (SE14 `0x00880000`) + Real `package/NovatekProtocol/NvtProtocol.c` (NT36532 Touch)**:
   - Enables SM8250 GCC wrapper-2 S0 SPI clocks (`0x52010 |= 0x1f`, unhalted `M_AHB`/`S_AHB`/`S0`/`CORE`/`CORE_2X`), muxes TLMM `GPIO40..43` (QUP14 func 1, 6 mA), and initializes GENI SPI SE14 via `geni_spi_init` / `geni_spi_set_clock` / `geni_spi_setup`: **`spi14_status = 0`, `proto = 1` (SPI), `tx_fifo_depth = 16`, `hz = 9,600,000 Hz`**.
   - Runs `nvt_identify(&chip)` over live GENI SPI SE14 MMIO with TLMM `GPIO56` active-low reset control -> reads Novatek NT36532 trim ID **`0x036532` (`222514`, `touch_status = 0`)**!
4. **SM8250 Apps SMMUv500 (`0x15000000`), QFPROM GPU Speed-Bin (`0x00784198`), & Staged KGSL GPU Safety Gate**:
   - Read-only architectural probe reads **`AppsSMMUIDR0 = 0x4a015e80` (`1241603712`)** and **`QFPROMGpuSpeedBin = 0x00000020` (`32`)**.
   - Staged `GPUCC` (`0x03d9106c`) + `KGSL SMMUv500` (`0x03da0000`) power-up is compiled, host-tested (including negative safety test verifying zero KGSL SMMU reads when CX GDSC refuses power-on), and gated behind independent opt-in boot-arg `tb371fc-gpu-power-probe=1` (default OFF until RPMh CX rail voting is wired in Stage 6F).
5. **All 5 Live Apple macOS 27.3 IOKit Subsystem Services Tracked & Inspected by Real Apple `/usr/sbin/ioreg`**:
   - Updated live metaclass/instance probing to track `IODisplayWrangler` (`com.apple.iokit.IOGraphicsFamily`) and `AppleUSBHostResources` (`com.apple.iokit.IOUSBHostFamily`) alongside `IOSurfaceRoot`, `IOHIDSystem`, and `IOHIDResource`.
   - Real Apple `/usr/sbin/ioreg` (linked against translated `CoreFoundation` + `IOKit.framework`) printed all **26 live properties** on `RouteA TB371FC SM8250 Board Hardware` and confirmed all **5 active Apple subsystem services** (`IODisplayWrangler`, `AppleUSBHostResources`, `IOHIDResource`, `IOHIDSystem`, `IOSurfaceRoot`) + real Apple `/bin/launchctl list` (`com.apple.syslogd` PID 3, `com.tb371fc.routea.bash` PID 4).

## Verification Receipts

- **Host C++17 / C11 `-Werror` + Zero-Symbol Guard Tests (`tests/test_route_a_tb371fc_board_hw.py`)**: PASS (0 defined symbols when `-DXNU_ROUTE_A_TB371FC_BOARD_HW` is disabled; links real `GeniSpi.c` + `NvtProtocol.c` and verifies partial/full 9-bus I2C + SPMI Buttons/ADC5 + GENI SPI14/NT36532 + Apps SMMU/QFPROM + staged KGSL GPU positive & negative safety cases).
- **CT102 19-Root Kernel Build (`macos27-pan-t0sz25-stage6e-hw-001`)**: `243.96 s`, `0` missing symbols, `0` conflicts, `354,002` fixup sites (`214,217` PAC sites removed -> `0` remaining).
- **CT102 Live Zero-GDB Boot (`stage6e-full-hw-run005`)**: `240.29 s`, `0` panics, `0` exceptions, `gdb_attached: false`, `ramdisk_used: false`, `ufs_lun0_used: true`, `serial.log` `187,306 B` (SHA-256 `21fce504237fbe846faf14b594bc76d074879b58e23860ccdc24f7da22e8c178`). Completed full kernel init, all Stage 6E hardware probes, `/usr/sbin/ioreg` (full 26-property `Board Hardware` node + 5 Apple subsystem services), and `/bin/launchctl list` before the 240 s harness timeout elapsed inside `dmesg`.

## Honest Non-Claims

- QEMU peripheral models (`pmic-io-reference`, `adc5-reference`, `geni-spi-reference`, `nt36532-reference`, `qfprom-gpu`, and 9-bus I2C companions) are explicit synthetic digital reference fixtures in `cyjin-yl/qemu-tb371fc`, not physical hardware measurements.
- `KGSL GPU SMMU` live probe (`tb371fc-gpu-power-probe=1`) remains off in Stage 6E (`kgsl_gpu_cx_on = 0`) pending RPMh CX rail voting in Stage 6F.
- `silicon_gid_aes_verified`, `rtc_wall_clock_running`, `dyld_shared_cache_booted`, `os_boot_verified`, and `physical_device_boot_verified` remain `false`.
