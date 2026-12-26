# TB371FC Phase 2F: Calibrated PCIe0 Gen3x1 QMP PHY, Adreno 650 GX Safe Boundary, and `rootdev=sd0` Readiness

## Scope & Validation Boundary

All code and test changes in this increment are strictly clean-room (zero Apple binaries, zero private identifiers, zero device serial numbers, zero Bluetooth MAC addresses). Hardware validation claims below explicitly distinguish between host C11/Python unit tests, QEMU `tb371fc` machine verification, and prior real-silicon Lenovo TB371FC observations (Phase 2C/2D/2E).

## 1. SM8250 PCIe0 RC + Gen3x1 QMP PHY Calibration (`phy-qcom-qmp-pcie.c` & `pcie-qcom.c` v2.7.0)

Phase 2D real-silicon telemetry (`P2D-PCIE-LINK: phy_rdy=0 pcs=0x0069`) identified five exact ordering and configuration discrepancies compared to upstream Linux 7.3.11 (`drivers/phy/qualcomm/phy-qcom-qmp-pcie.c`, `drivers/pci/controller/dwc/pcie-qcom.c`, `drivers/clk/qcom/gcc-sm8250.c`, and `sm8250-lenovo-tb371fc.dts`):

1. **`GCC_PCIE_0_PIPE_CLK` enable ordering**: `qmp_pcie_power_on()` enables `GCC_PCIE_0_PIPE_CLK` (`APCS_VOTE_1` bit 4, `BRANCH_HALT_SKIP`) **before** releasing `QPHY_SW_RESET (0x800 = 0)` and asserting `QPHY_START_CTRL (0x844 = 0x03 = SERDES_START | PCS_START)`. Voting `PIPE_CLK` only after polling `PCS_STATUS1` leaves `PHYSTATUS` (bit 6) stuck asserted on real silicon.
2. **Calibrated 95-entry SM8250 Gen3x1 RC QMP PHY sequence**: `tb371fc_pcie0_wifi.c` and `p2f_probes.h` now program `QPHY_PCS_POWER_DOWN_CONTROL (0x840) = 0x03` (`SW_PWRDN | REFCLK_DRV_DSBL`) followed by all 95 calibrated `sm8250_qmp_pcie_*` and `sm8250_qmp_gen3x1_pcie_*` SerDes/TX/RX/PCS/PCS_MISC writes before releasing `SW_RESET` and starting the PHY.
3. **`GCC_PCIE_0_AUX_CLK_SRC` (`0x6b038`, `CFG_RCGR = 0x6b03c`) frequency & PHY BCRs**: `ftbl_gcc_pcie_0_aux_clk_src` supports 9.6 MHz and 19.2 MHz (`BI_TCXO / 1`, `CFG_RCGR = 0x1`, MND bypassed) rather than 1 MHz dual-edge MND; PHY resets target `GCC_PCIE_0_PHY_BCR (0x6c01c)` and `GCC_PCIE_0_PHY_NOCSR_COM_PHY_BCR (0x6c028)`.
4. **SM8250 `v2.7.0` PARF DBI/ATU/slave address window**: real SM8250 programs `PARF_DBI_BASE_ADDR_V2 (0x350) = 0x60000000`, `PARF_ATU_BASE_ADDR (0x634) = 0x60001000`, `PARF_SLV_ADDR_SPACE_SIZE_V2 (0x358) = 0`, `PARF_SLV_ADDR_SPACE_SIZE_V2_HI (0x35c) = 0x80000000`, `PARF_SYS_CTRL &= ~BIT(29)`, `PARF_MHI_CLOCK_RESET_CTRL |= BIT(4)`, `PARF_PM_CTRL &= ~BIT(5)`, and `PARF_AXI_MSTR_WR_ADDR_HALT_V2 |= BIT(31)`.
5. **Unused `qphy.lvl` ARC resource**: `phy@1c06000` in `sm8250-lenovo-tb371fc.dts` depends only on `vdda-phy` (`ldoa5`, 0.88 V) and `vdda-pll` (`ldoa9`, 1.2 V), not `qphy.lvl`. Removing the unused `qphy.lvl` vote eliminates the `-110` RPMh timeout observed in Phase 2D.

Both the host C11 suite (`test_route_a_tb371fc_pcie0_wifi.py`, `-Wall -Wextra -Werror`) and QEMU `tb371fc` (`pcie-reference=on,spmi-profile=reference,rpmh-profile=reference`) verify `P2F-PCIE-PHY: rdy=1 pcs=0x0000 pipe_cbcr=0x00000000`, `P2F-PCIE-LINK: pipe_ok=1 rc=0x010817cb ltssm=0x0100`, with zero endpoint MHI/BHI/OTP writes; on-device `p2f_probes.h` strictly never reads or prints `BHI_SERIALNU (+0x40)` (while `tb371fc_pcie0_wifi.c` only populates its in-memory struct under synthetic host fixtures and never logs it).

## 2. Adreno 650 GPU `GX` Firmware-Gated Safe Boundary

Phase 2D real-silicon observations (`QFPROM speed_bin=2`, `gfx.lvl rc=0`, `GX_GDSCR 0x00282001 -> 0x08282000`, `GX_CFG_GDSCR 0x00088400 -> 0x01080400`, `GX_DOMAIN 0x003c0001`) together with `drivers/A650Gmu/{A650Gmu.h,A650Gmu.c}` establish the exact safe boundary (relative to GMU base `0x03d6a000`, `GMU_SPTPRAC_PWR_CLK_STATUS` is at `0x14340 = 0x50d0 * 4` and `GMU_ALWAYS_ON_COUNTER_L` is at `0x14220 = 0x5088 * 4`; `gcc_gpu_iref_en` is at GCC `0x8c014`):

- Clearing CPU `GX_GDSCR` `SW_COLLAPSE` alone does **not** power up `GX` on SM8250-AC; `GMU_SPTPRAC_PWR_CLK_STATUS (0x14340)` retains bits `[7:6]` (`GX_HM_GDSC_POWER_OFF | GX_HM_CLK_OFF = 0xc0`).
- Adreno 650 exposes no `RBBM_CHIP_ID` register at `0x03d00000` (chip ID `0x06050002` is derived from DTS + QFPROM `speed_bin`); live `RBBM_STATUS (0x03d00840)` and `CP_ALWAYS_ON_COUNTER (0x03d02600)` require `GX` power-on via the full GMU CM3 cold-start path:
  1. GPU CX + MX + GMU clocks (200 MHz) + KGSL SMMU CB5 GMU mappings (`icache 0x4000`, `dummy 0x60000000`, `log 16 KiB`, `hfi 16 KiB`);
  2. `RSCC (0x03de0000)` + AOP-managed `PDC (0x0b290000)` handshake (`a6xx_gmu_rpmh_init`);
  3. Public `a650_gmu.bin` ITCM/DTCM load + `GMU_CM3_SYSRESET = 0` + `GMU_CM3_FW_INIT_RESULT == 0xbabeface`;
  4. HFI `GX_BW_PERF_VOTE` + `GMU_OOB_GPU_SET` until `GMU_SPTPRAC_PWR_CLK_STATUS & 0xc0 == 0`.
- Without GMU firmware, probes must stop at CX + read-only GMU / RSCC (`0x03de0000`) / PDC (`0x0b290000`) telemetry and must **never** read unpowered `0x03d00000`.

## 3. End-to-End microSD `rootdev=sd0` + `--first-light` + Live DWC3 Console Readiness

Eight concrete defects blocking real-silicon `rootdev=sd0` + `--first-light` builds, linking, and userspace boot were fixed and verified end-to-end in QEMU `tb371fc`:

1. **RPMh SDCC2 rail enable (`sdcc2_transport.cpp`)**: dynamically looks up `ldoc9` (`vmmc`) and `ldoc6` (`vqmmc`) in SM8250 `cmd-db (0x80860000)` and enables both at 2960 mV (`HPM=7`) via Apps RSC DRV2 (`0x18220000`) before `sdcc2_init()`, falling back cleanly when `cmd-db` is absent.
2. **`lenovo,tb371fc-first-light` compatibility (`sdcc2_transport.cpp`, `route_a_tb371fc_boot.py`, `pack.py`)**: `--sd-root --first-light` preserves `compatible = "lenovo,tb371fc-first-light\0qcom,sm8250\0"` (avoiding unreviewed Stage 6 bulk board init on real hardware) and `RouteASdcc2Open` accepts both `lenovo,tb371fc` and `lenovo,tb371fc-first-light`.
3. **Real-silicon SDHCI fixes (`sdcc2.c`)**: `STATUS` error mask tightened to `0xffff8000U` (ignoring bit 7 removal glitch during regulator ramp), `ACMD41` argument `0x50300000U` (`HCS|XPC|3.2-3.4V`) with 5 ms settle delay, and `CMD2`/`CMD9` R2 CRC-error fallback (`SW_RST_CMD` + retry `0x01U`). Verified under real QEMU `tb371fc` SDCC2 QTest (`init=0`, `8388608` sectors, 69 `CMD17` reads, zero card writes).
4. **Linux cross-build & late metaclass fixes (`route_a_owner_ufs_root/__init__.py`, `ufs_normal_root.cpp`, `sdcc2_transport.cpp`)**: added `fakeroot/usr/include` (`TargetConditionals.h`) and missing `journal.protect(...)` entries, replaced broken `OSDeclareAbstractStructors` with Stage 6A late-metaclass construction, and renamed `sdcc2_transport.cpp` anonymous-namespace `host` to `sdcc2Host` (eliminating collision with XNU `struct host`).
5. **`IOStorageFamily` native import contract & 2-MOV `ADRP/ADD` pairing (`route_a_owner_ufs_root/__init__.py`, `build_route_a_macos_startup.py`, `route_a_native_provider_imports.py`)**: added `--storage-kernelcache` to generate a `NAMED_SCHEMA` `com.apple.iokit.IOStorageFamily` import contract and extended `route_a_native_provider_imports.py` to support up to two register-only `MOV` instructions between `ADRP` and `ADD` (strictly rejecting writes to the page register).
6. **`build_route_a_first_light.py --phase2a` preservation of `owner_ufs_root` units**: prevented `--phase2a` from overwriting the `owner-ufs-root` patched `bsd_init.o` and `IOKitBSDInit.cpo` with unpatched XNU sources.
7. **`copyPublishedRoot()` empty-set retry (`ufs_normal_root.cpp`)**: `IOService::getMatchingServices()` returns `nullptr` when the `IOMedia` set is still empty; returning `EAGAIN` (matching Stage 6A) instead of `ENOMEM` allows the bounded matching retry loop to succeed.
8. **macOS 27 `IOBlockStorageDevice` vtable ABI (`-DTARGET_OS_OSX=1`)**: `IOBlockStorageDevice.h` gates four virtual methods (`doLockUnlockMedia`, `reportLockability`, `reportPollRequirements`, `doDiscard`) on `#if TARGET_OS_OSX`. Under `--target=arm64-apple-ios27.0`, `TargetConditionals.h` defined `TARGET_OS_OSX=0`, shifting `reportRemovability` by 3 slots onto `setWriteCacheState` (causing `IOBlockStorageDriver::handleStart` to fail with `'device is not writeable'`). Compiling `ufs_normal_root.cpp` with `-DTARGET_OS_OSX=1` aligns all 320 vtable slots bit-for-bit with macOS 27 `com.apple.iokit.IOStorageFamily`.

### QEMU End-to-End Verification (`rootdev=sd0` + `--first-light` + `dwc3-console=1`)

Booting a 4 GiB GPT microSD image (`sdcc2-reference=on,rpmh-profile=reference,usb-reference=on,spmi-profile=reference`) packed via `pack.py --first-light --sd-root --sd-part-guid boot-uuid`:
- `panic: None`, `refusable_accesses: 0`, `guest_error_lines: 0`, `tb371fc-mainline/tools/pack.py verify`: `aosp_id_sha1_matches: true` (`35.93%` recovery partition utilization).
- Verified live RAM log (`58,420 B`): `RouteA SDCC2 GPT slice: mode=1 part#2 ... lba=2629632 count=163840 (83886080 B, read-only)` -> `BSD root: disk0, major 1, minor 0 (read-only block normal-boot)` -> `disk1s1 mount-complete volume RouteALaunchd` -> Apple `dyld` + `launchd` PID 1 -> `/bin/bash 3.2.57(1)-release`, `id`, `uname`, `sysctl`, `ls`, and `[p2e-hb 1..7]` all completing with `exit(0)`.
