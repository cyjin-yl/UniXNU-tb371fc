# Route A TB371FC Phase 2A & Real-Silicon Hardware Probes

This document records the clean-room, strictly read-only hardware verification
results captured directly from physical Lenovo TB371FC (Snapdragon 870 / SM8250-AC)
hardware via zero-flash `tb-bootmenu` `kexec` and the polling TX-only USB1 HS DWC3
CDC-ACM serial console (`1209:371f`).

No Apple binaries, private firmware, or device serial numbers are included.

## 1. Phase 2A Minimal Fileset Bridge (`--phase2a`)

- `scripts/build_route_a_first_light.py --phase2a` compiles `boot_progress.c`
  together with `patches/route-a-first-light-phase2a-12377.patch`, adding unique
  Phase 2A milestones (`IOPlatformExpertDevice` create/init/attach/matching,
  `trust_cache_runtime_init passed`, bounded `IORTC` wait, `pthread_init ok`,
  and finite watchdog-bounded `boot_progress_complete()`) while keeping
  `XNU_ROUTE_A_TB371FC_BOARD_HW=0` and `lenovo,tb371fc-first-light`.
- `scripts/relink_route_a_fileset.py` and `scripts/build_route_a_macos_fileset.py`
  verify that all required First Light / Phase 2A symbols (`_boot_progress_early`,
  `_boot_progress_stage`, `_boot_progress_putc`, `_boot_progress_irq`,
  `_pe_init_fiq`, `_boot_progress_complete`) survive relinking and final
  `MH_FILESET` emission.
- `scripts/route_a_tb371fc_hw_loader/pack.py` updates `load_window()` to advance
  past small gaps before reserved regions (such as `[0xe8000000, 0xea000000)`)
  into `[0x100000000, 0x1f8c00000)` so >140 MiB collections pack cleanly.

## 2. Live Polling TX-Only USB1 HS DWC3 Console & Apps SMMU Bypass

- After Linux 7.3.11 `kexec` from `recovery_a`, SM8250 Apps SMMU (`0x15000000`)
  remains active (`CLIENTPD=0`) with USB1 (`SID=0x0000`) bound to an active
  Stage-1 context bank (`SMR[27]`, `cb=12`, `SCTLR=0x67`).
- `scripts/route_a_first_light/dwc3_console.h` performs a surgical per-stream
  Apps SMMU bypass exclusively for `SID=0x0000` (`CBA2R=1`, `CBAR=1<<16`,
  `SCTLR=0`) without modifying `sCR0` or disturbing `MDSS` display scanout
  (`SMR[4]`, `sid=0x0820 mask=0x0402`, `cb=73`, `SCTLR=0`).
- Opt-in via `dwc3-console=1` (or PR #198's `tb371fc-usb-console=1`, which now
  also invokes the same surgical `SID=0x0000` bypass before `tb371fc_usb_cdc_init`).

## 3. Boot-Arg-Gated Read-Only Hardware Probes (`hw_probes.h`)

Selected via `probe-hw=<spmi|touch|sdcc2|ufs|gpu|wifi-bt>` (default off, strictly
read-only, single peripheral mapped per run, bounded APSS watchdog):

| Probe | Verified Real-Silicon Observations (`tb-bootmenu` `kexec` handoff) |
|---|---|
| `spmi` | Apps SMMU `IDR0=0x4c017e57` (87 SMRs), `IDR1=0x6000004a` (74 CBs), 26 valid SMRs live; `MDSS` `sid=0x0820/0x0402` in `cb=73` bypass; `UFS` `0x00e0` & `0x04e0` share `cb=6`; SPMI `ARB_VER=0x50010000` (v5.1), real EE0 APIDs `PM8150_PON=13 (type=0x01 sub=0x04)`, `PM8150_GPIO6=25 (rt=0x01)`, `PM8150_ADC5=15 (sub=0x30)`, `PM8150B_ADC5=44 (sub=0x28)`, `PM8150L_ADC5=76 (sub=0x30)`; live EE0 ADC5 read `DIE_TEMP(0x06) raw=0x251f` & `VPH_PWR(0x83) raw=0x5018`. |
| `touch` | Panel vendor `GPIO82=1` (Tianma); `QUP2_VER=0x20050000`, `SPI14 FW_REV=0x00000101` (`proto=1`), `IF_DIS=0x0000` (FIFO PIO works); display-safe RO Novatek read `TRIM(0x1fb104)=20 00 00 32 65 03` (`NT36532`), `CASC(0x1fb12c)=0x02` without touching `GPIO56` reset or panel scanout. |
| `sdcc2` | `GPIO14=1` (card present), `CAP0=0x322dc8b2`; Linux `sdhci_msm` shutdown leaves `PWR=0x00`, `GPIO75=0`, and RPMh LDOs `vreg_l9c`/`vreg_l6c` powered off (`PRESENT=0x020800f0`, `CMD8` `CMD_TIMEOUT_ERR` `INT_STAT=0x00018000` even with `GPIO75=HIGH`), confirming RPMh active-set regulator enable is required before card init. |
| `ufs` | `GCC_UFS_PHY_GDSCR=0xf8282000` (`PWR_ON=1`) with `AHB`/`AXI` clocks gated off at `kexec`; after ungating `GCC_UFS_PHY_{AHB,AXI,UNIPRO,AGGRE}`, live HC reports `VER=0x00000300` (UFSHCI 3.0), `CAP=0x1587031f`, `HCE=0x0000`, `HCS=0x00000008`, confirming full cold UFSHCI + QMP PHY link startup is needed after `kexec`. |
| `gpu` | `QFPROM (0x784198)` reads SM8250-AC speed bin 2; `GCC_GPU_CFG_AHB=0x00000001`; `GPUCC CX_GDSCR=0x00282001` (`PWR_ON=0`), `CX_GMU_CBCR=0x80004ff0`; `GX_GDSCR`, `RSCC`, `KGSL-SMMU`, `GMU`, and `RBBM` safely gated behind `CX_GDSCR.PWR_ON=1`. |
| `wifi-bt` | `QUP0_VER=0x20050000`, `UART6 FW_REV=0x00000203` (`proto=2` UART), `HW_P0=0x20102864` responded cleanly; `PCIe0` `GDSC=0x00282001` & `CFG/AUX/MST/SLV/PIPE` all `CLK_OFF=1` at `kexec` and safely skipped. |
