# Route A macOS 27.3 (`26C5035r`) Stage 6B — Live SM8250 GCC/TLMM/9-Bus GENI I2C Board Hardware & BSD `hw.tb371fc.*` Sysctls

## Summary

Stage 6B compiles and links the existing freestanding SM8250 hardware drivers
([route_a_tb371fc_i2c.cpp](../scripts/route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.cpp)
and [route_a_tb371fc_tlmm_periph.cpp](../scripts/route_a_tb371fc_tlmm_periph/source/route_a_tb371fc_tlmm_periph.cpp))
together with the new opt-in XNU IOKit/BSD board bridge
([scripts/route_a_tb371fc_board_hw/](../scripts/route_a_tb371fc_board_hw/README.md))
directly into the **Zero-GDB, Zero-RAMDisk, SM8250 UFS LUN0 + GENI UART** macOS 27.3
(`26C5035r`, XNU `12377.121.6`) kernel, and boots it end-to-end on QEMU `-M tb371fc`
until real Apple `/usr/sbin/sysctl hw.tb371fc` inside `/bin/bash` reads live Qualcomm
SM8250 hardware telemetry straight from XNU.

## Architecture & Opt-In Guard

- **Opt-in compile guard**: `-DXNU_ROUTE_A_TB371FC_BOARD_HW=1` (paired with
  `-DXNU_ROUTE_A_TB371FC_I2C=1 -DXNU_ROUTE_A_TB371FC_TLMM_PERIPH=1`). When disabled,
  both `route_a_tb371fc_board_hw.cpp` and `route_a_tb371fc_board_sysctl.c` emit zero
  defined symbols (enforced by `tests/test_route_a_tb371fc_board_hw.py`).
- **XNU hook patch**:
  [patches/route-a-tb371fc-board-hw-hooks-12377.patch](../patches/route-a-tb371fc-board-hw-hooks-12377.patch)
  invokes `RouteATb371fcBoardHwInitialize()` from `IOKitInitializeTime()` in
  `iokit/Kernel/IOStartIOKit.cpp` (verified `patch -p1 --dry-run --fuzz=0` clean).
- **Real SM8250 hardware sequence executed inside XNU**:
  1. **Board gate**: Verifies ADT `/` `compatible` contains `lenovo,tb371fc` and `/arm-io`
     `device_type == qcom,sm8250`; fails closed (`RA_TB371FC_BOARD_HW_NOT_THIS_BOARD`) otherwise.
  2. **SM8250 GCC (`0x00100000`)**: Read-modify-write APCS clock votes in `0x52008` and
     `0x52010` for all 3 QUPv3 wrappers (`wrap_0..2` M/S AHB) and all 9 stock GENI I2C SEs
     (preserving `BIT(26)` `gcc_qupv3_wrap1_s4_clk` for the live GENI console UART), then
     verifies `CBCR_OFF` (`BIT(31)`) clears on all 9 SE CBCRs (`gcc_clocks_mask = 0x1ff`).
  3. **SM8250 TLMM (`0x0f000000`)**: Maps West (`0x185000`), North (`0x500000`), and South
     (`0x904000`) tile apertures via transient `IOMemoryDescriptor::withPhysicalAddress`,
     initializes `tb371fc_tlmm_init()`, and reads strap GPIOs non-destructively
     (`GPIO82` Panel ID, `GPIO71` Speaker Vendor `0=YC / 1=QS`).
  4. **9-Bus SM8250 QUPv3 GENI I2C (`400 kHz` Fast-Mode FIFO)**: Maps all 9 16 KiB SE
     apertures (`SE1, SE3, SE5, SE9, SE11, SE13, SE15, SE16, SE19`), initializes each at
     `400 kHz` (`19.2 MHz XO / 48`), and performs read-only probes for MM8013, Dual KTZ8866,
     PS5169, Keyboard HID, Quad TFA9894 (`0x34/0x37/0x36/0x35`), NB7VPQ904M, DIO4480,
     CTN730, and SMB1396.
  5. **IORegistry + BSD `hw.tb371fc.*` sysctl subtree**: Publishes `"RouteA TB371FC SM8250 Board Hardware"`
     under `IOService::getResourceService()` and registers 36 read-only `hw.tb371fc.*` sysctls.

## Live Verification (`stage6b-board-hw-nogdb-run002`)

Executed on CT102 (`doescontainer`) with `qemu-system-aarch64` (`full19`),
`-M tb371fc,kernel-load-base=0x80000000,spmi-profile=reference,usb-reference=on,ufs-embedded-ref-clock=on,geni-i2c-enabled=on,mm8013-reference=on`,
explicit synthetic MM8013 test words (`-global mm8013-reference.raw-samples=06=0bb9;08=1030;0a=0000;0c=27d8;0e=1f40;14=fe3e;2a=0012;2c=0050;30=1130;3c=0064;72=fe3e`),
**zero GDB**, **zero RAMDisk**, and **VerifiedRoot RSA-3072 signed UFS LUN0 APFS** (`MacOS27Stage6BHW4K`, UUID `E1F40002-0ABD-4439-BE94-60658421B0C8`):

- Elapsed wall-clock time: **`39.75 s`** (`0` panics, `0` exceptions, `serial.log` `35,653 B`).
- XNU kernel log:
  - `RouteA TB371FC BoardHW: gcc=0x1ff tlmm=1 panel_id=0 spk_vendor=0 buses=0x1ff slaves=0x1`
  - `RouteA TB371FC MM8013: st=0 v=4144mV soc=80% soh=100% temp=26950mC full=10200mAh rem=8000mAh avg=-450mA cyc=18 chg=4400mV`
  - `RouteA TB371FC I2C: ktz=(-3,-3) ps5169=-3(0x0000) kbd=-3(0000:0000) tfa_mask=0x0 nb7=-3 dio=-3 ctn=-3 smb=-3`
- Real Apple `/usr/sbin/sysctl hw.tb371fc` inside `/bin/bash` (`exit(0)`) confirmed all 36
  leaves live (`init_state=1`, `gcc_clocks_mask=511`, `tlmm_ready=1`, `i2c_buses_online_mask=511`,
  `i2c_slaves_present_mask=1`, `mm8013_status=0`, `mm8013_voltage_mv=4144`, `mm8013_temp_mc=26950`,
  `mm8013_soc_pct=80`, `mm8013_soh_pct=100`, `mm8013_full_mah=10200`, `mm8013_rem_mah=8000`,
  `mm8013_design_mah=10200`, `mm8013_avg_ma=-450`, `mm8013_inst_ma=-450`, `mm8013_cycles=18`,
  `mm8013_chg_mv=4400`, and honest `-3` (`NACK`) on all 8 unattached buses), alongside
  `/bin/df -h /` (`/dev/disk1s1 72Mi`) and `/usr/sbin/syslogd` (`service state: running`).

## Honest Non-Claims

- The MM8013 values read in `stage6b-board-hw-nogdb-run002` come from explicit QEMU
  `-global mm8013-reference.raw-samples` synthetic fixture words, **not** physical battery
  measurements.
- `full19` QEMU only attaches the SE3 MM8013 slave; the remaining 8 GENI I2C buses are empty
  and honestly reported `NACK (-3)`. Full 9-bus / 13-slave live probing will execute once
  booted against a CT102 build of the latest `cyjin-yl/qemu-tb371fc` (`tb371fc` branch).
- `silicon_gid_aes_verified`, `rtc_wall_clock_running`, `dyld_shared_cache_booted`,
  `os_boot_verified`, and `physical_device_boot_verified` remain `false`.
