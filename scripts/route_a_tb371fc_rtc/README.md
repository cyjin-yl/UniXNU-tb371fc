# Route A TB371FC PM8150 SPMI UTC backend

This package implements a real UTC clock backend for the Lenovo TB371FC / Qualcomm SM8250 PM8150 SPMI RTC (`PPID 0x060` `RTC_RW` and `PPID 0x061` `RTC_ALARM` behind Qualcomm SPMI PMIC Arbiter v5). It parallels `scripts/route_a_qemu_rtc/` (which targets PL031 on QEMU `virt`) and allows `-M tb371fc` and physical SM8250/PM8150 hardware to satisfy XNU's `IORTC` resource during `IOKitInitializeTime()` without shortening XNU's 30-second wait or fabricating wall-clock time.

## Exact ADT contract

Produced by `scripts/route_a_macos_adt.py --include-pm8150-rtc`:

| Path | Property | Exact encoding |
| --- | --- | --- |
| `/` | `compatible` | NUL-delimited string list containing `lenovo,tb371fc` |
| `/arm-io` | `device_type` | `qcom,sm8250\0` |
| `/arm-io` | `ranges` | `<QQQ>`: child `0`, parent `0x00100000`, span `0x17f00000` |
| `/arm-io/spmi-pmic-arb@c440000` | `compatible` | `qcom,spmi-pmic-arb\0` |
| `/arm-io/spmi-pmic-arb@c440000` | `qcom,ee` | `<I>`: `0` (APPS EE) |
| `/arm-io/spmi-pmic-arb@c440000` | `reg` | `<8Q>` offsets relative to `0x00100000`: `core` (`0x0c440000`, `0x1100`), `chnls` (`0x0c600000`, `0x2000000`), `obsrvr` (`0x0e600000`, `0x100000`), `cnfg` (`0x0c40a000`, `0x26000`) |
| `/arm-io/spmi-pmic-arb@c440000/pm8150-rtc@6000` | `compatible` | `qcom,pm8941-rtc\0qcom,pm8150-rtc\0` |
| `/arm-io/spmi-pmic-arb@c440000/pm8150-rtc@6000` | `spmi-sid` | `<I>`: `0` |
| `/arm-io/spmi-pmic-arb@c440000/pm8150-rtc@6000` | `reg` | `<4Q>`: `0x6000`, `0x100`, `0x6100`, `0x100` |

## Hardware protocol and memory footprint

Aligned with Linux `drivers/spmi/spmi-pmic-arb.c`, Linux `drivers/rtc/rtc-pm8xxx.c`, and `cyjin-yl/qemu-tb371fc` (`hw/misc/qcom-spmi-pmic-arb.c`, `hw/misc/qcom-pm8150-usb.c`):

- **Transient discovery**: Maps `core` (8 KiB) and `cnfg` (4 KiB) temporarily, verifies `ARB_VERSION == 0x50000000` and `ARB_APIDS <= 512`, scans `ARB_MAP_BASE (0x900)` for unique APIDs matching `PPID 0x060` (`RTC_RW`) and `PPID 0x061` (`RTC_ALARM`), and verifies `cnfg` owner `== EE 0`. Both discovery maps are unmapped before returning.
- **Minimal runtime VA footprint**: Maps only the single 4 KiB observer page for `rtc_apid` and the single 4 KiB write channel page for `rtc_apid` (8 KiB total retained). The alarm write channel page is mapped transiently during init to disable (`0x46 = 0`), clear (`0x48 = 1`), mask (`0x16 = 2`), and clear latched (`0x14 = 2`) alarm IRQs, then unmapped.
- **Fail-closed RTC state**: Checks `RTC_CTRL` (`0x46`) bit 7 (`0x80`). If the RTC is halted, initialization fails with `RA_TB371FC_RTC_DISABLED` without starting an uncalibrated clock.
- **Rollover-safe UTC read**: Uses double 4-byte `EXT_READL` reads of `RTC_READ_DATA` (`0x48..0x4b`).
- **Qualcomm PM8150 UTC write sequence**: Halts `RTC_CTRL` (`0x46 = 0`), writes upper bytes `0x41..0x43`, commits with byte `0x40`, re-enables `RTC_CTRL` (`0x46 = 0x80`), and verifies readback within `[target, target + 1]` (mod 2^32).

## Integration and scope

Enable explicitly with `-DXNU_ROUTE_A_TB371FC_RTC=1` alongside `patches/route-a-tb371fc-rtc-hooks.patch`. When disabled (`0` or unset), `route_a_tb371fc_rtc.cpp` emits zero symbols.

Host unit tests (`tests/test_tb371fc_rtc.cpp` and `tests/test_route_a_tb371fc_rtc.py`) verify the ADT contract, SPMI v5 register protocol, PM8150 write/commit ordering, rollover handling, disabled-guard build, and IOKit descriptor/map/IOService lifecycle cleanup. They do **not** claim XNU target compilation, QEMU guest boot, or physical TB371FC execution.
