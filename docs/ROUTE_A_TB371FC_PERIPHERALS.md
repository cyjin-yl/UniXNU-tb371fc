# TB371FC SM8250 Peripheral Bringup Modules (USB Console, SPI14 Touch, BT UART6)

Clean-room SM8250 peripheral drivers and host simulation test suites aligned against
`cyjin-yl/tb371fc-mainline` (Linux 7.3.y `sm8250-lenovo-tb371fc.dts`, patches `0001-23`,
`0002`, `0010`, `0011`, `0069`, `0072`, `0078`, `0079`, and `0092`) and `sm8250.dtsi`.

All modules are freestanding C11 with zero dynamic memory allocation, strict poll budgets,
and zero-symbol compile guards (`XNU_ROUTE_A_TB371FC_*`). No Apple proprietary files,
firmware binaries, or device-specific Bluetooth MAC addresses are included.

## 1. Polling USB1 HS DWC3 CDC-ACM TX-Only Kernel Serial Console

- **Sources**: `scripts/route_a_tb371fc_usb_console/source/tb371fc_usb_dwc3_cdc.{h,c}`
- **First-Light / `PE_kputc` hook**: `scripts/route_a_first_light/boot_progress.c` (strictly
  opt-in via boot-arg `tb371fc-usb-console=1`; OFF by default with zero MMIO touches)
- **Tests**: `tests/test_route_a_tb371fc_usb_console.py`,
  `scripts/route_a_tb371fc_usb_console/tests/test_tb371fc_usb_dwc3_cdc.c`

### Hardware Map (SM8250 USB1)
- DWC3 core: `0x0a600000` (High-Speed peripheral mode, `dr_mode = "peripheral"`,
  `maximum-speed = "high-speed"`)
- QSCRATCH: `0x0a6f8800` (`qcom,select-utmi-as-pipe-clk`, software VBUS override)
- SNPS 7nm Femto v2 HS PHY: `0x088e3000` (`vdda-pll` L5A 0.88V, `vdda18` L12A 1.8V,
  `vdda33` L2A 3.1V, TB371FC tuning overrides from patch `0072`)
- GCC (`0x00100000`): `USB30_PRIM_GDSC` (`0x0f004`), `BCR` (`0x0f000`), `QUSB2PHY_PRIM_BCR`
  (`0x12000`), `CFG_NOC`/`AGGRE` AXI + `MASTER`/`SLEEP`/`MOCK_UTMI` branches

### Safety Invariants
- Zero dynamic allocation: static 64-byte-aligned `tb371fc_usb_cdc_dma_t` arena and
  4 KiB static TX ring buffer.
- Strictly bounded MMIO poll loops (`poll_budget`); never stalls the APSS watchdog when
  disconnected or faulted (oldest ring bytes are dropped on overflow).
- Full minimal EP0 USB 2.0 + CDC-ACM enumeration (`GET_DESCRIPTOR` Device/Config/String/Qualifier,
  `SET_ADDRESS`, `SET_CONFIGURATION`, `SET/GET_LINE_CODING`, `SET_CONTROL_LINE_STATE`) and
  TX-only Bulk-IN (`0x81`, 512B HS / 64B FS) streaming.

## 2. SPI14 Novatek NT36532 / NT36532E Touch Read-Only Hardware Adaptation

- **Sources**: `package/Tb371fcTouch/Tb371fcTouchBoard.h`,
  `package/Tb371fcTouch/Tb371fcTouchReport.{h,c}`,
  `scripts/route_a_tb371fc_touch_hw/source/tb371fc_touch_hw.{h,c}`
- **Tests**: `tests/test_route_a_tb371fc_touch_hw.py`,
  `scripts/route_a_tb371fc_touch_hw/tests/test_tb371fc_touch_hw.c`,
  `tests/tb371fc_touch_report_test.c`

### Hardware Map & Mainline Alignment
- GENI SPI14 (`0x00880000`), QUPv3 wrapper 2 (`0x008c0000`), SPI Mode 0, CS0, `<= 9.6 MHz`.
- GCC `APCS_VOTE_2` (`0x52010`, mask `0x1f`, preserving unrelated vote bits).
- TLMM: GPIO40-43 (`qup14` func 1, 6 mA, bias disable), GPIO68 (IRQ), GPIO82 panel vendor
  strap (`0` = BOE `novatek_ts_fw_boe_6.bin`, `1` = Tianma `novatek_ts_tm_fw_6.bin`).
- **Display-Safe Read-Only Guarantee**: `tb371fc_touch_hw_init_readonly()` NEVER toggles
  GPIO56 reset, NEVER writes `ENG_RST` (`0x7fff80`) or `SWRST_N8` (`0x1fb43e`), and NEVER
  downloads firmware.
- Coordinate & protocol alignment:
  - Patch `0079`: `touchscreen-inverted-x`, `touchscreen-swapped-x-y`, `1840x2944` panel at
    `super-resolution = 10` (`18400x29440`, `171mm x 274mm`), mapped to landscape
    `2944x1840` pixels and HID `30480x20320`.
  - Patch `0069`: 65-byte report checksum verification, `NVT_DPR_SWITCH` pen control frame
    handling (`id=30, byte[2]=5`), charger noise-filter commands (`0x51`/`0x53`).
  - Patch `0092`: opt-in orientation edge-reject (`0xBA`/`0xBB`/`0xBC`/`0xBD`) and edge
    filter (`0x72`, levels `0..3`) host commands with ack polling.

## 3. GENI HS-UART6 QCA6390 Bluetooth Probe & HCI Initialization Layer

- **Sources**: `scripts/route_a_tb371fc_bt_qca/source/tb371fc_bt_qca6390.{h,c}`
- **Tests**: `tests/test_route_a_tb371fc_bt_qca6390.py`,
  `scripts/route_a_tb371fc_bt_qca/tests/test_tb371fc_bt_qca6390.c`

### Hardware Map & Protocol Coverage
- GENI HS-UART6 (`hsuart0 = &uart6`, `0x00998000`, QUPv3 wrapper 0 `0x009c0000`, GIC SPI 607).
- GCC `APCS_VOTE_1` (`0x52008`, W0 M/S AHB + CORE/2X + S6 `0x1772c`, preserving console bits).
- TLMM (NORTH tile `0x900000`): GPIO16-19 (`qup6` CTS/RFR/TX/RX), GPIO21 (`BT_EN`, read-only
  by default unless `allow_bt_en_toggle = 1`), GPIO124 (`SW_CTRL`).
- Baud switching `115200 -> 3200000` (3.2 Mbps, QCA code `0x0b`, GENI `SER_M/S_CLK_CFG`),
  H4 framing, QCA6390 EDL app-version probe (`0xfc00`/`0x19`, SoC ID `0x400cxxxx`),
  `HCI_Reset` (`0x0c03`), and FDT `local-bd-address` reader (`0011` placeholder detection,
  rejecting all-zero, QCA NVM default `00:00:00:00:5a:ad`, broadcast, and multicast addresses).

## Scope of Verification
All host unit tests run with `-std=c11 -O2 -Wall -Wextra -Werror` against software register
and protocol simulators. They do not claim live XNU kernel execution or physical tablet runs.
