# Route A TB371FC SM8250 Board Hardware Bring-Up & Sysctl Bridge

Opt-in freestanding C++17 + BSD C bridge (`-DXNU_ROUTE_A_TB371FC_BOARD_HW=1`) that
compiles and links the existing SM8250 hardware drivers directly into the Route A
macOS 27.3 (`26C5035r`) XNU kernel:

- **SM8250 GCC (`0x00100000`)**: Read-modify-write APCS clock branch votes in
  `APCS_CLOCK_BRANCH_ENA_VOTE_1` (`0x52008`) and `APCS_CLOCK_BRANCH_ENA_VOTE_2`
  (`0x52010`) for all 3 QUPv3 wrappers (`wrap_0..2` M/S AHB) and all 9 TB371FC
  GENI I2C serial engines (preserving the live GENI console UART vote bit 26 in
  `0x52008`), then checks each SE CBCR `CLK_OFF` (`BIT(31)`).
- **SM8250 TLMM (`0x0f000000`)**: Maps the 3 SM8250 GPIO tiles (West `0x185000`,
  North `0x500000`, South `0x904000`) via `IOMemoryDescriptor::withPhysicalAddress`,
  initializes `tb371fc_tlmm_init()`, and performs non-destructive input reads of
  Panel ID (`GPIO82`) and Speaker Vendor ID (`GPIO71`, `0=YC`, `1=QS`).
- **9x SM8250 QUPv3 GENI I2C Controllers (`400 kHz` Fast-Mode FIFO)**: Maps each
  16 KiB aperture transiently and runs read-only hardware probes via
  `route_a_tb371fc_i2c` + `route_a_tb371fc_tlmm_periph`:
  - SE3 (`0x0098c000 @ 0x55`): Mitsumi MM8013C06 battery fuel gauge (`tb371fc_mm8013_read_snapshot`)
  - SE5 (`0x00994000 @ 0x11`) & SE11 (`0x00a8c000 @ 0x11`): Dual Kinetic KTZ8866 backlight
  - SE9 (`0x00a84000 @ 0x28`): Parade PS5169 Type-C/DP redriver (`0x6987`)
  - SE13 (`0x00a94000 @ 0x60`): Lenovo Keyboard Cover HID-over-I2C (`0x17ef:0x6175`)
  - SE15 (`0x00884000 @ 0x34, 0x37, 0x36, 0x35`): Quad NXP TFA9894 smart amplifiers (TDM slots 0..3)
  - SE15 (`0x00884000 @ 0x1c`): ON Semi NB7VPQ904M redriver
  - SE19 (`0x00894000 @ 0x42`): DIO4480/FSA4480 Type-C SBU switch
  - SE1 (`0x00984000 @ 0x28`): NXP CTN730 stylus wireless charger
  - SE16 (`0x00888000 @ 0x34`): Qualcomm SMB1396 secondary charger
- **Stage 6F GPU CX probe**: Opt-in GPU DRV TCS0 RPMh `res.cx.lvl` vote,
  verified CX on/off/final-on sequence, failure-closed KGSL SMMU access and
  PE_Video-to-QEMU firmware RAM scanout telemetry. See
  [Stage 6F design and acceptance](../../docs/ROUTE_A_MACOS_STAGE6F_GPU_CX_DISPLAY_BRIDGE.md).
- **Read-only BSD `hw.tb371fc.*` sysctl subtree**: Exposes live probe status and
  hardware telemetry to Apple userspace (`/usr/sbin/sysctl hw.tb371fc`), honestly
  reporting `0` (`OK`) for responding slaves and negative `tb371fc_i2c_status_t`
  (e.g., `-3` = `NACK`) for unattached buses without fabricating hardware state.

## Zero-Symbol Guard

When compiled without `-DXNU_ROUTE_A_TB371FC_BOARD_HW=1`, both
`route_a_tb371fc_board_hw.cpp` and `route_a_tb371fc_board_sysctl.c` emit zero
defined symbols.

## Display observations

A positive `hw.tb371fc.fb_sampled_pixels` confirms a readable prefix for
that query. Each live sysctl samples independently. Two reads cannot establish
that a single frame was black. Only the known firmware base (including XNU's
physical tag) with zero offset and sufficient backing is sampled. The first
256 KiB bound includes row padding, which contributes to neither pixel count.
Geometry and metaclass queries never map framebuffer pixels.

The loaded and instance masks now separate `IODisplayWrangler` (bit 7) from
`IOFramebuffer` (bit 3), and `IOCoreSurfaceRoot` (bit 8) from `IOSurfaceRoot`
(bit 0). `IOGPU` has bit 9. An instance count may include subclasses and gives no service
registration or session guarantee. Correlate live evidence with the
[guest launchd probe](../route_a_macos_service_probe.py) and independent
frame and input observations from the same boot.
