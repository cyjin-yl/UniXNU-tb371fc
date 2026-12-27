# Route A TB371FC Phase 2H: QCA6390 Bluetooth UART6 & Wi-Fi PCIe0 MHI/BHI Protocol Layers

## Scope
Clean-room, zero-allocation protocol and readiness layers for the Lenovo TB371FC (SM8250 /
Snapdragon 870) QCA6390 combo wireless chip, aligned with `cyjin-yl/tb371fc-mainline` (Linux
7.3.11 `hci_qca.c`, `btqca.c`, `ath11k/mhi.c`, and `drivers/bus/mhi/host/`).

## 1. QCA6390 Bluetooth UART6 (`scripts/route_a_tb371fc_bt_qca/`)
- **Baudrate switch state machine (`tb371fc_bt_qca_baud_switch_run`)**:
  - Pre-validates both the QCA6390 `enum qca_baudrate` vendor code (`0x00`..`0x11`, `115200 -> 3.2 Mbps` = `0x11`) and the
    GENI HS-UART6 clock divider (`SER_M_CLK_CFG` / `SER_S_CLK_CFG`) before transmitting any wire
    bytes.
  - Sequences `IDLE -> CMD_SENT (0xFC48) -> FLOW_PAUSED (MANUAL_RFR high + 10 ms settle delay) -> DIV_PROGRAMMED
    (SER_M/S_CLK_CFG + TX_TRANS_CFG flow control) -> FLOW_RESUMED -> COMPLETE (0x0E status 0)`.
  - On explicit controller rejection (`TB371FC_BT_ERR_HCI_STATUS`), restores the local UART
    divider and keeps `dev->initialized = 1`; on any ambiguous failure (`ERR_TIMEOUT` /
    `ERR_PROTO`), rolls back the divider best-effort and fails closed (`dev->initialized = 0`,
    `rx_word_rem = 0`) so callers must re-probe/reset before issuing further HCI commands.
- **QCA6390 / Hastings TLV parser, chunked EDL packetizer, and reply validator**:
  - `tb371fc_bt_qca_tlv_parse()` validates ELF rampatch headers (`\x7fELF`, `>= 7` bytes,
    `SKIP_EVT_VSE_CC`), 4-byte TLV headers (rampatch `0x01`, NVM `0x02`), exact 24-byte
    `tlv_type_patch` metadata (`download_mode`, `data_length`, `product_id`, `rom_build`,
    `patch_version`, `entry`), and every embedded 12-byte-header `tlv_type_nvm` sub-TLV record
    with strict overflow-free bounds checking and trailing-byte rejection.
  - Rejects all-zero placeholders, QCA defaults, and multicast/broadcast MACs in NVM `BD_ADDR`
    tag `0x0002` (zero hardcoded real `bdaddr` and zero embedded firmware binaries).
  - `tb371fc_bt_qca_edl_build_packet()` frames up to 243-byte segments into HCI H4 `0xFC00`
    (`EDL_PATCH_TLV_REQ_CMD = 0x1E`) commands without dynamic allocation.
  - `tb371fc_bt_qca_edl_validate_reply()` checks QCA6390 HCI Command Complete (`0x0E`,
    `cresp=0x00`, `rtype=0x1E`) and legacy Vendor Specific Event (`0xFF`, `cresp=0x00`,
    `rtype=0x04`, `result=0x00`) responses honoring `SKIP_EVT_*`.

## 2. QCA6390 Wi-Fi PCIe0 MHI/BHI (`scripts/route_a_tb371fc_pcie0_wifi/`)
- **Hard read-only & privacy invariants**:
  - Endpoint enumeration reads PCI `COMMAND` (`0x0004`) and fails closed (`TB371FC_PCIE_ERR_PROTO`)
    if `BME=1` (`bit 2`) is set; never enables bus mastering or writes endpoint config/MMIO/OTP.
  - `BHI_SERIALNU (+0x40)` is never read or logged (`info->bhi_serial` stays `0`); host tests trap
    any read to `+0x40` as a hard failure.
- **MHI 1.0 control block & ring descriptor validation**:
  - Compile-time `_Static_assert` verified wire-exact 44-byte channel/event/command contexts
    (`drivers/bus/mhi/common.h`) and 16-byte TREs.
  - `tb371fc_pcie0_validate_mhi_ring()` and `tb371fc_pcie0_validate_mhi_contexts()` check 4 KiB
    and natural ring alignment, power-of-two ring lengths (`256 B..64 KiB`), 16-byte aligned
    in-range `rp`/`wp`, doorbell array (`CHDBOFF`/`ERDBOFF`) BAR0 bounds, valid `erindex`/`chtype`,
    and duplicate channel rejection.
- **BHI/BHIe segment table & read-only status inspection**:
  - `tb371fc_pcie0_validate_bhi_vec_table()` checks 4 KiB alignment, non-zero sizes, overflow-free
    cumulative bounds, and non-overlapping DMA segments (`tb371fc_bhi_vec_entry_t`, 16 bytes).
  - `tb371fc_pcie0_read_bhi_status_readonly()` snapshots Linux `drivers/bus/mhi/common.h`
    `BHI_EXECENV (+0x28)`, `BHI_STATUS (+0x2c)`, `BHI_ERRCODE (+0x30)`, and optional BHIe
    `TXVECADDR`/`TXVECSIZE`/`TXVECSTATUS` strictly read-only (never reading `BHI_SERIALNU +0x40`).
- **MHI state transition table**:
  - `tb371fc_pcie0_mhi_transition_allowed()` and `tb371fc_pcie0_mhi_check_readiness_readonly()`
    admit only `RESET -> READY -> M0` (requiring `READY_BIT=1`, valid `bhi_valid`, and active
    execution environment including on `M0 -> M0`), check cross-ring DMA non-overlap, and
    intercept `SYS_ERR` and `RDDM` fail-closed.
