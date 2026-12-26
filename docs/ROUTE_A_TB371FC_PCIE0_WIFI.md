# TB371FC SM8250 PCIe0 RC + QCA6390 Wi-Fi Read-Only Probe Layer

Clean-room, zero-allocation SM8250 PCIe0 Root Complex and QCA6390 (`ath11k`, PCI VID:DID
`17cb:1101`) configuration-space enumeration and read-only MHI/BHI register inspection layer,
strictly aligned with `cyjin-yl/tb371fc-mainline` (Linux 7.3.y `sm8250-lenovo-tb371fc.dts`,
patches `0002` and `0056`), `sm8250.dtsi`, and `cyjin-yl/qemu-tb371fc` (`qcom-sm8250-pcie.c`).

- **Sources**: `scripts/route_a_tb371fc_pcie0_wifi/source/tb371fc_pcie0_wifi.{h,c}`
- **Tests**: `tests/test_route_a_tb371fc_pcie0_wifi.py`,
  `scripts/route_a_tb371fc_pcie0_wifi/tests/test_tb371fc_pcie0_wifi.c`

## Hardware Map (SM8250 PCIe0 + QCA6390)
- **Controller windows**:
  - `PARF`: `0x01c00000` (`0x3000`), `RC MHI`: `0x01c03000` (`0x1000`)
  - `QMP Gen3x1 PCIe0 PHY`: `0x01c06000` (`0x1000`)
  - `DBI`: `0x60000000` (`0x0f1d`), `ELBI`: `0x60000f20` (`0x00a8`), `iATU`: `0x60001000` (`0x1000`)
  - `CONFIG (ECAM/CFG0)`: `0x60100000` (`0x100000`)
  - `Outbound I/O`: `0x60200000` (`0x100000`)
  - `Outbound MMIO`: `0x60300000` (`0x03d00000` -> `[0x60300000, 0x64000000)`)
- **GCC (`0x00100000`)**: `PCIE_0_GDSC` (`0x6b004`), `BCR`/`PHY_BCR`/`NOCSR_COM_PHY_BCR`,
  `APCS_VOTE_1` (`0x52008`, bits `0..5`: `SLV_AXI`, `MSTR_AXI`, `CFG_AHB`, `AUX`, `PIPE`,
  `SLV_Q2A`, preserving unrelated console/QUP vote bits), `PHY_AUX` (`0x6f004`), `REFGEN`
  (`0x6f02c`), `WIFI_CLKREF_EN` (`0x8c004`), `AGGRE_NOC_PCIE_TBU` (`0x9000c`),
  `DDRSS_PCIE_SF_TBU` (`0x8d058`).
- **TLMM (NORTH tile `0x900000`)**:
  - `GPIO20` (`WLAN_EN`, active-high, read-only by default unless `allow_power_toggle = 1`)
  - `GPIO79` (`PERST#`, active-low)
  - `GPIO80` (`CLKREQ#`, `pci_e0` func 1)
  - `GPIO81` (`WAKE#`, active-high input)
- **QCA6390 PMU supplies**: `vreg_s6a_0p95`, `vreg_s8c_1p35`, `vreg_s5a_1p9`, `vreg_s4a_1p8`,
  and internal LDOs (`vreg_pmu_pcie_0p9`, `vreg_pmu_pcie_1p8`, `vreg_pmu_wlcx_0p8`,
  `vreg_pmu_wlmx_0p85`, `vreg_pmu_rfa_*`).

## Hard Safety & Verification Invariants
- **Bounded polling**: Every GCC, QMP PHY, iATU, and LTSSM L0 wait is bounded by `poll_budget`
  so the APSS watchdog is never blocked on absent or stalled links.
- **Strict BAR validation**: Rejects I/O-space BARs, zero/unassigned BARs, unaligned or
  undersized/non-power-of-two BARs, and any address outside `[0x60300000, 0x64000000)`.
- **Strictly read-only endpoint inspection**: Verifies QCA6390 `VID:DID == 17cb:1101`,
  validates `MHIREGLEN` and `BHIOFF` inside BAR0, decodes `MHIVER`/`MHICFG`/`MHISTATUS`
  and `BHI_EXECENV` (`PBL`/`SBL`/`AMSS`/`RDDM`/`EDL`)/`BHI_SOC_HW_VER`, intercepts
  `0xffffffff` link drops and `SYS_ERR`/`RDDM` fault states, and performs **zero** writes to
  config space, BHI image download registers, doorbells, OTP, or firmware.

> Scope note: Host C11 software-model verification only (`-std=c11 -O2 -Wall -Wextra -Werror`);
> no physical tablet execution or firmware loading is claimed.
