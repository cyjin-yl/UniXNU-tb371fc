# Route A TB371FC SM8250 TLMM GPIO Engine & Audio/Type-C/DP I2C Backends

Opt-in freestanding C++17 (`-DXNU_ROUTE_A_TB371FC_TLMM_PERIPH=1`, zero defined symbols when disabled) providing:

1. **Qualcomm SM8250 TLMM GPIO Engine (`0x0f000000`, all 180 pins)**:
   - Exact North/South/West tile offsets verified against Linux v6.12.114 `pinctrl-sm8250.c` (`a9f70c0a...`) and `cyjin-yl/qemu-tb371fc` `qcom-tb371fc-tlmm-map.h`.
   - Board sequencers for KTZ8866 `HWEN`/`ENP`/`ENN` (`GPIO54/77/78`, 200 µs), Lenovo Keyboard Cover (`GPIO114` reset + `GPIO108` wake + `GPIO110` IRQ + 120 ms delay), quad TFA9894 resets (`GPIO115/116/118/117` active-high matching stock `tfa98xx_QS.cnt`), speaker vendor ID read (`GPIO71`: `LOW=YC`, `HIGH=QS`), and Dual-DSI/Touch reset + BOE/Tianma panel ID read (`GPIO69`/`GPIO56`/`GPIO82`).
2. **Quad NXP TFA9894 N1A1 Smart Amplifiers (`SE15 0x00884000`, `0x34..0x37`)**:
   - Verified physical TDM slot mapping (`0x34` slot 0 `pri_l` `GPIO115`, `0x37` slot 1 `pri_r` `GPIO116`, `0x36` slot 2 `sec_l` `GPIO118`, `0x35` slot 3 `sec_r` `GPIO117`).
   - Big-endian 16-bit register I/O, `REV=0x1a94` verification, `I2CR` soft reset, `MANSCONF`/`AMPE` bring-up, `STATUS_FLAGS0` + `MANSTATE==9` validation across all 4 speakers.
3. **Parade PS5169 Bound Type-C SuperSpeed / DP Alt-Mode Redriver (`SE9 0x00a84000`, `0x28`)**:
   - Live-bound redriver on physical TB371FC (`ssusb redriver hq`); verifies little-endian chip ID `0x6987` (`0xac..0xad`) and revision (`0xae..0xaf`), executes the exact 28-tuple stock `ps5169_default_seq` (`0x0228dfd0`, including `0x9d=0x80` -> `10 ms` -> `0x9d=0x00` I2C soft reset and all 22 board EQ writes), and implements all 9 stock mode-transition sequences (`USB`, `USB_FLIP`, `USB_REMOVE`, `DP`, `DP_FLIP`, `DP_REMOVE`, `USB_AND_DP`, `USB_AND_DP_FLIP`, `USB_AND_DP_REMOVE`) including 50-ohm LFPS tuning (`0x8d=0x01`/`0x90=0x01`).
4. **ON Semi NB7VPQ904M Type-C SuperSpeed / DP Alt-Mode Redriver (`SE15 0x00884000`, `0x1c`, unbound on PS5169 boards)**:
   - Coexists with quad TFA9894 on SE15; implements exact Linux 6.12 `drivers/usb/typec/mux/nb7vpq904m.c` register contract (`SAFE`, `USB CC1/CC2`, `DP 4-lane CC1/CC2`, `DP 2-lane + USB CC1/CC2`, normal `data-lanes <0 1 2 3>`).
5. **DIO4480 / FSA4480 Type-C SBU Switch (`SE19 0x00894000`, `0x42`)**:
   - Accepts both DIO4480 (`0xf1`) and FSA4480 (`0x09`) device IDs; programs USB default, DP normal/flipped SBU, and analog audio routing with `SWITCH_STATUS0/1` verification.

## Verification Boundary

- Host (and native AArch64 TB371FC userland) verified against exact SM8250 TLMM tile + GENI I2C multi-slave doubles with `-std=c++17 -O2 -Wall -Wextra -Werror`, including zero-symbol disabled check. Does **not** claim live XNU kernel execution, physical I2C/TLMM probing, acoustic audio output, or DP Alt-Mode link training.
