# Route A TB371FC SM8250 GENI I2C Master & Board Peripherals

Opt-in freestanding C++17 (`-DXNU_ROUTE_A_TB371FC_I2C=1`, zero defined symbols when disabled) implementing the Qualcomm SM8250 QUPv3 GENI I2C FIFO master engine and three real Lenovo TB371FC I2C hardware backends aligned bit-for-bit with physical TB371FC DT/sysfs, Linux 6.12 drivers, and `cyjin-yl/qemu-tb371fc`:

| Subsystem | SM8250 GENI Bus | Physical Base | I2C Addr | Hardware Contract |
| --- | --- | --- | --- | --- |
| **Mitsumi MM8013C06 Fuel Gauge** | QUPv3 SE3 | `0x0098c000` | `0x55` | 16-bit LE telemetry (`0x06..0x72`), 10,200 mAh pack, range-checked charge voltage write (`0x30`, 3500–4500 mV) |
| **Dual Kinetic KTZ8866 Backlight** | QUPv3 SE5 & SE11 | `0x00994000`, `0x00a8c000` | `0x11` | Synchronized 11-bit (`0..2047`) brightness (`0x04` LSB, `0x05` MSB, `0x08` BL_EN) with readback verification |
| **Lenovo Keyboard Cover HID-over-I2C v1.0** | QUPv3 SE13 | `0x00a94000` | `0x60` | VID `0x17ef` / PID `0x6175`, 30 B HID descriptor (`0x0001`), `SET_POWER`/`RESET` + `0x0000` sentinel, 65 B multi-FIFO report descriptor (`0x0002`), boot input & LED output (`0x0004`) |

## Scope & Verification Boundary

- Verified on host (and native AArch64 TB371FC userland) against an exact SM8250 GENI I2C 16-word (64-byte) FIFO hardware double exercising multi-FIFO backpressure (65-byte descriptor read), repeated-START `WRITE_READ`, NACK/illegal/busy/timeout abort paths, and disabled-guard zero-symbol emission.
- Does **not** claim live XNU kernel execution, physical I2C bus probing, IOKit `IOPMPowerSource`/`IOHIDDevice` publication, or macOS desktop bring-up.
