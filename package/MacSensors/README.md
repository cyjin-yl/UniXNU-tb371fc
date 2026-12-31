# The tablet's sensors for macOS

All sensors hang on the sensor DSP (`../QcomDsp`, boot-arg `tb371fc-dsp=2` or `3`). As on Linux, most of the work is a program's:

| Program | Task |
|---|---|
| `hexagonrpcd` | serves the DSP its settings, its registry and most of its own code. It is hexagonrpc 0.5.0 with the three patches of tb371fc-mainline, built unchanged by `build.sh`; GPL-3.0-or-later, fetched and never copied here |
| `serve.sh` | waits for the DSP, gives it a copy of the registry, starts `hexagonrpcd` |
| `tablet-sensors` (`main.c`, `Hub.c`) | finds the hall sensor and tells the kernel when the cover closes and opens: `kern.tb_cover` |

`Hub.c` has the three layers of the messages: QRTR, QMI, the sensor core's protobuf. Linux has the first in the kernel (`net/qrtr`), but here one
program talks to one DSP, so the kernel passes only whole messages.

When the cover closes the panel's light goes off, and on again when it opens; the power key does the same. The machine does not sleep yet, so
macOS is not told: its own answer to a closed lid is to sleep.

The DSP's files are Lenovo's, with this unit's calibration, and never in this repository. In the root they are under
`/usr/local/share/qcom/sm8250/Lenovo/tb371fc`, laid out as by tb371fc-mainline's `settings/sensors/install.sh files`. Its rule holds here as well:
leave out `sns_bring_to_ear.so` and `wigig_sensing.so`, which hang the DSP.

The DSP names its services once, after the first hello. If `tablet-sensors` ends and starts again, it hopes for that again; whether the DSP
does it is not known yet.

## State

`tests/mac_sensors_test.c` runs `Hub.c` against a made-up DSP. Nothing has run with the real one, and QEMU has no model of it. The light sensor,
accelerometer and the others would come the same way; macOS has no use for rotation, and brightness by the light sensor is not written.
