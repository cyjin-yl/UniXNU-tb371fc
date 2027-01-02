# The tablet's sensors for macOS

All sensors hang on the sensor DSP (`../QcomDsp`, boot-arg `tb371fc-dsp=2` or `3`). As on Linux, most of the work is a program's:

| Program | Task |
|---|---|
| `hexagonrpcd` | serves the DSP its settings, its registry and most of its own code. It is hexagonrpc 0.5.0 with the three patches of tb371fc-mainline, built unchanged by `build.sh`; GPL-3.0-or-later, fetched and never copied here |
| `serve.sh` | waits for the DSP, gives it a copy of the registry, starts `hexagonrpcd` |
| `tablet-sensors` (`main.c`, `Hub.c`) | finds the hall sensor and tells the kernel when the cover closes and opens: `kern.tb_cover` |

`Hub.c` has the three layers of the messages: QRTR, QMI, the sensor core's protobuf. Linux has the first in the kernel (`net/qrtr`), but here one
program talks to one DSP, so the kernel passes only whole messages.

On a settled close, `kern.tb_cover` turns the backlight off immediately.
A separate thread asks macOS to idle the display with `pmset displaysleepnow`.
On the subsequent settled open, the daemon clears the backlight override
and requests one second of user activity with `caffeinate -u -t 1`.
macOS controls the lock screen. System suspend still needs platform support.

The thread waits for changes, serializes the two requests and checks the
latest sensor state after each command. The QRTR receiver continues to
acknowledge messages while the command runs. Each child has a three-second
poll budget. An initial open sample and loss of the DSP service leave
the system display policy alone. A lost subscription request can be retried
by the discovery timer.

The DSP's files are Lenovo's, with this unit's calibration, and never in this repository. In the root they are under
`/usr/local/share/qcom/sm8250/Lenovo/tb371fc`, laid out as by tb371fc-mainline's `settings/sensors/install.sh files`. Its rule holds here as well:
leave out `sns_bring_to_ear.so` and `wigig_sensing.so`, which hang the DSP.

The DSP names its services once, after the first hello. If `tablet-sensors` ends and starts again, it hopes for that again; whether the DSP
does it is not known yet.

## State

The earlier daemon [read the cover position on the tablet](../../docs/ROUTE_A_MACOS_PERIPHERALS_PLAN.md#on-the-tablet-2027-01-01).
The `owner-smc-07` [display sleep test](../../docs/ROUTE_A_FULL_ROOT_HANDOFF.md#owner-smc-07)
used a manual `pmset` command. The automatic pair of requests awaits a
tablet run. Check the command exit, display power change, video decoder
CPU usage, screen lock and Wi-Fi and Bluetooth continuity across each cycle.

`CC=clang python3 tests/test_route_a_qcom_dsp.py` exercises the protocol,
the display worker with substituted process calls, failures and timeouts.
Ambient brightness and accelerometer-driven changes remain open.
