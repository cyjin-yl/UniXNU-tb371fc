# Pen Pad

Pen Pad uses pressure for stroke width and lightens the stroke as the pen leans. The window subtitle shows pressure.
`⌘K` clears the sheet. Drawings stay in memory.

`sh build.sh SDK CLANG OUT` cross-compiles the application. `AppKitParts.h` supplies declarations for an SDK without AppKit.
On macOS the script also signs the bundle. After a Linux build, copy the complete `OUT/Applications/Pen Pad.app`
and the script to macOS, run `sh build.sh --sign OUT` and copy the complete signed app back to the own tree.
Keep `Contents/_CodeSignature/CodeResources` with `Info.plist` and `MacOS/PenPad`. Rebuilding the executable
requires signing the bundle again. The script verifies the resource seal and the 4096-byte signing page size.

The tablet's kernel uses 4096-byte VM pages. On `owner-smc-07` the same locally built application passed
`codesign --verify --strict` with both the default 16384-byte pages and explicit 4096-byte pages. The first
launch exited 137 with `load code signature error 4` and the second reached the drawing window.

`PenHID.h` loads public IOHID functions from the system IOKit framework at runtime.

## TB371FC pen

While the app is active, IOHIDManager discovers candidates by `VendorID=6127` and `ProductID=3`. Pen Pad opens
the manager in independent-device mode, checks the current device set immediately and listens for later arrivals.
The owner confirmed both IDs, `PrimaryUsagePage=13` and `PrimaryUsage=2` on smc8. Pen Pad checks all four on the device, along with
`Built-In`, SPI transport, the product name `TB371FC pen`, version 1, the maximum input size of 9 bytes and the full
[driver report descriptor](../Tb371fcInput/MacHidInput.cpp). Only this device gets a shared `IOHIDDeviceOpen` with
options zero. Access follows macOS permissions. Deactivation or removal closes the device and clears pending samples.
Set `PENPAD_HID=0` to use AppKit alone. Missing APIs, absent devices, failed checks and denied access also leave the
AppKit brush available.

AppKit mouse down and drag determine where to draw. AppKit tablet points embedded in mouse events take priority.
For ordinary events in the key window, Pen Pad compares the timestamp and screen position with the built-in pen's
16 most recent tip-down samples. A contact must start within 20 ms of mouse down. Each sample can be used once,
within 20 ms of its timestamp and four screen points per axis. The comparison uses screen points on the tablet's
single display, with the Y axis flipped. Positions stay out of logs. The HID callback never draws or posts events.
A paired sample gives `pressure / 4095` and `hypot(tiltX, tiltY) / 90` for the brush, with tilt in degrees.
Unpaired points use the ordinary mouse brush at pressure 0.300 and zero tilt. A late report can miss a point.
A stationary change in pressure alone cannot create a stroke. Concurrent pointers coinciding in time and position
remain ambiguous because the mouse event lacks a pen identifier.

## Reading `PENPAD_LOG=1`

For synthetic pen input, start with `tb371fc-touch=1 tb371fc-input-test=1` and use the existing `kern.tb_input`
command `w STATE PRESSURE X Y TILTX TILTY`. The mask `4` indicates proximity, and masks `1` and `2` select
buttons. With the sheet active, move between points at pressure 512 and 4095, tilt X from 0 to 48 and tilt Y at 0.
Lift to pressure 0 and leave proximity. Repeat with touch and the cover touchpad. With all pen points paired,
expect a pressure range of 0.125 to 1.000 and peak tilt 0.533. Check that touch and touchpad strokes report zero
HID matches. Repeat with `PENPAD_HID=0` to compare AppKit delivery.

| Log | Meaning |
| --- | --- |
| `hid manager open=0` | IOHIDManager opened successfully. |
| `hid snapshot count=…` | Number of current VID/PID matches before checking the layout. Zero locates the problem before device open. |
| `hid callback result=… device=…` | A matching callback arrived. A device already opened from the snapshot is used once. |
| `hid rejected property=…` | The named property was missing or differed. |
| `hid matched open=0` | The system allowed shared access. A nonzero result is the IOKit error. |
| `hid tip=… range=… pressure=… tilt=…` | First 12 valid reports, with raw pressure and signed degrees. |
| `hid invalid` | First three report errors. Check the status, type, report ID and length. |
| `hid pair=ok` | The sheet consumed one matching report. `matched points` totals the paired samples per stroke. |
| `hid pair=empty` | No pending tip-down report. Compare `reports` and `invalid` with the previous stroke. |
| `hid pair=contact`, `future`, `stale`, `window` or `position` | The contact start, report time, window state or screen position failed the pairing check. |

The `monitor=local` line confirms that the app installed a local AppKit monitor. Compare `app` events before dispatch with
`sheet.*` callbacks on the drawing view. The log omits positions and device identifiers. Each route prints up to 12 drags,
12 native points and 12 pressure changes per stroke. `totals` includes samples beyond those limits.

| Observation | Meaning |
| --- | --- |
| Mouse type 1, 6 or 2 with `subtype=1` | A down, drag or up carries a tablet point. |
| `type=23` | A standalone tablet point. Check for the corresponding `sheet.tabletPoint` callback. |
| `type=24` or mouse `subtype=2` | Proximity with the tool type and capability mask. |
| `type=34` | An independent pressure change. |
| `subtype=-1` | The logger skipped the mouse subtype accessor for this event type. |

## Why the two paths are compared

The project driver emits a single stylus report with tip pressure and both tilt axes. Apple's published
[IOHIDEventDriver](https://github.com/apple-oss-distributions/IOHIDFamily/blob/777ccd9698845aadf711e32d843c8c9b777431d9/IOHIDFamily/IOHIDEventDriver.cpp#L3577-L3602)
can select a single-transducer path that reads those values. In that path the published
[IOHIDEventService](https://github.com/apple-oss-distributions/IOHIDFamily/blob/777ccd9698845aadf711e32d843c8c9b777431d9/IOHIDFamily/IOHIDEventService.cpp#L1609-L1725)
leaves tablet dispatch commented out and sends an absolute pointer with buttons and coordinates. This explains the
observed pattern if the installed system takes that path. The exact macOS 27 dispatch branch remains unconfirmed.

## State

Runs on the tablet (2027-01-01, macOS 27 on this kernel). The pen moves the pointer and drags; pressure and tilt of a real stroke have not been looked at yet.

On 2027-01-03 (UTC+8), `owner-smc-08` ran the diagnostic build from `6af8ec1` after `build.sh --sign`.
The 57,888-byte executable had SHA-256 `ad8cbe93eb3338cf853075a0666a80cb68b32c2e95bdeb90c939802a753add96`.
Replaying `make_launchd_root.own_tree()` on the returned bundle preserved the executable byte for byte.
All 14 code pages and the `Info.plist` and `CodeResources` slots matched their SHA-256 digests.

Synthetic pen pressure varied from 512 to 4095 and X tilt from 0° to 48°. The local monitor
and view both received only mouse events with subtype 0 and pressure 1 while down, 0 on release.
The pen, screen and cover pad produced respectively 4, 2 and 2 drags at both layers. Each reported
zero tablet points, proximity events and pressure changes. The next comparison is between the pen's
HID input report and the event delivered to the application.

On smc9 the first HID build logged `hid matching` and zero paired samples. That build relied solely on the
initial matching callback and logged only candidates that reached the property checks. The explicit manager
open, device snapshot and callback entry logs distinguish those stages even before drawing a stroke.

`python3 -m unittest tests.test_route_a_penpad` replays the project's synthetic pen producer, report decoder, timestamp
pairing and AppKit trace classifier on a host. System authorization, event order and screen alignment need a tablet run.
