# Pen Pad

A sheet to draw on with the tablet's pen. The stroke is as wide as the pen's pressure and lighter the more the pen leans; the window's subtitle
shows the pressure. `⌘K` clears it. It stores nothing.

`sh build.sh SDK CLANG OUT` cross-compiles the application. `AppKitParts.h` supplies declarations for an SDK without AppKit.
On macOS the script also signs the bundle. After a Linux build, copy the complete `OUT/Applications/Pen Pad.app`
and the script to macOS, run `sh build.sh --sign OUT` and copy the complete signed app back to the own tree.
Keep `Contents/_CodeSignature/CodeResources` with `Info.plist` and `MacOS/PenPad`. Rebuilding the executable
requires signing the bundle again. The script verifies the resource seal and the 4096-byte signing page size.

The tablet's kernel uses 4096-byte VM pages. On `owner-smc-07` the same locally built application passed
`codesign --verify --strict` with both the default 16384-byte pages and explicit 4096-byte pages. The first
launch exited 137 with `load code signature error 4` and the second reached the drawing window.

For synthetic pen input, start with `tb371fc-touch=1 tb371fc-input-test=1` and write states of the pen to `kern.tb_input`,
`w STATE PRESSURE X Y TILTX TILTY` (state: 4 the pen is near, 1 and 2 its buttons; pressure 0 to 4095; degrees).

## Reading `PENPAD_LOG=1`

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

The `stroke` line summarizes drawing samples. The brush still uses mouse down and drag, with pressure 0.300 and
zero tilt for ordinary mouse events. Compare the raw `pressure` fields for the synthetic pen and a finger in the
same window. The standalone handlers forward events to the original responder chain to avoid drawing twice.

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
