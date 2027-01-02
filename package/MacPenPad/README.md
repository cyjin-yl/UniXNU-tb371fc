# Pen Pad

A sheet to draw on with the tablet's pen. The stroke is as wide as the pen's pressure and lighter the more the pen leans; the window's subtitle
shows the pressure. `⌘K` clears it. It stores nothing.

`build.sh SDK CLANG OUT` builds it on Linux into the own tree. `AppKitParts.h` declares the few classes it uses, for an SDK without AppKit.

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
