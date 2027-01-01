# Pen Pad

A sheet to draw on with the tablet's pen. The stroke is as wide as the pen's pressure and lighter the more the pen leans; the window's subtitle
shows the pressure. `⌘K` clears it. It stores nothing. With `PENPAD_LOG=1` it prints each stroke's number of points and its range of pressure and
tilt, never positions, so a test can tell whether an app really gets a pen and not a mouse.

`build.sh SDK CLANG OUT` builds it on Linux into the own tree. `AppKitParts.h` declares the few classes it uses, for an SDK without AppKit.

Without a hand on the tablet: start with `tb371fc-input-test=1` and write states of the pen to `kern.tb_input`,
`w STATE PRESSURE X Y TILTX TILTY` (state: 4 the pen is near, 1 and 2 its buttons; pressure 0 to 4095; degrees).

## State

Runs on the tablet (2027-01-01, macOS 27 on this kernel). The pen moves the pointer and drags; pressure and tilt of a real stroke have not been looked at yet.
