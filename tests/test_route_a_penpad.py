# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise both ends of the Pen Pad diagnostic. AppKit and the HID stack run on the Mac."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PAD = ROOT / "package/MacPenPad"
TOUCH = ROOT / "package/Tb371fcTouch"


def between(source, start, end):
    first = source.index(start)
    return source[first:source.index(end, first)]


def replay(program, *sources):
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp, "pen")
        subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", TOUCH,
                        "-I", ROOT / "package/Tb371fcInput", "-x", "c++", "-", *sources, "-o", exe],
                       input=program, text=True, check=True)
        return subprocess.run([exe], text=True, capture_output=True, check=True).stderr.splitlines()


class PenPad(unittest.TestCase):
    def test_event_sources_and_valid_accessors(self):
        header = (PAD / "AppKitParts.h").read_text()
        app = (PAD / "PenPad.m").read_text()
        enums = between(header, "typedef NS_ENUM(NSUInteger, NSEventType)", "typedef NS_ENUM(NSInteger, NSApplication")
        # Substitute checked C++ getters for Objective-C property sends. There is no position getter.
        trace = re.sub(r"event\.(\w+)", r"event->\1()", between(app, "static BOOL logging;", "@interface Sheet"))
        lines = replay(r'''
#include <cassert>
#include <cmath>
#include <cstdio>
using NSUInteger = unsigned long;
using BOOL = bool;
#define NS_ENUM(T, N) T N; enum : T
#define NS_OPTIONS NS_ENUM
''' + enums + r'''
struct NSPoint {double x, y;};
struct NSEvent {
    unsigned kind, sub;
    unsigned type() {return kind;}
    int subtype() {assert(kind == 1 || kind == 2 || kind == 6); return sub;}
    float pressure() {assert(kind == 23 || kind == 34 || subtype() != 2); return 0.125f;}
    NSPoint tilt() {assert(kind == 23 || subtype() == 1); return {0.3, 0.4};}
    bool enteringProximity() {assert(kind == 24 || subtype() == 2); return true;}
    unsigned pointingDeviceType() {assert(enteringProximity()); return 1;}
    unsigned capabilityMask() {assert(enteringProximity()); return 0x580;}
};
''' + trace + r'''
int main() {
    static_assert(NSEventMaskTabletPoint == 1ULL << 23 && NSEventMaskTabletProximity == 1ULL << 24);
    static_assert(NSEventMaskPressure == 1ULL << 34);
    NSEvent down{1, 0}, drag{6, 1}, point{23, 0}, near{24, 0}, embeddedNear{2, 2}, force{34, 0};
    traceEvent(&appEvents, "off", &down);
    logging = true;
    traceEvent(&appEvents, "app", &down);
    for (int i = 0; i < 15; ++i) traceEvent(&sheetEvents, "drag", &drag);
    traceEvent(&sheetEvents, "native", &point);
    traceEvent(&appEvents, "near", &near);
    traceEvent(&sheetEvents, "embeddedNear", &embeddedNear);
    traceEvent(&appEvents, "force", &force);
    assert(sheetEvents.drags == 15 && sheetEvents.points == 1 && appEvents.pressures == 1);
    traceEvent(&sheetEvents, "reset", &down);
    assert(!sheetEvents.drags && !sheetEvents.points && appEvents.pressures == 1);
}
''')
        self.assertEqual(lines, [
            "penpad app type=1 subtype=0 mouse pressure=0.12500",
            *(["penpad drag type=6 subtype=1 point pressure=0.12500 tilt=0.50000"] * 12),
            "penpad native type=23 subtype=-1 point pressure=0.12500 tilt=0.50000",
            "penpad near type=24 subtype=-1 proximity=enter deviceType=1 capabilities=0x580",
            "penpad embeddedNear type=2 subtype=2 proximity=enter deviceType=1 capabilities=0x580",
            "penpad force type=34 subtype=-1 pressureChange pressure=0.12500",
            "penpad reset type=1 subtype=0 mouse pressure=0.12500",
        ])

    def test_pressure_and_tilt_at_hid_send(self):
        driver = (ROOT / "package/Tb371fcInput/MacHidInput.cpp").read_text()
        written = between(driver, "int8_t degrees(", "void touched(")
        inject = between(driver, "    if (line[0] == 'w')", "    if (line[0] == 'p')")
        replay(r'''
#include "Tb371fcTouchReport.h"
#include "Tb371fcPointer.h"
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
bool penNear;
bool tb371fc_backlight_is_dark() {return false;}
struct Device {
    unsigned count;
    uint8_t bytes[9];
    void send(const uint8_t *wire, size_t n) {
        assert(n == sizeof(bytes));
        memcpy(bytes, wire, n);
        ++count;
    }
} device, *penDevice = &device;
''' + written + r'''
int input(const char *line) {
    unsigned x[2]{}, y[2]{};
''' + inject + r'''
    return EINVAL;
}
int main() {
    const auto *p = device.bytes;
    assert(!input("w 4 0 100 100 0 0") && p[0] == 8);
    assert(!input("w 4 512 100 100 0 0") && p[0] == 9 && !p[5] && p[6] == 2);
    assert(!input("w 4 4095 100 100 48 -24") && p[5] == 255 && p[6] == 15);
    assert(p[7] == 48 && int8_t(p[8]) == -24 && penNear && device.count == 3);
    assert(input("w 4 4096 100 100 0 0") == EINVAL && device.count == 3);
    assert(!input("w 4 0 100 100 0 0") && p[0] == 8 && !p[5] && !p[6]);
    assert(!input("w 0 0 100 100 0 0") && !p[0] && !penNear && device.count == 5);
}
''', TOUCH / "Tb371fcTouchReport.c")
