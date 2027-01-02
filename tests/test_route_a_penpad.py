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


def replay(program, *sources, c=False):
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp, "pen")
        compiler = ["cc", "-std=c11", "-Wno-unused-parameter"] if c else ["c++", "-std=c++17"]
        subprocess.run([*compiler, "-Wall", "-Wextra", "-Werror", "-I", TOUCH,
                        "-I", ROOT / "package/Tb371fcInput", "-I", PAD, "-x", "c" if c else "c++", "-", *sources, "-o", exe],
                       input=program, text=True, check=True)
        result = subprocess.run([exe], cwd=tmp, text=True, capture_output=True)
        if result.returncode:
            raise AssertionError(result.stderr)
        return result.stderr.splitlines()


class PenPad(unittest.TestCase):
    def test_device_creation_probe(self):
        # The probe uses string literals for public UUIDs. Stand in for CF and
        # IOKit so we can exercise the actual failure branches and ownership.
        probe = between((PAD / "PenProbe.h").read_text(), "static void probeInterface(", "static bool probeProperties(")
        probe = probe.replace('@"', '"').replace("NSString *", "const char *").replace("(__bridge CFStringRef)", "")
        lines = replay(r'''
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef const char *CFTypeRef, *CFUUIDRef, *PenDevice;
typedef struct Interface {
    int (*QueryInterface)(void *, const char *, void **);
    unsigned (*Release)(void *);
} IUnknownVTbl, PenPlugin;
static unsigned mode, refs, factories, queries, destroyed;
static CFTypeRef retain(CFTypeRef value) {++refs; return value;}
static void CFRelease(CFTypeRef value) {assert(value && refs); --refs;}
#define CFUUIDCreateFromString(allocator, value) retain(value)
#define CFUUIDGetUUIDBytes(value) (value)
#define CFGetTypeID(value) 1
#define CFDictionaryGetTypeID() 1
#define CFDictionaryGetValue(dict, key) (dict)
#define CFEqual(a, b) (!strcmp(a, b))
static int query(void *plugin, const char *uuid, void **out) {
    ++queries;
    bool required = !strcmp(uuid, "474BDC8E-9F4A-11DA-B366-000D936D06D2");
    assert(required || !strcmp(uuid, "B473256C-6A72-4E04-B694-C4001D202020"));
    if ((mode == 2 && required) || (mode == 3 && !required)) return -1;
    ++refs;
    *out = plugin;
    return 0;
}
static unsigned release(void *plugin) {assert(refs); return --refs;}
static int factory(unsigned service, CFUUIDRef type, CFUUIDRef base, PenPlugin ***out, int32_t *score) {
    static PenPlugin table = {query, release}, *ptr = &table;
    assert(service == 7 && !strcmp(type, "7DDEECA8-A7B4-11DA-8A0E-0014519758EF"));
    assert(!strcmp(base, "C244E858-109C-11D4-91D4-0050E4C6426F"));
    ++factories;
    if (mode == 1) return -1;
    *out = &ptr;
    return 0;
}
static CFTypeRef property(unsigned service, const char *key, void *allocator, unsigned options) {
    assert(!strcmp(key, "IOCFPlugInTypes"));
    return retain("IOHIDFamily.kext/Contents/PlugIns/IOHIDLib.plugin");
}
static PenDevice create(void *allocator, unsigned service) {return mode ? NULL : retain("device");}
static void destroy(PenPlugin **plugin) {++destroyed;}
static struct {
    CFTypeRef (*IORegistryEntryCreateCFProperty)(unsigned, const char *, void *, unsigned);
    PenDevice (*IOHIDDeviceCreate)(void *, unsigned);
    int (*IOCreatePlugInInterfaceForService)(unsigned, CFUUIDRef, CFUUIDRef, PenPlugin ***, int32_t *);
    void (*IODestroyPlugInInterface)(PenPlugin **);
} probe = {property, create, factory, destroy};
''' + probe + r'''
int main(void) {
    for (mode = 0; mode < 5; ++mode) {
        probeCreation(7);
        assert(!refs && factories == mode);
        assert(destroyed == (mode > 1 ? mode - 1 : 0) && queries == destroyed * 2);
    }
}
''', c=True)
        self.assertIn("penpad hid probe create=1", lines)
        for field in ("plugin", "interface", "timestampInterface"):
            self.assertIn(f"penpad hid probe {field}=0xffffffff returned=0", lines)
            self.assertIn(f"penpad hid probe {field}=0 returned=1", lines)

    def test_event_sources_and_valid_accessors(self):
        header = (PAD / "AppKitParts.h").read_text()
        app = (PAD / "PenPad.m").read_text()
        enums = between(header, "typedef NS_ENUM(NSUInteger, NSEventType)", "typedef NS_ENUM(NSInteger, NSApplication")
        # Substitute checked C++ getters for Objective-C property sends. There is no position getter.
        trace = re.sub(r"event\.(\w+)", r"event->\1()", between(app, "static BOOL logging;", '#include "PenHID.h"'))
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
        descriptor = between(driver, "constexpr uint8_t kPenDescriptor", "// A boot protocol keyboard")
        written = between(driver, "int8_t degrees(", "void touched(")
        inject = between(driver, "    if (line[0] == 'w')", "    if (line[0] == 'p')")
        replay(r'''
#include "PenReport.h"
#include "Tb371fcTouchReport.h"
#include "Tb371fcPointer.h"
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
''' + descriptor + r'''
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
    static_assert(sizeof(kPenDescriptor) == sizeof(penDescriptor));
    assert(!memcmp(kPenDescriptor, penDescriptor, sizeof(penDescriptor)));
    PenContact contact{};
    PenSample sample{};
    const auto *p = device.bytes;
    assert(!input("w 4 0 100 100 0 0") && p[0] == 8);
    assert(penRecord(&contact, p, 9, 1.0) && !contact.count);
    assert(!input("w 4 512 100 100 0 0") && p[0] == 9 && !p[5] && p[6] == 2);
    assert(penRecord(&contact, p, 9, 1.1));
    assert(!input("w 4 4095 700 300 48 -24") && p[5] == 255 && p[6] == 15);
    assert(p[7] == 48 && int8_t(p[8]) == -24 && penNear && device.count == 3);
    assert(penRecord(&contact, p, 9, 1.11));
    // Both reports reached the main run loop before the first AppKit event. 2x backing scale.
    assert(!penMatch(&contact, true, 1.1, 50, 50, 1472, 920, &sample));
    assert(sample.pressure == 512 && !sample.tiltX && !sample.tiltY);
    assert(!penMatch(&contact, false, 1.111, 350, 150, 1472, 920, &sample));
    assert(sample.pressure == 4095 && sample.tiltX == 48 && sample.tiltY == -24);
    assert(penMatch(&contact, false, 1.112, 350, 150, 1472, 920, &sample));
    assert(input("w 4 4096 100 100 0 0") == EINVAL && device.count == 3);
    assert(!input("w 4 0 100 100 0 0") && p[0] == 8 && !p[5] && !p[6]);
    assert(penRecord(&contact, p, 9, 1.2) && !contact.paired);
    assert(!input("w 0 0 100 100 0 0") && !p[0] && !penNear && device.count == 5);
    assert(penRecord(&contact, p, 9, 1.3) && !contact.count);
    assert(penMatch(&contact, true, 1.31, 50, 50, 1472, 920, &sample));
}
''', TOUCH / "Tb371fcTouchReport.c")

    def test_contact_pairing(self):
        replay(r'''
#include "PenReport.h"
#include <cassert>
int main() {
    PenContact contact{};
    PenSample sample{};
    uint8_t wire[] = {15, 0, 0, 0, 0, 1, 0, 60, 196};
    auto pair = [&](bool down, double time, double x = 0) {
        return penMatch(&contact, down, time, x, 0, 1472, 920, &sample);
    };
    assert(pair(true, 1)); // mouse first
    assert(penRecord(&contact, wire, 9, 1));
    assert(pair(false, 1.001, 50)); // trackpad elsewhere
    assert(!pair(false, 1.002) && sample.tiltX == 60 && sample.tiltY == -60);
    assert(penRecord(&contact, wire, 9, 3));
    assert(pair(false, 2.999) && pair(false, 3.03)); // future and stale
    assert(pair(true, 3.01)); // another mouse down while the pen is held
    wire[0] = wire[5] = 0;
    assert(penRecord(&contact, wire, 9, 4) && !contact.count);
    wire[0] = 9; wire[5] = 1;
    for (unsigned i = 0; i < 40; ++i) {
        wire[5] = i + 1;
        assert(penRecord(&contact, wire, 9, 5 + i * 0.001));
    }
    assert(contact.count == PenHistory && pair(true, 5));
    assert(!pair(false, 5.036) && sample.pressure == 37);
    assert(!pair(false, 5.039) && sample.pressure == 40);
    wire[0] = 8; wire[5] = 0;
    assert(penRecord(&contact, wire, 9, 6) && pair(true, 6));
}
''')

    def test_report_callback_rejects_other_senders_and_invalid_data(self):
        callback = between((PAD / "PenHID.h").read_text(), "static void penReport(", "static void penRemoved(")
        replay(r'''
#include "PenReport.h"
#include <assert.h>
#include <stdio.h>
typedef long CFIndex;
bool logging;
struct {
    void *device;
    PenContact contact;
    double tickSeconds;
    unsigned reports, invalid;
} penInput;
''' + callback + r'''
static uint64_t ticks = 24000000;
static uint8_t p[10] = {9, 0, 0, 0, 0, 255, 15, 0, 0, 0};
static void send(void *sender) {
    penReport(NULL, 0, sender, 0, 0, p, 9, ticks++);
}
int main(void) {
    int device, other;
    penInput.device = &device;
    penInput.tickSeconds = 1.0 / 24000000;
    penReport(NULL, 0, &other, 0, 0, p, 9, ticks - 1);
    assert(!penInput.reports && !penInput.contact.count);
    send(&device);
    assert(penInput.contact.count && fabs(penInput.contact.lastReport - 1.0) < 1e-12);
    penReport(NULL, -1, &device, 0, 0, p, 9, ticks++);
    assert(!penInput.contact.count);
    penReport(NULL, 0, &device, 1, 0, p, 9, ticks++);
    penReport(NULL, 0, &device, 0, 1, p, 9, ticks++);
    const long lengths[] = {-1, 0, 8, 10};
    const uint8_t flags[] = {0, 1, 8, 25};
    for (int i = 0; i < 4; ++i) {
        penReport(NULL, 0, &device, 0, 0, p, lengths[i], ticks++);
        p[0] = flags[i];
        send(&device);
    }
    p[0] = 9;
    p[6] = 16; send(&device); p[6] = 15;
    p[2] = 128; send(&device); p[2] = 0;
    p[4] = 128; send(&device); p[4] = 0;
    p[7] = 61; send(&device); p[7] = 0;
    p[8] = 195; send(&device); p[8] = 0;
    assert(penInput.invalid == 16 && penInput.reports == 1 && !penInput.contact.count);
    send(&device);
    assert(!penRecord(&penInput.contact, p, 9, 0.5));
    assert(!penRecord(&penInput.contact, NULL, 9, 2));
    assert(!penRecord(&penInput.contact, p, 9, NAN));
}
''', c=True)
