// SPDX-License-Identifier: BSD-2-Clause-Patent
// The v1 SPI pen published by Tb371fcInput/MacHidInput.cpp. The host replay checks
// this descriptor byte for byte against kPenDescriptor before exercising written().
#pragma once
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static const uint8_t penDescriptor[] = {
    0x05, 0x0d, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x20, 0xa1, 0x00,
    0x09, 0x42, 0x09, 0x44, 0x09, 0x5a, 0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x04, 0x81, 0x02, 0x95, 0x04, 0x81, 0x03,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
    0x05, 0x0d, 0x09, 0x30, 0x26, 0xff, 0x0f, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x3d, 0x09, 0x3e, 0x15, 0xc4, 0x25, 0x3c, 0x35, 0xc4, 0x45, 0x3c, 0x65, 0x14, 0x75, 0x08, 0x95, 0x02, 0x81, 0x02, 0xc0, 0xc0,
};

enum { PenReportBytes = 9, PenHistory = 16 };
typedef struct {
    double time;
    uint16_t x, y, pressure;
    int8_t tiltX, tiltY;
} PenSample;

typedef struct {
    PenSample samples[PenHistory];
    unsigned count;
    double lastReport, contactStart, mouseDown;
    bool paired;
} PenContact;

static inline uint16_t penWord(const uint8_t *bytes) {
    return (uint16_t)(bytes[0] | (bytes[1] << 8));
}

static inline bool penRecord(PenContact *pen, const uint8_t *wire, long length, double time) {
    if (!wire || length != PenReportBytes || !isfinite(time) || time <= pen->lastReport) return false;
    const PenSample sample = {time, penWord(wire + 1), penWord(wire + 3), penWord(wire + 5), (int8_t)wire[7], (int8_t)wire[8]};
    const bool tip = wire[0] & 1, near = wire[0] & 8;
    if ((wire[0] & 0xf0) || (!near && wire[0]) || tip != (sample.pressure > 0) || sample.pressure > 4095 ||
        sample.x > 32767 || sample.y > 32767 || sample.tiltX < -60 || sample.tiltX > 60 || sample.tiltY < -60 || sample.tiltY > 60)
        return false;
    pen->lastReport = time;
    if (!tip) {
        pen->count = 0;
        pen->contactStart = 0;
        pen->paired = false;
        return true;
    }
    if (!pen->contactStart) pen->contactStart = time;
    if (pen->count == PenHistory) {
        memmove(pen->samples, pen->samples + 1, (PenHistory - 1) * sizeof(sample));
        --pen->count;
    }
    pen->samples[pen->count++] = sample;
    return true;
}

// HID and AppKit both timestamp at source. Match one report at most once, even
// if the run loop delivered a burst. Distances are in top-left screen points.
static inline const char *penMatch(PenContact *pen, bool down, double time, double x, double y,
                                   double width, double height, PenSample *out) {
    if (down) {
        pen->mouseDown = time;
        pen->paired = false;
    }
    if (!pen->count) return "empty";
    if (!(width > 0 && height > 0 && time >= pen->mouseDown && pen->mouseDown > 0)) return "window";
    // A report arriving after mouseDown may still establish that same contact on the first drag.
    const double window = 0.020;
    if (!pen->paired && fabs(pen->contactStart - pen->mouseDown) > window) return "contact";
    unsigned count = pen->count;
    while (count && pen->samples[count - 1].time > time + 1e-6) --count;
    if (!count) return "future";
    const PenSample sample = pen->samples[count - 1];
    if (time - sample.time > window) return "stale";
    if (!(fabs(x - sample.x * width / 32767.0) <= 4 && fabs(y - sample.y * height / 32767.0) <= 4)) return "position";
    *out = sample;
    pen->paired = true;
    pen->count -= count;
    memmove(pen->samples, pen->samples + count, pen->count * sizeof(sample));
    return NULL;
}
