// SPDX-License-Identifier: BSD-2-Clause-Patent
// All callbacks and the drawing view run on the main run loop. Load the public
// IOKit entry points at runtime so the reduced SDK build can use the same app.
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <mach/mach_time.h>
#include "PenReport.h"

typedef struct __IOHIDManager *PenManager;
typedef struct __IOHIDDevice *PenDevice;
typedef void (*PenDeviceCallback)(void *, int, void *, PenDevice);
typedef void (*PenReportCallback)(void *, int, void *, uint32_t, uint32_t, uint8_t *, CFIndex, uint64_t);
static struct {
    PenManager (*IOHIDManagerCreate)(CFAllocatorRef, uint32_t);
    void (*IOHIDManagerSetDeviceMatching)(PenManager, CFDictionaryRef);
    void (*IOHIDManagerRegisterDeviceMatchingCallback)(PenManager, PenDeviceCallback, void *);
    void (*IOHIDManagerRegisterDeviceRemovalCallback)(PenManager, PenDeviceCallback, void *);
    void (*IOHIDManagerScheduleWithRunLoop)(PenManager, CFRunLoopRef, CFStringRef);
    void (*IOHIDManagerUnscheduleFromRunLoop)(PenManager, CFRunLoopRef, CFStringRef);
    CFTypeRef (*IOHIDDeviceGetProperty)(PenDevice, CFStringRef);
    int (*IOHIDDeviceOpen)(PenDevice, uint32_t);
    int (*IOHIDDeviceClose)(PenDevice, uint32_t);
    void (*IOHIDDeviceRegisterInputReportWithTimeStampCallback)(PenDevice, uint8_t *, CFIndex, PenReportCallback, void *);
    void (*IOHIDDeviceScheduleWithRunLoop)(PenDevice, CFRunLoopRef, CFStringRef);
    void (*IOHIDDeviceUnscheduleFromRunLoop)(PenDevice, CFRunLoopRef, CFStringRef);
} hid;

static struct {
    PenManager manager;
    PenDevice device;
    PenContact contact;
    uint8_t buffer[PenReportBytes + 1]; // a longer packet must not truncate to a valid one
    double tickSeconds;
    unsigned reports, invalid;
} penInput;

static bool loadHID(void) {
    static void *framework;
    if (!framework) framework = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LOCAL | RTLD_NOW);
    if (!framework) return false;
#define LOAD(name) do { hid.name = dlsym(framework, #name); if (!hid.name) return false; } while (0)
    LOAD(IOHIDManagerCreate);
    LOAD(IOHIDManagerSetDeviceMatching);
    LOAD(IOHIDManagerRegisterDeviceMatchingCallback);
    LOAD(IOHIDManagerRegisterDeviceRemovalCallback);
    LOAD(IOHIDManagerScheduleWithRunLoop);
    LOAD(IOHIDManagerUnscheduleFromRunLoop);
    LOAD(IOHIDDeviceGetProperty);
    LOAD(IOHIDDeviceOpen);
    LOAD(IOHIDDeviceClose);
    LOAD(IOHIDDeviceRegisterInputReportWithTimeStampCallback);
    LOAD(IOHIDDeviceScheduleWithRunLoop);
    LOAD(IOHIDDeviceUnscheduleFromRunLoop);
#undef LOAD
    return true;
}

static void penReport(void *context, int result, void *sender, uint32_t type, uint32_t reportID,
                      uint8_t *wire, CFIndex length, uint64_t ticks) {
    if (!penInput.device || sender != penInput.device) return;
    if (result || type || reportID || !penRecord(&penInput.contact, wire, length, ticks * penInput.tickSeconds)) {
        penInput.contact = (PenContact){0};
        if (++penInput.invalid <= 3 && logging)
            fprintf(stderr, "penpad hid invalid result=%#x type=%u id=%u bytes=%ld\n", (unsigned)result, type, reportID, (long)length);
        return;
    }
    if (++penInput.reports <= 12 && logging)
        fprintf(stderr, "penpad hid tip=%d range=%d pressure=%u tilt=%d,%d\n", wire[0] & 1, (wire[0] >> 3) & 1,
                (unsigned)penWord(wire + 5), (int8_t)wire[7], (int8_t)wire[8]);
}

static void penRemoved(void *context, int result, void *sender, PenDevice device) {
    if (!device || device != penInput.device) return;
    penInput.device = NULL;
    penInput.contact = (PenContact){0};
    hid.IOHIDDeviceUnscheduleFromRunLoop(device, CFRunLoopGetMain(), kCFRunLoopCommonModes);
    hid.IOHIDDeviceClose(device, 0);
    CFRelease(device);
    if (logging) fprintf(stderr, "penpad hid closed\n");
}

static NSDictionary *penIdentity(void) {
    return @{@"VendorID": @0x17ef, @"ProductID": @3, @"PrimaryUsagePage": @13, @"PrimaryUsage": @2};
}

static void penAdded(void *context, int result, void *sender, PenDevice device) {
    if (result || !device || sender != penInput.manager || penInput.device) return;
    // Recheck the matched device itself before requesting shared access. A similar
    // device with different field offsets must never be decoded as a TB371FC pen.
    NSDictionary *identity = penIdentity();
    NSDictionary *layout = @{@"Built-In": @YES, @"Transport": @"SPI", @"Product": @"TB371FC pen", @"VersionNumber": @1,
        @"MaxInputReportSize": @(PenReportBytes), @"ReportDescriptor": [NSData dataWithBytes:penDescriptor length:sizeof(penDescriptor)]};
    for (NSDictionary *properties in @[identity, layout]) {
        for (NSString *key in properties) {
            CFTypeRef actual = hid.IOHIDDeviceGetProperty(device, (__bridge CFStringRef)key);
            if (!actual || !CFEqual(actual, (__bridge CFTypeRef)properties[key])) {
                if (logging) fprintf(stderr, "penpad hid rejected property=%s\n", key.UTF8String);
                return;
            }
        }
    }
    result = hid.IOHIDDeviceOpen(device, 0);
    if (logging) fprintf(stderr, "penpad hid matched open=%#x\n", (unsigned)result);
    if (result) return;
    CFRetain(device);
    penInput.device = device;
    hid.IOHIDDeviceRegisterInputReportWithTimeStampCallback(device, penInput.buffer, sizeof(penInput.buffer), penReport, NULL);
    hid.IOHIDDeviceScheduleWithRunLoop(device, CFRunLoopGetMain(), kCFRunLoopCommonModes);
}

static void startPen(void) {
    if (penInput.manager) return;
    const char *enabled = getenv("PENPAD_HID");
    if (enabled && strcmp(enabled, "1")) {
        if (logging) fprintf(stderr, "penpad hid disabled\n");
        return;
    }
    mach_timebase_info_data_t base;
    // kIOHIDManagerOptionIndependentDevices keeps discovery separate from opening a device.
    const uint32_t independentDevices = 0x8;
    if (!loadHID() || mach_timebase_info(&base) || !base.numer || !base.denom ||
        !(penInput.manager = hid.IOHIDManagerCreate(NULL, independentDevices))) {
        if (logging) fprintf(stderr, "penpad hid unavailable\n");
        return;
    }
    penInput.tickSeconds = (double)base.numer / base.denom / 1e9;
    hid.IOHIDManagerRegisterDeviceMatchingCallback(penInput.manager, penAdded, NULL);
    hid.IOHIDManagerRegisterDeviceRemovalCallback(penInput.manager, penRemoved, NULL);
    hid.IOHIDManagerSetDeviceMatching(penInput.manager, (__bridge CFDictionaryRef)penIdentity());
    hid.IOHIDManagerScheduleWithRunLoop(penInput.manager, CFRunLoopGetMain(), kCFRunLoopCommonModes);
    if (logging) fprintf(stderr, "penpad hid matching\n");
}

static void stopPen(void) {
    PenManager manager = penInput.manager;
    if (!manager) return;
    penInput.manager = NULL;
    hid.IOHIDManagerUnscheduleFromRunLoop(manager, CFRunLoopGetMain(), kCFRunLoopCommonModes);
    penRemoved(NULL, 0, manager, penInput.device);
    CFRelease(manager);
}
