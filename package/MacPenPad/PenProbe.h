// SPDX-License-Identifier: BSD-2-Clause-Patent
// Read-only startup diagnostic for an empty manager snapshot. Public interface
// IDs from IOKit/hid/IOHIDDevicePlugIn.h and IOKit/IOCFPlugIn.h.
#pragma once
#include <CoreFoundation/CFPlugInCOM.h>

typedef struct IOCFPlugInInterfaceStruct PenPlugin;
static struct {
    CFMutableDictionaryRef (*IOServiceMatching)(const char *);
    int (*IOServiceGetMatchingServices)(uint32_t, CFDictionaryRef, uint32_t *);
    uint32_t (*IOIteratorNext)(uint32_t);
    int (*IOObjectRelease)(uint32_t);
    unsigned (*IOObjectConformsTo)(uint32_t, const char *);
    CFTypeRef (*IORegistryEntryCreateCFProperty)(uint32_t, CFStringRef, CFAllocatorRef, uint32_t);
    PenDevice (*IOHIDDeviceCreate)(CFAllocatorRef, uint32_t);
    int (*IOCreatePlugInInterfaceForService)(uint32_t, CFUUIDRef, CFUUIDRef, PenPlugin ***, int32_t *);
    int (*IODestroyPlugInInterface)(PenPlugin **);
} probe;

static bool loadProbe(void *framework) {
#define PROBE(name) do { probe.name = dlsym(framework, #name); if (!probe.name) return false; } while (0)
    PROBE(IOServiceMatching);
    PROBE(IOServiceGetMatchingServices);
    PROBE(IOIteratorNext);
    PROBE(IOObjectRelease);
    PROBE(IOObjectConformsTo);
    PROBE(IORegistryEntryCreateCFProperty);
    PROBE(IOHIDDeviceCreate);
    PROBE(IOCreatePlugInInterfaceForService);
    PROBE(IODestroyPlugInInterface);
#undef PROBE
    return true;
}

static void probeInterface(IUnknownVTbl **plugin, NSString *identifier, const char *name) {
    CFUUIDRef uuid = CFUUIDCreateFromString(NULL, (__bridge CFStringRef)identifier);
    if (!uuid) return;
    void *object = NULL;
    int status = (*plugin)->QueryInterface(plugin, CFUUIDGetUUIDBytes(uuid), &object);
    CFRelease(uuid);
    fprintf(stderr, "penpad hid probe %s=%#x returned=%d\n", name, (unsigned)status, object != NULL);
    if (!status && object) (*(IUnknownVTbl **)object)->Release(object);
}

static void probeCreation(uint32_t service) {
    NSString *type = @"7DDEECA8-A7B4-11DA-8A0E-0014519758EF";
    CFTypeRef types = probe.IORegistryEntryCreateCFProperty(service, (__bridge CFStringRef)@"IOCFPlugInTypes", NULL, 0);
    bool dictionary = types && CFGetTypeID(types) == CFDictionaryGetTypeID();
    CFTypeRef path = dictionary ? CFDictionaryGetValue(types, (__bridge CFStringRef)type) : NULL;
    bool expected = path && CFEqual(path, (__bridge CFStringRef)@"IOHIDFamily.kext/Contents/PlugIns/IOHIDLib.plugin");
    fprintf(stderr, "penpad hid probe types=%d deviceType=%d expectedPath=%d\n", dictionary, path != NULL, expected);
    if (types) CFRelease(types);

    PenDevice device = probe.IOHIDDeviceCreate(NULL, service);
    fprintf(stderr, "penpad hid probe create=%d\n", device != NULL);
    if (device) {
        CFRelease(device);
        return;
    }
    // Repeat the public factory and interface queries separately to retain their error codes.
    CFUUIDRef kind = CFUUIDCreateFromString(NULL, (__bridge CFStringRef)type);
    CFUUIDRef base = CFUUIDCreateFromString(NULL, (__bridge CFStringRef)@"C244E858-109C-11D4-91D4-0050E4C6426F");
    if (kind && base) {
        PenPlugin **plugin = NULL;
        int32_t score = 0;
        int status = probe.IOCreatePlugInInterfaceForService(service, kind, base, &plugin, &score);
        fprintf(stderr, "penpad hid probe plugin=%#x returned=%d\n", (unsigned)status, plugin != NULL);
        if (!status && plugin) {
            probeInterface((IUnknownVTbl **)plugin, @"474BDC8E-9F4A-11DA-B366-000D936D06D2", "interface");
            probeInterface((IUnknownVTbl **)plugin, @"B473256C-6A72-4E04-B694-C4001D202020", "timestampInterface");
            probe.IODestroyPlugInInterface(plugin);
        }
    }
    if (kind) CFRelease(kind);
    if (base) CFRelease(base);
}

static bool probeProperties(uint32_t service, NSDictionary *properties) {
    bool matches = true;
    for (NSString *key in properties) {
        CFTypeRef value = probe.IORegistryEntryCreateCFProperty(service, (__bridge CFStringRef)key, NULL, 0);
        if (!value || !CFEqual(value, (__bridge CFTypeRef)properties[key])) {
            fprintf(stderr, "penpad hid probe mismatch=%s present=%d\n", key.UTF8String, value != NULL);
            matches = false;
        }
        if (value) CFRelease(value);
    }
    return matches;
}

static unsigned probeRegistry(const char *className, bool propertyMatch) {
    CFMutableDictionaryRef match = probe.IOServiceMatching(className);
    if (!match) return 0;
    NSDictionary *identity = penProducts();
    if (propertyMatch) {
        CFDictionarySetValue(match, (__bridge CFStringRef)@"IOPropertyMatch", (__bridge CFDictionaryRef)identity);
    } else {
        for (NSString *key in identity)
            CFDictionarySetValue(match, (__bridge CFStringRef)key, (__bridge CFTypeRef)identity[key]);
    }
    uint32_t iterator = 0;
    int status = probe.IOServiceGetMatchingServices(0, match, &iterator); // consumes match
    unsigned count = 0, verified = 0;
    if (!status && iterator) {
        uint32_t service;
        while ((service = probe.IOIteratorNext(iterator))) {
            ++count;
            bool local = probe.IOObjectConformsTo(service, "Tb371fcHidDevice");
            bool device = probe.IOObjectConformsTo(service, "IOHIDDevice");
            fprintf(stderr, "penpad hid probe local=%d conforms=%d\n", local, device);
            if (local && device && probeProperties(service, identity) && probeProperties(service, penUsage())) {
                ++verified;
                bool layout = probeProperties(service, penLayout());
                fprintf(stderr, "penpad hid probe layout=%d\n", layout);
                if (verified == 1) probeCreation(service);
            }
            probe.IOObjectRelease(service);
        }
    }
    if (iterator) probe.IOObjectRelease(iterator);
    fprintf(stderr, "penpad hid probe registry=%s status=%#x count=%u verified=%u\n", className, (unsigned)status, count, verified);
    return count;
}

static void probePen(void *framework) {
    static bool ran;
    if (ran) return;
    ran = true;
    if (!loadProbe(framework)) {
        fprintf(stderr, "penpad hid probe unavailable\n");
        return;
    }
    if (!probeRegistry("IOHIDDevice", false)) probeRegistry("Tb371fcHidDevice", true);
}
