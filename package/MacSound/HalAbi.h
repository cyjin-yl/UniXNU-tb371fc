/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* What the sound server and a plug-in of it say to each other: the few types of CoreAudio's AudioServerPlugIn interface that are used here,
 * written down from its public documentation, because the build has no CoreAudio headers. */
#ifndef HAL_ABI_H
#define HAL_ABI_H

#include <CoreFoundation/CoreFoundation.h>
#include <CoreFoundation/CFPlugInCOM.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct {uint32_t selector, scope, element;} hal_address;
typedef struct {double rate; uint32_t format, flags, packet_bytes, packet_frames, frame_bytes, channels, bits, reserved;} hal_format;
typedef struct {double low, high;} hal_range;
typedef struct {hal_format format; hal_range rates;} hal_ranged_format;
typedef struct {uint32_t tag, bitmap, count; struct {uint32_t label, flags; float place[3];} channel[2];} hal_layout;
typedef struct {double sample; uint64_t host; double rate; uint64_t word_clock; uint8_t smpte[24]; uint32_t flags, reserved;} hal_time;
typedef struct {uint64_t cycle; uint32_t frames; hal_time now, input, output; double main_ticks, device_ticks;} hal_cycle;

struct hal_host;
typedef struct hal_host {
    OSStatus (*changed)(const struct hal_host *, uint32_t object, uint32_t count, const hal_address *);
    OSStatus (*copy_from_storage)(const struct hal_host *, CFStringRef key, CFPropertyListRef *);
    OSStatus (*write_to_storage)(const struct hal_host *, CFStringRef key, CFPropertyListRef);
    OSStatus (*delete_from_storage)(const struct hal_host *, CFStringRef key);
    OSStatus (*request_change)(const struct hal_host *, uint32_t device, uint64_t action, void *);
} hal_host;

typedef struct {
    void *reserved;
    HRESULT (*query)(void *, REFIID, LPVOID *);
    ULONG (*retain)(void *);
    ULONG (*release)(void *);
    OSStatus (*initialize)(void *, const hal_host *);
    OSStatus (*create_device)(void *, CFDictionaryRef, const void *client, uint32_t *);
    OSStatus (*destroy_device)(void *, uint32_t);
    OSStatus (*add_client)(void *, uint32_t, const void *client);
    OSStatus (*remove_client)(void *, uint32_t, const void *client);
    OSStatus (*perform_change)(void *, uint32_t, uint64_t, void *);
    OSStatus (*abort_change)(void *, uint32_t, uint64_t, void *);
    Boolean (*has)(void *, uint32_t object, pid_t, const hal_address *);
    OSStatus (*settable)(void *, uint32_t object, pid_t, const hal_address *, Boolean *);
    OSStatus (*size)(void *, uint32_t object, pid_t, const hal_address *, uint32_t, const void *, uint32_t *);
    OSStatus (*get)(void *, uint32_t object, pid_t, const hal_address *, uint32_t, const void *, uint32_t room, uint32_t *, void *);
    OSStatus (*set)(void *, uint32_t object, pid_t, const hal_address *, uint32_t, const void *, uint32_t, const void *);
    OSStatus (*start)(void *, uint32_t device, uint32_t client);
    OSStatus (*stop)(void *, uint32_t device, uint32_t client);
    OSStatus (*zero_time)(void *, uint32_t device, uint32_t client, double *sample, uint64_t *host, uint64_t *seed);
    OSStatus (*will_do)(void *, uint32_t device, uint32_t client, uint32_t operation, Boolean *, Boolean *in_place);
    OSStatus (*begin)(void *, uint32_t device, uint32_t client, uint32_t operation, uint32_t frames, const hal_cycle *);
    OSStatus (*work)(void *, uint32_t device, uint32_t stream, uint32_t client, uint32_t operation, uint32_t frames, const hal_cycle *, void *, void *);
    OSStatus (*end)(void *, uint32_t device, uint32_t client, uint32_t operation, uint32_t frames, const hal_cycle *);
} hal_driver;

_Static_assert(sizeof(hal_format) == 40 && sizeof(hal_time) == 64 && sizeof(hal_layout) == 52, "the server's layout");
#endif
