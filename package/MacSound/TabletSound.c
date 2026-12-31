// SPDX-License-Identifier: BSD-2-Clause-Patent
// The tablet's speakers for macOS's sound server: a plug-in (AudioServerPlugIn) in front of the kernel's /dev/tb371fc-sound.
//
// One device with one stream, 48 kHz, two channels, and a volume and a mute control. The server mixes what the programs play and puts it into a
// ring here, at the place that the frame number gives; a thread takes it from there to the kernel, which waits when the DSP has enough. The
// device's clock is the DSP's, see Clock.h. A frame that the server did not bring in time is silence.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <math.h>
#include <os/log.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "../QcomDsp/SoundHost.h"
#include "Clock.h"
#include "HalAbi.h"

#define DEVICE_FILE "/dev/tb371fc-sound"
enum {
    PLUGIN = 1, DEVICE, STREAM, VOLUME, SILENCE,
    RATE = 48000, CHANNELS = 2, PART = 512, RING = 16384, STEP = 8192,
    // The kernel takes a part as soon as fewer than four wait in the DSP; one more is on its way, and one is for a late thread.
    AHEAD = 6 * PART,
    BAD_OBJECT = '!obj', BAD_SIZE = '!siz', UNKNOWN = 'who?', NOT_ALLOWED = 'nope', NOT_RUNNING = 'stop',
    EVERYWHERE = 'glob', OUTPUT = 'outp', ANY = '****',
};
static const float lowest = -60;        // dB, at the scale's zero

static const hal_host *host;
static atomic_uint references = 1;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned running;
static int file = -1;
static pthread_t thread;
static atomic_bool leave;
static struct sound_clock line;
static uint64_t seed;
static _Atomic float level = 0.5f;      // the scale's position
static atomic_uint silent;
static int16_t ring[RING][CHANNELS];

static float decibels(float scale) {return scale <= 0 ? lowest : lowest * (1 - scale);}
static float scale_of(float value) {return value <= lowest ? 0 : value >= 0 ? 1 : 1 - value / lowest;}
static float gain(void)
{
    const float now = atomic_load(&level);
    return atomic_load(&silent) || now <= 0 ? 0 : powf(10, decibels(now) / 20);
}
static double host_ticks(void)
{
    mach_timebase_info_data_t base;
    mach_timebase_info(&base);
    return 1e9 * base.denom / base.numer / RATE;
}

/* ---- the way to the kernel ---- */

static void *carry(void *unused)
{
    (void)unused;
    static int16_t part[PART][CHANNELS];
    pthread_setname_np("tablet sound");
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    for (uint64_t frame = TB371FC_SOUND_LEAD; !atomic_load(&leave); frame += PART) {
        int16_t (*const from)[CHANNELS] = ring + frame % RING;
        memcpy(part, from, sizeof(part));
        memset(from, 0, sizeof(part));
        const char *data = (const char *)part;
        for (size_t left = sizeof(part); left;) {
            const ssize_t done = write(file, data, left);
            if (done < 0 && errno == EINTR) continue;
            if (done <= 0) {
                os_log_error(OS_LOG_DEFAULT, "tablet sound: the kernel takes no more, error %d", errno);
                return NULL;
            }
            data += done;
            left -= (size_t)done;
        }
    }
    return NULL;
}

static OSStatus start(void *self, uint32_t device, uint32_t client)
{
    (void)self; (void)client;
    if (device != DEVICE) return BAD_OBJECT;
    OSStatus error = 0;
    pthread_mutex_lock(&lock);
    if (!running) {
        memset(ring, 0, sizeof(ring));
        file = open(DEVICE_FILE, O_WRONLY | O_CLOEXEC);
        if (file < 0) {
            os_log_error(OS_LOG_DEFAULT, "tablet sound: no " DEVICE_FILE ", error %d", errno);
            error = NOT_RUNNING;
        } else {
            clock_start(&line, host_ticks(), STEP, mach_absolute_time());
            ++seed;
            atomic_store(&leave, 0);
            if (pthread_create(&thread, NULL, carry, NULL)) {
                close(file);
                file = -1;
                error = NOT_RUNNING;
            }
        }
    }
    if (!error) ++running;
    pthread_mutex_unlock(&lock);
    return error;
}
static OSStatus stop(void *self, uint32_t device, uint32_t client)
{
    (void)self; (void)client;
    if (device != DEVICE) return BAD_OBJECT;
    pthread_mutex_lock(&lock);
    if (running && !--running) {
        atomic_store(&leave, 1);
        pthread_join(thread, NULL);
        close(file);
        file = -1;
    }
    pthread_mutex_unlock(&lock);
    return 0;
}
static OSStatus zero_time(void *self, uint32_t device, uint32_t client, double *sample, uint64_t *time, uint64_t *now_seed)
{
    (void)self; (void)client;
    if (device != DEVICE) return BAD_OBJECT;
    pthread_mutex_lock(&lock);
    struct tb371fc_sound_position position;
    if (file >= 0 && !ioctl(file, TB371FC_SOUND_POSITION, &position)) clock_see(&line, position.frames, position.time);
    clock_zero(&line, mach_absolute_time(), sample, time);
    *now_seed = seed;
    pthread_mutex_unlock(&lock);
    return 0;
}

static OSStatus will_do(void *self, uint32_t device, uint32_t client, uint32_t operation, Boolean *will, Boolean *in_place)
{
    (void)self; (void)client;
    if (will) *will = operation == 'rite';
    if (in_place) *in_place = 1;
    return device == DEVICE ? 0 : BAD_OBJECT;
}
static OSStatus begin_or_end(void *self, uint32_t device, uint32_t client, uint32_t operation, uint32_t frames, const hal_cycle *cycle)
{
    (void)self; (void)client; (void)operation; (void)frames; (void)cycle;
    return device == DEVICE ? 0 : BAD_OBJECT;
}
static OSStatus work(void *self, uint32_t device, uint32_t stream, uint32_t client, uint32_t operation, uint32_t frames, const hal_cycle *cycle,
                     void *data, void *unused)
{
    (void)self; (void)client; (void)unused;
    if (device != DEVICE || stream != STREAM) return BAD_OBJECT;
    if (operation != 'rite' || !data || cycle->output.sample < 0) return 0;
    static float last;                  // the server has one thread for a device
    const float want = gain(), *from = data;
    const uint64_t first = (uint64_t)cycle->output.sample;
    if (frames > RING) return 0;
    for (uint32_t i = 0; i < frames; ++i) {
        const float now = last + (want - last) * (float)(i + 1) / (float)frames;    // no step when the volume changes
        for (unsigned channel = 0; channel < CHANNELS; ++channel) {
            const float value = *from++ * now * 32767;
            ring[(first + i) % RING][channel] = (int16_t)lrintf(value > 32767 ? 32767 : value < -32767 ? -32767 : value);
        }
    }
    last = want;
    return 0;
}

/* ---- what the objects are ---- */

static const hal_format format = {RATE, 'lpcm', 1 | 8, 4 * CHANNELS, 1, 4 * CHANNELS, CHANNELS, 32, 0};    // floats, packed

// Writes the answer to `to` (large enough for each) and returns its length, or -1 for an unknown question.
static int answer(uint32_t object, const hal_address *address, uint32_t qualifier_size, const void *qualifier, void *to)
{
    const int input = address->scope == 'inpt';
    union {uint32_t *word; float *real; double *number; CFStringRef *text; hal_range *range; hal_format *format; hal_ranged_format *ranged;
           hal_layout *layout; CFURLRef *url;} out = {.word = to};
#define WORD(value) do {*out.word = (uint32_t)(value); return 4;} while (0)
#define TEXT(value) do {*out.text = CFRetain(CFSTR(value)); return (int)sizeof(CFStringRef);} while (0)
#define NOTHING return 0
    static const uint32_t classes[][3] = {{'aobj', 'aplg', 0}, {'aobj', 'adev', PLUGIN}, {'aobj', 'astr', DEVICE}, {'levl', 'vlme', DEVICE},
                                          {'togl', 'mute', DEVICE}};
    if (object < PLUGIN || object > SILENCE) return -1;
    switch (address->selector) {
    case 'bcls': WORD(classes[object - 1][0]);
    case 'clas': WORD(classes[object - 1][1]);
    case 'stdv': WORD(classes[object - 1][2]);
    }
    switch (object) {
    case PLUGIN:
        switch (address->selector) {
        case 'lmak': TEXT("UniXNU");
        case 'ownd': case 'dev#': WORD(DEVICE);
        case 'box#': case 'clk#': NOTHING;
        case 'uidb': WORD(0);
        case 'uidd': WORD(qualifier_size == sizeof(CFStringRef) && *(const CFStringRef *)qualifier &&
                          CFEqual(*(const CFStringRef *)qualifier, CFSTR("TB371FC-Speakers")) ? DEVICE : 0);
        case 'rsrc': TEXT("");
        }
        break;
    case DEVICE:
        switch (address->selector) {
        case 'lnam': TEXT("Tablet Speakers");
        case 'lmak': TEXT("Lenovo");
        case 'uid ': TEXT("TB371FC-Speakers");
        case 'muid': TEXT("TB371FC-TFA9894");
        case 'ownd': if (input) NOTHING; out.word[0] = STREAM; out.word[1] = VOLUME; out.word[2] = SILENCE; return 12;
        case 'stm#': if (input) NOTHING; WORD(STREAM);
        case 'ctrl': out.word[0] = VOLUME; out.word[1] = SILENCE; return 8;
        case 'tran': WORD('bltn');
        case 'akin': WORD(DEVICE);
        case 'clkd': WORD(0);
        case 'livn': WORD(1);
        case 'goin': WORD(running != 0);
        case 'dflt': case 'sflt': WORD(!input);
        case 'ltnc': WORD(0);
        case 'saft': WORD(input ? 0 : AHEAD);
        case 'nsrt': *out.number = RATE; return 8;
        case 'nsr#': *out.range = (hal_range){RATE, RATE}; return (int)sizeof(hal_range);
        case 'hidn': WORD(0);
        case 'dch2': out.word[0] = 1; out.word[1] = 2; return 8;
        case 'srnd': *out.layout = (hal_layout){.count = 2, .channel = {{.label = 1}, {.label = 2}}}; return (int)sizeof(hal_layout);
        case 'ring': WORD(STEP);
        }
        break;
    case STREAM:
        switch (address->selector) {
        case 'ownd': NOTHING;
        case 'sact': WORD(1);
        case 'sdir': WORD(0);
        case 'term': WORD('spkr');
        case 'schn': WORD(1);
        case 'ltnc': WORD(0);
        case 'sfmt': case 'pft ': *out.format = format; return (int)sizeof(format);
        case 'sfma': case 'pfta': *out.ranged = (hal_ranged_format){format, {RATE, RATE}}; return (int)sizeof(hal_ranged_format);
        }
        break;
    default:
        switch (address->selector) {
        case 'ownd': NOTHING;
        case 'cscp': WORD(OUTPUT);
        case 'celm': WORD(0);
        }
        if (object == SILENCE && address->selector == 'bcvl') WORD(atomic_load(&silent));
        if (object == VOLUME) switch (address->selector) {
        case 'lcsv': *out.real = atomic_load(&level); return 4;
        case 'lcdb': *out.real = decibels(atomic_load(&level)); return 4;
        case 'lcdr': *out.range = (hal_range){lowest, 0}; return (int)sizeof(hal_range);
        case 'lcsd': *out.real = decibels(*out.real); return 4;     // the question comes in the answer's place
        case 'lcds': *out.real = scale_of(*out.real); return 4;
        }
    }
    return -1;
}

static int may_change(uint32_t object, uint32_t selector)
{
    return (object == VOLUME && (selector == 'lcsv' || selector == 'lcdb')) || (object == SILENCE && selector == 'bcvl') ||
           (object == DEVICE && selector == 'nsrt') || (object == STREAM && (selector == 'sfmt' || selector == 'pft ' || selector == 'sact'));
}

static void let_go(uint32_t selector, void *data, int size)
{
    // A string is given with a reference; here nobody takes it.
    if (size == sizeof(CFStringRef) && (selector == 'lnam' || selector == 'lmak' || selector == 'uid ' || selector == 'muid' || selector == 'rsrc'))
        CFRelease(*(CFStringRef *)data);
}

static Boolean has(void *self, uint32_t object, pid_t pid, const hal_address *address)
{
    (void)self; (void)pid;
    double space[16] = {0};
    const int size = answer(object, address, 0, NULL, space);
    let_go(address->selector, space, size);
    return size >= 0;
}
static OSStatus settable(void *self, uint32_t object, pid_t pid, const hal_address *address, Boolean *yes)
{
    if (!has(self, object, pid, address)) return UNKNOWN;
    *yes = (Boolean)may_change(object, address->selector);
    return 0;
}
static OSStatus size(void *self, uint32_t object, pid_t pid, const hal_address *address, uint32_t qualifier_size, const void *qualifier, uint32_t *bytes)
{
    (void)self; (void)pid;
    double space[16] = {0};
    const int length = answer(object, address, qualifier_size, qualifier, space);
    let_go(address->selector, space, length);
    if (length < 0) return UNKNOWN;
    *bytes = (uint32_t)length;
    return 0;
}
static OSStatus get(void *self, uint32_t object, pid_t pid, const hal_address *address, uint32_t qualifier_size, const void *qualifier, uint32_t room,
                    uint32_t *bytes, void *data)
{
    (void)self; (void)pid;
    double space[16] = {0};
    if ((address->selector == 'lcsd' || address->selector == 'lcds') && room >= 4) memcpy(space, data, 4);
    const int length = answer(object, address, qualifier_size, qualifier, space);
    if (length < 0) return UNKNOWN;
    // A list may be cut, a value may not.
    const int list = (address->selector & 255) == '#' || address->selector == 'ownd' || address->selector == 'ctrl' || address->selector == 'akin' ||
                     address->selector == 'sfma' || address->selector == 'pfta';
    if ((uint32_t)length > room && !list) {let_go(address->selector, space, length); return BAD_SIZE;}
    *bytes = (uint32_t)length < room ? (uint32_t)length : room;
    memcpy(data, space, *bytes);
    return 0;
}
static OSStatus set(void *self, uint32_t object, pid_t pid, const hal_address *address, uint32_t qualifier_size, const void *qualifier, uint32_t bytes,
                    const void *data)
{
    (void)qualifier_size; (void)qualifier;
    if (!has(self, object, pid, address)) return UNKNOWN;
    if (!may_change(object, address->selector)) return NOT_ALLOWED;
    if (object == DEVICE) return bytes == 8 && *(const double *)data == RATE ? 0 : NOT_ALLOWED;
    if (object == STREAM) return address->selector == 'sact' || (bytes == sizeof(format) && !memcmp(data, &format, sizeof(format))) ? 0 : '!dat';
    if (bytes != 4) return BAD_SIZE;
    if (object == SILENCE) {
        atomic_store(&silent, *(const uint32_t *)data != 0);
        const hal_address changed = {'bcvl', EVERYWHERE, 0};
        if (host) host->changed(host, object, 1, &changed);
    } else {
        const float value = *(const float *)data, scale = address->selector == 'lcsv' ? value : scale_of(value);
        atomic_store(&level, scale > 0 ? scale < 1 ? scale : 1 : 0);
        const hal_address changed[] = {{'lcsv', EVERYWHERE, 0}, {'lcdb', EVERYWHERE, 0}};
        if (host) host->changed(host, object, 2, changed);
    }
    return 0;
}

/* ---- the plug-in itself ---- */

static hal_driver functions, *const face = &functions;

static HRESULT query(void *self, REFIID id, LPVOID *out)
{
    const CFUUIDRef wanted = CFUUIDCreateFromUUIDBytes(NULL, id);
    const CFUUIDRef own = CFUUIDGetConstantUUIDWithBytes(NULL, 0xEE, 0xA5, 0x77, 0x3D, 0xCC, 0x43, 0x49, 0xF1, 0x8E, 0x00, 0x8F, 0x96, 0xE7, 0xD2, 0x3B, 0x17);
    const int fits = CFEqual(wanted, own) || CFEqual(wanted, IUnknownUUID);
    CFRelease(wanted);
    *out = fits ? self : NULL;
    if (fits) atomic_fetch_add(&references, 1);
    return fits ? S_OK : E_NOINTERFACE;
}
static ULONG retain(void *self) {(void)self; return atomic_fetch_add(&references, 1) + 1;}
static ULONG release(void *self) {(void)self; return atomic_load(&references) > 1 ? atomic_fetch_sub(&references, 1) - 1 : 1;}    // stays loaded
static OSStatus initialize(void *self, const hal_host *from) {(void)self; host = from; return 0;}
static OSStatus create_device(void *self, CFDictionaryRef what, const void *client, uint32_t *device)
{
    (void)self; (void)what; (void)client; (void)device;
    return 'unop';
}
static OSStatus destroy_device(void *self, uint32_t device) {(void)self; (void)device; return 'unop';}
static OSStatus client(void *self, uint32_t device, const void *info) {(void)self; (void)info; return device == DEVICE ? 0 : BAD_OBJECT;}
static OSStatus change(void *self, uint32_t device, uint64_t action, void *info)
{
    (void)self; (void)action; (void)info;
    return device == DEVICE ? 0 : BAD_OBJECT;
}

static hal_driver functions = {
    NULL, query, retain, release, initialize, create_device, destroy_device, client, client, change, change, has, settable, size, get, set,
    start, stop, zero_time, will_do, begin_or_end, work, begin_or_end,
};

// Named in Info.plist. On a machine without the kernel's device there are no speakers to offer.
__attribute__((visibility("default"))) void *TabletSoundCreate(CFAllocatorRef allocator, CFUUIDRef type)
{
    (void)allocator;
    const CFUUIDRef plugin = CFUUIDGetConstantUUIDWithBytes(NULL, 0x44, 0x3A, 0xBA, 0xB8, 0xE7, 0xB3, 0x49, 0x1A, 0xB9, 0x85, 0xBE, 0xB9, 0x18, 0x70, 0x30, 0xDB);
    return CFEqual(type, plugin) && !access(DEVICE_FILE, F_OK) ? (void *)&face : NULL;
}
