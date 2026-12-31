// SPDX-License-Identifier: BSD-2-Clause-Patent
// The tablet's speakers and microphones for macOS's sound server: a plug-in (AudioServerPlugIn) in front of the kernel's /dev/tb371fc-sound and
// /dev/tb371fc-microphone. They are two devices, because a device runs as a whole: playing must not switch the microphones on.
//
// The speakers are one stream, 48 kHz, two channels, and a volume and a mute control. The server mixes what the programs play and puts it into a
// ring here, at the place that the frame number gives; a thread takes it from there to the kernel, which waits when the DSP has enough. The
// device's clock is the DSP's, see Clock.h. A frame that the server did not bring in time is silence.
// The microphones are one stream of the same kind, the other way round; the kernel gives them their supply while the device runs.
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
#define MICROPHONE_FILE "/dev/tb371fc-microphone"
enum {
    PLUGIN = 1, DEVICE, STREAM, VOLUME, SILENCE, EAR, EAR_STREAM,
    RATE = 48000, CHANNELS = 2, PART = 512, RING = 16384, STEP = 8192,
    // The kernel takes a part as soon as fewer than four wait in the DSP; one more is on its way, and one is for a late thread.
    AHEAD = 6 * PART,
    // A frame comes with the end of its part, and a while after that it is in the ring.
    BEHIND = 3 * PART,
    BAD_OBJECT = '!obj', BAD_SIZE = '!siz', UNKNOWN = 'who?', NOT_ALLOWED = 'nope', NOT_RUNNING = 'stop',
    EVERYWHERE = 'glob', OUTPUT = 'outp', ANY = '****',
};
static const float lowest = -60;        // dB, at the scale's zero

static const hal_host *host;
static int ears;                        // the kernel has microphones
static atomic_uint references = 1;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
struct side {
    const char *name;
    int mode, file;
    void *(*carry)(void *);
    unsigned running;
    pthread_t thread;
    atomic_bool leave;
    struct sound_clock line;
    uint64_t seed;
    int16_t ring[RING][CHANNELS];
};
static void *carry(void *), *fetch(void *);
static struct side speakers = {.name = DEVICE_FILE, .mode = O_WRONLY, .file = -1, .carry = carry},
                   microphones = {.name = MICROPHONE_FILE, .mode = O_RDONLY, .file = -1, .carry = fetch};
static struct side *side_of(uint32_t device) {return device == DEVICE ? &speakers : device == EAR ? &microphones : NULL;}
static _Atomic float level = 0.5f;      // the scale's position
static atomic_uint silent;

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
    for (uint64_t frame = TB371FC_SOUND_LEAD; !atomic_load(&speakers.leave); frame += PART) {
        int16_t (*const from)[CHANNELS] = speakers.ring + frame % RING;
        memcpy(part, from, sizeof(part));
        memset(from, 0, sizeof(part));
        const char *data = (const char *)part;
        for (size_t left = sizeof(part); left;) {
            const ssize_t done = write(speakers.file, data, left);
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

static void *fetch(void *unused)
{
    (void)unused;
    pthread_setname_np("tablet microphones");
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    for (uint64_t frame = 0; !atomic_load(&microphones.leave); frame += PART) {
        char *data = (char *)(microphones.ring + frame % RING);
        for (size_t left = PART * sizeof(microphones.ring[0]); left;) {
            const ssize_t done = read(microphones.file, data, left);
            if (done < 0 && errno == EINTR) continue;
            if (done <= 0) {
                os_log_error(OS_LOG_DEFAULT, "tablet microphones: the kernel gives no more, error %d", errno);
                memset(microphones.ring, 0, sizeof(microphones.ring));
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
    struct side *const side = side_of(device);
    if (!side) return BAD_OBJECT;
    OSStatus error = 0;
    pthread_mutex_lock(&lock);
    if (!side->running) {
        memset(side->ring, 0, sizeof(side->ring));
        side->file = open(side->name, side->mode | O_CLOEXEC);
        if (side->file < 0) {
            os_log_error(OS_LOG_DEFAULT, "tablet sound: no %{public}s, error %d", side->name, errno);
            error = NOT_RUNNING;
        } else {
            clock_start(&side->line, host_ticks(), STEP, mach_absolute_time());
            ++side->seed;
            atomic_store(&side->leave, 0);
            if (pthread_create(&side->thread, NULL, side->carry, NULL)) {
                close(side->file);
                side->file = -1;
                error = NOT_RUNNING;
            }
        }
    }
    if (!error) ++side->running;
    pthread_mutex_unlock(&lock);
    return error;
}
static OSStatus stop(void *self, uint32_t device, uint32_t client)
{
    (void)self; (void)client;
    struct side *const side = side_of(device);
    if (!side) return BAD_OBJECT;
    pthread_mutex_lock(&lock);
    if (side->running && !--side->running) {
        atomic_store(&side->leave, 1);
        pthread_join(side->thread, NULL);
        close(side->file);
        side->file = -1;
    }
    pthread_mutex_unlock(&lock);
    return 0;
}
static OSStatus zero_time(void *self, uint32_t device, uint32_t client, double *sample, uint64_t *time, uint64_t *now_seed)
{
    (void)self; (void)client;
    struct side *const side = side_of(device);
    if (!side) return BAD_OBJECT;
    pthread_mutex_lock(&lock);
    struct tb371fc_sound_position position;
    if (side->file >= 0 && !ioctl(side->file, TB371FC_SOUND_POSITION, &position)) clock_see(&side->line, position.frames, position.time);
    clock_zero(&side->line, mach_absolute_time(), sample, time);
    *now_seed = side->seed;
    pthread_mutex_unlock(&lock);
    return 0;
}

static OSStatus will_do(void *self, uint32_t device, uint32_t client, uint32_t operation, Boolean *will, Boolean *in_place)
{
    (void)self; (void)client;
    if (will) *will = operation == (device == EAR ? 'read' : 'rite');
    if (in_place) *in_place = 1;
    return side_of(device) ? 0 : BAD_OBJECT;
}
static OSStatus begin_or_end(void *self, uint32_t device, uint32_t client, uint32_t operation, uint32_t frames, const hal_cycle *cycle)
{
    (void)self; (void)client; (void)operation; (void)frames; (void)cycle;
    return side_of(device) ? 0 : BAD_OBJECT;
}
static OSStatus work(void *self, uint32_t device, uint32_t stream, uint32_t client, uint32_t operation, uint32_t frames, const hal_cycle *cycle,
                     void *data, void *unused)
{
    (void)self; (void)client; (void)unused;
    if (device == EAR && stream == EAR_STREAM) {
        if (operation != 'read' || !data || frames > RING) return 0;
        const double first = cycle->input.sample;
        float *to = data;
        for (uint32_t i = 0; i < frames; ++i)
            for (unsigned channel = 0; channel < CHANNELS; ++channel)
                *to++ = first + i < 0 ? 0 : (float)microphones.ring[((uint64_t)(int64_t)first + i) % RING][channel] / 32768;
        return 0;
    }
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
            speakers.ring[(first + i) % RING][channel] = (int16_t)lrintf(value > 32767 ? 32767 : value < -32767 ? -32767 : value);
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
    const int input = address->scope == 'inpt', output = address->scope == OUTPUT;
    union {uint32_t *word; float *real; double *number; CFStringRef *text; hal_range *range; hal_format *format; hal_ranged_format *ranged;
           hal_layout *layout; CFURLRef *url;} out = {.word = to};
#define WORD(value) do {*out.word = (uint32_t)(value); return 4;} while (0)
#define TEXT(value) do {*out.text = CFRetain(CFSTR(value)); return (int)sizeof(CFStringRef);} while (0)
#define NOTHING return 0
    static const uint32_t classes[][3] = {{'aobj', 'aplg', 0}, {'aobj', 'adev', PLUGIN}, {'aobj', 'astr', DEVICE}, {'levl', 'vlme', DEVICE},
                                          {'togl', 'mute', DEVICE}, {'aobj', 'adev', PLUGIN}, {'aobj', 'astr', EAR}};
    if (object < PLUGIN || object > (ears ? EAR_STREAM : SILENCE)) return -1;
    switch (address->selector) {
    case 'bcls': WORD(classes[object - 1][0]);
    case 'clas': WORD(classes[object - 1][1]);
    case 'stdv': WORD(classes[object - 1][2]);
    }
    switch (object) {
    case PLUGIN:
        switch (address->selector) {
        case 'lmak': TEXT("UniXNU");
        case 'ownd': case 'dev#': out.word[0] = DEVICE; out.word[1] = EAR; return ears ? 8 : 4;
        case 'box#': case 'clk#': NOTHING;
        case 'uidb': WORD(0);
        case 'uidd': {
            const CFStringRef name = qualifier_size == sizeof(CFStringRef) ? *(const CFStringRef *)qualifier : NULL;
            WORD(!name ? 0 : CFEqual(name, CFSTR("TB371FC-Speakers")) ? DEVICE : ears && CFEqual(name, CFSTR("TB371FC-Microphones")) ? EAR : 0);
        }
        case 'rsrc': TEXT("");
        }
        break;
    case EAR:
        switch (address->selector) {
        case 'lnam': TEXT("Tablet Microphones");
        case 'uid ': TEXT("TB371FC-Microphones");
        case 'muid': TEXT("TB371FC-WCD9380");
        case 'ownd': case 'stm#': if (output) NOTHING; WORD(EAR_STREAM);
        case 'ctrl': NOTHING;
        case 'dflt': WORD(!output);
        case 'sflt': WORD(0);
        case 'saft': WORD(output ? 0 : BEHIND);
        }
        // fall through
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
        case 'akin': WORD(object);
        case 'clkd': WORD(0);
        case 'livn': WORD(1);
        case 'goin': WORD(side_of(object)->running != 0);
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
    case STREAM: case EAR_STREAM:
        switch (address->selector) {
        case 'ownd': NOTHING;
        case 'sact': WORD(1);
        case 'sdir': WORD(object == EAR_STREAM);
        case 'term': WORD(object == EAR_STREAM ? 'micr' : 'spkr');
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
           ((object == DEVICE || object == EAR) && selector == 'nsrt') || ((object == STREAM || object == EAR_STREAM) && (selector == 'sfmt' || selector == 'pft ' || selector == 'sact'));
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
    if (object == DEVICE || object == EAR) return bytes == 8 && *(const double *)data == RATE ? 0 : NOT_ALLOWED;
    if (object == STREAM || object == EAR_STREAM) return address->selector == 'sact' || (bytes == sizeof(format) && !memcmp(data, &format, sizeof(format))) ? 0 : '!dat';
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
static OSStatus initialize(void *self, const hal_host *from)
{
    (void)self;
    host = from;
    ears = !access(MICROPHONE_FILE, F_OK);
    return 0;
}
static OSStatus create_device(void *self, CFDictionaryRef what, const void *client, uint32_t *device)
{
    (void)self; (void)what; (void)client; (void)device;
    return 'unop';
}
static OSStatus destroy_device(void *self, uint32_t device) {(void)self; (void)device; return 'unop';}
static OSStatus client(void *self, uint32_t device, const void *info) {(void)self; (void)info; return side_of(device) ? 0 : BAD_OBJECT;}
static OSStatus change(void *self, uint32_t device, uint64_t action, void *info)
{
    (void)self; (void)action; (void)info;
    return side_of(device) ? 0 : BAD_OBJECT;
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
