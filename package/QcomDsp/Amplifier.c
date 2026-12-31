// SPDX-License-Identifier: BSD-2-Clause-Patent
// The TFA9894 speaker amplifier: a DSP that protects the speaker, behind 16-bit registers on I2C. Which registers get what, and what the DSP
// is told, stands in a file of the tablet's maker ("container"). The order of the steps and the file's layout are those of the GPL driver
// (sdm845-mainline's tfa98xx, which tb371fc-mainline uses); this is written anew.
//
// Nothing here writes the part's permanent memory: its keys stay locked, and a part without the factory's calibration is not started.
#include "Amplifier.h"

#include <string.h>

#define FIELD(at, first, bits) ((at) << 8 | (first) << 4 | ((bits) - 1))
enum {
    POWER_DOWN = FIELD(0x00, 0, 1), RESET_ALL = FIELD(0x00, 1, 1), AMPLIFY = FIELD(0x00, 3, 1), CONFIGURED = FIELD(0x00, 5, 1),
    SETTINGS_DONE = FIELD(0x01, 2, 1), RATE = FIELD(0x02, 0, 4), DELAY = FIELD(0x02, 5, 6), OSCILLATOR_OFF = FIELD(0x04, 6, 1),
    CLOCKS = FIELD(0x10, 6, 1), COLD = FIELD(0x10, 9, 1), MUTE = FIELD(0x51, 3, 1),
    DSP_RESET = FIELD(0x90, 0, 1), CALIBRATE_ONCE = FIELD(0xf0, 0, 1), CALIBRATED = FIELD(0xf0, 1, 1),
    REVISION = 0x03, CONTROL = 0x90, ADDRESS = 0x91, MEMORY = 0x92, STATUS = 0x93,
    X_MEMORY = 1, IO_MEMORY = 3,
};
enum {
    HEADER = 46, FILE_HEADER = 36, SPEAKER_HEADER = 73, VERSION = 3,
    ITEM_PROFILE = 1, ITEM_REGISTER = 2, ITEM_FILE = 4, ITEM_PATCH = 5, ITEM_FIELD = 16, ITEM_DEFAULT = 17, ITEM_COMMAND = 21, ITEM_MEMORY = 26,
};

struct part {
    const struct amplifier_bus *bus;
    uint8_t device;
    uint16_t revision;
    const uint8_t *file;
    size_t size;
    int error;                          // the first one; after it nothing goes out any more
};

static uint32_t little(const uint8_t *from, unsigned bytes)
{
    uint32_t value = 0;
    while (bytes--) value = value << 8 | from[bytes];
    return value;
}
static uint32_t big(const uint8_t *from, unsigned bytes)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < bytes; ++i) value = value << 8 | from[i];
    return value;
}
static int fail(struct part *p, int error)
{
    if (!p->error) p->error = error;
    return p->error;
}

/* ---- registers ---- */

static void put(struct part *p, uint8_t at, uint16_t value)
{
    const uint8_t bytes[3] = {at, (uint8_t)(value >> 8), (uint8_t)value};
    if (!p->error && p->bus->write(p->bus->context, p->device, bytes, sizeof(bytes))) fail(p, AMPLIFIER_BUS);
}
static uint16_t get(struct part *p, uint8_t at)
{
    uint8_t bytes[2] = {0, 0};
    if (!p->error && p->bus->read(p->bus->context, p->device, at, bytes, sizeof(bytes))) fail(p, AMPLIFIER_BUS);
    return (uint16_t)big(bytes, 2);
}
static void change(struct part *p, uint8_t at, uint16_t mask, uint16_t value)
{
    const uint16_t old = get(p, at), new = (uint16_t)((old & ~mask) | (value & mask));
    if (old != new) put(p, at, new);
}
static void set(struct part *p, unsigned field, unsigned value)
{
    const unsigned first = field >> 4 & 15;
    change(p, (uint8_t)(field >> 8), (uint16_t)(((2u << (field & 15)) - 1) << first), (uint16_t)(value << first));
}
static unsigned is(struct part *p, unsigned field)
{
    return get(p, (uint8_t)(field >> 8)) >> (field >> 4 & 15) & ((2u << (field & 15)) - 1);
}

/* ---- the DSP's memory and messages; words of 24 bits, the high byte first ---- */

static void point(struct part *p, unsigned memory, uint16_t at)
{
    change(p, CONTROL, 0xe, (uint16_t)(memory << 1));   // and count on by itself
    put(p, ADDRESS, at);
}
static void store(struct part *p, unsigned memory, uint16_t at, uint32_t value)
{
    const uint8_t bytes[4] = {MEMORY, (uint8_t)(value >> 16), (uint8_t)(value >> 8), (uint8_t)value};
    point(p, memory, at);
    if (!p->error && p->bus->write(p->bus->context, p->device, bytes, sizeof(bytes))) fail(p, AMPLIFIER_BUS);
}
static uint32_t load(struct part *p, unsigned memory, uint16_t at)
{
    uint8_t bytes[3] = {0, 0, 0};
    point(p, memory, at);
    if (!p->error && p->bus->read(p->bus->context, p->device, MEMORY, bytes, sizeof(bytes))) fail(p, AMPLIFIER_BUS);
    return big(bytes, 3);
}

// `kind` replaces the last byte of the message's name if it is not negative.
static void tell(struct part *p, const uint8_t *message, size_t length, int kind)
{
    uint8_t bytes[1 + (AMPLIFIER_BURST - 1) / 3 * 3];
    if (length < 3 || length % 3) {fail(p, AMPLIFIER_FILE); return;}
    point(p, X_MEMORY, 1);
    bytes[0] = MEMORY;
    for (size_t at = 0; !p->error && at < length;) {
        const size_t part = length - at < sizeof(bytes) - 1 ? length - at : sizeof(bytes) - 1;
        memcpy(bytes + 1, message + at, part);
        if (!at && kind >= 0) bytes[3] = (uint8_t)kind;
        if (p->bus->write(p->bus->context, p->device, bytes, part + 1)) fail(p, AMPLIFIER_BUS);
        at += part;
    }
    change(p, CONTROL, 0x110, 0x110);                    // request 1, and the interrupt that announces it; that bit falls by itself
    for (unsigned tries = 0; !p->error && tries < 100; ++tries) {
        if (get(p, STATUS) & 0x100) {
            const uint32_t answer = load(p, X_MEMORY, 0);
            if (!answer) return;
            if (answer != 1) break;                     // 1: still at it
        }
        p->bus->sleep(p->bus->context, 1);
    }
    fail(p, AMPLIFIER_DSP);
}

/* ---- the file ---- */

static const uint8_t *piece(struct part *p, size_t at, size_t length)
{
    if (at <= p->size && length <= p->size - at) return p->file + at;
    fail(p, AMPLIFIER_FILE);
    return NULL;
}

int amplifier_file_check(const uint8_t *file, size_t size)
{
    uint32_t sum = ~0u;
    if (size < HEADER || memcmp(file, "PM", 2) || little(file + 6, 4) != size) return AMPLIFIER_FILE;
    for (size_t i = 14; i < size; ++i) {
        sum ^= file[i];
        for (unsigned bit = 0; bit < 8; ++bit) sum = sum >> 1 ^ (0xedb88320u & -(sum & 1));
    }
    return ~sum == little(file + 10, 4) ? AMPLIFIER_OK : AMPLIFIER_FILE;
}

struct list {const uint8_t *items; unsigned count;};

static struct list device_list(struct part *p)
{
    const unsigned devices = little(p->file + 40, 2);
    for (unsigned i = 0; i < devices; ++i) {
        const uint8_t *const entry = piece(p, HEADER + i * 4u, 4);
        const uint8_t *const list = entry && !entry[3] ? piece(p, little(entry, 3), 12) : NULL;
        if (!list) break;
        if (list[2] == p->device) return (struct list){piece(p, little(entry, 3) + 12, list[0] * 4u), list[0]};
    }
    fail(p, AMPLIFIER_FILE);
    return (struct list){NULL, 0};
}
static struct list profile_list(struct part *p, struct list device, const char *name)
{
    for (unsigned i = 0; !p->error && i < device.count; ++i) {
        const uint8_t *const item = device.items + i * 4;
        const uint8_t *const list = item[3] == ITEM_PROFILE ? piece(p, little(item, 3), 8) : NULL;
        const uint8_t *const text = list ? piece(p, little(list + 4, 3), strlen(name) + 1) : NULL;
        if (!text || memcmp(text, name, strlen(name) + 1)) continue;
        // By the GPL header the name counts as an item, but the driver goes one further. What comes there otherwise is the start of the next list,
        // and its fourth byte is no item that is used here.
        const size_t at = little(item, 3) + 8u, room = (p->size - at) / 4;
        return (struct list){p->file + at, list[0] < room ? list[0] : (unsigned)room};
    }
    fail(p, AMPLIFIER_FILE);
    return (struct list){NULL, 0};
}

// Registers and bit fields, up to the first item of another sort.
static void write_registers(struct part *p, struct list list, int device)
{
    for (unsigned i = 0; !p->error && i < list.count; ++i) {
        const uint8_t *const item = list.items + i * 4;
        const unsigned type = item[3];
        const uint8_t *value;
        if (device ? type == ITEM_PATCH || type == ITEM_FILE || type == ITEM_PROFILE : type == ITEM_DEFAULT) break;
        if (type == ITEM_FIELD && (value = piece(p, little(item, 3), 4))) set(p, little(value + 2, 2), little(value, 2));
        if (type == ITEM_REGISTER && (value = piece(p, little(item, 3), 5)))
            change(p, value[0], (uint16_t)little(value + 3, 2), (uint16_t)little(value + 1, 2));
    }
}

// Raw transfers that change the program in the DSP's memory.
static void write_patch(struct part *p, const uint8_t *patch, size_t length)
{
    if (length < 6 || (patch[0] != 0xff && patch[0] != (p->revision & 0xff))) {fail(p, AMPLIFIER_FILE); return;}
    const uint32_t at = big(patch + 1, 2), expected = big(patch + 3, 3);
    if (at != 0xffff) {
        if (load(p, X_MEMORY, (uint16_t)at) != expected) {fail(p, AMPLIFIER_FILE); return;}
    } else if (expected && expected != 0xffffff && (patch[5] << 8 | patch[0]) != p->revision) {
        fail(p, AMPLIFIER_FILE);
        return;
    }
    for (unsigned tries = 0; !p->error && !is(p, COLD); ++tries) {
        if (tries == 10) {fail(p, AMPLIFIER_DSP); return;}
        store(p, IO_MEMORY, 0x8100, 1);
    }
    for (size_t i = 6; !p->error && i < length;) {
        const size_t part = i + 2 <= length ? little(patch + i, 2) : 0;
        i += 2;
        if (!part || part > AMPLIFIER_BURST || part > length - i) {fail(p, AMPLIFIER_FILE); return;}
        if (p->bus->write(p->bus->context, p->device, patch + i, part)) fail(p, AMPLIFIER_BUS);
        i += part;
    }
}

// The loudest of the volume steps, which is the first: some messages, then some bit fields. The names of two sorts of messages have a second
// form that keeps the DSP's state; right after the start there is none to keep.
static void write_volume(struct part *p, const uint8_t *data, size_t length)
{
    size_t at = 4;
    if (length < 5 || !data[3]) {fail(p, AMPLIFIER_FILE); return;}
    const size_t fields = at + 1, count = data[at];
    at = fields + count * 4;
    if (at >= length) {fail(p, AMPLIFIER_FILE); return;}
    for (unsigned messages = data[at++]; messages && !p->error; --messages) {
        if (length - at < 4) {fail(p, AMPLIFIER_FILE); return;}
        const unsigned type = data[at];
        const size_t part = (size_t)big(data + at + 1, 3) * (type == 3 ? 1 : 3);
        at += 4;
        if (part > length - at) {fail(p, AMPLIFIER_FILE); return;}
        if (type != 3) tell(p, data + at, part, !is(p, COLD) ? -1 : type == 0 ? 0 : type == 2 ? 7 : -1);
        at += part;
    }
    for (size_t i = 0; i < count && !p->error; ++i) set(p, big(data + fields + i * 4, 2), data[fields + i * 4 + 3]);
}

static void write_file(struct part *p, size_t at, int patches)
{
    const uint8_t *const entry = piece(p, at, 8);
    const size_t size = entry ? little(entry + 4, 4) : 0;
    const uint8_t *const file = entry ? piece(p, at + 8, size) : NULL;
    if (!file) return;
    const size_t length = size >= FILE_HEADER ? little(file + 6, 2) : 0;        // the whole file, with its header
    if (length < FILE_HEADER || length > size) {fail(p, AMPLIFIER_FILE); return;}
    const uint8_t *const data = file + FILE_HEADER;
    const size_t rest = length - FILE_HEADER;
    if (patches != !memcmp(file, "PA", 2)) {if (patches) fail(p, AMPLIFIER_FILE); return;}
    if (patches) write_patch(p, data, rest);
    else if (!memcmp(file, "MG", 2)) tell(p, data, rest, -1);
    else if (!memcmp(file, "VP", 2)) write_volume(p, data, rest);
    else if (!memcmp(file, "SP", 2) && length > SPEAKER_HEADER + VERSION)
        tell(p, file + SPEAKER_HEADER + VERSION, length - SPEAKER_HEADER - VERSION, -1);
    else if (!memcmp(file, "DR", 2) && file[2] == '3' && rest > VERSION) tell(p, data + VERSION, rest - VERSION, is(p, CONFIGURED) ? -1 : 7);
    else if (memcmp(file, "IN", 2)) fail(p, AMPLIFIER_FILE);
}

static void write_messages(struct part *p, struct list list)
{
    for (unsigned i = 0; !p->error && i < list.count; ++i) {
        const uint8_t *const item = list.items + i * 4, *data;
        const size_t at = little(item, 3);
        const unsigned type = item[3];
        if (type == ITEM_FILE) {
            write_file(p, at, 0);
        } else if (type == ITEM_COMMAND) {
            if ((data = piece(p, at, 2)) && (data = piece(p, at, 2 + little(data, 2)))) tell(p, data + 2, little(data, 2), -1);
        } else if (type == ITEM_MEMORY) {
            if (!(data = piece(p, at, 4)) || !(data = piece(p, at, 4 + data[3] * 4u))) break;
            for (unsigned word = 0; word < data[3]; ++word)
                store(p, data[0] & 3, (uint16_t)(little(data + 1, 2) + word), little(data + 4 + word * 4, 4));
        } else if ((type >= 8 && type <= 15) || type == 22 || type == 27 || type == 28) {
            // A short message in another form: the count of its words, the name backwards, words of 32 bits.
            uint8_t message[3 + 9 * 3];
            if (!(data = piece(p, at, 4))) break;
            const unsigned words = data[0];
            if (words > 9) {fail(p, AMPLIFIER_FILE); break;}
            if (!(data = piece(p, at, 4 + words * 4u))) break;
            for (unsigned k = 0; k < 3; ++k) message[k] = data[3 - k];
            for (unsigned k = 0; k < words * 3; ++k) message[3 + k] = data[4 + k / 3 * 4 + 2 - k % 3];
            tell(p, message, 3 + words * 3, -1);
        }
    }
}

/* ---- the part ---- */

// What the maker of the part wants in some registers after a reset.
static const uint16_t first[] = {0x00, 0xa245, 0x01, 0x15da, 0x02, 0x5288, 0x52, 0xbe17, 0x53, 0x0dbe, 0x56, 0x05c3, 0x57, 0x0344, 0x61, 0x0032,
    0x71, 0x00cf, 0x72, 0x34a9, 0x73, 0x38c8, 0x76, 0x0067, 0x80, 0x0000, 0x81, 0x5799, 0x82, 0x0104};
static const uint16_t second[] = {0x01, 0x15da, 0x02, 0x51e8, 0x04, 0x0200, 0x52, 0xbe17, 0x53, 0x0dbe, 0x57, 0x0344, 0x61, 0x0032, 0x71, 0x6ecf,
    0x72, 0xb4a9, 0x73, 0x38c8, 0x76, 0x0067, 0x80, 0x0000, 0x81, 0x5799, 0x82, 0x0104};

int amplifier_silence(const struct amplifier_bus *bus, uint8_t device, int silent)
{
    struct part p = {.bus = bus, .device = device};
    set(&p, MUTE, !!silent);
    set(&p, AMPLIFY, !silent);
    return p.error;
}

int amplifier_down(const struct amplifier_bus *bus, uint8_t device)
{
    struct part p = {.bus = bus, .device = device};
    set(&p, OSCILLATOR_OFF, 1);
    set(&p, POWER_DOWN, 1);
    set(&p, AMPLIFY, 0);
    return p.error;
}

int amplifier_up(const struct amplifier_bus *bus, uint8_t device, const uint8_t *file, size_t size, const char *profile)
{
    struct part p = {.bus = bus, .device = device, .file = file, .size = size};
    if (size < HEADER) return AMPLIFIER_FILE;
    const struct list own = device_list(&p), use = profile_list(&p, own, profile);

    p.revision = get(&p, REVISION);
    if (p.error) return p.error;
    if (p.revision != 0x1a94 && p.revision != 0x2a94 && p.revision != 0x3a94) return AMPLIFIER_FILE;
    const unsigned rate = is(&p, RATE), delay = is(&p, DELAY);
    put(&p, 0x00, 1u << (RESET_ALL >> 4 & 15));
    set(&p, DSP_RESET, 1);
    put(&p, 0x0f, 0x5a6b);              // the hidden registers; the keys of the permanent memory are others
    put(&p, 0xa0, get(&p, 0xfb) ^ 0x5a);
    const uint16_t *const values = p.revision == 0x1a94 ? first : second;
    const size_t count = p.revision == 0x1a94 ? sizeof(first) / sizeof(*first) : sizeof(second) / sizeof(*second);
    for (size_t i = 0; i < count; i += 2) put(&p, (uint8_t)values[i], values[i + 1]);
    set(&p, RATE, rate);
    set(&p, DELAY, delay);
    write_registers(&p, own, 1);
    write_registers(&p, use, 0);

    // Awake, but the amplifier itself waits until its DSP has everything.
    set(&p, CONFIGURED, 0);
    set(&p, SETTINGS_DONE, 1);
    set(&p, POWER_DOWN, 0);
    for (unsigned tries = 0; !p.error && !is(&p, CLOCKS); ++tries) {
        if (tries == 50) {fail(&p, AMPLIFIER_CLOCK); break;}
        bus->sleep(bus->context, 1);
    }
    if (!p.error && is(&p, CALIBRATE_ONCE) && !is(&p, CALIBRATED)) fail(&p, AMPLIFIER_CALIBRATION);

    for (unsigned i = 0; !p.error && i < own.count; ++i)
        if (own.items[i * 4 + 3] == ITEM_PATCH) write_file(&p, little(own.items + i * 4, 3), 1);
    store(&p, X_MEMORY, 512, 0);        // how often it has started
    set(&p, DSP_RESET, 0);
    write_messages(&p, own);
    write_messages(&p, use);

    set(&p, OSCILLATOR_OFF, 0);
    set(&p, CONFIGURED, 1);
    if (!p.error) p.error = amplifier_silence(bus, device, 1);
    if (p.error) (void)amplifier_down(bus, device);
    return p.error;
}
