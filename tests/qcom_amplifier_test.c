// SPDX-License-Identifier: BSD-2-Clause-Patent
// The speaker amplifier's driver against a made-up part: registers, the DSP's memory and its messages, and a made-up settings file.
#include "Amplifier.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(what) do {if (!(what)) {printf("line %d: %s\n", __LINE__, #what); exit(1);}} while (0)

static int damaged;                     // the file is, so odd things may reach the part
static struct {
    uint16_t reg[256];
    uint8_t x[4096][3];
    unsigned at, resets, patched, slow;
    int clock, refuse, silent_bus, key_written;
    uint8_t told[16][600];
    size_t length[16];
    unsigned messages;
    size_t largest;
} chip;

static void power_on(void)
{
    memset(&chip, 0, sizeof(chip));
    chip.clock = 1;
    chip.reg[0x03] = 0x2a94;
    chip.reg[0x02] = 0x0008;
    chip.reg[0xfb] = 0x1234;
    chip.reg[0xf0] = 3;                 // calibrated once, by the factory
}
static void settle(void)
{
    const int runs = chip.clock && !(chip.reg[0] & 1) && (chip.reg[1] & 4);
    chip.reg[0x10] = (uint16_t)((chip.reg[0x10] & ~0x40) | (runs ? 0x40 : 0));
}
static void message(void)
{
    const size_t length = (chip.at - 1) * 3;            // the pointer stands behind it
    if (damaged) {memset(chip.x[0], 0, 3); chip.reg[0x93] |= 0x100; return;}
    CHECK(chip.messages < 16 && length <= 600);
    CHECK(!(chip.reg[0x90] & 1));                       // not while the DSP is in reset
    memcpy(chip.told[chip.messages], chip.x[1], length);
    chip.length[chip.messages++] = length;
    memset(chip.x[0], 0, 3);
    if (chip.refuse) chip.x[0][2] = 3;
    chip.reg[0x93] |= 0x100;
}
static int bus_write(void *context, uint8_t device, const uint8_t *bytes, size_t length)
{
    (void)context;
    if (device != 0x35 || chip.silent_bus) return -1;
    CHECK((length >= 2 || damaged) && length <= AMPLIFIER_BURST);
    if (length > chip.largest) chip.largest = length;
    uint8_t at = bytes[0];
    if (at == 0x92) {
        CHECK((length - 1) % 3 == 0 || damaged);
        if ((length - 1) % 3) return 0;
        const unsigned kind = chip.reg[0x90] >> 1 & 7;
        for (size_t i = 1; i < length; i += 3, ++chip.at) {
            if (kind == 1) memcpy(chip.x[chip.at & 4095], bytes + i, 3);
            else if (kind == 3 && chip.at == 0x8100) chip.reg[0x10] |= (uint16_t)((bytes[i + 2] & 1) << 9);
            else if (kind == 0) ++chip.patched;
            else CHECK(damaged);
        }
        return 0;
    }
    for (size_t i = 1; i + 1 < length; i += 2, ++at) {
        const uint16_t value = (uint16_t)(bytes[i] << 8 | bytes[i + 1]);
        if (at == 0 && (value & 2)) {
            const uint16_t permanent = chip.reg[0xf0];
            memset(chip.reg, 0, sizeof(chip.reg));
            chip.reg[0x03] = 0x2a94;
            chip.reg[0xfb] = 0x1234;
            chip.reg[0xf0] = permanent;
            ++chip.resets;
            continue;
        }
        if (at >= 0xa1 && at <= 0xaf) chip.key_written = 1;
        if (at >= 0xf0) chip.key_written = 1;
        chip.reg[at] = value;
        if (at == 0x91) chip.at = value;
        if (at == 0x90 && (value & 0x110) == 0x110) {
            chip.reg[0x90] &= (uint16_t)~0x10;
            message();
        }
    }
    settle();
    return 0;
}
static int bus_read(void *context, uint8_t device, uint8_t at, uint8_t *bytes, size_t length)
{
    (void)context;
    if (device != 0x35 || chip.silent_bus) return -1;
    if (at == 0x92) {
        CHECK(length % 3 == 0);
        for (size_t i = 0; i < length; i += 3, ++chip.at) memcpy(bytes + i, chip.x[chip.at & 4095], 3);
        return 0;
    }
    for (size_t i = 0; i + 1 < length; i += 2, ++at) {
        bytes[i] = (uint8_t)(chip.reg[at] >> 8);
        bytes[i + 1] = (uint8_t)chip.reg[at];
    }
    return 0;
}
static void bus_sleep(void *context, unsigned milliseconds) {(void)context; chip.slow += milliseconds;}
static const struct amplifier_bus bus = {NULL, bus_write, bus_read, bus_sleep};

/* ---- the file ---- */

static uint8_t file[4096];
static size_t end;
static size_t add(const void *bytes, size_t length) {const size_t at = end; memcpy(file + end, bytes, length); end += length; return at;}
static void item(size_t where, size_t offset, uint8_t type)
{
    const uint8_t bytes[4] = {(uint8_t)offset, (uint8_t)(offset >> 8), (uint8_t)(offset >> 16), type};
    memcpy(file + where, bytes, 4);
}
static size_t document(const char *kind, const void *body, size_t length)
{
    uint8_t head[8 + 36] = {0};
    const size_t size = 36 + length;
    head[4] = (uint8_t)size; head[5] = (uint8_t)(size >> 8);
    memcpy(head + 8, kind, 2);
    head[10] = '1';
    head[8 + 6] = (uint8_t)size; head[8 + 7] = (uint8_t)(size >> 8);
    const size_t at = add(head, sizeof(head));
    add(body, length);
    return at;
}
static void seal(void)
{
    uint32_t sum = ~0u;
    for (unsigned i = 0; i < 4; ++i) file[6 + i] = (uint8_t)(end >> i * 8);
    for (size_t i = 14; i < end; ++i) {
        sum ^= file[i];
        for (unsigned bit = 0; bit < 8; ++bit) sum = sum >> 1 ^ (0xedb88320u & -(sum & 1));
    }
    for (unsigned i = 0; i < 4; ++i) file[10 + i] = (uint8_t)(~sum >> i * 8);
}
static void build(void)
{
    memset(file, 0, sizeof(file));
    memcpy(file, "PM", 2);
    file[40] = 2;
    end = 46 + 2 * 4;
    const uint8_t other[12] = {0, 0, 0x34};
    item(46, add(other, sizeof(other)), 0);
    uint8_t own[12 + 7 * 4] = {7, 0, 0x35};
    const size_t device = add(own, sizeof(own));
    item(50, device, 0);

    const uint8_t field[4] = {5, 0, 0x03, 0x23};                    // slot 5
    const uint8_t reg[5] = {0x20, 0x34, 0x12, 0xff, 0x0f};
    item(device + 12, add(field, sizeof(field)), 16);
    item(device + 16, add(reg, sizeof(reg)), 2);
    // For any part of the family; one transfer of the pointer, one of two words.
    const uint8_t patch[] = {0x94, 0xff, 0xff, 0, 0, 0,  5, 0, 0x90, 0, 0x01, 0, 0,  7, 0, 0x92, 1, 2, 3, 4, 5, 6};
    item(device + 20, document("PA", patch, sizeof(patch)), 5);
    uint8_t speaker[37 + 3 + 303];
    for (size_t i = 0; i < sizeof(speaker); ++i) speaker[i] = (uint8_t)i;
    item(device + 24, document("SP", speaker, sizeof(speaker)), 4);
    const uint8_t command[] = {6, 0, 0, 0x81, 5, 1, 2, 3};
    item(device + 28, add(command, sizeof(command)), 21);
    const uint8_t words[] = {2, 0x0a, 0x82, 0x01,  0x33, 0x22, 0x11, 0,  0xfe, 0xff, 0xff, 0xff};
    item(device + 32, add(words, sizeof(words)), 8);

    const size_t quiet = add("quiet", 6), music = add("music", 6);
    uint8_t list[8 + 2 * 4] = {2, 0, 0x34, 0x12};
    const size_t profile = add(list, sizeof(list));
    item(device + 36, profile, 1);
    item(profile + 4, music, 3);
    // Two steps; only the first is used. One bit field, then a message each of the sorts 0, 3 and 1.
    const uint8_t volume[] = {1, 1, 1, 2,
        1, 0x51, 0x41, 0, 2,  3,
        0, 0, 0, 2, 0, 0x81, 2, 9, 8, 7,
        3, 0, 0, 4, 'n', 'o', 't', 'e',
        1, 0, 0, 1, 0, 0x82, 3,
        0, 0};
    item(profile + 8, document("VP", volume, sizeof(volume)), 4);
    item(profile + 12, 0, 17);
    (void)quiet;
    seal();
}

static int up(const char *profile) {return amplifier_up(&bus, 0x35, file, end, profile);}

int main(void)
{
    build();
    CHECK(amplifier_file_check(file, end) == AMPLIFIER_OK);
    file[100] ^= 1;
    CHECK(amplifier_file_check(file, end) == AMPLIFIER_FILE);
    file[100] ^= 1;

    power_on();
    CHECK(up("music") == AMPLIFIER_OK);
    CHECK(chip.resets == 1 && chip.patched == 2 && !chip.key_written && chip.largest == 1 + 252);
    CHECK((chip.reg[0x02] & 0xf) == 8 && chip.reg[0xa0] == (0x1234 ^ 0x5a) && chip.reg[0x71] == 0x6ecf);
    CHECK((chip.reg[0x23] & 0xf) == 5 && chip.reg[0x20] == 0x234);
    CHECK(chip.messages == 5);
    CHECK(chip.length[0] == 303 && chip.told[0][0] == 40 && chip.told[0][302] == (uint8_t)342);
    CHECK(chip.length[1] == 6 && !memcmp(chip.told[1], "\0\x81\5\1\2\3", 6));
    CHECK(chip.length[2] == 9 && !memcmp(chip.told[2], "\x01\x82\x0a\x11\x22\x33\xff\xff\xfe", 9));
    CHECK(chip.length[3] == 6 && !memcmp(chip.told[3], "\0\x81\0\x09\x08\x07", 6));          // the form for a DSP that has just started
    CHECK(chip.length[4] == 3 && !memcmp(chip.told[4], "\0\x82\3", 3));
    CHECK((chip.reg[0x51] >> 4 & 3) == 2);                                                     // the step's bit field
    CHECK((chip.reg[0] & 0x29) == 0x20 && (chip.reg[0x51] & 8) && !(chip.reg[4] & 0x40));     // runs, and is silent
    CHECK(amplifier_silence(&bus, 0x35, 0) == 0 && (chip.reg[0] & 8) && !(chip.reg[0x51] & 8));
    CHECK(amplifier_down(&bus, 0x35) == 0 && (chip.reg[0] & 9) == 1);

    // Again, from any state.
    chip.messages = 0;
    CHECK(up("music") == AMPLIFIER_OK && chip.messages == 5);
    // What has to be refused.
    CHECK(up("loud") == AMPLIFIER_FILE);
    CHECK(amplifier_up(&bus, 0x36, file, end, "music") == AMPLIFIER_FILE);
    power_on(); chip.clock = 0;
    CHECK(up("music") == AMPLIFIER_CLOCK && (chip.reg[0] & 1) && !chip.messages);
    power_on(); chip.reg[0xf0] = 1;
    CHECK(up("music") == AMPLIFIER_CALIBRATION && (chip.reg[0] & 1) && !chip.messages);
    power_on(); chip.refuse = 1;
    CHECK(up("music") == AMPLIFIER_DSP && !(chip.reg[0] & 0x28));
    power_on(); chip.silent_bus = 1;
    CHECK(up("music") == AMPLIFIER_BUS);

    // A damaged file whose sum nobody looked at must not lead outside it.
    damaged = 1;
    uint8_t whole[sizeof(file)];
    memcpy(whole, file, end);
    for (size_t i = 0; i < end; ++i)
        for (unsigned value = 0; value < 3; ++value) {
            uint8_t *const copy = malloc(end);
            memcpy(copy, whole, end);
            copy[i] = value == 0 ? 0xff : value == 1 ? 0 : (uint8_t)(copy[i] + 1);
            power_on();
            (void)amplifier_up(&bus, 0x35, copy, end, "music");
            free(copy);
        }
    for (size_t length = 0; length < end; ++length) {
        uint8_t *const copy = malloc(length ? length : 1);
        memcpy(copy, whole, length);
        power_on();
        (void)amplifier_up(&bus, 0x35, copy, length, "music");
        free(copy);
    }
    puts("OK");
    return 0;
}
