/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The bring-up of the Bluetooth chip against a small model of it: what it is sent, in which speed, and what it answers. */
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "../package/QcaBluetooth/Controller.h"

static struct {
    uint32_t chip, host;                    /* the two speeds */
    uint8_t reply[600], packet[300];
    size_t reply_in, reply_out, packet_size;
    uint8_t files[2][2000];
    size_t file_size[2];
    unsigned file, segments, resets, answers, awakes;
    uint8_t address[6], mode;
    uint16_t rom;
    int quiet, broken;
} chip;

static void put(uint8_t byte) {chip.reply[chip.reply_in++] = byte;}
static void complete(uint16_t command, const uint8_t *data, unsigned length)
{
    put(4); put(0x0e); put((uint8_t)(3 + length)); put(1); put((uint8_t)command); put((uint8_t)(command >> 8));
    for (unsigned i = 0; i < length; i++) put(data[i]);
    chip.answers++;
}
static void command(const uint8_t *p, unsigned length)
{
    const uint16_t code = (uint16_t)(p[1] | p[2] << 8);
    const uint8_t good = 0, *data = p + 4;
    assert(p[0] == 1 && length == 4u + p[3]);
    if (code == 0xfc48) {
        assert(p[3] == 1 && data[0] == 0x11);
        chip.chip = 3200000;
    } else if (code == 0xfc00 && data[0] == 0x19) {
        const uint8_t version[15] = {0, 0x19, 12, 0x10, 0, 0, 0, 0x37, 0, (uint8_t)chip.rom, (uint8_t)(chip.rom >> 8), 0, 2, 0x0a, 0x40};
        complete(code, version, 15);
    } else if (code == 0xfc00 && data[0] == 0x1e) {
        uint8_t *file = chip.files[chip.file];
        size_t *size = &chip.file_size[chip.file];
        assert(data[1] == p[3] - 2);
        memcpy(file + *size, data + 2, data[1]);
        *size += data[1];
        const int last = *size == 4u + (file[1] | file[2] << 8);
        const uint8_t answer[2] = {(uint8_t)(chip.broken && last), 0x1e};
        chip.segments++;
        if (last || !(chip.file == 0 && (chip.mode & 1))) {
            put(4); put(0xff); put(2); put(1); put(2);            /* an event of the maker's before the answer */
            complete(code, answer, 2);
        }
        chip.file += last;
    } else if (code == 0xfc17) {
        assert(p[3] == 2 && data[0] == 0x14 && !data[1]);
        chip.quiet = 1;
        /* the firmware's log, a packet of data, and the bytes of the in-band sleep: all before the answer */
        for (unsigned i = 0; i < 9; i++) put(((const uint8_t[]){0xfe, 2, 0xdc, 0x2e, 3, 0, 0xfd, 4, 0xfe})[i]);
        put(0xfd);
        complete(code, &good, 1);
    } else if (code == 0x0c03) {
        assert(chip.file == 2);
        chip.resets++;
        complete(code, &good, 1);
    } else if (code == 0xfc14) {
        assert(p[3] == 6 && chip.resets);
        memcpy(chip.address, data, 6);
        complete(code, &good, 1);
    } else {
        abort();
    }
}

static int wire_send(void *context, const uint8_t *bytes, size_t length)
{
    assert(context == &chip && chip.host == chip.chip);
    if (length == 1) {assert(bytes[0] == QCA_BLUETOOTH_AWAKE); chip.awakes++; return 0;}
    command(bytes, (unsigned)length);
    return 0;
}
static int wire_receive(void *context, uint8_t *byte, unsigned milliseconds)
{
    (void)context;
    assert(milliseconds);
    if (chip.reply_out == chip.reply_in) return ETIMEDOUT;
    *byte = chip.reply[chip.reply_out++];
    if (chip.reply_out == chip.reply_in) chip.reply_out = chip.reply_in = 0;
    return 0;
}
static int wire_speed(void *context, uint32_t baud) {(void)context; chip.host = baud; chip.reply_in = chip.reply_out = 0; return 0;}
static void wire_sleep(void *context, unsigned milliseconds) {(void)context; (void)milliseconds;}

static uint8_t patch[1000], configuration[4 + 12 + 6 + 12 + 6 + 12 + 9];
static void files(uint8_t mode)
{
    memset(&chip, 0, sizeof(chip));
    chip.chip = 115200;
    chip.rom = 0x200;
    chip.mode = mode;
    for (unsigned i = 0; i < sizeof(patch); i++) patch[i] = (uint8_t)(i * 7);
    memcpy(patch, (uint8_t[]){1, 0xe4, 0x03, 0}, 4);
    patch[14] = mode;
    memset(configuration, 0, sizeof(configuration));
    memcpy(configuration, (uint8_t[]){2, sizeof(configuration) - 4, 0, 0}, 4);
    configuration[4] = 2; configuration[6] = 6; configuration[16] = 0xad; configuration[17] = 0x5a;
    configuration[22] = 17; configuration[24] = 6; configuration[34] = 0x15;
    configuration[40] = 27; configuration[42] = 9; configuration[52] = 0;
}
static int setup(const uint8_t *address, const char **step)
{
    static const struct qca_bluetooth_wire wire = {&chip, wire_send, wire_receive, wire_speed, wire_sleep};
    struct qca_bluetooth_version version;
    const int error = qca_bluetooth_setup(&wire, patch, sizeof(patch), configuration, sizeof(configuration), address, &version, step);
    if (!error) assert(version.soc == 0x400a0200 && version.rom == 0x200 && version.patch == 0x37 && version.product == 0x10);
    return error;
}

int main(void)
{
    const uint8_t own[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const char *step;
    uint8_t address[6];

    for (uint8_t mode = 0; mode < 4; mode += 3) {                   /* every segment answered, and only the last one */
        files(mode);
        assert(!setup(own, &step));
        assert(chip.file_size[0] == sizeof(patch) && !memcmp(chip.files[0], patch, sizeof(patch)));
        assert(chip.file_size[1] == sizeof(configuration) && chip.segments == 6);
        assert(chip.answers == (mode ? 1u : 5u) + 1u + 4u);
        assert(chip.files[1][34] == 0x95 && chip.files[1][35] == 0x11 && chip.files[1][52] == 1 && chip.awakes == 1);
        assert(chip.quiet && chip.resets == 1 && !memcmp(chip.address, own, 6));
        assert(chip.reply_in == chip.reply_out);
    }
    files(3);
    assert(!setup(NULL, &step) && !chip.address[0]);
    files(3);
    chip.broken = 1;
    assert(setup(own, &step) == EIO && !strcmp(step, "the patch"));
    files(3);
    chip.rom = 0x100;
    assert(setup(own, &step) == ENODEV && !chip.segments);          /* another chip gets none of these files */
    files(3);
    patch[1]++;
    assert(setup(own, &step) == EINVAL && !chip.host);
    files(3);
    configuration[42] = 200;
    assert(setup(own, &step) == EINVAL && !chip.host);

    struct qca_bluetooth_stream stream = {0};
    static const uint8_t bytes[] = {0xfc, 4, 0x0e, 2, 0xfd, 0xfe, 0xfe, 2, 0, 0, 0, 0, 0xfd, 2, 1, 0, 1, 0, 0xfc, 0x77, 1, 3, 0x0c, 0};
    static const int kinds[] = {0xfc, 0, 0, 0, 0, 0, 0xfe, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0};
    for (unsigned i = 0; i < sizeof(bytes); i++) assert(qca_bluetooth_next(&stream, bytes[i]) == kinds[i]);
    assert(!stream.kind);

    assert(!qca_bluetooth_address("02:11:22:33:44:55\n", 18, address) && !memcmp(address, own, 6));
    assert(!qca_bluetooth_address("AB:cd:00:00:00:01", 17, address) && address[0] == 0xab && address[1] == 0xcd && address[5] == 1);
    assert(qca_bluetooth_address("02:11:22:33:44:5", 16, address) && qca_bluetooth_address("02:11:22:33:44:55x", 18, address));
    assert(qca_bluetooth_address("00:00:00:00:00:00", 17, address) && qca_bluetooth_address("ff:ff:ff:ff:ff:ff", 17, address));
    assert(qca_bluetooth_address("02-11-22-33-44-55", 17, address));
    return 0;
}
