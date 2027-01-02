/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <string.h>
#include <sys/errno.h>
#include "Controller.h"

enum {
    COMMAND = QCA_HCI_COMMAND, EVENT = QCA_HCI_EVENT, ISO = 5,
    COMMAND_COMPLETE = 0x0e, COMMAND_STATUS = 0x0f, HARDWARE_ERROR = 0x10, LE_META = 0x3e,
    RESET = 0x0c03, DOWNLOAD = 0xfc00, SET_ADDRESS = 0xfc14, LOGGING = 0xfc17, SET_SPEED = 0xfc48,
    VERSION = 0x19, SEGMENT = 0x1e,                                             /* what DOWNLOAD is asked to do */
    SPEED_115200 = 0x00, SPEED_3200000 = 0x11,
    LARGEST = 243,                                                              /* bytes of a file in one command */
    PATIENCE = 2000,
};

static uint32_t word(const uint8_t *at) {return at[0] | at[1] << 8 | at[2] << 16 | (uint32_t)at[3] << 24;}
static uint32_t half(const uint8_t *at) {return at[0] | (uint32_t)at[1] << 8;}

int qca_bluetooth_next(struct qca_bluetooth_stream *s, uint8_t byte)
{
    /* commands, data, voice, events, isochronous data: how long the header is, and where in it the length of the rest */
    static const struct {uint8_t head, at, bytes;} form[6] = {{0, 0, 0}, {3, 2, 1}, {4, 2, 2}, {3, 2, 1}, {2, 1, 1}, {4, 2, 2}};
    if (!s->kind) {
        if (byte && byte < 6) {
            *s = (struct qca_bluetooth_stream){.kind = byte};
            return 0;
        }
        return byte >= QCA_BLUETOOTH_AWAKE && byte <= QCA_BLUETOOTH_ASLEEP ? byte : -1;
    }
    if (s->have < form[s->kind].head) {
        s->head[s->have++] = byte;
        if (s->have == form[s->kind].head) {
            const uint8_t *length = s->head + form[s->kind].at;
            s->left = length[0] | (form[s->kind].bytes == 2 ? (uint32_t)length[1] << 8 : 0);
            if (s->kind == ISO) {
                s->left &= 0x3fff;                                              /* HCI ISO Data_Total_Length is 14 bits */
            }
        }
    } else {
        s->left--;
    }
    if (s->have == form[s->kind].head && !s->left) {
        s->kind = 0;
    }
    return 0;
}

/* Core, Vol 4, Part E. Only retain parameters of known lengths for the scan and mask commands.
 * In particular, a Set Random Address, a resolving-list command and a vendor command yield only an opcode and length. */
static int scan_parameters(uint16_t opcode, uint8_t length)
{
    switch (opcode) {
    case 0x0c01: case 0x2001: return length == 8;
    case 0x200b: return length == 7;
    case 0x200c: return length == 2;
    case 0x202d: return length == 1;
    case 0x2041: return length == 8 || length == 13;
    case 0x2042: return length == 6;
    default: return 0;
    }
}

static int controller_info(uint16_t opcode, uint8_t length)
{
    switch (opcode) {
    case 0x1002: return length == 4 + 64;                                      /* Supported Commands */
    case 0x1001: case 0x1003: case 0x2003: case 0x201c: return length == 4 + 8;  /* version, features, LE states */
    default: return 0;
    }
}

static void observe_event(struct qca_bluetooth_record *r, unsigned i, uint8_t byte)
{
    if (r->event == COMMAND_COMPLETE) {
        switch (i) {
        case 0: r->credit = byte; break;
        case 1: r->opcode = byte; break;
        case 2: r->opcode |= (uint16_t)(byte << 8); break;
        case 3: r->status = byte; break;
        default:
            if (!r->status && controller_info(r->opcode, r->length)) {
                r->data[r->count++] = byte;
            }
        }
    } else if (r->event == COMMAND_STATUS) {
        switch (i) {
        case 0: r->status = byte; break;
        case 1: r->credit = byte; break;
        case 2: r->opcode = byte; break;
        case 3: r->opcode |= (uint16_t)(byte << 8); break;
        }
    } else if (!i && (r->event == HARDWARE_ERROR || r->event == LE_META)) {
        r->status = byte;                                                       /* hardware error code or LE subevent only */
    }
}

int qca_bluetooth_observe(struct qca_bluetooth_monitor *monitor, uint8_t byte)
{
    struct qca_bluetooth_stream *s = &monitor->stream;
    const uint8_t kind = s->kind;
    const uint32_t left = s->left;
    const int what = qca_bluetooth_next(s, byte);
    if (kind != COMMAND && kind != EVENT) {
        return what;
    }
    struct qca_bluetooth_record *r = &monitor->record;
    if (!left) {
        if (kind == COMMAND && s->have == 3) {
            *r = (struct qca_bluetooth_record){.opcode = (uint16_t)half(s->head), .length = s->head[2]};
        } else if (kind == EVENT && s->have == 2) {
            *r = (struct qca_bluetooth_record){.event = s->head[0], .length = s->head[1]};
        }
    } else if (kind == COMMAND) {
        if (scan_parameters(r->opcode, r->length)) {
            r->data[r->count++] = byte;
        }
    } else {
        observe_event(r, r->length - left, byte);
    }
    if (s->kind) {
        return 0;
    }
    if (kind == COMMAND || (r->event == COMMAND_COMPLETE && r->length >= 3) ||
        (r->event == COMMAND_STATUS && r->length == 4) || (r->event == HARDWARE_ERROR && r->length == 1) ||
        (r->event == LE_META && r->length)) {
        return kind;
    }
    return 0;
}

/* The next event: its code, and its parameters up to `room`. The firmware also sends its log, as packets of data, and may want to sleep. */
static int event(const struct qca_bluetooth_wire *wire, uint8_t *code, uint8_t *data, size_t room, size_t *length, uint8_t *stray)
{
    struct qca_bluetooth_stream stream = {0};
    uint8_t head[3];
    int error;
    for (unsigned i = 0; i < 3;) {
        if ((error = wire->receive(wire->context, &head[i], PATIENCE))) {
            return error;
        }
        if (i) {
            i++;
            continue;
        }
        const int what = qca_bluetooth_next(&stream, head[0]);
        if (what == QCA_BLUETOOTH_WAKE) {
            static const uint8_t awake = QCA_BLUETOOTH_AWAKE;
            if ((error = wire->send(wire->context, &awake, 1))) {
                return error;
            }
        } else if (what < 0) {
            *stray = head[0];
            return EPROTO;
        } else if (!what && head[0] == EVENT) {
            i = 1;
        } else if (!what) {
            while (stream.kind) {
                if ((error = wire->receive(wire->context, &head[0], PATIENCE))) {
                    return error;
                }
                (void)qca_bluetooth_next(&stream, head[0]);
            }
        }
    }
    *code = head[1];
    *length = head[2];
    for (size_t i = 0; i < head[2]; i++) {
        uint8_t byte;
        if ((error = wire->receive(wire->context, &byte, PATIENCE))) {
            return error;
        }
        if (i < room) {
            data[i] = byte;
        }
    }
    return 0;
}

static int send(const struct qca_bluetooth_wire *wire, uint16_t command, const uint8_t *data, uint8_t length)
{
    uint8_t packet[4 + 255] = {COMMAND, (uint8_t)command, (uint8_t)(command >> 8), length};
    if (length) {
        memcpy(packet + 4, data, length);
    }
    return wire->send(wire->context, packet, 4u + length);
}

/* A command and its answer, which begins with the status. */
static uint8_t stray;
static int ask(const struct qca_bluetooth_wire *wire, uint16_t command, const uint8_t *data, uint8_t length, uint8_t *answer, size_t room,
               size_t *got)
{
    int error = send(wire, command, data, length);
    for (unsigned events = 0; !error && events < 16; events++) {
        uint8_t code, reply[64];
        size_t size;
        if ((error = event(wire, &code, reply, sizeof(reply), &size, &stray))) {
            break;
        }
        if (code != COMMAND_COMPLETE || size < 4 || half(reply + 1) != command) {
            continue;                                                           /* the maker's own events */
        }
        if (reply[3]) {
            return EIO;
        }
        size -= 3;
        if (answer) {
            memcpy(answer, reply + 3, size < room ? size : room);
            *got = size;
        }
        return 0;
    }
    return error ? error : EPROTO;
}

/* Both files go the same way. If the patch says so, only its last segment is answered. */
static int download(const struct qca_bluetooth_wire *wire, const uint8_t *file, size_t size, int silent)
{
    for (size_t at = 0; at < size;) {
        const size_t part = size - at < LARGEST ? size - at : LARGEST;
        uint8_t data[2 + LARGEST] = {SEGMENT, (uint8_t)part}, answer[2] = {0, 0};
        size_t got = 0;
        memcpy(data + 2, file + at, part);
        at += part;
        const int error = silent && at < size && part == LARGEST ? send(wire, DOWNLOAD, data, (uint8_t)(2 + part))
            : ask(wire, DOWNLOAD, data, (uint8_t)(2 + part), answer, sizeof(answer), &got);
        if (error) {
            return error;
        }
        if (got && (got != 2 || answer[1] != SEGMENT)) {
            return EPROTO;
        }
    }
    return 0;
}

/* A file is one block: its type in the first byte, its length in the next three. */
static int check(const uint8_t *file, size_t size, uint8_t type, size_t least)
{
    return !file || size < 4 + least || file[0] != type || (word(file) >> 8) != size - 4 ? EINVAL : 0;
}

/* What the configuration says about the wire: this speed after a reset as well, and in-band sleep, as Linux sets it. Apple's stack does not
 * know the bytes for it; BluetoothHost.c keeps them away from it. */
static int configure(uint8_t *file, size_t size)
{
    int found = 0;
    for (size_t at = 4; at < size;) {
        if (size - at < 12 || size - at - 12 < half(file + at + 2)) {
            return EINVAL;
        }
        const uint32_t tag = half(file + at), length = half(file + at + 2);
        uint8_t *data = file + at + 12;
        if (tag == 17 && length >= 3) {                                         /* EDL_TAG_ID_HCI */
            data[0] |= 0x80;
            data[1] = SPEED_3200000;
            found = 1;
        } else if (tag == 27 && length) {                                       /* EDL_TAG_ID_DEEP_SLEEP */
            data[0] |= 0x01;
        }
        at += 12 + length;
    }
    return found ? 0 : EINVAL;
}

static int prepare(const struct qca_bluetooth_wire *wire, const uint8_t *patch, size_t patch_size, uint8_t *configuration,
                   size_t configuration_size, const uint8_t *address, struct qca_bluetooth_version *version, const char **step)
{
    const uint8_t speed = SPEED_3200000, ask_version = VERSION, quiet[2] = {0x14, 0};
    uint8_t answer[15];
    size_t got = 0;
    int error;

    *step = "the files";
    if (check(patch, patch_size, 1, 24) || check(configuration, configuration_size, 2, 12) ||
        configure(configuration, configuration_size)) {
        return EINVAL;
    }
    const int silent = patch[14] == 1 || patch[14] == 3;                        /* tlv_type_patch.download_mode: no maker's events */

    *step = "the speed";
    if ((error = wire->speed(wire->context, QCA_BLUETOOTH_FIRST_SPEED)) || (error = send(wire, SET_SPEED, &speed, 1))) {
        return error;
    }
    wire->sleep(wire->context, 300);                                            /* the answer may come in either speed: not looked at */
    if ((error = wire->speed(wire->context, QCA_BLUETOOTH_SPEED))) {
        return error;
    }

    *step = "the version";
    if ((error = ask(wire, DOWNLOAD, &ask_version, 1, answer, sizeof(answer), &got))) {
        return error;
    }
    if (got < 15 || answer[1] != VERSION || answer[2] < 12) {
        return EPROTO;
    }
    *version = (struct qca_bluetooth_version){.product = word(answer + 3), .patch = (uint16_t)half(answer + 7),
        .rom = (uint16_t)half(answer + 9), .soc = word(answer + 11)};
    if (((version->rom >> 4 & 0xf0) | (version->rom & 0xf)) != 0x20) {          /* the files are for this one: htbtfw20, htnv20 */
        return ENODEV;
    }

    *step = "the patch";
    if ((error = download(wire, patch, patch_size, silent))) {
        return error;
    }
    wire->sleep(wire->context, 10);
    *step = "the configuration";
    if ((error = download(wire, configuration, configuration_size, 0))) {
        return error;
    }
    *step = "the log";
    if ((error = ask(wire, LOGGING, quiet, 2, NULL, 0, NULL))) {
        return error;
    }
    *step = "the reset";
    if ((error = ask(wire, RESET, NULL, 0, NULL, 0, NULL))) {
        return error;
    }
    *step = "the address";
    return address ? ask(wire, SET_ADDRESS, address, 6, NULL, 0, NULL) : 0;
}

int qca_bluetooth_setup(const struct qca_bluetooth_wire *wire, const uint8_t *patch, size_t patch_size, uint8_t *configuration,
                        size_t configuration_size, const uint8_t *address, struct qca_bluetooth_version *version, const char **step)
{
    stray = 0;
    const int error = prepare(wire, patch, patch_size, configuration, configuration_size, address, version, step);
    version->stray = stray;
    return error;
}

int qca_bluetooth_address(const char *text, size_t length, uint8_t address[6])
{
    unsigned any = 0, every = 0xff;
    for (size_t i = 0; i < 17; i++) {
        const char c = i < length ? text[i] : 0;
        const int digit = c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : -1;
        if (i % 3 == 2 ? c != ':' : digit < 0) {
            return EINVAL;
        }
        if (i % 3 != 2) {
            address[i / 3] = (uint8_t)(i % 3 ? address[i / 3] << 4 | digit : digit);
        }
    }
    for (size_t i = 17; i < length; i++) {
        if (text[i] != ' ' && text[i] != '\n' && text[i] != '\r' && text[i] != '\t') {
            return EINVAL;
        }
    }
    for (unsigned i = 0; i < 6; i++) {
        any |= address[i];
        every &= address[i];
    }
    return !any || every == 0xff ? EINVAL : 0;
}
