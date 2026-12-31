/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* What the ADSP's sound program wants to hear, in packets named APR over the channel "apr_audio_svc". It has four services here:
 * CORE says whether it is up, AFE owns the ports, ADM the devices behind the matrix, ASM the streams in front of it.
 * Numbers and order are those of Linux's qdsp6 drivers (q6core, q6afe, q6adm, q6asm and sm8250.c), the port's settings those of
 * tb371fc-mainline: four slots of 32 bit, 16 bit samples in them, one channel in each. */
#include "Sound.h"
#include <sys/errno.h>
#include <string.h>

enum {
    CORE = 3, AFE = 4, ASM = 7, ADM = 8, ADSP = 4, APPS = 5, COMMAND = 0x250,        /* a command of 20 bytes' header that wants an answer */
    RESULT = 0x110e8,
    CORE_STATE = 0x1290c, CORE_STATE_IS = 0x1290d,
    AFE_START = 0x100e5, AFE_STOP = 0x100e6, AFE_PORT_PARAM = 0x100ef, AFE_PARAM = 0x100f3,
    AFE_MODULE_PORT = 0x1020c, AFE_MODULE_TDM = 0x1028a, AFE_MODULE_CLOCK = 0x1028f,
    AFE_TDM = 0x1029d, AFE_SLOTS = 0x10297, AFE_CLOCK = 0x10290,
    TDM = 0x9000, TDM_CLOCK = 0x200, TDM_HZ = SOUND_RATE * SOUND_CHANNELS * 32,
    ADM_OPEN = 0x10326, ADM_OPENED = 0x10329, ADM_CLOSE = 0x10327, ADM_MAP = 0x10325, ADM_PLAIN = 0x10312,
    ASM_MAP = 0x10d92, ASM_MAPPED = 0x10d93, ASM_UNMAP = 0x10d94, ASM_OPEN = 0x10db3, ASM_CLOSE = 0x10bcd, ASM_FORMAT = 0x10d98,
    ASM_RUN = 0x10daa, ASM_WRITE = 0x10dab, ASM_WRITTEN = 0x10d99, ASM_PCM = 0x10da5, ASM_PLAIN = 0x10c68,
    SESSION = 1, STREAM = SESSION << 8 | 1,
};

struct packet {
    uint16_t kind, size;
    uint8_t from_service, from_domain;
    uint16_t from_port;
    uint8_t to_service, to_domain;
    uint16_t to_port;
    uint32_t token, opcode, body[24];
};
enum {HEAD = 20};

static struct {
    struct dsp_channel *channel;
    volatile uint32_t waiting, answered, status, value, played;        /* waiting: the opcode whose answer ends the wait */
    volatile uint8_t service;
    uint64_t address;
    uint32_t map, device;
    bool clock, port, opened, mapped, routed;
} sound;

static void receive(void *context, struct dsp_channel *channel, const void *data, uint32_t size)
{
    struct packet p;
    (void)context;
    (void)channel;
    memset(&p, 0, sizeof(p));
    if (size < HEAD) {
        return;
    }
    memcpy(&p, data, size < sizeof(p) ? size : sizeof(p));
    const uint32_t head = (p.kind >> 4 & 15) * 4u;
    if (p.size != size || head != HEAD) {
        dsp_host_log("SOUND: a packet of %u bytes says %u, header %u\n", size, p.size, head);
        return;
    }
    const uint32_t words = (size - HEAD) / 4;
    if (p.opcode == ASM_WRITTEN) {
        __atomic_add_fetch(&sound.played, 1, __ATOMIC_RELEASE);
        return;
    }
    if (p.from_service != sound.service) {
        return;
    }
    const uint32_t what = p.opcode == RESULT ? p.body[0] : p.opcode;
    const uint32_t status = p.opcode == RESULT && words > 1 ? p.body[1] : 0;
    if (p.opcode == RESULT && status) {
        dsp_host_log("SOUND: service %u refuses 0x%x: 0x%x\n", p.from_service, what, status);
    }
    const uint32_t wanted = sound.waiting;
    /* A refusal comes as RESULT even where success has its own answer. */
    if (!wanted || (what != wanted && !(status && ((what == ADM_OPEN && wanted == ADM_OPENED) || (what == ASM_MAP && wanted == ASM_MAPPED)
                                                   || (what == CORE_STATE && wanted == CORE_STATE_IS))))) {
        return;
    }
    sound.status = status;
    sound.value = 0;
    if (p.opcode == ADM_OPENED && words > 1) {
        sound.status = p.body[0];
        sound.value = p.body[1] & 0xffff;
    } else if (words && p.opcode != RESULT) {
        sound.value = p.body[0];
    }
    sound.waiting = 0;
    __atomic_store_n(&sound.answered, 1, __ATOMIC_RELEASE);
}

dsp_receive_t sound_offer(struct dsp_channel *channel, void **receiver)
{
    *receiver = NULL;
    __atomic_store_n(&sound.channel, channel, __ATOMIC_RELEASE);
    return receive;
}

bool sound_offered(void)
{
    return __atomic_load_n(&sound.channel, __ATOMIC_ACQUIRE) != NULL;
}

static int send(uint8_t service, uint16_t port, uint32_t token, uint32_t opcode, const void *body, uint32_t size)
{
    struct packet p;
    struct dsp_channel *const channel = __atomic_load_n(&sound.channel, __ATOMIC_ACQUIRE);
    if (!channel) {
        return ENXIO;
    }
    memset(&p, 0, sizeof(p));
    p.kind = COMMAND;
    p.size = (uint16_t)(HEAD + size);
    p.from_service = p.to_service = service;
    p.from_domain = APPS;
    p.to_domain = ADSP;
    p.from_port = p.to_port = port;
    p.token = token;
    p.opcode = opcode;
    if (size) {
        memcpy(p.body, body, size);
    }
    return dsp_send(channel, &p, HEAD + size);
}

static int ask(uint8_t service, uint16_t port, uint32_t token, uint32_t opcode, const void *body, uint32_t size, uint32_t answer)
{
    sound.answered = 0;
    sound.service = service;
    __atomic_store_n(&sound.waiting, answer, __ATOMIC_RELEASE);
    int error = send(service, port, token, opcode, body, size);
    for (unsigned i = 0; !error && !__atomic_load_n(&sound.answered, __ATOMIC_ACQUIRE); ++i) {
        if (i == 1000) {
            error = ETIMEDOUT;
        }
        dsp_host_sleep(1000);
    }
    sound.waiting = 0;
    if (error) {
        dsp_host_log("SOUND: service %u, command 0x%x: error %d\n", service, opcode, error);
        return error;
    }
    return sound.status ? EIO : 0;
}

int sound_wait_ready(void)
{
    for (unsigned i = 0; i < 10; ++i) {
        const int error = ask(CORE, 0, 0, CORE_STATE, NULL, 0, CORE_STATE_IS);
        if (error == ENXIO) {
            return error;
        }
        if (!error && sound.value) {
            return 0;
        }
        dsp_host_sleep(100000);
    }
    return ETIMEDOUT;
}

/* A parameter inside the command itself: no memory, module, parameter, size. */
static int port_parameter(uint32_t module, uint32_t parameter, const void *value, uint16_t size)
{
    uint32_t body[4 + 3 + 12] = {TDM | (12u + size) << 16, 0, 0, 0, module, parameter, size};
    memcpy(body + 7, value, size);
    return ask(AFE, 0, 0, AFE_PORT_PARAM, body, 28u + size, AFE_PORT_PARAM);
}

static int clock(bool on)
{
    const uint32_t body[] = {12 + 20, 0, 0, 0, AFE_MODULE_CLOCK, AFE_CLOCK, 20,
                             1, TDM_CLOCK, on ? TDM_HZ : 0, 1 /* belongs to no other clock */, on};
    return ask(AFE, 0, 0, AFE_PARAM, body, sizeof(body), AFE_PARAM);
}

int sound_open(uint64_t address)
{
    static const struct {
        uint32_t version, channels, rate, bits;
        uint16_t format, sync_mode, sync_source, slots, shared_data, inverted, delay, slot_bits;
        uint32_t mask;
    } tdm = {1, SOUND_CHANNELS, SOUND_RATE, 16, 0, 1, 1, SOUND_CHANNELS, 0, 0, 0, 32, 15};
    /* The device tree also asks for an inverted sync and a delay of one bit. Linux's q6afe never passes these on, and that is what plays. */
    static const struct {
        uint32_t version;
        uint16_t channels, bits;
        uint32_t align;
        uint16_t at[8];
    } slots = {1, SOUND_CHANNELS, 16, 0, {0, 4, 8, 12, 0xffff, 0xffff, 0xffff, 0xffff}};
    static const uint8_t names[8] = {1, 2, 4, 5};                       /* front and surround, left and right */
    const uint32_t port = TDM;
    int error;

    sound_close();
    if ((error = clock(true))) {
        return error;
    }
    sound.clock = true;
    /* Linux sends the whole union of port settings (44 bytes); the DSP takes the size of the one that it knows. */
    if ((error = port_parameter(AFE_MODULE_PORT, AFE_TDM, &tdm, sizeof(tdm)))
        || (error = port_parameter(AFE_MODULE_TDM, AFE_SLOTS, &slots, sizeof(slots)))
        || (error = ask(AFE, 0, 0, AFE_START, &port, 4, AFE_START))) {
        goto failed;
    }
    sound.port = true;

    const uint32_t map[] = {3 | 1 << 16, 0, (uint32_t)address, (uint32_t)(address >> 32), SOUND_PERIODS * SOUND_PERIOD_BYTES};
    if ((error = ask(ASM, 0, SESSION << 8, ASM_MAP, map, sizeof(map), ASM_MAPPED))) {
        goto failed;
    }
    sound.map = sound.value;
    sound.mapped = true;
    const uint32_t open[] = {0, 16 << 16, ASM_PLAIN, ASM_PCM};
    if ((error = ask(ASM, STREAM, SESSION, ASM_OPEN, open, sizeof(open), ASM_OPEN))) {
        goto failed;
    }
    sound.opened = true;

    uint32_t device[] = {1 << 16, TDM, ADM_PLAIN, SOUND_CHANNELS | 16 << 16, SOUND_RATE, 0, 0};
    memcpy(device + 5, names, 8);
    if ((error = ask(ADM, TDM, 0, ADM_OPEN, device, sizeof(device), ADM_OPENED))) {
        goto failed;
    }
    sound.device = sound.value;
    sound.routed = true;
    const uint32_t route[] = {0, 1, SESSION | 1 << 16, sound.device};
    if ((error = ask(ADM, 0, 0, ADM_MAP, route, sizeof(route), ADM_MAP))) {
        goto failed;
    }

    uint32_t format[] = {20, SOUND_CHANNELS | 16 << 16, SOUND_RATE, 1, 0, 0};
    memcpy(format + 4, names, 8);
    if ((error = ask(ASM, STREAM, SESSION, ASM_FORMAT, format, sizeof(format), ASM_FORMAT))) {
        goto failed;
    }
    sound.address = address;
    sound.played = 0;
    return 0;
failed:
    sound_close();
    return error;
}

int sound_write(uint32_t period)
{
    const uint64_t at = sound.address + period % SOUND_PERIODS * SOUND_PERIOD_BYTES;
    const uint32_t body[] = {(uint32_t)at, (uint32_t)(at >> 32), sound.map, SOUND_PERIOD_BYTES, period % SOUND_PERIODS, 0, 0, 0};
    return send(ASM, STREAM, period % SOUND_PERIODS, ASM_WRITE, body, sizeof(body));
}

int sound_run(void)
{
    const uint32_t now[3] = {0};
    return ask(ASM, STREAM, SESSION, ASM_RUN, now, sizeof(now), ASM_RUN);
}

uint32_t sound_played(void)
{
    return __atomic_load_n(&sound.played, __ATOMIC_ACQUIRE);
}

void sound_close(void)
{
    const uint32_t port = TDM;
    if (sound.opened) {
        (void)ask(ASM, STREAM, SESSION, ASM_CLOSE, NULL, 0, ASM_CLOSE);
    }
    if (sound.routed) {
        (void)ask(ADM, (uint16_t)sound.device, 0, ADM_CLOSE, NULL, 0, ADM_CLOSE);
    }
    if (sound.mapped) {
        (void)ask(ASM, 0, SESSION << 8, ASM_UNMAP, &sound.map, 4, ASM_UNMAP);
    }
    if (sound.port) {
        (void)ask(AFE, 0, 0, AFE_STOP, &port, 4, AFE_STOP);
    }
    if (sound.clock) {
        (void)clock(false);
    }
    sound.opened = sound.mapped = sound.port = sound.clock = sound.routed = false;
}
