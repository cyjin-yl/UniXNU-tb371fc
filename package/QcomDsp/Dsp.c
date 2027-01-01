/* SPDX-License-Identifier: ISC */
/* After OpenBSD's qcsmem.c, qcsmptp.c and the GLINK part of qcpas.c (pinned in package/QcaWifi/README.md): the layouts, and the order in
 * which they are filled. What the ADSP of this tablet needs beyond a battery channel follows Linux's qcom_glink_native.c: buffers that the
 * DSP asks for, messages in pieces, buffers used once, and room in the ring. */
/*
 * Copyright (c) 2023 Patrick Wildt <patrick@blueri.se>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */


#include "Dsp.h"
#include <sys/errno.h>
#include <string.h>

#if defined(__aarch64__)            /* the DSP is outside the processors' inner shareable domain */
#define ACQUIRE() __asm__ volatile("dmb sy" ::: "memory")
#define BARRIER() __asm__ volatile("dsb sy" ::: "memory")
#else
#define ACQUIRE() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define BARRIER() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#endif

/* The memory's own formats. */
struct table {uint32_t magic, version, count, reserved[5];};
struct table_entry {uint32_t offset, size, flags; uint16_t host[2]; uint32_t cacheline, reserved[7];};
struct partition {uint32_t magic; uint16_t host[2]; uint32_t size, free_uncached, free_cached, reserved[3];};
struct item {uint16_t canary, item; uint32_t size; uint16_t padding_data, padding_header; uint32_t reserved;};
enum {TABLE = 0x434f5424, PARTITION = 0x54525024, CANARY = 0xa5a5, INFO = 0x49494953, EVERYONE = 0xfffe, VERSION = 0x40 + 7 * 4, PAGE = 4096};
_Static_assert(sizeof(struct table) == 32 && sizeof(struct table_entry) == 48, "SMEM table");
_Static_assert(sizeof(struct partition) == 32 && sizeof(struct item) == 16, "SMEM partition");

int dsp_memory_open(struct dsp_memory *memory, void *base, size_t size, void *host)
{
    const struct table *table;
    const struct table_entry *entry;

    memset(memory, 0, sizeof(*memory));
    memory->base = base;
    memory->size = size;
    memory->host = host;
    if (size < 2 * PAGE) {
        return EINVAL;
    }
    table = (const void *)(memory->base + size - PAGE);
    if (table->magic != TABLE || table->version != 1 || table->count > 64 || *(uint32_t *)(void *)(memory->base + VERSION) >> 16 != 12) {
        return ENODEV;
    }
    entry = (const void *)(table + 1);
    for (uint32_t i = 0; i < table->count; ++i) {
        const uint16_t a = entry[i].host[0], b = entry[i].host[1];
        const struct partition *part = (const void *)(memory->base + entry[i].offset);
        uint32_t who;

        if (!entry[i].offset || !entry[i].size) {
            continue;
        }
        if (a == EVERYONE && b == EVERYONE) {
            who = 0;
        } else if (a == 0 && b && b < 16) {
            who = b;
        } else if (b == 0 && a && a < 16) {
            who = a;
        } else {
            continue;                   /* between two others */
        }
        if (entry[i].offset > size - sizeof(*part) || entry[i].size > size - entry[i].offset || entry[i].size < sizeof(*part)
            || (entry[i].offset & 7) || part->magic != PARTITION || part->host[0] != a || part->host[1] != b || part->size != entry[i].size
            || part->free_uncached > part->size || part->free_uncached < sizeof(*part) || part->free_cached > part->size) {
            return EINVAL;
        }
        memory->part[who] = entry[i].offset;
        memory->bytes[who] = entry[i].size;
        memory->cacheline[who] = entry[i].cacheline ? entry[i].cacheline : 1;
    }
    if (!memory->part[0]) {
        return ENOENT;
    }
    memory->items = 512;
    if (((const uint32_t *)(const void *)&entry[table->count])[0] == INFO) {
        memory->items = ((const uint32_t *)(const void *)&entry[table->count])[4];
    }
    return 0;
}

/* The hardware lock is held. The two lists of a partition grow towards each other; ours is the lower one. */
static struct item *find(const struct dsp_memory *memory, uint32_t who, uint32_t wanted, uint8_t **data, uint32_t *end)
{
    uint8_t *const base = memory->base + memory->part[who];
    const struct partition *part = (const void *)base;
    const uint32_t bytes = memory->bytes[who], used = part->free_uncached, top = part->free_cached;
    const uint32_t header = (uint32_t)((sizeof(struct item) + memory->cacheline[who] - 1) / memory->cacheline[who] * memory->cacheline[who]);
    uint32_t at = sizeof(*part);

    *end = 0;
    if (used > bytes || top > bytes || used > top) {
        return NULL;
    }
    while (at < used) {
        struct item *item = (void *)(base + at);
        const uint64_t next = (uint64_t)at + sizeof(*item) + item->padding_header + item->size;
        if (item->canary != CANARY || next > used || item->padding_data > item->size) {
            return NULL;
        }
        if (item->item == wanted) {
            *data = (uint8_t *)(item + 1) + item->padding_header;
            return item;
        }
        at = (uint32_t)next;
    }
    for (uint64_t down = bytes; down > top;) {
        struct item *item;
        if (down < (uint64_t)top + header) {
            return NULL;
        }
        item = (void *)(base + down - header);
        if (item->canary != CANARY || item->padding_data > item->size || (uint64_t)item->size + header + top > down) {
            return NULL;
        }
        if (item->item == wanted) {
            *data = (uint8_t *)item - item->size;
            return item;
        }
        down -= header + (uint64_t)item->size;
    }
    *end = at;
    return NULL;
}

int dsp_memory_alloc(struct dsp_memory *memory, uint32_t processor, uint32_t item, uint32_t size)
{
    const uint32_t who = processor < 16 && memory->part[processor] ? processor : 0, room = (size + 7) & ~7u;
    struct partition *part = (void *)(memory->base + memory->part[who]);
    uint8_t *data;
    uint32_t end;
    int error = 0;

    if (item < 8 || item >= memory->items || size > memory->bytes[who]) {
        return EINVAL;
    }
    if (!dsp_host_lock(memory->host)) {
        return EBUSY;
    }
    if (!find(memory, who, item, &data, &end)) {
        if (!end) {
            error = EIO;                /* the list is damaged */
        } else if ((uint64_t)end + sizeof(struct item) + room > part->free_cached) {
            error = ENOMEM;
        } else {
            *(struct item *)(void *)((uint8_t *)part + end) = (struct item){
                .canary = CANARY, .item = (uint16_t)item, .size = room, .padding_data = (uint16_t)(room - size)};
            BARRIER();
            part->free_uncached = end + (uint32_t)sizeof(struct item) + room;
            BARRIER();
        }
    }
    dsp_host_unlock(memory->host);
    return error;
}

void *dsp_memory_get(struct dsp_memory *memory, uint32_t processor, uint32_t item, uint32_t *size)
{
    const uint32_t who = processor < 16 && memory->part[processor] ? processor : 0;
    struct item *found;
    uint8_t *data = NULL;
    uint32_t end;

    if (item >= memory->items || !dsp_host_lock(memory->host)) {
        return NULL;
    }
    if ((found = find(memory, who, item, &data, &end)) && size) {
        *size = found->size - found->padding_data;
    }
    dsp_host_unlock(memory->host);
    return found ? data : NULL;
}

/* 32 bits each way, by name. */
struct signals {
    uint32_t magic, version_features;
    uint16_t from, to, room, used;
    uint32_t flags;
    struct {char name[16]; uint32_t value;} entry[16];
};
enum {SMP2P = 0x504d5324, SMP2P_VERSION = 1, SSR_ACK = 1, RESTARTED = 1, RESTART_SEEN = 2};
_Static_assert(sizeof(struct signals) == 20 + 16 * 20, "SMP2P item");

/* The two rings. */
enum {GLINK_ENDS = 478, GLINK_TO_DSP = 479, GLINK_FROM_DSP = 480, GLINK_ROOM = 16384, GLINK_RESERVE = 16};
enum {VERSION_, VERSION_ACK, OPEN, CLOSE, OPEN_ACK, INTENT, RX_DONE, RX_INTENT_REQ, RX_INTENT_REQ_ACK, TX_DATA, CLOSE_ACK = 11, TX_DATA_CONT,
      READ_NOTIF, RX_DONE_W_REUSE, SIGNALS};
struct command {uint16_t command, channel; uint32_t value;};
struct buffer {struct buffer *next; uint32_t id, size, filled; bool busy, again; uint8_t *data;};
enum {NAME = 32, BUFFER_MAX = 1u << 20};

struct dsp_channel {
    struct dsp_channel *next;
    struct dsp *dsp;
    char name[NAME];
    uint32_t mine, theirs, ids;
    struct buffer *here, *there;        /* there: only number and size are known */
    dsp_receive_t receive;
    void *receiver;
    bool open, answered, granted;
};

struct dsp {
    struct dsp_config config;
    struct dsp_memory *memory;
    void *host;
    struct signals *out, *in;
    uint32_t value;
    bool negotiated;
    volatile uint32_t *ends;            /* to the DSP: tail, head; from it: tail, head */
    uint8_t *to, *from;
    uint32_t to_size, from_size, features, channels;
    struct dsp_channel *first;
    bool talking, broken;
};

static void copy_in(uint8_t *ring, uint32_t size, uint32_t at, const void *data, uint32_t length)
{
    const uint32_t first = length < size - at ? length : size - at;
    memcpy(ring + at, data, first);
    memcpy(ring, (const uint8_t *)data + first, length - first);
}

/* One command, its first bytes and its data, each aligned to 8 as a whole. The sending lock is held. */
static int put(struct dsp *dsp, const void *head, uint32_t head_size, const void *data, uint32_t size)
{
    const uint32_t length = (head_size + size + 7) & ~7u, ring = dsp->to_size;

    if (length + GLINK_RESERVE > ring) {
        return EMSGSIZE;
    }
    for (unsigned tries = 0;; ++tries) {
        const uint32_t tail = dsp->ends[0], at = dsp->ends[1];
        if (tail >= ring || at >= ring || dsp->broken) {
            return EIO;
        }
        if ((tail > at ? tail - at : ring - at + tail) >= length + GLINK_RESERVE) {
            copy_in(dsp->to, ring, at, head, head_size);
            if (size) {
                copy_in(dsp->to, ring, (at + head_size) % ring, data, size);
            }
            BARRIER();
            dsp->ends[1] = (at + length) % ring;
            BARRIER();
            dsp_host_ring(dsp->host, DSP_SIGNAL_GLINK);
            return 0;
        }
        if (tries == 2000) {
            return ETIMEDOUT;
        }
        dsp_host_sleep(500);
    }
}

static int command(struct dsp *dsp, uint32_t name, uint32_t channel, uint32_t value)
{
    const struct command out = {(uint16_t)name, (uint16_t)channel, value};
    return put(dsp, &out, sizeof(out), NULL, 0);
}

static struct dsp_channel *by_theirs(struct dsp *dsp, uint32_t number)
{
    struct dsp_channel *channel = dsp->first;
    while (channel && channel->theirs != number) {
        channel = channel->next;
    }
    return channel;
}

static void offer_buffer(struct dsp_channel *channel, uint32_t size, bool again)
{
    struct buffer *buffer = dsp_host_alloc(sizeof(*buffer));
    struct {struct command c; uint32_t size, id;} out;

    if (!buffer || !(buffer->data = dsp_host_alloc(size))) {
        if (buffer) {
            dsp_host_free(buffer, sizeof(*buffer));
        }
        return;
    }
    buffer->size = size;
    buffer->again = again;
    buffer->id = ++channel->ids;
    buffer->next = channel->here;
    channel->here = buffer;
    out.c = (struct command){INTENT, (uint16_t)channel->mine, 1};
    out.size = size;
    out.id = buffer->id;
    (void)put(channel->dsp, &out, sizeof(out), NULL, 0);
}

static void drop_buffers(struct buffer **list)
{
    for (struct buffer *buffer; (buffer = *list);) {
        *list = buffer->next;
        if (buffer->data) {
            dsp_host_free(buffer->data, buffer->size);
        }
        dsp_host_free(buffer, sizeof(*buffer));
    }
}

static void opened(struct dsp *dsp, uint32_t number, const char *name)
{
    struct dsp_channel *channel = by_theirs(dsp, number);
    const struct command head = {OPEN, 0, 0};
    struct command open = head;

    dsp_host_log("DSP %s: channel \"%s\"\n", dsp->config.name, name);
    if (channel || !(channel = dsp_host_alloc(sizeof(*channel)))) {
        return;
    }
    channel->dsp = dsp;
    channel->theirs = number;
    strlcpy(channel->name, name, sizeof(channel->name));
    if (!(channel->receive = dsp->config.offer(dsp->config.context, channel, name, &channel->receiver))) {
        dsp_host_free(channel, sizeof(*channel));       /* as Linux without a driver: it stays half open */
        return;
    }
    channel->mine = ++dsp->channels;
    channel->next = dsp->first;
    dsp->first = channel;
    (void)command(dsp, OPEN_ACK, number, 0);
    open.channel = (uint16_t)channel->mine;
    open.value = (uint32_t)strlen(name) + 1;
    (void)put(dsp, &open, sizeof(open), name, open.value);
}

static void read_at(const struct dsp *dsp, uint32_t offset, void *data, uint32_t size)
{
    const uint32_t ring = dsp->from_size, at = (dsp->ends[2] + offset) % ring, first = size < ring - at ? size : ring - at;
    memcpy(data, dsp->from + at, first);
    memcpy((uint8_t *)data + first, dsp->from, size - first);
}

static void read_done(struct dsp *dsp, uint32_t size)
{
    BARRIER();
    dsp->ends[2] = (dsp->ends[2] + ((size + 7) & ~7u)) % dsp->from_size;
    BARRIER();
}

/* One command of the DSP; false: it is not there yet, or nothing makes sense any more. The sending lock is held, except in a receiver. */
static bool take(struct dsp *dsp)
{
    const uint32_t head = dsp->ends[3], tail = dsp->ends[2], ring = dsp->from_size;
    uint32_t there, extra[2];
    struct command in;
    struct dsp_channel *channel;

    if (head >= ring || tail >= ring) {
        goto broken;
    }
    there = head >= tail ? head - tail : ring - tail + head;
    if (there < sizeof(in)) {
        return false;
    }
    ACQUIRE();
    read_at(dsp, 0, &in, sizeof(in));
    channel = by_theirs(dsp, in.channel);
    switch (in.command) {
    case VERSION_:
        read_done(dsp, sizeof(in));
        dsp->features = in.value & 1;   /* buffers can be used again */
        (void)command(dsp, VERSION_ACK, 1, dsp->features);
        return true;
    case VERSION_ACK:
        read_done(dsp, sizeof(in));
        dsp->talking = true;
        return true;
    case OPEN: {
        char name[NAME];
        if (!in.value || in.value > sizeof(name)) {
            goto broken;
        }
        if (there < sizeof(in) + in.value) {
            return false;
        }
        read_at(dsp, sizeof(in), name, in.value);
        name[in.value - 1] = 0;
        read_done(dsp, (uint32_t)sizeof(in) + in.value);
        opened(dsp, in.channel, name);
        return true;
    }
    case OPEN_ACK:                      /* this one is by our number */
        read_done(dsp, sizeof(in));
        for (channel = dsp->first; channel && channel->mine != in.channel;) {
            channel = channel->next;
        }
        if (channel && !channel->open) {
            channel->open = true;
            for (unsigned i = 0; i < 5; ++i) {
                offer_buffer(channel, 1024, true);
            }
        }
        return true;
    case CLOSE:
        read_done(dsp, sizeof(in));
        (void)command(dsp, CLOSE_ACK, in.channel, 0);
        if (channel) {                  /* it stays in the list: a sender may be holding it */
            channel->open = false;
            channel->theirs = ~0u;
            drop_buffers(&channel->here);
            drop_buffers(&channel->there);
        }
        return true;
    case INTENT: {
        uint32_t size;
        if (!in.value || in.value > ring / 8) {
            goto broken;
        }
        size = (uint32_t)sizeof(in) + in.value * 8;
        if (there < size) {
            return false;
        }
        for (uint32_t i = 0; channel && i < in.value; ++i) {
            struct buffer *buffer = dsp_host_alloc(sizeof(*buffer));
            if (!buffer) {
                break;
            }
            read_at(dsp, (uint32_t)sizeof(in) + i * 8, extra, 8);
            buffer->size = extra[0];
            buffer->id = extra[1];
            buffer->next = channel->there;
            channel->there = buffer;
        }
        read_done(dsp, size);
        return true;
    }
    case RX_DONE:
    case RX_DONE_W_REUSE:
        read_done(dsp, sizeof(in));
        for (struct buffer **link = channel ? &channel->there : NULL, *buffer; link && (buffer = *link); link = &buffer->next) {
            if (buffer->id == in.value) {
                buffer->busy = false;
                if (in.command == RX_DONE) {
                    *link = buffer->next;
                    dsp_host_free(buffer, sizeof(*buffer));
                }
                break;
            }
        }
        return true;
    case RX_INTENT_REQ:
        read_done(dsp, sizeof(in));
        if (channel) {
            const uint32_t before = channel->ids;
            if (in.value && in.value <= BUFFER_MAX) {
                offer_buffer(channel, in.value, false);
            }
            (void)command(dsp, RX_INTENT_REQ_ACK, channel->mine, channel->ids != before);
        }
        return true;
    case RX_INTENT_REQ_ACK:
        read_done(dsp, sizeof(in));
        if (channel) {
            channel->granted = in.value != 0;
            channel->answered = true;
        }
        return true;
    case TX_DATA:
    case TX_DATA_CONT: {
        struct buffer **link = channel ? &channel->here : NULL, *buffer = NULL;
        if (there < sizeof(in) + sizeof(extra)) {
            return false;
        }
        read_at(dsp, sizeof(in), extra, sizeof(extra));         /* bytes here, bytes still to come */
        if (extra[0] > ring - sizeof(in) - sizeof(extra)) {
            goto broken;
        }
        if (there < sizeof(in) + sizeof(extra) + extra[0]) {
            return false;
        }
        while (link && (buffer = *link) && buffer->id != in.value) {
            link = &buffer->next;
        }
        if (buffer && in.command == TX_DATA) {
            buffer->filled = 0;
        }
        if (buffer && extra[0] <= buffer->size - buffer->filled) {
            read_at(dsp, sizeof(in) + sizeof(extra), buffer->data + buffer->filled, extra[0]);
            buffer->filled += extra[0];
        } else {
            dsp_host_log("DSP %s: %u bytes for no buffer of channel %u\n", dsp->config.name, extra[0], in.channel);
            buffer = NULL;
        }
        read_done(dsp, (uint32_t)(sizeof(in) + sizeof(extra)) + extra[0]);
        if (buffer && !extra[1]) {
            const uint32_t id = buffer->id;
            const bool again = buffer->again;
            if (!again) {
                *link = buffer->next;
            }
            dsp_host_unlock_sending(dsp->host);
            channel->receive(channel->receiver, channel, buffer->data, buffer->filled);
            dsp_host_lock_sending(dsp->host);
            if (!again) {
                dsp_host_free(buffer->data, buffer->size);
                dsp_host_free(buffer, sizeof(*buffer));
            }
            (void)command(dsp, again ? RX_DONE_W_REUSE : RX_DONE, channel->mine, id);
        }
        return true;
    }
    case CLOSE_ACK:
        read_done(dsp, sizeof(in));
        return true;
    case READ_NOTIF:                    /* it waits for room */
        read_done(dsp, sizeof(in));
        dsp_host_ring(dsp->host, DSP_SIGNAL_GLINK);
        return true;
    case SIGNALS:
        read_done(dsp, sizeof(in));
        return true;
    }
broken:
    dsp->broken = true;
    dsp_host_log("DSP %s: the ring makes no sense at %u..%u of %u\n", dsp->config.name, tail, head, ring);
    return false;
}

struct dsp *dsp_create(struct dsp_memory *memory, const struct dsp_config *config, void *host)
{
    struct dsp *dsp = dsp_host_alloc(sizeof(*dsp));
    uint32_t size = 0;

    if (!dsp) {
        return NULL;
    }
    dsp->config = *config;
    dsp->memory = memory;
    dsp->host = host;
    if (dsp_memory_alloc(memory, config->processor, config->smp2p_out, sizeof(*dsp->out))
        || !(dsp->out = dsp_memory_get(memory, config->processor, config->smp2p_out, &size)) || size < sizeof(*dsp->out)
        || dsp_memory_alloc(memory, config->processor, GLINK_ENDS, 32)
        || !(dsp->ends = dsp_memory_get(memory, config->processor, GLINK_ENDS, &size)) || size < 16
        || dsp_memory_alloc(memory, config->processor, GLINK_TO_DSP, GLINK_ROOM)
        || !(dsp->to = dsp_memory_get(memory, config->processor, GLINK_TO_DSP, &dsp->to_size)) || dsp->to_size < 64 || (dsp->to_size & 7)) {
        dsp_host_free(dsp, sizeof(*dsp));
        return NULL;
    }
    memset(dsp->out, 0, sizeof(*dsp->out));
    dsp->out->magic = SMP2P;
    dsp->out->to = (uint16_t)config->processor;
    dsp->out->room = 16;
    dsp->out->used = 1;
    strlcpy(dsp->out->entry[0].name, "master-kernel", sizeof(dsp->out->entry[0].name));
    BARRIER();
    dsp->out->version_features = SMP2P_VERSION | SSR_ACK << 8;
    BARRIER();
    dsp_host_ring(host, DSP_SIGNAL_SMP2P);
    dsp->ends[1] = 0;                   /* our end of each ring */
    dsp->ends[2] = 0;
    dsp_host_lock_sending(host);
    (void)command(dsp, VERSION_, 1, 1);
    dsp_host_unlock_sending(host);
    return dsp;
}

static bool look_at_signals(struct dsp *dsp)
{
    struct signals *in = dsp->in, *out = dsp->out;
    uint32_t size, value = 0;
    bool news = false;

    if (!in) {                          /* the DSP makes it when it starts */
        in = dsp_memory_get(dsp->memory, dsp->config.processor, dsp->config.smp2p_in, &size);
        if (!in || size < sizeof(*in)) {
            return false;
        }
        dsp->in = in;
    }
    ACQUIRE();
    if (in->magic != SMP2P || (in->version_features & 0xff) != SMP2P_VERSION) {
        return false;
    }
    if (!dsp->negotiated) {
        out->version_features = SMP2P_VERSION | ((out->version_features & in->version_features) & ~0xffu);
        dsp->negotiated = news = true;
    }
    if ((out->version_features >> 8 & SSR_ACK) && !(in->flags & RESTARTED) != !(out->flags & RESTART_SEEN)) {
        out->flags ^= RESTART_SEEN;
        news = true;
    }
    if (news) {
        BARRIER();
        dsp_host_ring(dsp->host, DSP_SIGNAL_SMP2P);
    }
    for (unsigned i = 0; i < in->used && i < 16; ++i) {
        if (!strncmp(in->entry[i].name, "slave-kernel", sizeof(in->entry[i].name))) {
            value = in->entry[i].value;
        }
    }
    if (value != dsp->value) {
        dsp_host_log("DSP %s: signals %x\n", dsp->config.name, value);
        dsp->value = value;
        news = true;
    }
    return news;
}

bool dsp_poll(struct dsp *dsp)
{
    bool news = look_at_signals(dsp);

    if (dsp->broken) {
        return news;
    }
    if (!dsp->from) {
        uint32_t size = 0;
        uint8_t *from = dsp->ends[3] ? dsp_memory_get(dsp->memory, dsp->config.processor, GLINK_FROM_DSP, &size) : NULL;
        if (!from || size < 64 || (size & 7)) {
            return news;
        }
        dsp->from_size = size;
        dsp->from = from;
    }
    dsp_host_lock_sending(dsp->host);
    for (unsigned i = 0; i < 64 && dsp->ends[2] != dsp->ends[3] && take(dsp); ++i) {
        news = true;
    }
    dsp_host_unlock_sending(dsp->host);
    return news;
}

uint32_t dsp_signals(const struct dsp *dsp)
{
    return dsp->value;
}

bool dsp_channel_open(const struct dsp_channel *channel)
{
    return channel->open;
}

int dsp_send(struct dsp_channel *channel, const void *data, uint32_t size)
{
    struct dsp *dsp = channel->dsp;
    int error = ETIMEDOUT;
    bool asked = false;

    dsp_host_lock_sending(dsp->host);
    for (unsigned tries = 0; tries < 2000; ++tries) {
        struct buffer *best = NULL;
        if (!channel->open || dsp->broken) {
            error = ENOTCONN;
            break;
        }
        for (struct buffer *buffer = channel->there; buffer; buffer = buffer->next) {
            if (!buffer->busy && buffer->size >= size && (!best || buffer->size < best->size)) {
                best = buffer;
            }
        }
        if (best) {
            const uint32_t id = best->id, piece = dsp->to_size / 2;
            best->busy = true;
            error = 0;
            for (uint32_t done = 0; !error && (done < size || !done); done += piece) {
                const uint32_t now = size - done < piece ? size - done : piece;
                const struct {struct command c; uint32_t now, left;} head = {
                    {done ? TX_DATA_CONT : TX_DATA, (uint16_t)channel->mine, id}, now, size - done - now};
                error = put(dsp, &head, sizeof(head), (const uint8_t *)data + done, now);
            }
            break;
        }
        if (!asked) {
            asked = true;
            channel->answered = false;
            if ((error = command(dsp, RX_INTENT_REQ, channel->mine, size))) {
                break;
            }
            error = ETIMEDOUT;
        } else if (channel->answered && !channel->granted) {
            error = ENOBUFS;
            break;
        }
        dsp_host_unlock_sending(dsp->host);
        dsp_host_sleep(500);
        dsp_host_lock_sending(dsp->host);
    }
    dsp_host_unlock_sending(dsp->host);
    return error;
}
