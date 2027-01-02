/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* See Hub.h. The numbers: af_qrtr.c and ns.c of Linux 7.3, qmi-service-ssc.json of libqmi, the .proto files of libssc; the hall sensor's
 * answer as tb371fc-mainline has it from the tablet. */
#include "Hub.h"
#include <errno.h>
#include <string.h>

enum {
    US = 1, OUR_PORT = 0x4000, HEAD = 32, CONTROL_SIZE = 20,
    DATA = 1, HELLO = 2, NEW_SERVER = 4, DEL_SERVER = 5, RESUME = 7,
    SERVICE = 400, REQUEST = 0, INDICATION = 4, CONTROL = 0x20, REPORT = 0x21, LARGE_REPORT = 0x22,
    FIND = 512, ON_CHANGE = 514, FOUND = 768, HALL = 770,
};
#define CONTROL_PORT 0xfffffffeu
#define ANYONE 0xffffffffu
#define LOOKUP 0xababababababababull                    /* both halves of the id of the sensor that finds the others */

static uint32_t word(const uint8_t *p) {return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;}
static uint16_t half(const uint8_t *p) {return (uint16_t)(p[0] | p[1] << 8);}

static int post(struct hub *hub, uint32_t type, uint32_t from, uint32_t node, uint32_t port, const void *data, uint32_t size)
{
    uint8_t message[512] = {0};
    const uint32_t head[] = {1, type, US, from, 0, size, node, port};       /* version, ..., nothing to confirm */
    const uint32_t padded = (size + 3) & ~3u;
    if (padded > sizeof(message) - HEAD) {
        return EMSGSIZE;
    }
    memcpy(message, head, HEAD);
    memcpy(message + HEAD, data, size);
    return hub->send(message, HEAD + padded);
}

/* ---- protobuf ---- */
struct out {uint8_t bytes[256]; uint32_t size;};
static void put(struct out *o, const void *p, uint32_t n)
{
    if (n <= sizeof(o->bytes) - o->size) {              /* all that is built here is far smaller */
        memcpy(o->bytes + o->size, p, n);
        o->size += n;
    }
}
static void put_number(struct out *o, uint8_t field, uint8_t value)
{
    const uint8_t b[] = {(uint8_t)(field << 3), value};
    put(o, b, 2);
}
static void put_bytes(struct out *o, uint8_t field, const void *p, uint32_t n)      /* n < 128: one byte of length */
{
    const uint8_t b[] = {(uint8_t)(field << 3 | 2), (uint8_t)n};
    put(o, b, 2);
    put(o, p, n);
}

struct in {const uint8_t *at, *end;};
struct value {uint32_t field, type; uint64_t number; struct in bytes;};
static bool varint(struct in *in, uint64_t *value)
{
    *value = 0;
    for (unsigned shift = 0; shift < 64 && in->at < in->end; shift += 7) {
        const uint8_t b = *in->at++;
        if (shift == 63 && b > 1) return false;
        *value |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) {
            return true;
        }
    }
    return false;
}
static bool next(struct in *in, struct value *v)
{
    uint64_t key, n;
    memset(v, 0, sizeof(*v));
    if (!varint(in, &key) || key < 8 || key > UINT32_MAX) {
        return false;
    }
    v->field = (uint32_t)(key >> 3);
    v->type = key & 7;
    switch (v->type) {
    case 0: return varint(in, &v->number);
    case 1: n = 8; break;
    case 5: n = 4; break;
    case 2: if (varint(in, &n)) {break;} return false;
    default: return false;
    }
    if (n > (uint64_t)(in->end - in->at)) {
        return false;
    }
    if (v->type == 2) {
        v->bytes = (struct in){in->at, in->at + n};
    } else {
        for (unsigned i = 0; i < n; ++i) {
            v->number |= (uint64_t)in->at[i] << (8 * i);
        }
    }
    in->at += n;
    return true;
}
static void read_id(struct in in, uint64_t id[2])
{
    struct value v;
    id[0] = id[1] = 0;
    while (next(&in, &v)) {
        if (v.field == 1 || v.field == 2) {
            id[v.field - 1] = v.number;
        }
    }
}

/* ---- requests ---- */
static int request(struct hub *hub, const uint64_t id[2], uint32_t what, const struct out *payload)
{
    struct out uid = {.size = 0}, how = uid, body = uid, all = uid, q = uid;
    uint8_t b[9];
    for (uint8_t i = 0; i < 2; ++i) {
        b[0] = (uint8_t)((i + 1) << 3 | 1);
        memcpy(b + 1, &id[i], 8);
        put(&uid, b, 9);
    }
    put_number(&how, 1, 1);                             /* for the application processor, */
    put_number(&how, 2, 0);                             /* also when it sleeps */
    put_bytes(&body, 2, payload->bytes, payload->size);
    put_bytes(&all, 1, uid.bytes, uid.size);
    b[0] = 2 << 3 | 5;
    memcpy(b + 1, &what, 4);
    put(&all, b, 5);
    put_bytes(&all, 3, how.bytes, how.size);
    put_bytes(&all, 4, body.bytes, body.size);

    if (!++hub->transaction) {
        ++hub->transaction;
    }
    const uint16_t t = hub->transaction, tlvs = (uint16_t)(5 + all.size + 4);
    const uint8_t head[] = {REQUEST, (uint8_t)t, (uint8_t)(t >> 8), CONTROL, 0, (uint8_t)tlvs, (uint8_t)(tlvs >> 8),
                            1, (uint8_t)(all.size + 2), (uint8_t)((all.size + 2) >> 8), (uint8_t)all.size, (uint8_t)(all.size >> 8)};
    const uint8_t tail[] = {0x10, 1, 0, 1};             /* the reports as "large" indications */
    put(&q, head, sizeof(head));
    put(&q, all.bytes, all.size);
    put(&q, tail, sizeof(tail));
    return post(hub, DATA, OUR_PORT, hub->node, hub->port, q.bytes, q.size);
}

int hub_ask(struct hub *hub)
{
    static const uint64_t lookup[2] = {LOOKUP, LOOKUP};
    struct out wanted = {.size = 0};
    if (!hub->port || hub->found) {
        return 0;
    }
    put_bytes(&wanted, 1, "hall", 4);
    put_number(&wanted, 2, 1);                          /* and tell when that changes */
    put_number(&wanted, 3, 1);                          /* only the default one */
    return request(hub, lookup, FIND, &wanted);
}

int hub_hello(struct hub *hub)
{
    const uint32_t hello[CONTROL_SIZE / 4] = {HELLO};
    return post(hub, HELLO, CONTROL_PORT, ANYONE, CONTROL_PORT, hello, sizeof(hello));
}

/* ---- answers ---- */
static int event(struct hub *hub, const uint64_t id[2], uint32_t what, struct in payload)
{
    struct value v;
    if (what == FOUND && id[0] == LOOKUP && id[1] == LOOKUP) {
        bool hall = false, any = false;
        uint64_t found[2] = {0, 0};
        while (next(&payload, &v)) {
            if (v.field == 1 && v.type == 2) {
                hall = v.bytes.end - v.bytes.at == 4 && !memcmp(v.bytes.at, "hall", 4);
            } else if (v.field == 2 && v.type == 2 && !any) {
                read_id(v.bytes, found);
                any = found[0] || found[1];
            }
        }
        if (!hall || !any || (hub->found && !memcmp(found, hub->hall, sizeof(found)))) {
            return 0;
        }
        const struct out nothing = {.size = 0};
        const int error = request(hub, found, ON_CHANGE, &nothing);
        hub->found = !error;                            /* hub_ask retries a failed subscription */
        if (!error) memcpy(hub->hall, found, sizeof(found));
        return error;
    }
    if (what == HALL && hub->found && !memcmp(id, hub->hall, sizeof(hub->hall))) {
        bool said = false, closed = false;
        uint64_t settled = 0;
        while (payload.at != payload.end) {
            if (!next(&payload, &v)) return EBADMSG;
            if (v.field == 1) {
                if (v.type != 0 || v.number > 1) return EBADMSG;
                said = true;
                closed = v.number == 1;                 /* a magnet is near */
            } else if (v.field == 2) {
                if (v.type != 0) return EBADMSG;
                settled = v.number;                     /* 0: from before the part had settled */
            }
        }
        if (said && settled && (!hub->known || closed != hub->closed)) {
            hub->known = true;
            hub->closed = closed;
            hub->cover(closed);
        }
    }
    return 0;
}

static int report(struct hub *hub, struct in in)
{
    struct value v, w;
    uint64_t id[2] = {0, 0};
    int error = 0;
    while (!error && next(&in, &v)) {
        if (v.field == 1) {
            read_id(v.bytes, id);
        } else if (v.field == 2) {
            struct in payload = {0, 0};
            uint32_t what = 0;
            while (next(&v.bytes, &w)) {
                if (w.field == 1) {
                    what = (uint32_t)w.number;
                } else if (w.field == 3) {
                    payload = w.bytes;
                }
            }
            error = event(hub, id, what, payload);
        }
    }
    return error;
}

static int qmi(struct hub *hub, const uint8_t *p, size_t size)
{
    if (size < 7 || half(p + 5) > size - 7) {
        return EBADMSG;
    }
    const uint16_t what = half(p + 3);
    const uint8_t *const end = p + 7 + half(p + 5);
    const uint8_t kind = p[0];
    for (p += 7; end - p >= 3 && half(p + 1) <= end - p - 3; p += 3 + half(p + 1)) {
        const uint32_t n = half(p + 1);
        if (*p != 2 || n < 2) {
            continue;
        }
        if (kind == INDICATION && (what == REPORT || what == LARGE_REPORT) && half(p + 3) <= n - 2) {
            return report(hub, (struct in){p + 5, p + 5 + half(p + 3)});
        }
        if (what == CONTROL && half(p + 3)) {
            hub->found = false;                         /* refused: hub_ask() begins again */
        }
    }
    return 0;
}

int hub_receive(struct hub *hub, const void *message, size_t size)
{
    const uint8_t *p = message;
    uint32_t type, from_node, from_port, to_node, to_port, length, head;
    bool confirm;
    if (size >= HEAD && p[0] == 1) {
        type = word(p + 4); from_node = word(p + 8); from_port = word(p + 12); confirm = word(p + 16);
        length = word(p + 20); to_node = word(p + 24); to_port = word(p + 28); head = HEAD;
    } else if (size >= 16 && p[0] == 3) {
        type = p[1]; confirm = p[2] & 1; head = 16 + p[3]; length = word(p + 4);
        from_node = half(p + 8); from_port = half(p + 10); to_node = half(p + 12); to_port = half(p + 14);
        from_port = from_port == 0xfffe ? CONTROL_PORT : from_port;
        to_port = to_port == 0xfffe ? CONTROL_PORT : to_port;
    } else {
        return EBADMSG;
    }
    if (head > size || !length || length > size - head) {
        return EBADMSG;
    }
    p += head;
    int error = 0;
    if (type != DATA) {
        if (length < CONTROL_SIZE) {
            return EBADMSG;
        }
        const uint32_t service = word(p + 4), node = word(p + 12), port = word(p + 16);
        if (type == HELLO && !hub->greeted) {
            hub->greeted = true;
            error = hub_hello(hub);
        } else if (type == NEW_SERVER && service == SERVICE) {
            hub->node = node;
            hub->port = port;
            hub->found = false;
            error = hub_ask(hub);
        } else if (type == DEL_SERVER && node == hub->node && port == hub->port) {
            hub->port = 0;
            hub->found = hub->known = false;
            if (hub->closed) {                          /* nobody would tell when it opens */
                hub->closed = false;
                hub->cover(false);
            }
        }
    } else if (to_port == OUR_PORT && hub->port && from_node == hub->node && from_port == hub->port) {
        error = qmi(hub, p, length);
    }
    if (confirm) {                                      /* it stops after ten without this */
        const uint32_t resume[CONTROL_SIZE / 4] = {RESUME, to_node, to_port};
        const int failed = post(hub, RESUME, to_port, from_node, from_port, resume, sizeof(resume));
        error = error ? error : failed;
    }
    return error;
}
