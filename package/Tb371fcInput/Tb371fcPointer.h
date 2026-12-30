/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef TB371FC_POINTER_H
#define TB371FC_POINTER_H
/* Fingers on the panel as the reports of an absolute pointer. macOS has no touch interface, so a finger is a mouse there:
 *   one finger: the pointer goes to it, a tap clicks, a stroke drags;
 *   two fingers: a stroke scrolls (the content follows the fingers), a tap is the right button.
 * The left button waits a moment for a second finger, so that a scroll does not begin with a click.
 * Plain C without a clock of its own; the caller calls at every change and, while it returns busy, every few milliseconds. */
#include <stdint.h>

#define TB371FC_POINTER_MAX 32767          /* both axes */
#define TB371FC_POINTER_SETTLE_MS 45       /* the left button waits this long for a second finger */
#define TB371FC_POINTER_CLICK_MS 35        /* a tap holds its button this long */
#define TB371FC_POINTER_TAP_MS 300         /* two fingers up within this time without a stroke: right button */
#define TB371FC_POINTER_SLOP 12            /* pixels: less is no stroke */
#define TB371FC_POINTER_WHEEL 14           /* pixels a wheel step */
#define TB371FC_POINTER_WIDTH 2944
#define TB371FC_POINTER_HEIGHT 1840

typedef struct {
    uint8_t buttons;                       /* bit 0 left, bit 1 right */
    int8_t wheel, pan;
    uint16_t x, y;
} Tb371fcPointerReport;

enum {Tb371fcPointerIdle, Tb371fcPointerSettle, Tb371fcPointerDrag, Tb371fcPointerTwo, Tb371fcPointerRest};
typedef struct {
    uint8_t state, moved, click;           /* click: the button of a tap that is still to be let go */
    uint64_t since, release;
    int32_t startX, startY, lastX, lastY, restX, restY;
    Tb371fcPointerReport sent;
} Tb371fcPointer;

static inline int32_t tb371fc_pointer_px(int32_t units, int32_t size) {return units * size / (TB371FC_POINTER_MAX + 1);}
static inline int32_t tb371fc_pointer_abs(int32_t v) {return v < 0 ? -v : v;}

static inline int tb371fc_pointer_stroke(const Tb371fcPointer *p, int32_t x, int32_t y)
{
    return tb371fc_pointer_abs(tb371fc_pointer_px(x - p->startX, TB371FC_POINTER_WIDTH)) > TB371FC_POINTER_SLOP ||
        tb371fc_pointer_abs(tb371fc_pointer_px(y - p->startY, TB371FC_POINTER_HEIGHT)) > TB371FC_POINTER_SLOP;
}
/* Whole wheel steps of a distance in units; what is left stays in *rest. */
static inline int8_t tb371fc_pointer_steps(int32_t *rest, int32_t units, int32_t size)
{
    const int32_t step = TB371FC_POINTER_WHEEL * (TB371FC_POINTER_MAX + 1) / size;
    int32_t steps;
    *rest += units;
    steps = *rest / step;
    if (steps > 127) steps = 127;
    if (steps < -127) steps = -127;
    *rest -= steps * step;
    return (int8_t)steps;
}

/* count fingers at xs/ys (0..TB371FC_POINTER_MAX, oldest first). Returns bit 0: send *report; bit 1: busy, call again soon. */
static inline int tb371fc_pointer_step(Tb371fcPointer *p, unsigned count, const int32_t *xs, const int32_t *ys, uint64_t now,
                                       Tb371fcPointerReport *report)
{
    Tb371fcPointerReport next = p->sent;
    int busy = 0;
    next.wheel = next.pan = 0;
    if (p->click && (now >= p->release || count)) {next.buttons = 0; p->click = 0;}
    switch (p->state) {
    case Tb371fcPointerIdle:
        if (!count) break;
        p->startX = p->lastX = xs[0]; p->startY = p->lastY = ys[0];
        p->since = now; p->moved = 0; p->restX = p->restY = 0;
        next.x = (uint16_t)xs[0]; next.y = (uint16_t)ys[0];
        p->state = count > 1 ? Tb371fcPointerTwo : Tb371fcPointerSettle;
        if (count > 1) {p->startX = p->lastX = (xs[0] + xs[1]) / 2; p->startY = p->lastY = (ys[0] + ys[1]) / 2;}
        break;
    case Tb371fcPointerSettle:
        if (count > 1) {
            p->startX = p->lastX = (xs[0] + xs[1]) / 2; p->startY = p->lastY = (ys[0] + ys[1]) / 2;
            p->since = now; p->state = Tb371fcPointerTwo;
        } else if (!count) {
            next.buttons = 1; p->click = 1; p->release = now + TB371FC_POINTER_CLICK_MS; p->state = Tb371fcPointerIdle;
        } else if (now - p->since >= TB371FC_POINTER_SETTLE_MS || tb371fc_pointer_stroke(p, xs[0], ys[0])) {
            next.buttons = 1; p->state = Tb371fcPointerDrag;       /* pressed where the finger came down */
        }
        break;
    case Tb371fcPointerDrag:
        if (!count) {next.buttons = 0; p->state = Tb371fcPointerIdle; break;}
        if (p->moved || tb371fc_pointer_stroke(p, xs[0], ys[0])) {
            p->moved = 1; next.x = (uint16_t)xs[0]; next.y = (uint16_t)ys[0];
        }
        break;
    case Tb371fcPointerTwo:
        if (count > 1) {
            const int32_t x = (xs[0] + xs[1]) / 2, y = (ys[0] + ys[1]) / 2;
            if (!p->moved && !tb371fc_pointer_stroke(p, x, y)) break;
            p->moved = 1;
            next.wheel = (int8_t)-tb371fc_pointer_steps(&p->restY, y - p->lastY, TB371FC_POINTER_HEIGHT);
            next.pan = (int8_t)-tb371fc_pointer_steps(&p->restX, x - p->lastX, TB371FC_POINTER_WIDTH);
            p->lastX = x; p->lastY = y;
            break;
        }
        if (!p->moved && now - p->since <= TB371FC_POINTER_TAP_MS) {
            next.buttons = 2; p->click = 1; p->release = now + TB371FC_POINTER_CLICK_MS;
        }
        p->state = count ? Tb371fcPointerRest : Tb371fcPointerIdle;
        break;
    default:                                                        /* the last finger of two: wait until it is up */
        if (!count) p->state = Tb371fcPointerIdle;
        break;
    }
    busy = p->click || p->state != Tb371fcPointerIdle;
    if (next.buttons == p->sent.buttons && next.x == p->sent.x && next.y == p->sent.y && !next.wheel && !next.pan)
        return busy << 1;
    *report = p->sent = next;
    return 1 | busy << 1;
}
#endif
