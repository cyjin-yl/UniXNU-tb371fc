/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef TB371FC_TOUCHPAD_H
#define TB371FC_TOUCHPAD_H
/* The touchpad of the keyboard cover as a relative pointer. The pad reports contacts like a Windows precision touchpad; macOS reads those only
 * from Apple's own pads, so the fingers become here what its trackpads do:
 *   one finger moves, a tap clicks; two fingers scroll, with a run-out after a quick stroke, and a two-finger tap is the right button;
 *   the pad's own button is the left one, with two fingers on the pad the right one;
 *   a stroke of three or more fingers is reported as a direction.
 * Plain C without a clock of its own; units are the pad's, 31.4 a millimetre. The caller calls at every report and, while it returns busy,
 * every TB371FC_TOUCHPAD_TICK_MS with the last contacts. */
#include <stddef.h>
#include <stdint.h>

#define TB371FC_TOUCHPAD_REPORT 3          /* the cover's report number */
#define TB371FC_TOUCHPAD_CONTACTS 5
#define TB371FC_TOUCHPAD_DPI 797
#define TB371FC_TOUCHPAD_TICK_MS 8
#define TB371FC_TOUCHPAD_SLOP 30           /* less is no stroke */
#define TB371FC_TOUCHPAD_TAP_MS 220
#define TB371FC_TOUCHPAD_CLICK_MS 30       /* a tap holds its button this long */
#define TB371FC_TOUCHPAD_REST_MS 120       /* the finger left over from a scroll does not move the pointer so long */
#define TB371FC_TOUCHPAD_SWIPE 350
#define TB371FC_TOUCHPAD_SILENCE_MS 40     /* a finger that was silent so long and is then JUMP away was lifted in between */
#define TB371FC_TOUCHPAD_JUMP 120
#define TB371FC_TOUCHPAD_FASTEST 50        /* units a millisecond, 1.6 m/s: no finger is faster, such a frame moves nothing */

typedef struct {uint8_t id; uint16_t x, y;} Tb371fcTouchpadContact;
typedef struct {
    uint8_t button, count;
    uint16_t scan;                         /* the pad's clock, 100 us */
    Tb371fcTouchpadContact contacts[TB371FC_TOUCHPAD_CONTACTS];
} Tb371fcTouchpadFrame;
/* What came from the pad, without any position: to find out why a pointer jumps. */
typedef struct {
    uint32_t frames, repeated, late;       /* with the clock of the frame before, or an earlier one (dropped) */
    uint32_t fingers, gaps, returns;       /* first fingers; fingers that came back elsewhere after a silence; turns on the spot in full motion */
    uint32_t longest, farthest;            /* ms between two frames of one finger; units between them */
    uint32_t jumps, zeros, clock;          /* impossible distances; of them to or from an edge at 0; the pad's clock in the last one */
} Tb371fcTouchpadCount;
typedef struct {
    uint8_t buttons;                       /* bit 0 left, bit 1 right */
    uint8_t swipe;                         /* once a stroke of three fingers: 1 up, 2 down, 3 left, 4 right */
    int16_t dx, dy, wheel, pan;
} Tb371fcTouchpadReport;
typedef struct {
    Tb371fcTouchpadFrame last;
    uint8_t most, moved, pressed, latched, click, swiped, buttons;
    uint64_t down, release, rest, then;
    int32_t sumX, sumY;
    int32_t speedX, speedY;                /* of a scroll, 1/256 unit a millisecond; what runs out after it */
    int32_t partX, partY;
    int32_t wayX, wayY;
    uint64_t heard;
    uint32_t silence;                      /* before the frame that is being handled */
    uint8_t running, known;
    /* Of every contact number: where an impossible frame said it is, and the silence before that. `last` keeps the place before. */
    struct {uint8_t set; uint16_t x, y; uint32_t silence;} doubt[16];
    Tb371fcTouchpadCount count;
} Tb371fcTouchpad;

/* Report 3: buttons and contact count, scan time, then five times {tip, confidence, id}, x, y. Returns 0 for anything else. */
static inline int tb371fc_touchpad_decode(const uint8_t *report, size_t length, Tb371fcTouchpadFrame *frame)
{
    unsigned i;
    if (length < 4u + 5u * TB371FC_TOUCHPAD_CONTACTS || report[0] != TB371FC_TOUCHPAD_REPORT) return 0;
    frame->button = (report[1] & 3) != 0;
    frame->count = 0;
    frame->scan = (uint16_t)(report[2] | report[3] << 8);
    for (i = 0; i < TB371FC_TOUCHPAD_CONTACTS; ++i) {
        const uint8_t *c = report + 4 + 5 * i;
        if ((c[0] & 3) != 3) continue;     /* up, or a palm */
        frame->contacts[frame->count].id = c[0] >> 4;
        frame->contacts[frame->count].x = (uint16_t)(c[1] | c[2] << 8);
        frame->contacts[frame->count++].y = (uint16_t)(c[3] | c[4] << 8);
    }
    return 1;
}
/* Whether a frame that came from the pad is newer than the one before. A second read of a report moves nothing back. */
static inline int tb371fc_touchpad_fresh(Tb371fcTouchpad *p, const Tb371fcTouchpadFrame *frame, uint64_t now)
{
    const uint16_t ahead = (uint16_t)(frame->scan - p->last.scan);
    ++p->count.frames;
    const uint64_t quiet = now - p->heard;
    if (p->known && quiet < 1000) {
        if (!ahead) ++p->count.repeated;                       /* counted only: the cover of this tablet does not fill in its clock */
        if (ahead >= 0x8000) {++p->count.late; p->known = 0; return 0;}        /* never two in a row: the pad may start its clock again */
    }
    p->known = 1;
    p->silence = (uint32_t)(quiet > 100000 ? 100000 : quiet ? quiet : 1);  /* 0: no frame, only time went on */
    p->heard = now;
    return 1;
}
static inline int32_t tb371fc_touchpad_abs(int32_t v) {return v < 0 ? -v : v;}
static inline int32_t tb371fc_touchpad_whole(int32_t *part)
{
    const int32_t whole = *part / 256;
    *part -= whole * 256;
    return whole;
}

/* Returns bit 0: send *report; bit 1: busy, call again soon. */
static inline int tb371fc_touchpad_step(Tb371fcTouchpad *p, const Tb371fcTouchpadFrame *frame, uint64_t now, Tb371fcTouchpadReport *report)
{
    const uint8_t before = p->last.count, count = frame->count;
    Tb371fcTouchpadReport next = {0};
    int32_t dx = 0, dy = 0, farthest = -1, passed = (int32_t)(now - p->then);
    unsigned i, j, same = 0;
    const uint32_t passedSilence = p->silence;
    Tb371fcTouchpadFrame keep = *frame;
    uint16_t down = 0;
    p->silence = 0;
    next.buttons = p->buttons;
    if (passed < 1) passed = 1;
    if (passed > 100) passed = 100;
    p->then = now;
    if (p->click && (now >= p->release || count)) {next.buttons = 0; p->click = 0;}
    if (count && !before) {                                    /* the first finger */
        ++p->count.fingers;
        p->down = now; p->most = p->moved = p->swiped = p->running = p->pressed = 0;
        p->sumX = p->sumY = p->speedX = p->speedY = p->partX = p->partY = 0;
    }
    if (count > p->most) {p->most = count; p->sumX = p->sumY = 0;}
    for (i = 0; i < count; ++i) down |= (uint16_t)(1u << (frame->contacts[i].id & 15));
    for (i = 0; i < 16; ++i) if (!(down >> i & 1)) p->doubt[i].set = 0;
    for (i = 0; i < count; ++i)
        for (j = 0; j < before; ++j) {
            int32_t x, y, far;
            const unsigned id = frame->contacts[i].id & 15;
            uint32_t silence = passedSilence;
            if (frame->contacts[i].id != p->last.contacts[j].id) continue;
            if (!silence) {keep.contacts[i] = p->last.contacts[j]; continue;}      /* a tick between reports brings no new place */
            if (p->doubt[id].set) {
                /* Two frames in a row say the same: the finger is there. Go on from here, without the way to it. */
                const int32_t again = tb371fc_touchpad_abs((int32_t)frame->contacts[i].x - p->doubt[id].x) +
                                      tb371fc_touchpad_abs((int32_t)frame->contacts[i].y - p->doubt[id].y);
                const int32_t from = tb371fc_touchpad_abs((int32_t)frame->contacts[i].x - p->last.contacts[j].x) +
                                     tb371fc_touchpad_abs((int32_t)frame->contacts[i].y - p->last.contacts[j].y);
                p->doubt[id].set = 0;
                if (again < from) continue;
                silence += p->doubt[id].silence;
            }
            x = (int32_t)frame->contacts[i].x - p->last.contacts[j].x;
            y = (int32_t)frame->contacts[i].y - p->last.contacts[j].y;
            far = tb371fc_touchpad_abs(x) + tb371fc_touchpad_abs(y);
            if (silence > p->count.longest) p->count.longest = silence;
            if ((uint32_t)far > p->count.farthest) p->count.farthest = (uint32_t)far;
            if ((uint32_t)far > TB371FC_TOUCHPAD_FASTEST * (silence < 8 ? 8 : silence > 60 ? 60 : silence)) {
                ++p->count.jumps; p->count.clock = frame->scan;
                p->count.zeros += !frame->contacts[i].x || !frame->contacts[i].y || !p->last.contacts[j].x || !p->last.contacts[j].y;
                p->doubt[id].set = 1; p->doubt[id].silence = silence;
                p->doubt[id].x = frame->contacts[i].x; p->doubt[id].y = frame->contacts[i].y;
                keep.contacts[i] = p->last.contacts[j];        /* the next frame is measured from the last place that was possible */
                continue;
            }
            if (silence > TB371FC_TOUCHPAD_SILENCE_MS && far > TB371FC_TOUCHPAD_JUMP) {++p->count.gaps; continue;}
            if (frame->button) {                               /* one finger holds the button, the other one draws */
                if (far > farthest) {farthest = far; dx = x; dy = y;}
            } else {dx += x; dy += y;}
            ++same;
        }
    if (same && !frame->button) {dx /= (int32_t)same; dy /= (int32_t)same;}
    p->sumX += dx; p->sumY += dy;
    if (same == 1 && count == 1) {
        if (dx * p->wayX + dy * p->wayY < -900) ++p->count.returns;
        p->wayX = dx; p->wayY = dy;
    }

    if (frame->button != p->latched) {
        p->latched = frame->button;
        next.buttons = frame->button ? (count >= 2 ? 2 : 1) : 0;
        p->pressed = 1;
    }
    if (!p->moved && (tb371fc_touchpad_abs(p->sumX) > TB371FC_TOUCHPAD_SLOP || tb371fc_touchpad_abs(p->sumY) > TB371FC_TOUCHPAD_SLOP)) {
        p->moved = 1;
        dx = dy = 0;                                           /* not a jump of the whole slop */
    }
    if (count && p->moved) {
        if (p->latched || (count == 1 && now >= p->rest)) {
            next.dx = (int16_t)dx; next.dy = (int16_t)dy;
        } else if (count == 2 && p->most == 2) {
            next.wheel = (int16_t)-dy; next.pan = (int16_t)-dx;
            p->speedX += (dx * 256 / passed - p->speedX) * 3 / 8;
            p->speedY += (dy * 256 / passed - p->speedY) * 3 / 8;
        } else if (count >= 3 && !p->swiped) {
            const int32_t ax = tb371fc_touchpad_abs(p->sumX), ay = tb371fc_touchpad_abs(p->sumY);
            if (ax > TB371FC_TOUCHPAD_SWIPE || ay > TB371FC_TOUCHPAD_SWIPE) {
                next.swipe = ay > ax ? (p->sumY < 0 ? 1 : 2) : (p->sumX < 0 ? 3 : 4);
                p->swiped = 1;
            }
        }
    }
    if (count < 2 && before == 2 && p->most == 2 && p->moved && !p->latched) {
        /* half a unit a millisecond: 16 mm a second */
        p->running = tb371fc_touchpad_abs(p->speedX) + tb371fc_touchpad_abs(p->speedY) > 128;
        p->partX = p->partY = 0;
    }
    if (count && count < before) p->rest = now + TB371FC_TOUCHPAD_REST_MS;
    if (!count && before && !p->moved && !p->pressed && !p->latched && p->most <= 2 && now - p->down <= TB371FC_TOUCHPAD_TAP_MS) {
        next.buttons = p->most == 2 ? 2 : 1;
        p->click = 1; p->release = now + TB371FC_TOUCHPAD_CLICK_MS;
    }
    if (p->running && count < 2) {                             /* 1/e in about 330 ms */
        p->partX += p->speedX * passed; p->partY += p->speedY * passed;
        next.pan = (int16_t)-tb371fc_touchpad_whole(&p->partX); next.wheel = (int16_t)-tb371fc_touchpad_whole(&p->partY);
        p->speedX -= p->speedX * passed / 330; p->speedY -= p->speedY * passed / 330;
        if (tb371fc_touchpad_abs(p->speedX) + tb371fc_touchpad_abs(p->speedY) < 96) p->running = 0;
    }
    p->last = keep;
    *report = next;
    i = next.buttons != p->buttons || next.dx || next.dy || next.wheel || next.pan || next.swipe;
    p->buttons = next.buttons;
    return (int)i | (p->click || p->running ? 2 : 0);
}
#endif
