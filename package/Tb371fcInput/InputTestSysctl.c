/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* kern.tb_input: root's way to touch and type without a hand on the tablet, for tests over the USB console. It exists only with the
 * boot-arg tb371fc-input-test=1. A line is one state: "t N X Y [X Y]" is N fingers at these panel pixels, "k MODIFIERS USAGE" a key
 * that is down (0 0: none), "d 1" gives the fingers to the system as fingers and "d 0" as the pointer,
 * "w STATE PRESSURE X Y TILTX TILTY" is the pen: 4 it is near, 1 and 2 its buttons,
 * "p BUTTON N X Y [X Y]" is N fingers on the cover's touchpad in its own units. It goes the way of the real touch and of a real keyboard from there on. */
#include <stdint.h>
#include <pexpert/pexpert.h>
#include <libkern/libkern.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>

int tb371fc_input_test(const char *line);
extern uint32_t tb371fc_touchpad_count[11];      /* Tb371fcTouchpadCount */

/* kern.tb_touchpad: what came from the cover's touchpad, in numbers that say nothing of where the finger was. */
static int touchpad_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
    char text[260];
    const uint32_t *c = tb371fc_touchpad_count;
    const int length = snprintf(text, sizeof(text), "frames %u repeated %u late %u fingers %u gaps %u returns %u longest %u ms farthest %u jumps %u zeros %u clock %u",
                                c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10]);
    return SYSCTL_OUT(req, text, (size_t)length + 1);
}
SYSCTL_PROC(_kern, OID_AUTO, tb_touchpad, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, 0, 0, touchpad_sysctl, "A", "touchpad reports in numbers");

int boot_progress_usb_state(char *text, size_t size);
/* The kernel's own is in dwc3_console.h. */
__attribute__((weak)) int boot_progress_usb_state(__unused char *text, __unused size_t size) {return 0;}
/* kern.tb_usb: how far the USB console came, readable without it. */
static int usb_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
    char text[320] = "";
    (void)boot_progress_usb_state(text, sizeof(text));
    return SYSCTL_OUT(req, text, strlen(text) + 1);
}
SYSCTL_PROC(_kern, OID_AUTO, tb_usb, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, 0, 0, usb_sysctl, "A", "the USB console's state");

extern int16_t tb371fc_touchpad_trace[128][10];
extern uint32_t tb371fc_touchpad_traced;
/* kern.tb_touchpad_trace: a line a frame, oldest first: status of the five slots, ms, the first contact's step, the reported step. */
static int trace_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
    const uint32_t end = tb371fc_touchpad_traced;
    int error = 0;
    for (uint32_t i = end < 128 ? 0 : end - 128; !error && i < end; ++i) {
        char text[96];
        const int16_t *t = tb371fc_touchpad_trace[i & 127];
        const int length = snprintf(text, sizeof(text), "%02x %02x %02x %02x %02x %4d ms  %5d %5d  %5d %5d\n", t[0], t[1], t[2], t[3], t[4], t[5],
                                    t[6], t[7], t[8], t[9]);
        error = SYSCTL_OUT(req, text, (size_t)length);
    }
    return error ? error : SYSCTL_OUT(req, "", 1);
}
SYSCTL_PROC(_kern, OID_AUTO, tb_touchpad_trace, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, 0, 0, trace_sysctl, "A", "the touchpad's last frames as steps");

/* Where the display drew the pointer, to compare with where the programs are told that it is. x is -1 while it is hidden. */
int32_t tb371fc_cursor_trace[128][4];
volatile uint32_t tb371fc_cursor_traced;
static int cursor_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
    const uint32_t end = tb371fc_cursor_traced;
    int error = 0;
    for (uint32_t i = end < 128 ? 0 : end - 128; !error && i < end; ++i) {
        char text[64];
        const int32_t *t = tb371fc_cursor_trace[i & 127];
        const int length = snprintf(text, sizeof(text), "%d %x  %d %d\n", t[0], (unsigned)t[1], t[2], t[3]);
        error = SYSCTL_OUT(req, text, (size_t)length);
    }
    return error ? error : SYSCTL_OUT(req, "", 1);
}
SYSCTL_PROC(_kern, OID_AUTO, tb_cursor_trace, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, 0, 0, cursor_sysctl, "A", "the pointer's last places on the panel");

static int input_test_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
    uint32_t enabled = 0;
    char line[64] = "";
    int error, changed;
    if (!PE_parse_boot_argn("tb371fc-input-test", &enabled, sizeof(enabled)) || enabled != 1) {
        return ENOENT;
    }
    error = sysctl_io_string(req, line, sizeof(line), 0, &changed);
    if (error || !changed) {
        return error;
    }
    return tb371fc_input_test(line);
}
SYSCTL_PROC(_kern, OID_AUTO, tb_input, CTLTYPE_STRING | CTLFLAG_WR | CTLFLAG_MASKED | CTLFLAG_LOCKED, 0, 0, input_test_sysctl, "A",
    "test input: t N X Y [X Y], g FRAMES DX DY (a stroke at the touchpad's own rate) or k MODIFIERS USAGE");
