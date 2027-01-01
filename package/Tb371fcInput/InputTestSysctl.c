/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* kern.tb_input: root's way to touch and type without a hand on the tablet, for tests over the USB console. It exists only with the
 * boot-arg tb371fc-input-test=1. A line is one state: "t N X Y [X Y]" is N fingers at these panel pixels, "k MODIFIERS USAGE" a key
 * that is down (0 0: none), "d 1" gives the fingers to the system as fingers and "d 0" as the pointer,
 * "p BUTTON N X Y [X Y]" is N fingers on the cover's touchpad in its own units. It goes the way of the real touch and of a real keyboard from there on. */
#include <stdint.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>

int tb371fc_input_test(const char *line);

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
    "test input: t N X Y [X Y] or k MODIFIERS USAGE");
