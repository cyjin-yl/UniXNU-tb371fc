/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* kern.tb_cover: tablet-sensors (package/MacSensors) says 1 when the cover closes and 0 when it opens. For now that is the light only: the
 * machine can not sleep yet, which macOS's own clamshell switch would ask of it. */
#include <stdbool.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>

int tb371fc_backlight_cover(bool closed);

static int cover;
static int cover_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
    int value, changed, error = sysctl_io_number(req, cover, sizeof(cover), &value, &changed);
    if (error || !changed) {
        return error;
    }
    if (value != 0 && value != 1) {
        return EINVAL;
    }
    cover = value;
    return tb371fc_backlight_cover(value);
}
SYSCTL_PROC(_kern, OID_AUTO, tb_cover, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, 0, 0, cover_sysctl, "I", "1: the cover is closed");
