/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef TB371FC_TOUCH_PUBLISH_H
#define TB371FC_TOUCH_PUBLISH_H

#include "Tb371fcTouchReport.h"

#ifdef __cplusplus
extern "C" {
#endif

void tb371fc_touch_publish(const Tb371fcTouchFrame *frame);
/* The pen of a frame, from the touch thread; present is 0 once after it left. */
void native_pen_set_sink(void (*sink)(void *, const Tb371fcStylusState *), void *context);
void tb371fc_pen_publish(const Tb371fcStylusState *pen);
void native_touch_set_sink(void (*sink)(void *), void *context);

#ifdef __cplusplus
}
#endif

#endif
