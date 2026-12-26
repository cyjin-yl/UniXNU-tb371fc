/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include "Tb371fcTouchReport.h"
#include "Tb371fcTouchBoard.h"

#define TB371FC_TOUCH_X_MAX 18400u
#define TB371FC_TOUCH_Y_MAX 29440u
#define TB371FC_STYLUS_X_MAX (TB371FC_TOUCH_X_MAX * 2u)
#define TB371FC_STYLUS_Y_MAX (TB371FC_TOUCH_Y_MAX * 2u)

int
tb371fc_touch_checksum_ok(const uint8_t *report, size_t length)
{
  uint8_t sum = 0;
  unsigned i;

  if (report == 0 || length < TB371FC_TOUCH_REPORT_BYTES)
    return 0;
  for (i = 1; i < 65u; ++i)
    sum = (uint8_t)(sum + report[i]);
  return (uint8_t)(0u - sum) == report[65];
}

int
tb371fc_touch_recovery(const uint8_t *report, size_t length)
{
  unsigned i;
  int handshake = 1, watchdog = 1;

  if (report == 0 || length < TB371FC_TOUCH_REPORT_BYTES)
    return 0;
  for (i = 1; i < 7u; ++i) {
    if (report[i] != 0x77u)
      handshake = 0;
    if (report[i] != 0xfdu && report[i] != 0xfeu)
      watchdog = 0;
  }
  return handshake ? 1 : watchdog ? 2 : 0;
}

int
tb371fc_touch_is_pen_control(const uint8_t *report, size_t length,
                             uint8_t *pen_mode)
{
  if (report == 0 || length < TB371FC_TOUCH_REPORT_BYTES)
    return 0;
  if (!tb371fc_touch_checksum_ok(report, length))
    return 0;
  if ((report[1] >> 3) != 30u || report[2] != 5u)
    return 0;
  if (pen_mode != 0)
    *pen_mode = report[3];
  return 1;
}

int
tb371fc_touch_decode(const uint8_t *report, size_t length,
                     Tb371fcTouchFrame *frame)
{
  uint16_t seen = 0;
  unsigned slot;

  if (report == 0 || frame == 0 || length < TB371FC_TOUCH_REPORT_BYTES)
    return TB371FC_TOUCH_DECODE_INVALID;
  if (tb371fc_touch_recovery(report, length) != 0)
    return TB371FC_TOUCH_DECODE_RECOVERY;
  if (!tb371fc_touch_checksum_ok(report, length))
    return TB371FC_TOUCH_DECODE_INVALID;
  if (tb371fc_touch_is_pen_control(report, length, 0))
    return TB371FC_TOUCH_DECODE_PEN_CONTROL;

  frame->count = 0;
  for (slot = 0; slot < TB371FC_TOUCH_CONTACTS; ++slot) {
    const size_t pos = 1u + 6u * slot;
    const uint8_t state_and_id = report[pos];
    const uint8_t id = state_and_id >> 3;
    const uint8_t state = state_and_id & 7u;
    uint16_t x, y;
    Tb371fcTouchContact *contact;

    if (state != 1u && state != 2u)
      continue;
    if (id == 0u || id > TB371FC_TOUCH_CONTACTS ||
        (seen & (uint16_t)(1u << (id - 1u))) != 0u)
      return TB371FC_TOUCH_DECODE_INVALID;

    x = (uint16_t)(((uint16_t)report[pos + 1u] << 8) | report[pos + 2u]);
    y = (uint16_t)(((uint16_t)report[pos + 3u] << 8) | report[pos + 4u]);
    if (x > TB371FC_TOUCH_X_MAX || y > TB371FC_TOUCH_Y_MAX)
      return TB371FC_TOUCH_DECODE_INVALID;

    seen |= (uint16_t)(1u << (id - 1u));
    contact = &frame->contacts[frame->count++];
    contact->id = id;
    contact->x = x;
    contact->y = y;
    contact->width = report[pos + 5u] ? report[pos + 5u] : 1u;
    contact->pressure = report[99u + slot] ? report[99u + slot] : 1u;
  }
  return TB371FC_TOUCH_DECODE_OK;
}

int
tb371fc_touch_decode_stylus(const uint8_t *report, size_t length,
                            Tb371fcStylusState *stylus)
{
  uint16_t raw_x, raw_y;

  if (report == 0 || stylus == 0 || length < TB371FC_TOUCH_REPORT_BYTES)
    return TB371FC_TOUCH_DECODE_INVALID;
  if (!tb371fc_touch_checksum_ok(report, length))
    return TB371FC_TOUCH_DECODE_INVALID;
  if (tb371fc_touch_is_pen_control(report, length, 0))
    return TB371FC_TOUCH_DECODE_PEN_CONTROL;

  stylus->present = 0u;
  stylus->btn1 = 0u;
  stylus->btn2 = 0u;
  stylus->battery = 0u;
  stylus->native_x = 0u;
  stylus->native_y = 0u;
  stylus->landscape_px_x = 0u;
  stylus->landscape_px_y = 0u;
  stylus->pressure = 0u;
  stylus->distance = 0u;
  stylus->tilt_x = 0;
  stylus->tilt_y = 0;

  /* Format ID 0x01 indicates active stylus report (0xff = absent). */
  if (report[66] != 0x01u)
    return TB371FC_TOUCH_DECODE_OK;

  raw_x = (uint16_t)(((uint16_t)report[67] << 8) | report[68]);
  raw_y = (uint16_t)(((uint16_t)report[69] << 8) | report[70]);
  if (raw_x > TB371FC_STYLUS_X_MAX || raw_y > TB371FC_STYLUS_Y_MAX)
    return TB371FC_TOUCH_DECODE_INVALID;

  stylus->present = 1u;
  stylus->native_x = raw_x;
  stylus->native_y = raw_y;
  /* stylus-resol-double: 20 units/pixel -> divide by 2 for portrait super-res. */
  tb371fc_touch_to_panel_px((uint16_t)(raw_x / 2u), (uint16_t)(raw_y / 2u),
                            &stylus->landscape_px_x, &stylus->landscape_px_y);
  stylus->pressure = (uint16_t)(((uint16_t)report[72] << 8) | report[71]);
  stylus->tilt_x = (int8_t)report[73];
  stylus->tilt_y = (int8_t)report[74];
  stylus->distance = (uint16_t)(((uint16_t)report[76] << 8) | report[75]);
  stylus->btn1 = (report[77] & 0x01u) != 0u ? 1u : 0u;
  stylus->btn2 = (report[77] & 0x02u) != 0u ? 1u : 0u;
  /* Patch 0045: battery byte 0 means not reported (not empty). */
  stylus->battery = report[78];
  return TB371FC_TOUCH_DECODE_OK;
}

void
tb371fc_touch_to_landscape_raw(uint16_t native_x, uint16_t native_y,
                               uint16_t *landscape_x, uint16_t *landscape_y)
{
  if (native_x > TB371FC_TOUCH_X_MAX)
    native_x = TB371FC_TOUCH_X_MAX;
  if (native_y > TB371FC_TOUCH_Y_MAX)
    native_y = TB371FC_TOUCH_Y_MAX;
  if (landscape_x != 0)
    *landscape_x = native_y;
  if (landscape_y != 0)
    *landscape_y = (uint16_t)(TB371FC_TOUCH_X_MAX - native_x);
}

void
tb371fc_touch_to_panel_px(uint16_t native_x, uint16_t native_y,
                          uint16_t *px_x, uint16_t *px_y)
{
  uint16_t lx = 0u, ly = 0u;
  tb371fc_touch_to_landscape_raw(native_x, native_y, &lx, &ly);
  if (px_x != 0) {
    uint16_t x = (uint16_t)(lx / TB371FC_TOUCH_SUPER_RES);
    if (x >= TB371FC_TOUCH_PANEL_PX_WIDTH)
      x = TB371FC_TOUCH_PANEL_PX_WIDTH - 1u;
    *px_x = x;
  }
  if (px_y != 0) {
    uint16_t y = (uint16_t)(ly / TB371FC_TOUCH_SUPER_RES);
    if (y >= TB371FC_TOUCH_PANEL_PX_HEIGHT)
      y = TB371FC_TOUCH_PANEL_PX_HEIGHT - 1u;
    *px_y = y;
  }
}

void
tb371fc_touch_to_hid(uint16_t native_x, uint16_t native_y,
                     uint16_t *hid_x, uint16_t *hid_y)
{
  if (hid_x != 0) {
    if (native_y > TB371FC_TOUCH_Y_MAX)
      native_y = TB371FC_TOUCH_Y_MAX;
    *hid_x = (uint16_t)(((uint32_t)native_y *
                         (TB371FC_HID_INPUT_X_MAX - 1u) +
                         TB371FC_TOUCH_Y_MAX / 2u) / TB371FC_TOUCH_Y_MAX);
  }
  if (hid_y != 0) {
    if (native_x > TB371FC_TOUCH_X_MAX)
      native_x = TB371FC_TOUCH_X_MAX;
    *hid_y = (uint16_t)(((uint32_t)(TB371FC_TOUCH_X_MAX - native_x) *
                         (TB371FC_HID_INPUT_Y_MAX - 1u) + TB371FC_TOUCH_X_MAX / 2u) /
                        TB371FC_TOUCH_X_MAX);
  }
}
