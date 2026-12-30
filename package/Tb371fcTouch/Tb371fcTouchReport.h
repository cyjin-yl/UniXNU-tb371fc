/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef TB371FC_TOUCH_REPORT_H
#define TB371FC_TOUCH_REPORT_H

#include <stddef.h>
#include <stdint.h>

#define TB371FC_TOUCH_PAYLOAD_BYTES 108u
#define TB371FC_TOUCH_REPORT_BYTES (TB371FC_TOUCH_PAYLOAD_BYTES + 1u)
#define TB371FC_TOUCH_CONTACTS 10u
/* The panel stands on its side: X is its short edge. Ten units per pixel. */
#define TB371FC_TOUCH_X_MAX 18400u
#define TB371FC_TOUCH_Y_MAX 29440u
#define TB371FC_HID_INPUT_X_MAX 30480u
#define TB371FC_HID_INPUT_Y_MAX 20320u

/* Decode return codes (backward-compatible with existing callers). */
#define TB371FC_TOUCH_DECODE_OK 0
#define TB371FC_TOUCH_DECODE_INVALID (-1)
#define TB371FC_TOUCH_DECODE_RECOVERY (-2)
#define TB371FC_TOUCH_DECODE_PEN_CONTROL (-3)

/* Lenovo NVT_DPR_SWITCH pen mode states (tb371fc-mainline patches 0001-23 / 0069). */
#define TB371FC_TOUCH_PEN_MODE_LEFT 0u
#define TB371FC_TOUCH_PEN_MODE_DETECTED 1u
#define TB371FC_TOUCH_PEN_MODE_ENTERED 2u

/* Novatek host commands (tb371fc-mainline patches 0069 & 0092). */
#define TB371FC_NVT_CMD_CHARGER_OFF 0x51u
#define TB371FC_NVT_CMD_CHARGER_ON 0x53u
#define TB371FC_NVT_CMD_EDGE_FILTER 0x72u
#define TB371FC_NVT_CMD_EDGE_REJECT_0 0xbau
#define TB371FC_NVT_CMD_EDGE_REJECT_270 0xbbu
#define TB371FC_NVT_CMD_EDGE_REJECT_90 0xbcu
#define TB371FC_NVT_CMD_EDGE_REJECT_180 0xbdu

typedef struct {
  uint8_t id;
  uint16_t x;
  uint16_t y;
  uint8_t width;
  uint8_t pressure;
} Tb371fcTouchContact;

typedef struct {
  uint8_t count;
  Tb371fcTouchContact contacts[TB371FC_TOUCH_CONTACTS];
} Tb371fcTouchFrame;

typedef struct {
  uint8_t present;
  uint8_t btn1;
  uint8_t btn2;
  uint8_t battery;
  uint16_t native_x;
  uint16_t native_y;
  uint16_t landscape_px_x;
  uint16_t landscape_px_y;
  uint16_t pressure;
  uint16_t distance;
  int8_t tilt_x;
  int8_t tilt_y;
} Tb371fcStylusState;

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 0 for a valid frame, -2 for recovery, -3 for pen control, -1 for malformed input. */
int tb371fc_touch_decode(const uint8_t *report, size_t length,
                         Tb371fcTouchFrame *frame);

/* Reports include one SPI dummy byte before the 108-byte Novatek payload. */
int tb371fc_touch_checksum_ok(const uint8_t *report, size_t length);
/* 0 = point report, 1 = firmware handshake, 2 = watchdog recovery. */
int tb371fc_touch_recovery(const uint8_t *report, size_t length);
/* Returns 1 if report is a valid checksummed NVT_DPR_SWITCH pen control frame. */
int tb371fc_touch_is_pen_control(const uint8_t *report, size_t length,
                                 uint8_t *pen_mode);

/* Decode optional passive stylus block at report[66..79] (after checksum validation). */
int tb371fc_touch_decode_stylus(const uint8_t *report, size_t length,
                                Tb371fcStylusState *stylus);

/* Exact tb371fc-mainline patch 0079 transform: inverted-X + swapped-X-Y. */
void tb371fc_touch_to_landscape_raw(uint16_t native_x, uint16_t native_y,
                                    uint16_t *landscape_x, uint16_t *landscape_y);
void tb371fc_touch_to_panel_px(uint16_t native_x, uint16_t native_y,
                               uint16_t *px_x, uint16_t *px_y);

/* Convert native coordinates to the input ranges consumed by NativeHidInput. */
void tb371fc_touch_to_hid(uint16_t native_x, uint16_t native_y,
                          uint16_t *hid_x, uint16_t *hid_y);

#ifdef __cplusplus
}
#endif

#endif
