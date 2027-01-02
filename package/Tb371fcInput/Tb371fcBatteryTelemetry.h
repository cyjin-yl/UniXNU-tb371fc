/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Shared lock-free telemetry snapshot published by Battery.cpp (MM8013 + PM8150B)
 * and consumed by Tb371fcSmc.cpp without additional I2C/SPMI bus contention. */
#ifndef TB371FC_BATTERY_TELEMETRY_H
#define TB371FC_BATTERY_TELEMETRY_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool valid;
    bool charger_known;
    bool external_online;
    bool charging;
    bool full;
    int32_t temp_milli_c;
    uint16_t voltage_mv;
    int16_t avg_current_ma;
    uint16_t remaining_mah;
    uint16_t full_charge_mah;
    uint16_t soc_percent;
} tb371fc_battery_telemetry_t;

void tb371fc_battery_telemetry_publish(const tb371fc_battery_telemetry_t *snapshot);
bool tb371fc_battery_telemetry_read(tb371fc_battery_telemetry_t *out);

#ifdef __cplusplus
}
#endif

#endif /* TB371FC_BATTERY_TELEMETRY_H */
