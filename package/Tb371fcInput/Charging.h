// SPDX-License-Identifier: BSD-2-Clause-Patent
// What the charger of the PM8150B is told, decided from one round of readings. No hardware access here, so tests/tb371fc_charging_test.c
// runs it on the host. The rules are those of the board's Linux driver: the limits of the boot loader are only ever lowered, charging
// stops outside 0 to 45 degrees C, above the float voltage and when something cannot be read, and starts again a minute after the last fault.
#ifndef TB371FC_CHARGING_H
#define TB371FC_CHARGING_H
#include <stdbool.h>
#include <stdint.h>

enum {
    CHARGING_CURRENT_MAX = 3000 / 50,           // register 0x1061, 50 mA: the 3 A of the stock device tree
    CHARGING_VOLTAGE_MAX = (4400 - 3600) / 10,  // register 0x1070, 10 mV from 3.6 V: what the boot loader programs
    CHARGING_HOLDOFF = 60,                      // seconds
    CHARGING_FAULT_READ = 1, CHARGING_FAULT_VOLTAGE = 2, CHARGING_FAULT_HOT = 4, CHARGING_FAULT_COLD = 8,
    CHARGING_FAULT_LIMITS = 16, CHARGING_VOLTAGE_MIN = (4000 - 3600) / 10
};

typedef struct {
    bool gauge_read, charger_read;      // whether the values below are real
    int32_t temperature;                // 0.1 degree C, from the gauge
    uint16_t battery_mv;
    uint8_t status;                     // 0x1006
    uint8_t error;                      // 0x1007, bit 1: battery over-voltage
    uint8_t temperature_status;         // 0x100d, bits 0 and 2: too cold, bits 1 and 3: too hot
    uint8_t current, voltage;           // 0x1061 and 0x1070
    uint8_t type_c;                     // 0x1506, what the source's resistor allows: bit 1 3 A, bit 2 1.5 A, bit 3 default USB
} charging_readings_t;

typedef struct {
    unsigned faults;
    uint64_t holdoff_end;               // seconds
    bool input_off;
} charging_state_t;

typedef struct {
    bool charge;                        // 0x1042 bit 0
    bool input_off;                     // 0x1340 bit 0
    uint8_t current, voltage;           // equal to the reading: nothing to write
    uint8_t input_limit;                // 0x1370 in 50 mA, 0: charger detection decides
} charging_orders_t;

static inline charging_orders_t charging_step(charging_state_t *state, const charging_readings_t *now, uint64_t seconds) {
    const unsigned before = state->faults;
    unsigned faults = now->gauge_read && now->charger_read ? 0 : CHARGING_FAULT_READ;
    const int float_mv = 3600 + 10 * now->voltage;
    if (now->charger_read && (!now->current || now->voltage < CHARGING_VOLTAGE_MIN)) faults |= CHARGING_FAULT_LIMITS;   // nobody programmed them
    if (now->charger_read) {
        if (now->error & 0x02) faults |= CHARGING_FAULT_VOLTAGE;
        if (now->temperature_status & 0x0a) faults |= CHARGING_FAULT_HOT;
        if (now->temperature_status & 0x05) faults |= CHARGING_FAULT_COLD;
    }
    if (now->gauge_read) {              // two degrees of hysteresis at both ends
        if (now->temperature < (before & CHARGING_FAULT_COLD ? 20 : 0)) faults |= CHARGING_FAULT_COLD;
        if (now->temperature > (before & CHARGING_FAULT_HOT ? 430 : 450)) faults |= CHARGING_FAULT_HOT;
        if (now->charger_read && !(faults & CHARGING_FAULT_LIMITS) && now->battery_mv > float_mv + 50) faults |= CHARGING_FAULT_VOLTAGE;
    }
    state->faults = faults;
    if (faults) state->holdoff_end = seconds + CHARGING_HOLDOFF;

    // A PM8150B can let a little current into a battery that is full. Switching charging off does not stop it, taking the input away does.
    if (faults & (CHARGING_FAULT_READ | CHARGING_FAULT_LIMITS)) state->input_off = false;
    else if (state->input_off) state->input_off = now->battery_mv >= float_mv;
    else state->input_off = (faults & CHARGING_FAULT_VOLTAGE) || ((now->status & 7) == 5 && now->battery_mv > float_mv + 10);

    charging_orders_t orders = {
        .charge = !faults && seconds >= state->holdoff_end,
        .input_off = state->input_off,
        .current = (uint8_t)(now->current > CHARGING_CURRENT_MAX ? CHARGING_CURRENT_MAX : now->current),
        .voltage = (uint8_t)(now->voltage > CHARGING_VOLTAGE_MAX ? CHARGING_VOLTAGE_MAX : now->voltage),
        .input_limit = 0,
    };
    // Only one clear answer counts: a debug accessory or a short sets other bits. Default USB is left to charger detection.
    if (now->charger_read && (now->type_c & 0x7f) == 0x02) orders.input_limit = 3000 / 50;
    if (now->charger_read && (now->type_c & 0x7f) == 0x04) orders.input_limit = 1500 / 50;
    return orders;
}
#endif
