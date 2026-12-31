// SPDX-License-Identifier: BSD-2-Clause-Patent
// package/Tb371fcInput/Charging.h on the host. `cc -Wall -Werror tests/tb371fc_charging_test.c && ./a.out`
#undef NDEBUG
#include <assert.h>
#include "../package/Tb371fcInput/Charging.h"

int main(void) {
    const charging_readings_t good = {.gauge_read = true, .charger_read = true, .temperature = 250, .battery_mv = 3900, .status = 3,
                                      .current = 40, .voltage = 80, .type_c = 0x02};
    charging_state_t state = {0};
    charging_readings_t now = good;
    charging_orders_t orders = charging_step(&state, &now, 100);
    assert(orders.charge && !orders.input_off && orders.current == 40 && orders.voltage == 80 && orders.input_limit == 60);
    now.type_c = 0x04; assert(charging_step(&state, &now, 100).input_limit == 30);
    now.type_c = 0x08; assert(charging_step(&state, &now, 100).input_limit == 0);
    now.type_c = 0x06; assert(charging_step(&state, &now, 100).input_limit == 0);

    // Limits are lowered, never raised.
    now = good; now.current = 100; now.voltage = 85;
    orders = charging_step(&state, &now, 100);
    assert(orders.current == 60 && orders.voltage == 80);
    now.current = 10; now.voltage = 70;
    orders = charging_step(&state, &now, 100);
    assert(orders.current == 10 && orders.voltage == 70);

    // Registers that no boot loader wrote say nothing about the battery: no charging, but the input stays.
    now = good; now.current = now.voltage = 0;
    charging_state_t fresh = {0};
    orders = charging_step(&fresh, &now, 100);
    assert(!orders.charge && !orders.input_off && !orders.current && !orders.voltage);

    // Heat stops it, two degrees less ends the fault, and it starts a minute later.
    now = good; now.temperature = 451; assert(!charging_step(&state, &now, 100).charge);
    now.temperature = 440; assert(!charging_step(&state, &now, 110).charge && state.faults == CHARGING_FAULT_HOT);
    now.temperature = 429; assert(!charging_step(&state, &now, 120).charge && !state.faults);
    assert(!charging_step(&state, &now, 169).charge && charging_step(&state, &now, 170).charge);
    now.temperature = -1; assert(!charging_step(&state, &now, 200).charge && state.faults == CHARGING_FAULT_COLD);
    now = good; now.temperature_status = 0x08; assert(!charging_step(&state, &now, 300).charge);
    now = good; now.gauge_read = false; assert(!charging_step(&state, &now, 400).charge);
    now = good; now.charger_read = false; orders = charging_step(&state, &now, 500);
    assert(!orders.charge && !orders.input_limit);

    // Full and creeping up: the input goes until the voltage is back.
    now = good; now.status = 5; now.battery_mv = 4410; assert(!charging_step(&state, &now, 600).input_off);
    now.battery_mv = 4411; orders = charging_step(&state, &now, 610); assert(orders.input_off && orders.charge);
    now.battery_mv = 4400; assert(charging_step(&state, &now, 620).input_off);
    now.battery_mv = 4399; assert(!charging_step(&state, &now, 630).input_off);
    now.battery_mv = 4451; orders = charging_step(&state, &now, 640); assert(orders.input_off && !orders.charge);
    now.gauge_read = false; assert(!charging_step(&state, &now, 650).input_off);
    return 0;
}
