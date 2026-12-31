// SPDX-License-Identifier: BSD-2-Clause-Patent
// Shared peripheral interrupts (SPIs) of the SM8250's GIC for the board's drivers.
#ifndef TB371FC_SHARED_INTERRUPTS_H
#define TB371FC_SHARED_INTERRUPTS_H
#include <stdbool.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
// The handler runs in interrupt context on the boot processor: no sleep, no lock that a thread sleeps with. For a level
// interrupt it must silence the device before it returns. `spi` is the number after GIC_SPI in the device tree.
// False: no GIC of this kind, or no room; the driver has to poll then. An interrupt stays attached.
bool tb371fc_interrupt_attach(unsigned spi, bool edge, void (*handler)(void *), void *context);
// Deliveries so far, for a driver's report.
uint64_t tb371fc_interrupt_count(unsigned spi);

// Interrupts of the TLMM's pins, which share one SPI. `registers` is the pin's own register block as its driver maps it (control,
// value, interrupt configuration, interrupt status), `mode` what raises the interrupt.
enum tb371fc_pin_mode {TB371FC_PIN_LEVEL_LOW, TB371FC_PIN_RISING};
struct tb371fc_pin {
    volatile uint32_t *registers;
    enum tb371fc_pin_mode mode;
    volatile uint32_t events;   // counted by the handler
    uint32_t seen;              // by the thread that waits
    bool attached;
};
// Before anything else. False: the pin keeps its configuration, and the driver has to poll.
bool tb371fc_pin_attach(struct tb371fc_pin *pin, volatile uint32_t *registers, enum tb371fc_pin_mode mode);
// One thread per pin: sleeps until the pin has raised its interrupt since the last call, or `milliseconds` are over (then false).
bool tb371fc_pin_wait(struct tb371fc_pin *pin, unsigned milliseconds);
#ifdef __cplusplus
}
#endif
#endif
