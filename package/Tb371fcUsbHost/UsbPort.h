// SPDX-License-Identifier: BSD-2-Clause-Patent
// The SM8250's two USB controllers (dwc3) as hosts.
#ifndef TB371FC_USB_PORT_H
#define TB371FC_USB_PORT_H
#include <stdbool.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
enum {TB371FC_USB_PORTS = 2, TB371FC_USB_XHCI_BYTES = 0x8000};
struct tb371fc_usb_port {
    uint64_t base;              // of the xHCI registers, which are the first TB371FC_USB_XHCI_BYTES of the controller
    unsigned spi, stream;       // interrupt; stream of the applications SMMU
};
extern const struct tb371fc_usb_port tb371fc_usb_ports[TB371FC_USB_PORTS];
// Clocks, high-speed PHY and the host role. Null, or the step that failed. Only USB 2 speeds: the SuperSpeed PHY stays as it is.
const char *tb371fc_usb_port_start(unsigned port);
// What an xHCI with message-signalled interrupts does when it sends one: the pending flag goes, and the line with it. Returns the
// interrupters that had it, one bit each.
uint32_t tb371fc_usb_acknowledge(volatile uint32_t *xhci);
// Is the controller running, with something plugged in?
bool tb371fc_usb_busy(volatile uint32_t *xhci);
unsigned tb371fc_usb_interrupters(volatile uint32_t *xhci);
// Calls `look` in interrupt context once, a millisecond from now. Again only after another call of tb371fc_usb_look_later().
bool tb371fc_usb_look_setup(unsigned port, void (*look)(void *context, void *unused), void *context);
void tb371fc_usb_look_later(unsigned port);
#ifdef __cplusplus
}
#endif
#endif
