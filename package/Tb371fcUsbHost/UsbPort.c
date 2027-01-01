// SPDX-License-Identifier: BSD-2-Clause-Patent
// Register values are those of Linux 7.3: gcc-sm8250.c, phy-qcom-snps-femto-v2.c, dwc3-qcom.c, sm8250.dtsi.
#include "UsbPort.h"

#include <kern/clock.h>
#include <kern/priority_queue.h>
#include <kern/timer_call.h>
#include <mach/vm_types.h>

extern vm_offset_t ml_io_map(vm_offset_t physical, vm_size_t size);
extern void delay(int microseconds);

const struct tb371fc_usb_port tb371fc_usb_ports[TB371FC_USB_PORTS] = {
    {0x0a600000, 133, 0x00},    // the USB-C port
    {0x0a800000, 138, 0x20},    // not connected on the tablet
};
struct board {
    uint32_t clocks;            // in the GCC: this port's reset, power switch and clocks
    uint32_t phyReset;
    uint64_t phy;
};
static const struct board boards[TB371FC_USB_PORTS] = {{0xf000, 0x12000, 0x088e3000}, {0x10000, 0x12004, 0x088e4000}};

static volatile uint32_t *map(uint64_t physical, uint32_t size) {return (volatile uint32_t *)ml_io_map(physical, size);}
static void update(volatile uint32_t *reg, uint32_t mask, uint32_t value) {
    *reg = (*reg & ~mask) | value;
    (void)*reg;
}
static bool wait(volatile uint32_t *reg, uint32_t mask, uint32_t value) {
    for (unsigned i = 0; i < 1000; ++i, delay(10)) {
        if ((*reg & mask) == value) {
            return true;
        }
    }
    return false;
}
static bool source(volatile uint32_t *command, uint32_t configuration) {
    command[1] = configuration;
    update(command, 1, 1);
    return wait(command, 1, 0);
}
static void pulse(volatile uint32_t *reset) {
    update(reset, 1, 1);
    delay(200);
    update(reset, 1, 0);
    delay(10);
}

static const char *clocks(const struct board *board) {
    volatile uint32_t *gcc = map(0x00100000 + board->clocks, 0x1000), *reference = map(0x0018c000, 0x1000);
    if (!gcc || !reference) {
        return "GCC not mapped";
    }
    update(&reference[0x10 / 4], 1, 1);                 // gcc_usb3_sec_clkref_en, which both ports use
    update(&gcc[0x04 / 4], 1, 0);                       // the power switch
    if (!wait(&gcc[0x04 / 4], 1u << 31, 1u << 31)) {
        return "no power";
    }
    for (unsigned i = 0; i < 2; ++i) {                  // cfg_noc and aggre: voted, the state comes with traffic
        update(&gcc[(0x7c + 4 * i) / 4], 1, 1);
    }
    if (!source(&gcc[0x38 / 4], 0) || !source(&gcc[0x20 / 4], 1u << 8 | 5)) {   // UTMI 19.2 MHz; core 600 MHz / 3
        return "clock source";
    }
    update(&gcc[0x18 / 4], 1, 1);                       // sleep
    update(&gcc[0x1c / 4], 1, 1);                       // mock UTMI
    update(&gcc[0x10 / 4], 1, 1);                       // core
    if (!wait(&gcc[0x1c / 4], 1u << 31, 0)) {
        return "no UTMI clock";
    }
    pulse(gcc);                                         // the controller's own reset
    return 0;
}

static const char *highSpeedPhy(const struct board *board) {
    volatile uint32_t *resets = map(0x00112000, 0x1000), *phy = map(board->phy & ~0x3fffull, 0x4000);
    if (!resets || !phy) {
        return "PHY not mapped";
    }
    phy += (board->phy & 0x3fff) / 4;
    pulse(&resets[(board->phyReset & 0xfff) / 4]);
    update(&phy[0x94 / 4], 1u << 1, 1u << 1);           // CFG0: our values, not the controller's
    update(&phy[0x50 / 4], 1u << 1, 1u << 1);           // power-on reset
    update(&phy[0x54 / 4], 7u << 4, 0);                 // 19.2 MHz
    update(&phy[0x58 / 4], 1u << 5, 1u << 5);
    update(&phy[0xa0 / 4], 3, 2);
    update(&phy[0x58 / 4], 1u << 4, 1u << 4);           // VBUS valid comes from here
    update(&phy[0x60 / 4], 1, 1);
    update(&phy[0x5c / 4], 1, 1);
    update(&phy[0x64 / 4], 3u << 2, 3u << 2);
    update(&phy[0x3c / 4], 1, 1);
    update(&phy[0x54 / 4], 1u << 2, 0);
    update(&phy[0x50 / 4], 1u << 1, 0);
    update(&phy[0x64 / 4], 1u << 3, 0);
    update(&phy[0x94 / 4], 1u << 1, 0);
    delay(100);
    return 0;
}

const char *tb371fc_usb_port_start(unsigned port) {
    const struct board *board = &boards[port];
    const char *failed = clocks(board);
    if (!failed) {
        failed = highSpeedPhy(board);
    }
    if (failed) {
        return failed;
    }
    volatile uint32_t *core = map(tb371fc_usb_ports[port].base + 0xc000, 0x4000);
    if (!core) {
        return "controller not mapped";
    }
    volatile uint32_t *wrapper = map(tb371fc_usb_ports[port].base + 0xf8000, 0x1000);
    if (!wrapper) {
        return "wrapper not mapped";
    }
    wrapper += 0x800 / 4;
    update(&wrapper[2], 1u << 8, 1u << 8);              // no clock comes from the SuperSpeed PHY: run on UTMI's
    delay(100);
    update(&wrapper[2], 1u | 1u << 3, 1u | 1u << 3);
    delay(100);
    update(&wrapper[2], 1u << 8, 0);
    if ((core[0x120 / 4] >> 16) != 0x5533 && (core[0x120 / 4] >> 16) != 0x3331) {       // GSNPSID
        return "no dwc3";
    }
    update(&core[0x110 / 4], 1u << 11, 1u << 11);       // GCTL: core reset around the resets of both PHY interfaces
    update(&core[0x2c0 / 4], 1u << 31, 1u << 31);
    update(&core[0x200 / 4], 1u << 31, 1u << 31);
    delay(100000);
    update(&core[0x2c0 / 4], 1u << 31, 0);
    update(&core[0x200 / 4], 1u << 31, 0);
    delay(100000);
    update(&core[0x110 / 4], 1u << 11, 0);
    update(&core[0x200 / 4], 1u << 6 | 1u << 8, 0);     // the PHY must not suspend by itself (sm8250.dtsi)
    update(&core[0x110 / 4], 3u << 12, 1u << 12);       // host
    delay(100);
    return 0;
}

unsigned tb371fc_usb_interrupters(volatile uint32_t *xhci) {return xhci[1] >> 8 & 0x7ff;}
uint32_t tb371fc_usb_acknowledge(volatile uint32_t *xhci) {
    const uint32_t runtime = xhci[0x18 / 4] & ~0x1fu;
    const unsigned interrupters = tb371fc_usb_interrupters(xhci);
    uint32_t pending = 0;
    for (unsigned i = 0; i < interrupters && i < 32 && runtime + 0x40 + 0x20 * i <= TB371FC_USB_XHCI_BYTES; ++i) {
        volatile uint32_t *management = &xhci[(runtime + 0x20 + 0x20 * i) / 4];
        const uint32_t value = *management;
        if (value != 0xffffffff && value & 1) {
            *management = value;                        // the pending flag is cleared by writing 1, the enable flag keeps its value
            pending |= 1u << i;
        }
    }
    (void)xhci[1];
    return pending;
}
bool tb371fc_usb_busy(volatile uint32_t *xhci) {
    const unsigned operational = (xhci[0] & 0xff) / 4, ports = xhci[1] >> 24;
    if (xhci[0] == 0xffffffff || xhci[operational + 1] & 1) return false;       // gone, or halted
    for (unsigned i = 0; i < ports && 4 * operational + 0x400 + 0x10 * i < TB371FC_USB_XHCI_BYTES; ++i) {
        if (xhci[operational + 0x100 + 4 * i] & 1) return true;                 // connected
    }
    return false;
}

static timer_call_t looks[TB371FC_USB_PORTS];
bool tb371fc_usb_look_setup(unsigned port, void (*look)(void *, void *), void *context) {
    looks[port] = timer_call_alloc(look, context);
    return looks[port] != NULL;
}
void tb371fc_usb_look_later(unsigned port) {
    uint64_t deadline;
    clock_interval_to_deadline(1, NSEC_PER_MSEC, &deadline);
    timer_call_enter(looks[port], deadline, TIMER_CALL_SYS_CRITICAL);
}
