// SPDX-License-Identifier: BSD-2-Clause-Patent
// The configuration space of a PCI function that exists only for Apple's PCI family: an xHCI with one memory window and no capabilities.
#ifndef TB371FC_PCI_CONFIG_H
#define TB371FC_PCI_CONFIG_H
#include <stdint.h>

struct Tb371fcPciConfig {
    uint32_t words[64], mask;

    void reset(uint32_t window, uint32_t bytes) {
        *this = {};
        mask = ~(bytes - 1);
        words[0] = 0xabcd16c3;          // Synopsys, as the dwc3 calls itself on a PCI card
        words[2] = 0x0c033000;          // USB, xHCI
        words[4] = window & mask;
        words[0x60 / 4] = 0x2030;       // xHCI 5.2: USB 3.0, frame length 60000
    }
    // address: bits 0-7 register, 8-10 function, 11-15 device, 16-23 bus, 24-27 extended register
    uint32_t read(uint32_t address) const {
        if (address >> 8 & 0xffff) return 0xffffffff;
        return address >> 24 & 0xf ? 0 : words[(address & 0xfc) / 4];
    }
    void write(uint32_t address, uint32_t value, uint32_t lanes) {
        if (address >> 8 & 0xfffff) return;
        const uint32_t index = (address & 0xfc) / 4, writable = index == 1 ? 0x547 : index == 3 ? 0xffff : index == 4 ? mask : index == 15 ? 0xff : 0;
        words[index] = (words[index] & ~(writable & lanes)) | (value & writable & lanes);
    }
};
#endif
