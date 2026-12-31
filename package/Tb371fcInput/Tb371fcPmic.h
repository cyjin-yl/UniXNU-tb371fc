// SPDX-License-Identifier: BSD-2-Clause-Patent
// Registers of the PMICs through the arbiter, version 5 (Linux: spmi-pmic-arb.c). The observer channels can only read. Writes go through a
// peripheral's own channel, and only if the firmware gave it to this processor.
#ifndef TB371FC_PMIC_H
#define TB371FC_PMIC_H

#include "Tb371fcEngine.h"

namespace {
class Pmic {
    Window core, owners, observers;
    uint32_t channels = 0;

    // A channel's status register: 1 done, 2 failed, 4 denied, 8 dropped.
    static bool finished(const Window &window, uint32_t status) {
        for (unsigned i = 0; i < 1000; ++i, IODelay(1))
            if (const uint32_t now = window.read(status); now & 1) return !(now & 0xe);
        return false;
    }

public:
    bool open() {
        if (!core.map(0x0c440000, 0x1100) || !owners.map(0x0c40a000, 0x1000) || !observers.map(0x0e600000, 0x10000)) return false;
        const uint32_t version = core.read(0), count = core.read(4) & 0x7ff;
        if (version < 0x50000000 || version >= 0x70000000 || count > 512) return false;
        channels = count;
        return true;
    }
    // `peripheral` is the slave in bits 11:8 and the high byte of the register. The channel that this processor owns comes first.
    int channel(uint32_t peripheral) const {
        int found = -1;
        for (uint32_t i = 0; i < channels; ++i) {
            const uint32_t entry = core.read(0x900 + 4 * i);
            if (!entry || (entry >> 8 & 0xfff) != peripheral) continue;
            if (found < 0 || !(owners.read(0x700 + 4 * i) & 7)) found = int(i);
        }
        return found;
    }
    // Whether the peripheral's interrupts come to this processor.
    bool interrupts(int channel) const {return channel >= 0 && (core.read(0x900 + 4 * uint32_t(channel)) >> 24 & 1);}
    bool read(int channel, uint8_t address, uint8_t &value) const {
        if (channel < 0) return false;
        const uint32_t at = 0x80 * uint32_t(channel);
        observers.write(at, 1u << 27 | uint32_t(address) << 4);
        if (!finished(observers, at + 8)) return false;
        value = uint8_t(observers.read(at + 0x18));
        return true;
    }
    // One caller for each peripheral: the channel has no lock.
    bool writer(int channel, Window &window) const {
        return channel >= 0 && !(owners.read(0x700 + 4 * uint32_t(channel)) & 7) && window.map(0x0c600000 + 0x10000 * uint64_t(channel), 0x1000);
    }
    static bool write(const Window &writer, uint8_t address, uint8_t value) {
        writer.write(0x10, value);
        writer.write(0, uint32_t(address) << 4);
        return finished(writer, 8);
    }
};
} // namespace
#endif
