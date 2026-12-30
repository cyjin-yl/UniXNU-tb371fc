// SPDX-License-Identifier: BSD-2-Clause-Patent
// Registers of the PMICs through the arbiter's observer channels, which can only read (Linux: spmi-pmic-arb.c, version 5).
#ifndef TB371FC_PMIC_H
#define TB371FC_PMIC_H

#include "Tb371fcEngine.h"

namespace {
class Pmic {
    Window core, owners, observers;
    uint32_t channels = 0;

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
    bool read(int channel, uint8_t address, uint8_t &value) const {
        if (channel < 0) return false;
        const uint32_t at = 0x80 * uint32_t(channel);
        observers.write(at, 1u << 27 | uint32_t(address) << 4);
        for (unsigned i = 0; i < 1000; ++i, IODelay(1)) {
            const uint32_t status = observers.read(at + 8);
            if (!(status & 1)) continue;
            value = uint8_t(observers.read(at + 0x18));
            return !(status & 0xe);
        }
        return false;
    }
};
} // namespace
#endif
