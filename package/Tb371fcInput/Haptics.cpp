// SPDX-License-Identifier: BSD-2-Clause-Patent
// The vibration motor at the haptics block of the PM8150B, boot-arg tb371fc-haptics=1: a sine at the motor's resonance (Linux:
// qcom-pm8150b-haptics.c of tb371fc-mainline). macOS has no service for a motor of this kind; `sysctl kern.tb_vibrate="MS PERCENT"` runs it.
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>

#include "Tb371fcEngine.h"
#include "Tb371fcPmic.h"

namespace {
constexpr unsigned kPeriodUs = 5880, kStrongest = 1697 / 116, kLongestMs = 1000;    // the board's motor: 1.697 V in steps of 116 mV

struct Haptics {
    Pmic pmic;
    int block = -1, boost = -1;
    Window blockWrites, boostWrites;
    bool ready = false;

    bool put(uint8_t address, uint8_t value) const {return Pmic::write(blockWrites, address, value);}
    bool put(uint8_t address, uint8_t mask, uint8_t value) const {
        uint8_t now = 0;
        return pmic.read(block, address, now) && put(address, uint8_t((now & ~mask) | value));
    }
    // GPIO 5 of the PM8150B switches the motor's 5 V.
    bool power(bool on) const {return Pmic::write(boostWrites, 0x44, on ? 1 << 7 : 0);}

    bool open() {
        uint8_t kind = 0;
        if (!pmic.open()) return false;
        block = pmic.channel(0x3c0);
        boost = pmic.channel(0x2c4);
        if (!pmic.writer(block, blockWrites) || !pmic.writer(boost, boostWrites)) return false;
        if (!pmic.read(boost, 0x05, kind) || (kind != 0x10 && kind != 0x11)) return false;      // the registers below are of the LV and MV kinds
        // Off, supply 1, no pull, push-pull with low strength, output, enabled.
        if (!power(false) || !Pmic::write(boostWrites, 0x41, 1) || !Pmic::write(boostWrites, 0x42, 5) || !Pmic::write(boostWrites, 0x45, 3) ||
            !Pmic::write(boostWrites, 0x40, 1) || !Pmic::write(boostWrites, 0x46, 1 << 7)) return false;
        // Stopped, linear motor, 1 A limit, bridge and brake on, sine, resonance followed, strength from register 0x51.
        return ready = put(0x70, 0) && put(0x46, 0) && put(0x4c, 0) && put(0x52, 2) && put(0x4a, 0xfd) && put(0x4d, 0) && put(0x4b, 0xec) &&
                       put(0x5a, 0x07, 3) && put(0x4f, 0x8f, 0x8a) && put(0x4e, 0x30, 0);
    }
    bool stop() const {
        bool done = put(0x70, 0);
        IOSleep(kPeriodUs / 1000 + 2);                  // the block ends the period that it has begun
        done = put(0x46, 0) && done;
        return power(false) && done;
    }
    bool run(unsigned milliseconds, unsigned percent) const {
        const unsigned level = kStrongest * percent / 100, period = kPeriodUs / 5;
        if (!put(0x51, 0x3e, uint8_t((level ? level : 1) << 1)) || !put(0x54, uint8_t(period)) || !put(0x55, uint8_t(period >> 8))) return false;
        bool done = power(true);
        IOSleep(1);
        done = done && put(0x46, 1 << 7) && put(0x70, 1 << 7);
        if (done) IOSleep(milliseconds);
        uint8_t status = 0;
        const bool known = pmic.read(block, 0x0a, status);
        done = stop() && done;
        if (known && status & 1 << 3) {
            IOLog("TB HAPTICS: short circuit\n");
            put(0x59, 1);
            return false;
        }
        return done && known;
    }
};
LCK_GRP_DECLARE(group, "tb371fc-haptics");
LCK_MTX_DECLARE(lock, &group);
} // namespace

static int vibrate(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req) {
    static Haptics motor;
    uint32_t on = 0;
    char line[16] = "";
    unsigned milliseconds = 0, percent = 100;
    int changed = 0;
    if (!PE_parse_boot_argn("tb371fc-haptics", &on, sizeof(on)) || on != 1) return ENOENT;
    if (const int error = sysctl_io_string(req, line, sizeof(line), 0, &changed); error || !changed) return error;
    if (sscanf(line, "%u %u", &milliseconds, &percent) < 1 || !milliseconds || milliseconds > kLongestMs || !percent || percent > 100) return EINVAL;
    lck_mtx_lock(&lock);
    const bool done = (motor.ready || motor.open()) && motor.run(milliseconds, percent);
    lck_mtx_unlock(&lock);
    if (!done) IOLog("TB HAPTICS: failed\n");
    return done ? 0 : EIO;
}
SYSCTL_PROC(_kern, OID_AUTO, tb_vibrate, CTLTYPE_STRING | CTLFLAG_WR | CTLFLAG_MASKED | CTLFLAG_LOCKED, 0, 0, vibrate, "A",
            "vibration: MS PERCENT");
