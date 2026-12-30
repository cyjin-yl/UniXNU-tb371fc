// SPDX-License-Identifier: BSD-2-Clause-Patent
// The battery for macOS, boot-arg tb371fc-battery=1: the MM8013 fuel gauge on SE3 is read every 10 s and shown as an IOPMPowerSource,
// from which powerd makes the menu bar's battery. The charger in the PM8150B says whether a power source is connected and whether it
// charges. Nothing is written to the gauge or to the charger.
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/startup.h>
#include <pexpert/pexpert.h>

#include "Tb371fcEngine.h"
#include "Tb371fcPmic.h"

namespace {
struct Charger {bool online, charging, full;};

class ChargerPort {
    Pmic pmic;
    int chgr = -1, dcdc = -1;

public:
    bool open() {
        if (!pmic.open()) return false;
        chgr = pmic.channel(0x210);             // PM8150B is slave 2: charger 0x1000, buck converter 0x1100
        dcdc = pmic.channel(0x211);
        return chgr >= 0 && dcdc >= 0;
    }
    bool read(Charger &now) const {
        uint8_t path = 0, state = 0;
        if (!pmic.read(dcdc, 0x0b, path) || !pmic.read(chgr, 0x06, state)) return false;
        state &= 7;                             // 1 trickle, 2 pre, 3 full on, 4 taper, 5 finished
        now.online = path & 1;                  // VALID_INPUT_POWER_SOURCE
        now.charging = state >= 1 && state <= 4;
        now.full = state == 5;
        return true;
    }
};
} // namespace

class Tb371fcBattery final : public IOPMPowerSource {
    OSDeclareFinalStructors(Tb371fcBattery)

public:
    // `charger` is null when the charger cannot be read. Then the current tells: the running board always draws far more than 20 mA, so a
    // current that does not leave the battery comes from a charger, and a charger that only slows the discharge is shown as none.
    void show(const tb371fc_mm8013_snapshot_t &now, const Charger *charger) {
        const int current = now.avg_current_ma;         // positive while charging
        const bool external = charger ? charger->online : current > -20;
        const bool charging = external && (charger ? charger->charging : current > 20) && now.soc_percent < 100;
        int minutes = 65535;                            // not known
        if (current < -20) minutes = now.remaining_mah * 60 / -current;
        else if (charging && current > 20 && now.full_charge_mah > now.remaining_mah) minutes = (now.full_charge_mah - now.remaining_mah) * 60 / current;
        setBatteryInstalled(true);
        setExternalConnected(external);
        setExternalChargeCapable(external);
        setIsCharging(charging);
        setCurrentCapacity(now.soc_percent > 100 ? 100 : now.soc_percent);
        setMaxCapacity(100);
        setVoltage(now.voltage_mv);
        setAmperage(current);
        setCycleCount(now.cycle_count);
        setTimeRemaining(minutes > 65535 ? 65535 : minutes);
        setProperty("FullyCharged", external && !charging && (!charger || charger->full) ? kOSBooleanTrue : kOSBooleanFalse);
        setProperty("DesignCapacity", now.design_capacity_mah, 32);
        setProperty("AppleRawCurrentCapacity", now.remaining_mah, 32);
        setProperty("AppleRawMaxCapacity", now.full_charge_mah, 32);
        setProperty("Temperature", unsigned(now.temp_milli_c > 0 ? now.temp_milli_c / 10 : 0), 32);
        updateStatus();
    }
};
OSDefineMetaClassAndFinalStructors(Tb371fcBattery, IOPMPowerSource)

namespace {
struct Gauge {
    Window votes, branches, engine, pins;
    tb371fc_geni_i2c_t bus = {};
    ChargerPort charger;
};

// Not tb371fc_mm8013_read_snapshot(): it drops everything if register 0x3c, whose meaning on this gauge is not confirmed, is above 100.
int snapshot(tb371fc_geni_i2c_t &bus, tb371fc_mm8013_snapshot_t &now) {
    uint16_t current = 0;
    now = {};
    now.design_capacity_mah = TB371FC_BATTERY_DESIGN_MAH;
    const struct {uint8_t at; uint16_t *to;} words[] = {{0x06, &now.raw_temp_dk}, {0x08, &now.voltage_mv}, {0x0a, &now.flags},
        {0x0c, &now.full_charge_mah}, {0x0e, &now.remaining_mah}, {0x14, &current}, {0x2a, &now.cycle_count}, {0x2c, &now.soc_percent}};
    for (const auto &word : words) if (const int status = tb371fc_mm8013_read_word(&bus, word.at, word.to)) return status;
    now.temp_milli_c = int32_t(now.raw_temp_dk) * 100 - 273150;
    now.avg_current_ma = int16_t(current);
    return now.soc_percent > 100 || now.voltage_mv < 2500 || now.voltage_mv > 5000 ? int(TB371FC_I2C_ERR_RANGE) : 0;
}

void battery(void *, wait_result_t) {
    static Gauge g;
    // Wrapper 0: core 2x, core, both AHB clocks and engine 3 (gcc-sm8250.c). Pins 119 and 120 in the north tile, function qup3.
    constexpr uint32_t bits = 1u << 6 | 1u << 7 | 1u << 8 | 1u << 9 | 1u << 13;
    IOService *platform;
    while (!(platform = IOService::getPlatform())) IOSleep(100);
    // powerd works by the battery's rules and would let the board fall asleep. No driver here can sleep or wake yet.
    IOService::getPMRootDomain()->createPMAssertion(kIOPMDriverAssertionPreventSystemIdleSleepBit | kIOPMDriverAssertionPreventDisplaySleepBit,
                                                    kIOPMDriverAssertionLevelOn, platform, "TB371FC drivers cannot sleep");
    if (!g.votes.map(kGccVotes, 0x1000) || !g.branches.map(kGccEngines0, 0x1000) || !g.engine.map(TB371FC_GENI_I2C_SE3_MM8013_PA, 0x4000) ||
        !g.pins.map(0x0f900000 + 119 * kPin, 2 * kPin)) return;
    if (!engineClock(g.votes, g.branches, bits, 0x39c)) {IOLog("TB BATTERY: the gauge's engine has no clock\n"); return;}
    for (unsigned pin = 0; pin < 2; ++pin) g.pins.write(pin * kPin, 1u << 2);      // qup3, 2 mA, no pull
    int status = engineStart(g.bus, g.engine);
    const bool charger = g.charger.open();
    if (!charger) IOLog("TB BATTERY: the charger cannot be read\n");
    Tb371fcBattery *source = nullptr;
    unsigned failed = 0;
    for (;; IOSleep(10000)) {
        tb371fc_mm8013_snapshot_t now;
        if (!status) status = snapshot(g.bus, now);
        if (status) {
            if (++failed <= 3) IOLog("TB BATTERY: gauge read %d\n", status);
            if (!source && failed == 10) return;
            status = 0;
            continue;
        }
        Charger port = {};
        const Charger *const known = charger && g.charger.read(port) ? &port : nullptr;
        if (!source) {
            source = OSTypeAlloc(Tb371fcBattery);
            if (!source || !source->init() || !source->attach(platform)) {OSSafeReleaseNULL(source); return;}
            source->show(now, known);
            source->start(platform);
            source->registerService();
            IOLog("TB BATTERY: %u %% %u mV %d mA, charger %s online %d charging %d full %d\n", now.soc_percent, now.voltage_mv,
                  now.avg_current_ma, known ? "read" : "unknown", port.online, port.charging, port.full);
        } else source->show(now, known);
    }
}
void battery_start(void) {
    uint32_t on = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-battery", &on, sizeof(on)) && on == 1 && kernel_thread_start(battery, nullptr, &thread) == KERN_SUCCESS)
        thread_deallocate(thread);
}
} // namespace
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, battery_start);
