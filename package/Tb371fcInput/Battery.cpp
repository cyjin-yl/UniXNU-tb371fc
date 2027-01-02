// SPDX-License-Identifier: BSD-2-Clause-Patent
// The battery for macOS, boot-arg tb371fc-battery=1: the MM8013 fuel gauge on SE3 is read every 10 s and shown as an IOPMPowerSource,
// from which powerd makes the menu bar's battery. The charger in the PM8150B says whether a power source is connected and whether it
// charges. Nothing is written to the gauge. With tb371fc-charging=1 the charger is supervised too: see Charging.h.
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/startup.h>
#include <pexpert/pexpert.h>

#include "Charging.h"
#include "Tb371fcBatteryTelemetry.h"
#include "Tb371fcEngine.h"
#include "Tb371fcPmic.h"

namespace {
struct TelemetrySlot {
    uint32_t seq;
    uint8_t bytes[sizeof(tb371fc_battery_telemetry_t)];
} gBatteryTelemetry;
} // namespace

extern "C" void tb371fc_battery_telemetry_publish(const tb371fc_battery_telemetry_t *snapshot) {
    if (!snapshot) return;
    // One battery poller writes. An overlapping reader must use atomic accesses
    // even when it will discard the copy after comparing sequence numbers.
    const auto *bytes = reinterpret_cast<const uint8_t *>(snapshot);
    const uint32_t seq = __atomic_load_n(&gBatteryTelemetry.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&gBatteryTelemetry.seq, seq + 1u, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < sizeof(*snapshot); ++i) {
        __atomic_store_n(&gBatteryTelemetry.bytes[i], bytes[i], __ATOMIC_RELEASE);
    }
    __atomic_store_n(&gBatteryTelemetry.seq, seq + 2u, __ATOMIC_RELEASE);
}

extern "C" bool tb371fc_battery_telemetry_read(tb371fc_battery_telemetry_t *out) {
    if (!out) return false;
    for (unsigned attempt = 0; attempt < 8u; ++attempt) {
        const uint32_t before = __atomic_load_n(&gBatteryTelemetry.seq, __ATOMIC_ACQUIRE);
        if (before & 1u) continue;
        tb371fc_battery_telemetry_t copy;
        auto *bytes = reinterpret_cast<uint8_t *>(&copy);
        for (unsigned i = 0; i < sizeof(copy); ++i) {
            bytes[i] = __atomic_load_n(&gBatteryTelemetry.bytes[i], __ATOMIC_ACQUIRE);
        }
        const uint32_t after = __atomic_load_n(&gBatteryTelemetry.seq, __ATOMIC_RELAXED);
        if (before == after) {
            *out = copy;
            return copy.valid;
        }
    }
    return false;
}

namespace {
struct Charger {bool online, charging, full;};

class ChargerPort {
    // The PM8150B is slave 2: charger 0x1000, buck converter 0x1100, USB input 0x1300, Type-C 0x1500.
    enum {Chgr, Dcdc, Usbin, TypeC, Parts};
    Pmic pmic;
    int channels[Parts] = {-1, -1, -1, -1};
    Window writers[Parts];
    charging_state_t state = {};
    charging_orders_t last = {};
    uint8_t bootLimit = 0, bootMode = 0, bootLoad = 0;
    bool supervises = false, first = true;

    bool get(int part, uint8_t address, uint8_t &value) const {return pmic.read(channels[part], address, value);}
    bool put(int part, uint8_t address, uint8_t mask, uint8_t value) const {
        uint8_t now = 0;
        if (!get(part, address, now)) return false;
        const uint8_t want = uint8_t((now & ~mask) | (value & mask));
        if (now == want) return true;
        return Pmic::write(writers[part], address, want) && get(part, address, now) && (now & mask) == (value & mask);
    }
    // The limit first: it is in force as soon as the mode changes. Without a limit, back to what the boot loader left.
    bool limitInput(uint8_t limit) const {
        return put(Usbin, 0x70, 0xff, limit ? limit : bootLimit) && put(Usbin, 0x66, 1, limit ? 1 : bootMode) && put(Usbin, 0x42, 1, 0) &&
               put(Usbin, 0x65, 1 << 4, limit ? 1 << 4 : bootLoad);
    }

public:
    bool open() {
        if (!pmic.open()) return false;
        const uint32_t peripherals[Parts] = {0x210, 0x211, 0x213, 0x215};
        for (int i = 0; i < Parts; ++i) channels[i] = pmic.channel(peripherals[i]);
        return channels[Chgr] >= 0 && channels[Dcdc] >= 0;
    }
    bool supervise() {
        supervises = pmic.writer(channels[Chgr], writers[Chgr]) && pmic.writer(channels[Usbin], writers[Usbin]) &&
                     get(Usbin, 0x70, bootLimit) && get(Usbin, 0x66, bootMode) && get(Usbin, 0x65, bootLoad);
        return supervises;
    }
    bool read(Charger &now) const {
        uint8_t path = 0, status = 0;
        if (!get(Dcdc, 0x0b, path) || !get(Chgr, 0x06, status)) return false;
        status &= 7;                            // 1 trickle, 2 pre, 3 full on, 4 taper, 5 finished
        now.online = path & 1;                  // VALID_INPUT_POWER_SOURCE
        now.charging = status >= 1 && status <= 4;
        now.full = status == 5;
        return true;
    }
    // Every 10 s. `gauge` is null when the gauge could not be read; then charging stops.
    void control(const tb371fc_mm8013_snapshot_t *gauge, uint64_t seconds) {
        if (!supervises) return;
        charging_readings_t now = {};
        if (gauge) {
            now.gauge_read = true;
            now.temperature = gauge->temp_milli_c / 100;
            now.battery_mv = gauge->voltage_mv;
        }
        now.charger_read = get(Chgr, 0x06, now.status) && get(Chgr, 0x07, now.error) && get(Chgr, 0x0d, now.temperature_status) &&
                           get(Chgr, 0x61, now.current) && get(Chgr, 0x70, now.voltage);
        if (!get(TypeC, 0x06, now.type_c)) now.type_c = 0;
        const charging_orders_t orders = charging_step(&state, &now, seconds);
        bool done = true;
        if (now.charger_read) done = put(Chgr, 0x61, 0xff, orders.current) && put(Chgr, 0x70, 0xff, orders.voltage);
        // Limits that do not hold are no limits. Everything is written each round, so a lost write is repeated.
        done = put(Chgr, 0x42, 1, orders.charge && done) && done;
        done = put(Usbin, 0x40, 1, orders.input_off) && done;
        done = limitInput(orders.input_limit) && done;
        if (first || !done || orders.charge != last.charge || orders.input_off != last.input_off || orders.input_limit != last.input_limit) {
            uint8_t settled = 0;
            get(Dcdc, 0x08, settled);
            IOLog("TB CHARGER: charge %d input %s, limit %u mA (0: detected, now %u), battery %u mA to %u mV, faults %x%s\n", orders.charge,
                  orders.input_off ? "off" : "on", orders.input_limit * 50, settled * 50, orders.current * 50, 3600 + orders.voltage * 10,
                  state.faults, done ? "" : ", a write failed");
        }
        first = false;
        last = orders;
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
        const bool full = external && !charging && (!charger || charger->full);
        const tb371fc_battery_telemetry_t telemetry = {
            true, charger != nullptr, external, charging, full,
            now.temp_milli_c, now.voltage_mv, int16_t(current),
            now.remaining_mah, now.full_charge_mah, now.soc_percent,
        };
        tb371fc_battery_telemetry_publish(&telemetry);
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

// Not tb371fc_mm8013_read_snapshot(): it drops everything if register 0x3c, whose meaning on this gauge is not confirmed, is above 100;
// and it has 0x0c and 0x0e the wrong way round. In Linux (mm8013.c) the first is the charge now, the second the charge when full. macOS
// divides one by the other, and showed 1 % for 19 %.
int snapshot(tb371fc_geni_i2c_t &bus, tb371fc_mm8013_snapshot_t &now) {
    uint16_t current = 0;
    now = {};
    now.design_capacity_mah = TB371FC_BATTERY_DESIGN_MAH;
    const struct {uint8_t at; uint16_t *to;} words[] = {{0x06, &now.raw_temp_dk}, {0x08, &now.voltage_mv}, {0x0a, &now.flags},
        {0x0c, &now.remaining_mah}, {0x0e, &now.full_charge_mah}, {0x14, &current}, {0x2a, &now.cycle_count}, {0x2c, &now.soc_percent}};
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
    uint32_t supervise = 0;
    if (charger && PE_parse_boot_argn("tb371fc-charging", &supervise, sizeof(supervise)) && supervise == 1 && !g.charger.supervise())
        IOLog("TB CHARGER: its channels are not ours\n");
    Tb371fcBattery *source = nullptr;
    unsigned failed = 0;
    for (;; IOSleep(10000)) {
        tb371fc_mm8013_snapshot_t now;
        if (!status) status = snapshot(g.bus, now);
        uint64_t nanoseconds = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &nanoseconds);
        g.charger.control(status ? nullptr : &now, nanoseconds / NSEC_PER_SEC);
        if (status) {
            // Withdraw the last gauge sample from the next SMC poll, including on retries.
            const tb371fc_battery_telemetry_t unavailable = {};
            tb371fc_battery_telemetry_publish(&unavailable);
            if (++failed <= 3) IOLog("TB BATTERY: gauge read %d\n", status);
            if (!source && failed == 10 && !supervise) return;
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
