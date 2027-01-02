# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the battery poller's SMC publication across gauge and charger read failures."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
HARNESS = r'''
#include <cassert>
#include <cstdint>
#include <thread>
#include "scripts/route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.h"
#include "package/Tb371fcSmc/Tb371fcSmcCore.h"

// Substitute only the platform, clock and hardware interfaces used by Battery.cpp.
#define TB371FC_ENGINE_H
#define TB371FC_PMIC_H
constexpr unsigned kGccVotes = 0, kGccEngines0 = 0, kPin = 4096;
struct Window {
    bool map(uint64_t, uint64_t) { return true; }
    void write(unsigned, unsigned) {}
};
bool engineClock(Window &, Window &, unsigned, unsigned) { return true; }
int engineStart(tb371fc_geni_i2c_t &, Window &) { return 0; }
static unsigned poll;
struct Pmic {
    bool open() { return true; }
    int channel(unsigned part) const { return part; }
    bool read(int, uint8_t address, uint8_t &value) const {
        if (poll == 2) return false;
        value = (address == 0x0b) ? 1 : 3;
        return true;
    }
    bool writer(int, Window &) { return false; }
    static bool write(const Window &, uint8_t, uint8_t) { assert(false); return false; }
};
extern "C" tb371fc_i2c_status_t tb371fc_mm8013_read_word(tb371fc_geni_i2c_t *, uint8_t reg, uint16_t *word) {
    if (poll == 1 && reg == 0x2c) return TB371FC_I2C_ERR_NACK;
    switch (reg) {
    case 0x06: *word = 3000; break;
    case 0x08: *word = 3900 + poll; break;
    case 0x14: *word = 100; break;
    case 0x2c: *word = 60; break;
    default: *word = 0; break;
    }
    return TB371FC_I2C_OK;
}

using thread_t = void *;
using wait_result_t = int;
#define STARTUP(a, b, fn) static auto const startup __attribute__((unused)) = fn
#define OSDeclareFinalStructors(T)
#define OSDefineMetaClassAndFinalStructors(T, Super)
#define OSTypeAlloc(T) new T
#define OSSafeReleaseNULL(p) do { delete p; p = nullptr; } while (0)
constexpr unsigned KERN_SUCCESS = 0, NSEC_PER_SEC = 1000000000;
constexpr bool kOSBooleanTrue = true, kOSBooleanFalse = false;
constexpr unsigned kIOPMDriverAssertionPreventSystemIdleSleepBit = 1;
constexpr unsigned kIOPMDriverAssertionPreventDisplaySleepBit = 2, kIOPMDriverAssertionLevelOn = 1;
int PE_parse_boot_argn(const char *, void *, unsigned) { return 0; }
int kernel_thread_start(void (*)(void *, int), void *, thread_t *) { return 1; }
void thread_deallocate(thread_t) {}
uint64_t mach_absolute_time() { return poll * 10ULL * NSEC_PER_SEC; }
void absolutetime_to_nanoseconds(uint64_t t, uint64_t *out) { *out = t; }
void IOLog(const char *, ...) {}
struct IOService {
    static IOService *getPlatform() { static IOService platform; return &platform; }
    static IOService *getPMRootDomain() { return getPlatform(); }
    void createPMAssertion(unsigned, unsigned, IOService *, const char *) {}
};
struct IOPMPowerSource : IOService {
    static inline IOPMPowerSource *source;
    virtual ~IOPMPowerSource() = default;
    bool init() { return true; }
    bool attach(IOService *) { return true; }
    void start(IOService *) {}
    void registerService() { source = this; }
    void setBatteryInstalled(bool) {}
    void setExternalConnected(bool) {}
    void setExternalChargeCapable(bool) {}
    void setIsCharging(bool) {}
    void setCurrentCapacity(unsigned) {}
    void setMaxCapacity(unsigned) {}
    void setVoltage(unsigned) {}
    void setAmperage(int) {}
    void setCycleCount(unsigned) {}
    void setTimeRemaining(unsigned) {}
    void setProperty(const char *, unsigned, unsigned = 0) {}
    void updateStatus() {}
};
struct Done {};
void IOSleep(unsigned delay) {
    assert(delay == 10000);
    tb371fc_battery_telemetry_t sample = {};
    const bool valid = tb371fc_battery_telemetry_read(&sample);
    assert(valid == (poll != 1) && sample.valid == valid);
    assert(sample.charger_known == (poll == 0 || poll == 3));
    tb371fc_smc_table_t table = {};
    tb371fc_smc_build_table(&table, nullptr, &sample);
    const auto *voltage = tb371fc_smc_find_key(&table, TB371FC_SMC_KEY_B0AV);
    assert((voltage != nullptr) == valid);
    if (voltage) assert((voltage->value[0] * 256u + voltage->value[1]) == 3900u + poll);
    assert((tb371fc_smc_find_key(&table, TB371FC_SMC_KEY_AC_W) != nullptr) == sample.charger_known);
    assert(!tb371fc_smc_find_key(&table, TB371FC_SMC_KEY_CH0I));
    if (++poll == 4) throw Done{};
}
#include "package/Tb371fcInput/Battery.cpp"
static void checkConcurrentSnapshots() {
    tb371fc_battery_telemetry_t sample = {};
    sample.valid = true;
    sample.voltage_mv = 4000;
    sample.avg_current_ma = -400;
    tb371fc_battery_telemetry_publish(&sample);
    std::thread writer([sample]() mutable {
        for (int i = 0; i < 50000; ++i) {
            sample.voltage_mv = i % 2 ? 4000 : 3600;
            sample.avg_current_ma = i % 2 ? -400 : 800;
            tb371fc_battery_telemetry_publish(&sample);
        }
    });
    for (int i = 0; i < 50000; ++i) {
        tb371fc_battery_telemetry_t copy = {};
        if (!tb371fc_battery_telemetry_read(&copy)) continue;
        assert((copy.voltage_mv == 4000 && copy.avg_current_ma == -400) ||
               (copy.voltage_mv == 3600 && copy.avg_current_ma == 800));
    }
    writer.join();
    assert(tb371fc_battery_telemetry_read(&sample));
    assert(sample.voltage_mv == 4000 && sample.avg_current_ma == -400);
}
int main() {
    try { battery(nullptr, 0); } catch (Done &) {}
    assert(poll == 4);
    delete IOPMPowerSource::source;
    checkConcurrentSnapshots();
}
'''


class BatteryTelemetry(unittest.TestCase):
    def test_gauge_loss_charger_loss_and_recovery(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for header in ("IOKit/IOPlatformExpert.h", "IOKit/pwr_mgt/IOPMPowerSource.h",
                           "IOKit/pwr_mgt/RootDomain.h", "kern/startup.h", "pexpert/pexpert.h"):
                path = root / header
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            source = root / "poll.cpp"
            source.write_text(HARNESS)
            binary = root / "poll"
            subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-pthread", "-Wall", "-Wextra", "-Werror",
                            "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", root, "-I", ROOT,
                            source, "-o", binary], check=True)
            subprocess.run([binary], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
