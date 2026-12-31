// SPDX-License-Identifier: BSD-2-Clause-Patent
// The tablet's four speaker amplifiers for SoundHost.cpp: the bus they share, their reset lines, the maker's settings file from the root volume.
// They are started when a sound starts, all four, and speak together. If one fails, none speaks.
#include <sys/errno.h>

#include "../RootFile/RootFile.h"
#include "../Tb371fcInput/Tb371fcEngine.h"
#include "Amplifier.h"
#include "SoundHost.h"

namespace {
// sm8250-lenovo-tb371fc.dts and sm8250.dtsi: engine 1 of wrapper 2 is i2c15; gpio44 and 45, tile "south"; the resets in tile "north".
constexpr uint64_t kEngine = 0x00884000, kEngineClocks = 0x0011e000, kPins = 0x0f500000 + 44 * kPin, kResets = 0x0f900000 + 115 * kPin;
// gcc-sm8250.c: wrapper 2's core, both AHB clocks, core 2x and this engine, in APCS_CLOCK_BRANCH_ENA_VOTE_2 (0x52010).
constexpr uint32_t kVoteBits = 1u << 0 | 1u << 1 | 1u << 2 | 1u << 3 | 1u << 5, kBranch = 0x13c, kSource = 0x140;
constexpr uint8_t kDevices[] = {0x34, 0x35, 0x36, 0x37};
constexpr char kFile[] = ROOT_FILE_FIRMWARE "lenovo/tb371fc/tfa98xx.cnt", kProfile[] = "music";

Window votes, clocks, engine, pins, resets;
tb371fc_geni_i2c_t bus;
void *settings;
size_t settingsSize;
bool ready;

int busWrite(void *, uint8_t device, const uint8_t *bytes, size_t length) {
    for (unsigned tries = 0; tries < 3; ++tries, IODelay(100))
        if (tb371fc_geni_i2c_write(&bus, device, bytes, length, 0) == TB371FC_I2C_OK) return 0;
    return EIO;
}
int busRead(void *, uint8_t device, uint8_t at, uint8_t *bytes, size_t length) {
    for (unsigned tries = 0; tries < 3; ++tries, IODelay(100))
        if (tb371fc_geni_i2c_write_read(&bus, device, &at, 1, bytes, length) == TB371FC_I2C_OK) return 0;
    return EIO;
}
void busSleep(void *, unsigned milliseconds) {IOSleep(milliseconds);}
constexpr amplifier_bus amplifiers = {nullptr, busWrite, busRead, busSleep};

const char *prepare() {
    if (!settings) {
        if (root_file_read(kFile, 1u << 20, &settings, &settingsSize)) {settings = nullptr; return "no settings file";}
        if (amplifier_file_check(static_cast<const uint8_t *>(settings), settingsSize)) {
            root_file_free(settings, settingsSize);
            settings = nullptr;
            return "a damaged settings file";
        }
    }
    if (!votes.base && (!votes.map(kGccVotes, 0x1000) || !clocks.map(kEngineClocks, 0x1000) || !engine.map(kEngine, 0x4000) ||
                        !pins.map(kPins, 2 * kPin) || !resets.map(kResets, 4 * kPin))) return "no registers";
    const Window second = {votes.base + 8};             // engineClock() knows the first vote register, wrapper 2 has the next one
    if (clocks.read(kSource + 4) & 0x71f) {             // the 19.2 MHz crystal, undivided
        clocks.write(kSource + 4, 0);
        clocks.write(kSource, clocks.read(kSource) | 1);
        for (unsigned i = 0; i < 500 && (clocks.read(kSource) & 1); ++i) IODelay(1);
    }
    if (!engineClock(second, clocks, kVoteBits, kBranch)) return "no clock for the bus";
    if ((engine.read(0x68) >> 8 & 0xff) != 3) return "the engine is not an I2C one";
    for (unsigned pin = 0; pin < 2; ++pin) pins.write(pin * kPin, 1u << 2);          // qup15, 2 mA; the pulls are on the board
    if (engineStart(bus, engine)) return "the engine does not start";
    for (unsigned i = 0; i < 4; ++i) {                                               // a high level resets
        resets.write(i * kPin + 4, 2);
        resets.write(i * kPin, 1u << 9);
    }
    IODelay(1000);
    for (unsigned i = 0; i < 4; ++i) resets.write(i * kPin + 4, 0);
    IODelay(1000);
    return nullptr;
}
} // namespace

int amplifier_start(void) {
    if (!ready) {
        if (const char *why = prepare()) {IOLog("AMPLIFIER: %s\n", why); return EIO;}
        ready = true;
    }
    int error = 0;
    for (const uint8_t device : kDevices) {
        if ((error = amplifier_up(&amplifiers, device, static_cast<const uint8_t *>(settings), settingsSize, kProfile))) {
            IOLog("AMPLIFIER: 0x%x does not start, %d\n", device, error);
            break;
        }
    }
    for (const uint8_t device : kDevices) if (!error) error = amplifier_silence(&amplifiers, device, 0);
    if (error) amplifier_stop();
    return error;
}

void amplifier_stop(void) {
    if (!ready) return;
    for (const uint8_t device : kDevices) (void)amplifier_silence(&amplifiers, device, 1);
    for (const uint8_t device : kDevices) (void)amplifier_down(&amplifiers, device);
}
