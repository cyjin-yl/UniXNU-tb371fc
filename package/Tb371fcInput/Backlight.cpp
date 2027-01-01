// SPDX-License-Identifier: BSD-2-Clause-Patent
// The panel's backlight for macOS, boot-arg tb371fc-backlight=N: two KTZ8866, on SE5 and SE11.
//   N = 1       leave the level that the starting system set
//   N = 2..100  start with N percent
// macOS sends the brightness with a frame, in nits (MobileFramebuffer.cpp). A service with the property backlight-control and the range in
// IODisplayParameters is there as well, for programs that set "brightness-nits", a 16.16 fixed point number. The panel is not calibrated: the nits are nominal, linear in the chip's 11 bits.
// Only the two brightness registers are written. The enable register keeps the string configuration of the starting system.
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>
#include <kern/startup.h>
#include <kern/thread_call.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>

#include "Tb371fcEngine.h"

namespace {
constexpr uint32_t kMost = 2047, kLeast = 20, kNits = 400;       // never dark: nothing here could bring the picture back
enum Reason : uint32_t {kKey = 1, kCover = 2, kDisplay = 4};    // who wants the light off; it is on when nobody does
volatile uint32_t dark;
constexpr uint8_t kChip = 0x11, kLow = 0x04, kHigh = 0x05, kEnable = 0x08;
constexpr uint64_t kPowerPin = 0x0f500000 + 54 * kPin;            // HWEN of both chips, sm8250-lenovo-tb371fc.dts

struct Light {
    const char *name;
    uint64_t engineAt, pinsAt, clocksAt;
    uint32_t bits, branch;
    Window votes, clocks, engine, pins;
    tb371fc_geni_i2c_t bus;
    bool there;
};
// Each wrapper: core 2x, core, both AHB clocks and the engine's own clock (gcc-sm8250.c). Pins 12 and 13, function qup5; 60 and 61, qup11.
Light lights[2] = {
    {"SE5", TB371FC_GENI_I2C_SE5_KTZ_A_PA, 0x0f900000 + 12 * kPin, kGccEngines0, 1u << 6 | 1u << 7 | 1u << 8 | 1u << 9 | 1u << 15, 0x5fc,
     {}, {}, {}, {}, {}, false},
    {"SE11", TB371FC_GENI_I2C_SE11_KTZ_B_PA, 0x0f500000 + 60 * kPin, kGccEngines1, 1u << 18 | 1u << 19 | 1u << 20 | 1u << 21 | 1u << 25, 0x39c,
     {}, {}, {}, {}, {}, false},
};

int get(Light &light, uint32_t &level) {
    uint8_t low = 0, high = 0;
    int status = tb371fc_geni_i2c_write_read(&light.bus, kChip, &kLow, 1, &low, 1);
    if (!status) status = tb371fc_geni_i2c_write_read(&light.bus, kChip, &kHigh, 1, &high, 1);
    level = uint32_t(high) << 3 | (low & 7);
    return status;
}
int set(Light &light, uint32_t level) {
    const uint8_t low[2] = {kLow, uint8_t(level & 7)}, high[2] = {kHigh, uint8_t(level >> 3)};
    const int status = tb371fc_geni_i2c_write(&light.bus, kChip, low, 2, 0);
    return status ? status : tb371fc_geni_i2c_write(&light.bus, kChip, high, 2, 0);
}
} // namespace

class Tb371fcBacklight final : public IOService {
    OSDeclareFinalStructors(Tb371fcBacklight)

    IOLock *lock;
    thread_call_t setter;       // the engines are slow; a frame does not wait for them
    uint32_t wanted;            // thousandths of a nit, from the last frame that said so
    uint32_t chosen;            // what macOS asked for last, also while the light is off

    int write(uint32_t level) {
        int status = 0;
        for (Light &light : lights) if (light.there && !status) status = set(light, level);
        return status;
    }
    void apply(uint32_t reasons) {
        const bool change = !reasons != !dark;
        const int status = !change ? 0 : write(reasons ? 0 : chosen < kLeast ? kLeast : chosen);
        if (!status || !reasons) dark = reasons;   // after an error the light counts as on, so that the next press tries again
        if (change) IOLog("TB BACKLIGHT: %s (%u), status %d\n", reasons ? "off" : "on", reasons, status);
    }
    static void range(OSDictionary *all, const char *name, uint64_t least, uint64_t most, uint64_t now) {
        OSDictionary *one = OSDictionary::withCapacity(3);
        if (!one) return;
        const struct {const char *key; uint64_t value;} entries[] = {{"min", least}, {"max", most}, {"value", now}};
        for (const auto &entry : entries) {
            OSNumber *number = OSNumber::withNumber(entry.value, 32);
            if (number) one->setObject(entry.key, number);
            OSSafeReleaseNULL(number);
        }
        all->setObject(name, one);
        one->release();
    }
    void publish(uint32_t level) {
        OSDictionary *all = OSDictionary::withCapacity(2);
        if (!all) return;
        range(all, "brightness", 0, 65536, uint64_t(level) * 65536 / kMost);
        range(all, "BrightnessMilliNits", uint64_t(kLeast) * kNits * 1000 / kMost, kNits * 1000, uint64_t(level) * kNits * 1000 / kMost);
        setProperty("IODisplayParameters", all);
        all->release();
    }

public:
    bool startWith(IOService *platform, uint32_t level) {
        lock = IOLockAlloc();
        setter = thread_call_allocate([](thread_call_param_t self, thread_call_param_t) {
            auto *light = static_cast<Tb371fcBacklight *>(self);
            light->change(uint32_t(uint64_t(__atomic_load_n(&light->wanted, __ATOMIC_ACQUIRE)) * kMost / (kNits * 1000)));
        }, this);
        chosen = level;
        if (!lock || !setter || !attach(platform)) return false;
        setProperty("backlight-control", kOSBooleanTrue);
        publish(level);
        registerService();
        return true;
    }
    IOReturn change(uint32_t level) {
        level = level < kLeast ? kLeast : level > kMost ? kMost : level;
        IOLockLock(lock);
        const int status = dark ? 0 : write(level);
        if (!status) {
            chosen = level;
            publish(level);
        }
        IOLockUnlock(lock);
        return status ? kIOReturnIOError : kIOReturnSuccess;
    }
    void frame(uint32_t thousandths) {
        const uint32_t most = kNits * 1000;
        if (thousandths > most) thousandths = most;
        if (__atomic_exchange_n(&wanted, thousandths, __ATOMIC_ACQ_REL) != thousandths) thread_call_enter(setter);
    }
    // The key means the opposite of what the user sees. Returns whether the light has to come from macOS, which switched its display off.
    bool key() {
        IOLockLock(lock);
        const uint32_t before = dark;
        apply(before ? before & ~kKey : kKey);
        IOLockUnlock(lock);
        return before & kDisplay;
    }
    void turn(Reason reason, bool off) {
        IOLockLock(lock);
        apply(off ? dark | reason : dark & ~reason);
        IOLockUnlock(lock);
    }
    IOReturn setProperties(OSObject *properties) override {
        const IOReturn allowed = IOUserClient::clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator);
        if (allowed != kIOReturnSuccess) return allowed;
        const OSDictionary *wanted = OSDynamicCast(OSDictionary, properties);
        const OSNumber *nits = wanted ? OSDynamicCast(OSNumber, wanted->getObject("brightness-nits")) : nullptr;
        if (!nits) return kIOReturnUnsupported;
        const uint64_t most = uint64_t(kNits) << 16, value = nits->unsigned64BitValue();
        return change(uint32_t((value > most ? most : value) * kMost / most));
    }
};
OSDefineMetaClassAndFinalStructors(Tb371fcBacklight, IOService)

namespace {
Tb371fcBacklight *shown;
void backlight(void *, wait_result_t) {
    IOService *platform;
    while (!(platform = IOService::getPlatform())) IOSleep(100);
    uint32_t percent = 0, level = 0;
    PE_parse_boot_argn("tb371fc-backlight", &percent, sizeof(percent));
    // The boot loader leaves the pin high. If it is low, both chips are off: take the pin as Linux's regulator does, 150 us to start.
    static Window power;
    const bool mapped = power.map(kPowerPin, kPin), wasOff = mapped && !(power.read(4) & 1);
    if (wasOff) {
        power.write(4, 2);
        power.write(0, 1u << 9);                // GPIO, output, 2 mA, no pull
        IODelay(300);
    }
    for (Light &light : lights) {
        uint32_t now = 0;
        int status = -1;
        if (light.votes.map(kGccVotes, 0x1000) && light.clocks.map(light.clocksAt, 0x1000) && light.engine.map(light.engineAt, 0x4000) &&
            light.pins.map(light.pinsAt, 2 * kPin) && engineClock(light.votes, light.clocks, light.bits, light.branch)) {
            for (unsigned pin = 0; pin < 2; ++pin) light.pins.write(pin * kPin, 1u << 2);      // the engine's function, 2 mA, no pull
            status = engineStart(light.bus, light.engine);
            if (!status) status = get(light, now);
            const uint8_t enable[2] = {kEnable, 0x7f};          // the chip itself and its six strings; after a reset it is off
            if (!status && wasOff) status = tb371fc_geni_i2c_write(&light.bus, kChip, enable, 2, 0);
        }
        light.there = !status;
        if (light.there && !level) level = now;
        IOLog("TB BACKLIGHT: %s status %d level %u%s\n", light.name, status, now, wasOff ? ", was off" : "");
    }
    if (!lights[0].there && !lights[1].there) return;
    Tb371fcBacklight *service = OSTypeAlloc(Tb371fcBacklight);
    if (!service || !service->init() || !service->startWith(platform, level)) {OSSafeReleaseNULL(service); return;}
    __atomic_store_n(&shown, service, __ATOMIC_RELEASE);
    if (percent > 1) IOLog("TB BACKLIGHT: set to %u %%, status %x\n", percent, service->change((percent > 100 ? 100 : percent) * kMost / 100));
}
void backlight_start(void) {
    uint32_t on = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-backlight", &on, sizeof(on)) && on && kernel_thread_start(backlight, nullptr, &thread) == KERN_SUCCESS)
        thread_deallocate(thread);
}
} // namespace
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, backlight_start);

// The power key (MacHidInput.cpp), the cover (CoverSysctl.c) and macOS's own display sleep (MobileFramebuffer.cpp). The machine goes on
// running. The key answers true when macOS has to wake its display.
extern "C" bool tb371fc_backlight_key(void) {
    Tb371fcBacklight *service = __atomic_load_n(&shown, __ATOMIC_ACQUIRE);
    return service && service->key();
}
extern "C" void tb371fc_backlight_display(bool on) {
    if (Tb371fcBacklight *service = __atomic_load_n(&shown, __ATOMIC_ACQUIRE)) service->turn(kDisplay, !on);
}
extern "C" void tb371fc_backlight_nits(uint32_t thousandths) {
    if (Tb371fcBacklight *service = __atomic_load_n(&shown, __ATOMIC_ACQUIRE)) service->frame(thousandths);
}
extern "C" int tb371fc_backlight_cover(bool closed) {
    Tb371fcBacklight *service = __atomic_load_n(&shown, __ATOMIC_ACQUIRE);
    if (service) service->turn(kCover, closed);
    return service ? 0 : ENXIO;
}
extern "C" bool tb371fc_backlight_is_dark(void) {return dark;}
