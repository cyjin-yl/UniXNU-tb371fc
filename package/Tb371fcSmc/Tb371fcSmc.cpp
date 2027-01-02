/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Hardware-backed SM8250 thermal (TSENS v2) and power (MM8013/PM8150B) IOKit service
 * and read-only SMC Exchange provider, opt-in via boot-arg tb371fc-thermal=1.
 * Also runs the sampler when tb371fc-applesmc=1 so PR-2B's LateMetaClass binding
 * (Tb371fcAppleSmc.cpp) sees fresh hardware keys via tb371fc_smc_copy_live_table().
 *
 * Non-collision guarantee:
 *   Unlike the reverted NoSmc.cpp (53fe39b / d57828d), this file registers its own
 *   OSMetaClass names (Tb371fcSmcService / Tb371fcSmcUserClient) and never a static
 *   OSMetaClass named "AppleSMC". PR-2B subclasses AppleSMC dynamically only after
 *   com.apple.driver.AppleSMC has loaded.
 */
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>
#include <kern/startup.h>
#include <pexpert/pexpert.h>
#include <string.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>

#include "../Tb371fcInput/Tb371fcBatteryTelemetry.h"
#include "Tb371fcSmcCore.h"
#include "Tb371fcThermal.h"

namespace {
struct TsensWindow {
    uintptr_t base = 0;

    bool map(uint64_t physical, uint64_t size) {
        IODeviceMemory *memory = IODeviceMemory::withRange(physical, size);
        IOMemoryMap *mapping = memory ? memory->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        OSSafeReleaseNULL(memory);
        base = mapping ? mapping->getVirtualAddress() : 0;
        return base != 0;
    }
};

uint32_t tsensRead32(void *ctx, uint32_t offset) {
    const auto *win = static_cast<const TsensWindow *>(ctx);
    return *reinterpret_cast<volatile uint32_t *>(win->base + offset);
}

void tsensDelayUs(void *, uint32_t usec) {
    IODelay(usec);
}

IOLock *stateLock;
bool stateReady;
tb371fc_thermal_snapshot_t currentThermal;
tb371fc_battery_telemetry_t currentBattery;
tb371fc_smc_table_t currentTable;
} // namespace

class Tb371fcSmcUserClient final : public IOUserClient {
    OSDeclareFinalStructors(Tb371fcSmcUserClient)

public:
    bool start(IOService *provider) override {
        if (!IOUserClient::start(provider)) return false;
        setProperty(kIOUserClientDefaultLockingKey, kOSBooleanTrue);
        setProperty(kIOUserClientEntitlementsKey, kOSBooleanFalse); // read-only sensor telemetry
        return true;
    }

    IOReturn clientClose() override {
        terminate();
        return kIOReturnSuccess;
    }

    IOReturn externalMethod(
        uint32_t selector,
        IOExternalMethodArguments *arguments,
        IOExternalMethodDispatch *,
        OSObject *,
        void *) override {
        if (selector == TB371FC_SMC_SEL_OPEN || selector == TB371FC_SMC_SEL_CLOSE) {
            return kIOReturnSuccess;
        }
        if (selector != TB371FC_SMC_SEL_EXCHANGE || !arguments) {
            return kIOReturnUnsupported;
        }
        if (!arguments->structureInput || arguments->structureInputSize != sizeof(tb371fc_smc_exchange_t) ||
            !arguments->structureOutput || arguments->structureOutputSize != sizeof(tb371fc_smc_exchange_t)) {
            return kIOReturnBadArgument;
        }
        tb371fc_smc_exchange_t in = {}, out = {};
        tb371fc_smc_table_t table = {};
        memcpy(&in, arguments->structureInput, sizeof(in));
        if (!tb371fc_smc_copy_live_table(&table)) {
            tb371fc_smc_build_table(&table, nullptr, nullptr);
        }
        tb371fc_smc_dispatch(&table, &in, &out);
        memcpy(arguments->structureOutput, &out, sizeof(out));
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndFinalStructors(Tb371fcSmcUserClient, IOUserClient)

class Tb371fcSmcService final : public IOService {
    OSDeclareFinalStructors(Tb371fcSmcService)

public:
    void publishTelemetry(
        const tb371fc_thermal_snapshot_t &thermal,
        const tb371fc_battery_telemetry_t &battery,
        uint32_t keyCount) {
        setProperty("SmcKeyCount", keyCount, 32);
        setProperty("FanCount", 0ULL, 32);
        setProperty("Tsens0ValidMask", thermal.tsens0_valid_mask, 32);
        setProperty("Tsens1ValidMask", thermal.tsens1_valid_mask, 32);
        if (thermal.has_cpu_max) setProperty("CpuMaxTempMilliC", static_cast<uint64_t>(thermal.cpu_max_milli_c), 32);
        else removeProperty("CpuMaxTempMilliC");
        if (thermal.has_gpu_max) setProperty("GpuMaxTempMilliC", static_cast<uint64_t>(thermal.gpu_max_milli_c), 32);
        else removeProperty("GpuMaxTempMilliC");
        if (thermal.has_soc_max) setProperty("SocMaxTempMilliC", static_cast<uint64_t>(thermal.soc_max_milli_c), 32);
        else removeProperty("SocMaxTempMilliC");
        if (battery.valid) {
            setProperty("BatteryTempMilliC", static_cast<uint64_t>(battery.temp_milli_c), 32);
            setProperty("BatteryVoltageMv", battery.voltage_mv, 32);
            setProperty("BatteryCurrentMa", static_cast<uint64_t>(static_cast<int64_t>(battery.avg_current_ma)), 32);
        } else {
            removeProperty("BatteryTempMilliC");
            removeProperty("BatteryVoltageMv");
            removeProperty("BatteryCurrentMa");
        }
    }

    IOReturn newUserClient(
        task_t task,
        void *token,
        UInt32 type,
        OSDictionary *properties,
        IOUserClient **handler) override {
        Tb371fcSmcUserClient *client = OSTypeAlloc(Tb371fcSmcUserClient);
        if (!client) return kIOReturnNoMemory;
        if (client->initWithTask(task, token, type, properties) && client->attach(this)) {
            if (client->start(this)) {
                *handler = client;
                return kIOReturnSuccess;
            }
            client->detach(this);
        }
        client->release();
        return kIOReturnError;
    }
};
OSDefineMetaClassAndFinalStructors(Tb371fcSmcService, IOService)

namespace {
void pollLoop(void *, wait_result_t) {
    static TsensWindow t0Srot, t0Tm, t1Srot, t1Tm;
    IOService *platform;
    while (!(platform = IOService::getPlatform())) IOSleep(100);

    stateLock = IOLockAlloc();
    Tb371fcSmcService *service = OSTypeAlloc(Tb371fcSmcService);
    if (!stateLock || !service || !service->init()) {
        OSSafeReleaseNULL(service);
        return;
    }

    const bool haveT0Srot = t0Srot.map(TB371FC_TSENS0_SROT_PA, TB371FC_TSENS_MAP_SIZE);
    const bool haveT0Tm = t0Tm.map(TB371FC_TSENS0_TM_PA, TB371FC_TSENS_MAP_SIZE);
    const bool haveT1Srot = t1Srot.map(TB371FC_TSENS1_SROT_PA, TB371FC_TSENS_MAP_SIZE);
    const bool haveT1Tm = t1Tm.map(TB371FC_TSENS1_TM_PA, TB371FC_TSENS_MAP_SIZE);

    service->setProperty("UniXNU", "SM8250 hardware thermal and power telemetry (non-Apple SMC)");
    if (!service->attach(platform)) {
        OSSafeReleaseNULL(service);
        return;
    }
    service->registerService();

    bool logged = false;
    for (;; IOSleep(5000)) {
        tb371fc_thermal_snapshot_t thermal = {};
        tb371fc_battery_telemetry_t battery = {};
        tb371fc_smc_table_t table = {};

        tb371fc_tsens_sample_all(
            &thermal,
            tsensRead32,
            haveT0Srot ? &t0Srot : nullptr,
            haveT0Tm ? &t0Tm : nullptr,
            haveT1Srot ? &t1Srot : nullptr,
            haveT1Tm ? &t1Tm : nullptr,
            tsensDelayUs,
            nullptr,
            16u);
        (void)tb371fc_battery_telemetry_read(&battery);
        tb371fc_smc_build_table(&table, &thermal, &battery);

        IOLockLock(stateLock);
        currentThermal = thermal;
        currentBattery = battery;
        currentTable = table;
        // Readers may run before stateLock is allocated. Publish it with the first table.
        __atomic_store_n(&stateReady, true, __ATOMIC_RELEASE);
        IOLockUnlock(stateLock);

        service->publishTelemetry(thermal, battery, table.count);
        if (!logged) {
            logged = true;
            IOLog("TB THERMAL: tsens0=%x tsens1=%x cpu=%d gpu=%d soc=%d batt=%d keys=%u\n",
                  thermal.tsens0_valid_mask, thermal.tsens1_valid_mask,
                  thermal.has_cpu_max ? thermal.cpu_max_milli_c : -1,
                  thermal.has_gpu_max ? thermal.gpu_max_milli_c : -1,
                  thermal.has_soc_max ? thermal.soc_max_milli_c : -1,
                  battery.valid ? battery.temp_milli_c : -1,
                  table.count);
        }
    }
}

void thermalStart(void) {
    uint32_t thermalArg = 0, appleSmcArg = 0;
    thread_t thread;
    const bool thermalOn = PE_parse_boot_argn("tb371fc-thermal", &thermalArg, sizeof(thermalArg)) && thermalArg == 1;
    const bool appleSmcOn = PE_parse_boot_argn("tb371fc-applesmc", &appleSmcArg, sizeof(appleSmcArg)) && appleSmcArg == 1;
    if ((thermalOn || appleSmcOn) &&
        kernel_thread_start(pollLoop, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}

int sysctlThermal(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req) {
    if (!__atomic_load_n(&stateReady, __ATOMIC_ACQUIRE)) {
        return ENOENT;
    }
    tb371fc_thermal_snapshot_t thermal = {};
    tb371fc_battery_telemetry_t battery = {};
    uint32_t keys = 0;
    IOLockLock(stateLock);
    thermal = currentThermal;
    battery = currentBattery;
    keys = currentTable.count;
    IOLockUnlock(stateLock);

    char buf[256];
    int n = snprintf(
        buf, sizeof(buf),
        "tsens0=0x%x tsens1=0x%x cpu_mc=%d gpu_mc=%d soc_mc=%d batt_mc=%d batt_mv=%u batt_ma=%d keys=%u "
        "gauge_valid=%u charger_known=%u",
        thermal.tsens0_valid_mask, thermal.tsens1_valid_mask,
        thermal.has_cpu_max ? thermal.cpu_max_milli_c : -1,
        thermal.has_gpu_max ? thermal.gpu_max_milli_c : -1,
        thermal.has_soc_max ? thermal.soc_max_milli_c : -1,
        battery.valid ? battery.temp_milli_c : -1,
        battery.valid ? (unsigned)battery.voltage_mv : 0u,
        battery.valid ? (int)battery.avg_current_ma : 0,
        keys, (unsigned)battery.valid, (unsigned)(battery.valid && battery.charger_known));
    if (n < 0) return EINVAL;
    if (static_cast<size_t>(n) >= sizeof(buf)) n = static_cast<int>(sizeof(buf) - 1);
    return SYSCTL_OUT(req, buf, static_cast<size_t>(n) + 1u);
}
} // namespace

extern "C" bool tb371fc_smc_copy_live_table(tb371fc_smc_table_t *out) {
    if (!out) return false;
    if (!__atomic_load_n(&stateReady, __ATOMIC_ACQUIRE)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    IOLockLock(stateLock);
    *out = currentTable;
    IOLockUnlock(stateLock);
    return true;
}

SYSCTL_PROC(_kern, OID_AUTO, tb_thermal, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
            0, 0, sysctlThermal, "A", "SM8250 TSENS and battery telemetry");
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, thermalStart);
