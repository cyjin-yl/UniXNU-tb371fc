#!/usr/bin/env python3
"""Host C11/C++17 unit tests and non-collision checks for TB371FC TSENS v2 and SMC core (PR-2A)."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SMC_DIR = ROOT / "package/Tb371fcSmc"
SMC_CPP = SMC_DIR / "Tb371fcSmc.cpp"
SMC_TEST_C = ROOT / "tests/tb371fc_smc_test.c"
NATIVE_INPUT_PY = ROOT / "scripts/route_a_native_input.py"


def _find_tool(*candidates: str) -> str:
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    raise unittest.SkipTest(f"none of {candidates} found on host")


class TestRouteATb371fcSmc(unittest.TestCase):
    def test_c11_thermal_and_smc_core_with_sanitizers(self):
        cc = os.environ.get("CC") or _find_tool("clang", "cc", "gcc")
        with tempfile.TemporaryDirectory() as work:
            binary = Path(work) / "tb371fc_smc_test"
            subprocess.run(
                [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                 str(SMC_TEST_C), "-o", str(binary)],
                check=True,
            )
            res = subprocess.run([str(binary)], capture_output=True, text=True, check=True)
            self.assertIn("PASS: TB371FC TSENS v2 and SMC core host tests", res.stdout)

    def test_cpp17_iokit_service_harness_and_non_collision_guarantee(self):
        cxx = os.environ.get("CXX") or _find_tool("clang++", "c++", "g++")
        nm = _find_tool("nm", "llvm-nm")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for subdir in ("IOKit", "kern", "pexpert", "sys"):
                (root / subdir).mkdir()
            (root / "IOKit/IOKitKeys.h").write_text(
                '#pragma once\n'
                '#define kIOUserClientDefaultLockingKey "IOUserClientDefaultLocking"\n'
                '#define kIOUserClientEntitlementsKey "IOUserClientEntitlements"\n'
            )
            (root / "IOKit/IOLib.h").write_text(
                '#pragma once\n'
                '#include <cstdint>\n'
                '#include <cstdio>\n'
                '#include <cstdlib>\n'
                'typedef int IOReturn;\n'
                'typedef uint32_t UInt32;\n'
                'typedef void *task_t;\n'
                'typedef void *thread_t;\n'
                'typedef int wait_result_t;\n'
                'typedef int kern_return_t;\n'
                '#define KERN_SUCCESS 0\n'
                '#define kIOReturnSuccess 0\n'
                '#define kIOReturnError (-1)\n'
                '#define kIOReturnNoMemory (-2)\n'
                '#define kIOReturnUnsupported (-3)\n'
                '#define kIOReturnBadArgument (-4)\n'
                '#define kIOMapAnywhere 0u\n'
                '#define kIOMapInhibitCache 0u\n'
                'struct IOLock { int dummy; };\n'
                'inline IOLock *IOLockAlloc() { return new IOLock{0}; }\n'
                'inline void IOLockLock(IOLock *) {}\n'
                'inline void IOLockUnlock(IOLock *) {}\n'
                'inline void IOSleep(unsigned) {}\n'
                'inline void IODelay(unsigned) {}\n'
                'inline void IOLog(const char *, ...) {}\n'
                'inline kern_return_t kernel_thread_start(void (*)(void *, wait_result_t), void *, thread_t *) { return KERN_SUCCESS; }\n'
                'inline void thread_deallocate(thread_t) {}\n'
                'struct OSObject { virtual ~OSObject() = default; void release() {} };\n'
                'struct OSDictionary : OSObject {};\n'
                'static OSObject gTrueObj, gFalseObj;\n'
                '#define kOSBooleanTrue (&gTrueObj)\n'
                '#define kOSBooleanFalse (&gFalseObj)\n'
                '#define OSSafeReleaseNULL(p) do { if (p) { (p)->release(); (p) = nullptr; } } while (0)\n'
                '#define OSTypeAlloc(T) (new T())\n'
                '#define OSDeclareFinalStructors(T)\n'
                '#define OSDefineMetaClassAndFinalStructors(T, Super)\n'
            )
            (root / "IOKit/IODeviceMemory.h").write_text(
                '#pragma once\n'
                '#include <IOKit/IOLib.h>\n'
                'struct IOMemoryMap : OSObject { uintptr_t getVirtualAddress() const { return 0; } };\n'
                'struct IODeviceMemory : OSObject {\n'
                '    static IODeviceMemory *withRange(uint64_t, uint64_t) { return nullptr; }\n'
                '    IOMemoryMap *map(unsigned) { return nullptr; }\n'
                '};\n'
            )
            (root / "IOKit/IOPlatformExpert.h").write_text(
                '#pragma once\n'
                '#include <IOKit/IOLib.h>\n'
                '#include <map>\n'
                '#include <string>\n'
                'struct IOUserClient;\n'
                'struct IOService : OSObject {\n'
                '    std::map<std::string, uint64_t> numProps;\n'
                '    std::map<std::string, std::string> strProps;\n'
                '    virtual bool init() { return true; }\n'
                '    virtual bool start(IOService *) { return true; }\n'
                '    virtual bool attach(IOService *) { return true; }\n'
                '    virtual void detach(IOService *) {}\n'
                '    virtual void terminate() {}\n'
                '    virtual void registerService() {}\n'
                '    void setProperty(const char *k, OSObject *) { strProps[k] = "obj"; }\n'
                '    void setProperty(const char *k, const char *v) { strProps[k] = v; }\n'
                '    void setProperty(const char *k, uint64_t v, unsigned) { numProps[k] = v; }\n'
                '    virtual IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **) { return kIOReturnUnsupported; }\n'
                '    static IOService *getPlatform() { return nullptr; }\n'
                '};\n'
            )
            (root / "IOKit/IOUserClient.h").write_text(
                '#pragma once\n'
                '#include <IOKit/IOPlatformExpert.h>\n'
                'struct IOExternalMethodDispatch {};\n'
                'struct IOExternalMethodArguments {\n'
                '    const void *structureInput = nullptr;\n'
                '    size_t structureInputSize = 0;\n'
                '    void *structureOutput = nullptr;\n'
                '    size_t structureOutputSize = 0;\n'
                '};\n'
                'struct IOUserClient : IOService {\n'
                '    bool initWithTask(task_t, void *, UInt32, OSDictionary *) { return true; }\n'
                '    virtual IOReturn clientClose() { return kIOReturnSuccess; }\n'
                '    virtual IOReturn externalMethod(uint32_t, IOExternalMethodArguments *, IOExternalMethodDispatch *, OSObject *, void *) { return kIOReturnUnsupported; }\n'
                '};\n'
            )
            (root / "kern/startup.h").write_text('#pragma once\n#define STARTUP(a, b, fn) static void (*const gStartup_##fn)(void) __attribute__((unused)) = (fn)\n')
            (root / "pexpert/pexpert.h").write_text(
                '#pragma once\n'
                'inline int PE_parse_boot_argn(const char *, void *, int) { return 0; }\n'
            )
            (root / "sys/errno.h").write_text('#pragma once\n#include <cerrno>\n')
            (root / "sys/param.h").write_text('#pragma once\n')
            (root / "sys/sysctl.h").write_text(
                '#pragma once\n'
                '#include <cstring>\n'
                '#define __unused __attribute__((unused))\n'
                'struct sysctl_oid {};\n'
                'struct sysctl_req { char out[256]; size_t len; };\n'
                'inline int SYSCTL_OUT(sysctl_req *r, const void *p, size_t n) {\n'
                '    if (!r || n > sizeof(r->out)) return EINVAL;\n'
                '    std::memcpy(r->out, p, n); r->len = n; return 0;\n'
                '}\n'
                '#define SYSCTL_PROC(...)\n'
            )

            harness = root / "harness.cpp"
            harness.write_text(r'''
#undef NDEBUG
#include <cassert>
#include <cstring>
#include "Tb371fcSmc.cpp"

static tb371fc_battery_telemetry_t gMockBattery = {};
extern "C" bool tb371fc_battery_telemetry_read(tb371fc_battery_telemetry_t *out) {
    if (!out || !gMockBattery.valid) return false;
    *out = gMockBattery;
    return true;
}

int main() {
    // 1. Opt-in boot-arg default OFF starts no thread; sysctl returns ENOENT cleanly.
    thermalStart();
    sysctl_req req = {};
    assert(sysctlThermal(nullptr, nullptr, 0, &req) == ENOENT);

    // 2. Populate realistic hardware state and build table.
    stateLock = IOLockAlloc();
    tb371fc_thermal_snapshot_t thermal = {};
    thermal.tsens0_valid_mask = 0x80ffu;
    thermal.tsens1_valid_mask = 0x0101u;
    thermal.has_cpu_max = true; thermal.cpu_max_milli_c = 58000;
    thermal.has_gpu_max = true; thermal.gpu_max_milli_c = 49000;
    thermal.has_soc_max = true; thermal.soc_max_milli_c = 37000;
    gMockBattery.valid = true;
    gMockBattery.external_online = false;
    gMockBattery.charging = false;
    gMockBattery.temp_milli_c = 29500;
    gMockBattery.voltage_mv = 3980;
    gMockBattery.avg_current_ma = -650;

    tb371fc_battery_telemetry_t batt = {};
    assert(tb371fc_battery_telemetry_read(&batt));
    tb371fc_smc_build_table(&currentTable, &thermal, &batt);
    currentThermal = thermal;
    currentBattery = batt;
    stateReady = true;

    // 3. Verify IOKit service properties and user client methods.
    Tb371fcSmcService svc;
    svc.publishTelemetry(thermal, batt, currentTable.count);
    assert(svc.numProps["SmcKeyCount"] == 13u);
    assert(svc.numProps["FanCount"] == 0u);
    assert(svc.numProps["CpuMaxTempMilliC"] == 58000u);
    assert(svc.numProps["BatteryVoltageMv"] == 3980u);

    IOUserClient *rawClient = nullptr;
    assert(svc.newUserClient(nullptr, nullptr, 0, nullptr, &rawClient) == kIOReturnSuccess);
    assert(rawClient != nullptr);

    assert(rawClient->externalMethod(TB371FC_SMC_SEL_OPEN, nullptr, nullptr, nullptr, nullptr) == kIOReturnSuccess);
    assert(rawClient->externalMethod(TB371FC_SMC_SEL_CLOSE, nullptr, nullptr, nullptr, nullptr) == kIOReturnSuccess);
    assert(rawClient->externalMethod(99u, nullptr, nullptr, nullptr, nullptr) == kIOReturnUnsupported);

    // Bad structure size must be rejected.
    IOExternalMethodArguments badArgs = {};
    badArgs.structureInput = &thermal;
    badArgs.structureInputSize = 8;
    badArgs.structureOutput = &thermal;
    badArgs.structureOutputSize = 8;
    assert(rawClient->externalMethod(TB371FC_SMC_SEL_EXCHANGE, &badArgs, nullptr, nullptr, nullptr) == kIOReturnBadArgument);

    // Valid kExchange reading #KEY and hitting kPastTheEnd.
    tb371fc_smc_exchange_t in = {}, out = {};
    in.command = TB371FC_SMC_CMD_READ;
    in.key = TB371FC_SMC_KEY_COUNT;
    IOExternalMethodArguments args = {};
    args.structureInput = &in;
    args.structureInputSize = sizeof(in);
    args.structureOutput = &out;
    args.structureOutputSize = sizeof(out);
    assert(rawClient->externalMethod(TB371FC_SMC_SEL_EXCHANGE, &args, nullptr, nullptr, nullptr) == kIOReturnSuccess);
    assert(out.result == TB371FC_SMC_RES_OK && out.value[3] == 13u);

    in = {};
    in.command = TB371FC_SMC_CMD_KEY_AT_INDEX;
    in.index = 13u;
    assert(rawClient->externalMethod(TB371FC_SMC_SEL_EXCHANGE, &args, nullptr, nullptr, nullptr) == kIOReturnSuccess);
    assert(out.result == TB371FC_SMC_RES_PAST_THE_END);

    // 4. Verify read-only sysctl output.
    assert(sysctlThermal(nullptr, nullptr, 0, &req) == 0);
    assert(std::strstr(req.out, "cpu_mc=58000") != nullptr);
    assert(std::strstr(req.out, "batt_mv=3980") != nullptr);
    assert(std::strstr(req.out, "keys=13") != nullptr);

    assert(rawClient->clientClose() == kIOReturnSuccess);
    delete rawClient;
    delete stateLock;
    return 0;
}
''')
            obj = root / "smc_harness.o"
            binary = root / "smc_harness"
            subprocess.run(
                [cxx, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O2",
                 "-I", str(root), "-I", str(SMC_DIR), "-c", str(harness), "-o", str(obj)],
                check=True,
            )
            # Non-collision check: must NOT define AppleSMC or AppleSMCClient symbols (unlike reverted NoSmc.cpp).
            syms = subprocess.run([nm, "--defined-only", str(obj)], capture_output=True, text=True, check=True).stdout
            for forbidden in ("8AppleSMC", "14AppleSMCClient"):
                self.assertNotIn(forbidden, syms, f"Forbidden colliding class symbol {forbidden} found")
            self.assertIn("Tb371fcSmcService", syms)
            self.assertIn("Tb371fcSmcUserClient", syms)

            subprocess.run([cxx, "-std=c++17", str(obj), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

    def test_native_input_build_wiring_and_non_colliding_source(self):
        source = SMC_CPP.read_text()
        self.assertNotIn("class AppleSMC ", source)
        self.assertNotIn("class AppleSMCClient", source)
        self.assertIn("class Tb371fcSmcService", source)
        self.assertIn("class Tb371fcSmcUserClient", source)

        native_input = NATIVE_INPUT_PY.read_text()
        self.assertIn('"package/Tb371fcSmc/Tb371fcSmc.cpp"', native_input)
        self.assertIn('"package/Tb371fcInput/Tb371fcBatteryTelemetry.h"', native_input)
        self.assertIn('"package/Tb371fcSmc/Tb371fcThermal.h"', native_input)
        self.assertIn('"package/Tb371fcSmc/Tb371fcSmcCore.h"', native_input)


if __name__ == "__main__":
    unittest.main()
