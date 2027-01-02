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
APPLE_SMC_CPP = SMC_DIR / "Tb371fcAppleSmc.cpp"
SMC_TEST_C = ROOT / "tests/tb371fc_smc_test.c"
NATIVE_INPUT_PY = ROOT / "scripts/route_a_native_input.py"
SMC_GENERATOR_PY = ROOT / "scripts/route_a_native_smc.py"
KERNELCACHE_CANDIDATES = (
    Path(os.environ["TB371FC_KERNELCACHE"]) if os.environ.get("TB371FC_KERNELCACHE") else None,
    Path("/tank/fast/bot-work/side-project/v83-stage/kc/kernelcache.release.mac17j.decompressed"),
)

EXPECTED_INHERITED_SLOTS = {0, 1, 7, 77, 100, 190, 191, 195, 196, 197, 215, 221, 259}
EXPECTED_PURE_SLOTS = {
    277: 0xd638, 279: 0xfeb5, 281: 0xbdb9, 282: 0x245a,
    304: 0x9ddb, 305: 0x6849, 306: 0x64aa, 307: 0x6523,
    308: 0xe2b5, 309: 0xef3c, 310: 0x88bd,
}
EXPECTED_REPLACED_SLOTS = sorted(
    (EXPECTED_INHERITED_SLOTS - {0, 1}) | {0, 1, 287} | set(EXPECTED_PURE_SLOTS)
)


def _find_tool(*candidates: str) -> str:
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    raise unittest.SkipTest(f"none of {candidates} found on host")


def _import_generator():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import route_a_native_smc as smc
    finally:
        sys.path.pop(0)
    return smc


def _write_applesmc_mocks(root: Path, generated_header: str, *, exact_slots_from=None, inherited=None):
    """Write minimal mock IOKit headers + generated AppleSMC header for host and cross C++ builds."""
    for subdir in ("IOKit", "kern", "libkern/c++", "pexpert", "sys"):
        (root / subdir).mkdir(parents=True, exist_ok=True)
    (root / "string.h").write_text(
        "#pragma once\n"
        "typedef __SIZE_TYPE__ size_t;\n"
        "extern \"C\" void *memcpy(void *, const void *, size_t);\n"
        "extern \"C\" void *memset(void *, int, size_t);\n"
    )
    (root / "IOKit/IOLib.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "typedef int IOReturn;\n"
        "typedef uint32_t UInt32;\n"
        "typedef uint32_t IOOptionBits;\n"
        "typedef void *task_t;\n"
        "typedef void *thread_t;\n"
        "typedef int wait_result_t;\n"
        "typedef int kern_return_t;\n"
        "#define kIOReturnSuccess 0\n"
        "#define kIOReturnError (-1)\n"
        "#define kIOReturnBadArgument (-4)\n"
        "#define kIOReturnUnsupported (-3)\n"
        "#define kIOReturnNoMemory (-2)\n"
        "#define kOSReturnSuccess 0\n"
        "#define kOSKextExcludeNone 0\n"
        "#define KERN_SUCCESS 0\n"
        "inline void IOSleep(unsigned) {}\n"
        "void testLog(const char *, ...);\n"
        "#define IOLog(...) testLog(__VA_ARGS__)\n"
        "extern int gThreadStarts;\n"
        "extern bool gThreadFails;\n"
        "inline kern_return_t kernel_thread_start(void (*)(void *, wait_result_t), void *, thread_t *out) {\n"
        "    ++gThreadStarts;\n"
        "    if (gThreadFails) return -1;\n"
        "    if (out) *out = reinterpret_cast<thread_t>(1);\n"
        "    return KERN_SUCCESS;\n"
        "}\n"
        "inline void thread_deallocate(thread_t) {}\n"
        "extern \"C\" void *malloc(size_t);\n"
        "extern \"C\" void free(void *);\n"
        "struct OSObject {\n"
        "    mutable unsigned refs = 1;\n"
        "    virtual ~OSObject() = default;\n"
        "    void release(int = 0) const { if (--refs == 0) delete this; }\n"
        "    void retain() const { ++refs; }\n"
        "};\n"
        "struct OSDictionary : OSObject {};\n"
        "class IOWorkLoop : public OSObject {};\n"
        "class OSSymbol : public OSObject {\n"
        "public:\n"
        "    const char *str;\n"
        "    explicit OSSymbol(const char *s);\n"
        "    const char *getCStringNoCopy() const { return str; }\n"
        "    bool isEqualTo(const char *s) const;\n"
        "    static const OSSymbol *withCString(const char *s);\n"
        "};\n"
        "class OSMetaClass {\n"
        "protected:\n"
        "    const char *name_; const OSMetaClass *parent_; unsigned size_;\n"
        "public:\n"
        "    OSMetaClass(const char *n, const OSMetaClass *p, unsigned s);\n"
        "    virtual ~OSMetaClass() = default;\n"
        "    virtual OSObject *alloc() const { return nullptr; }\n"
        "    mutable int pins = 0;\n"
        "    void instanceConstructed() const {}\n"
        "    unsigned getClassSize() const { return size_; }\n"
        "    const OSMetaClass *getSuperClass() const { return parent_; }\n"
        "    const char *getName() const { return name_; }\n"
        "    const OSSymbol *getClassNameSymbol() const;\n"
        "    const OSSymbol *getKmodName() const;\n"
        "    static void *preModLoad(const char *);\n"
        "    static kern_return_t postModLoad(void *);\n"
        "    static const OSMetaClass *getMetaClassWithName(const OSSymbol *sym);\n"
        "    static const OSMetaClass *copyMetaClassWithName(const OSSymbol *sym);\n"
        "    void releaseMetaClass() const { --pins; }\n"
        "};\n"
        "#define OSDefineOperatorMethods(T) \\\n"
        "    void *T::operator new(size_t s) { return malloc(s); } \\\n"
        "    void T::operator delete(void *p, size_t) { free(p); }\n"
    )

    if exact_slots_from is not None:
        lines = [
            "#pragma once", "#include <IOKit/IOLib.h>",
            "class IOService : public OSObject {",
            "public:",
            "    static OSMetaClass *metaClass;",
            "    static IOService *getPlatform();",
        ]
        for slot in range(272):
            names, _ = exact_slots_from[slot]
            if inherited and slot in inherited:
                sig = inherited[slot]
                if sig is None:
                    if slot == 0:
                        lines.append("    virtual ~IOService() { trackStart(this, false); }")
                    continue
                if "getMetaClass" in sig or "getWorkLoop" in sig:
                    body = "return nullptr;"
                elif sig.startswith("bool "):
                    body = "return false;"
                elif sig.startswith("IOReturn"):
                    body = "return 0;"
                else:
                    body = ""
                lines.append(f"    virtual {sig} {{ {body} }}")
            else:
                lines.append(f'    virtual void m{slot}() __asm__("{min(names)}");')
        lines += [
            "    bool attach(IOService *) { attached_ = true; return true; }",
            "    void detach(IOService *) { attached_ = false; }",
            "    void registerService() { registered_ = true; }",
            "    bool setProperty(const char *k, const char *v) { putProp(k, v); return true; }",
            "    bool attached_ = false, registered_ = false;",
            "    char props_[4][2][64]{}; int nprops_ = 0;",
            "    void putProp(const char *k, const char *v);",
            "    const char *prop(const char *k) const;",
            "    static void trackStart(void *, bool) {}",
            "};", "",
        ]
        (root / "IOKit/IOService.h").write_text("\n".join(lines))
    else:
        (root / "IOKit/IOService.h").write_text(
            "#pragma once\n"
            "#include <IOKit/IOLib.h>\n"
            "class IOService : public OSObject {\n"
            "public:\n"
            "    static OSMetaClass *metaClass;\n"
            "    static IOService *getPlatform();\n"
            "    virtual ~IOService() {}\n"
            "    virtual const OSMetaClass *getMetaClass() const { return metaClass; }\n"
            "    virtual bool init(OSDictionary *) { return true; }\n"
            "    virtual IOReturn setProperties(OSObject *) { return 0; }\n"
            "    virtual bool start(IOService *) { return true; }\n"
            "    virtual void stop(IOService *) {}\n"
            "    virtual bool handleOpen(IOService *, IOOptionBits, void *) { return true; }\n"
            "    virtual void handleClose(IOService *, IOOptionBits) {}\n"
            "    virtual bool handleIsOpen(const IOService *) const { return false; }\n"
            "    virtual IOWorkLoop *getWorkLoop() const { return nullptr; }\n"
            "    virtual IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) { return 0; }\n"
            "    virtual IOReturn setPowerState(unsigned long, IOService *) { return 0; }\n"
            "    bool attached_ = false, registered_ = false;\n"
            "    char props_[4][2][64]{}; int nprops_ = 0;\n"
            "    void putProp(const char *k, const char *v);\n"
            "    const char *prop(const char *k) const;\n"
            "    static inline IOService *registeredService;\n"
            "    static inline bool canAttach = true;\n"
            "    static inline int detachCalls;\n"
            "    bool attach(IOService *) { attached_ = canAttach; return attached_; }\n"
            "    void detach(IOService *) { ++detachCalls; attached_ = false; }\n"
            "    void registerService() { registered_ = true; registeredService = this; }\n"
            "    static inline bool canSetProperty = true;\n"
            "    bool setProperty(const char *k, const char *v) {\n"
            "        if (!canSetProperty) return false;\n"
            "        putProp(k, v); return true;\n"
            "    }\n"
            "};\n"
        )
    (root / "IOKit/IOUserClient.h").write_text(
        "#pragma once\n#include <IOKit/IOService.h>\n"
        "class IOUserClient : public IOService { public: static OSMetaClass *metaClass; };\n"
    )
    (root / "IOKit/IOKitKeys.h").write_text("#pragma once\n")
    (root / "IOKit/IOPlatformExpert.h").write_text("#pragma once\n#include <IOKit/IOService.h>\n")
    (root / "kern/startup.h").write_text(
        "#pragma once\n#define EARLY_BOOT 1\n#define STARTUP_RANK_LAST 1\n"
        "#define STARTUP(a, b, fn) static void (*const gStartup_##fn)(void) __attribute__((used)) = (fn)\n"
    )
    (root / "libkern/c++/OSKext.h").write_text(
        "#pragma once\n#include <IOKit/IOLib.h>\n"
        "struct OSKext {\n"
        "    static kern_return_t loadKextWithIdentifier(const char *, bool, bool, unsigned, unsigned);\n"
        "};\n"
    )
    (root / "pexpert/pexpert.h").write_text("#pragma once\nextern \"C\" int PE_parse_boot_argn(const char *, void *, int);\n")
    (root / "sys/errno.h").write_text("#pragma once\n#define EINVAL 22\n")
    (root / "sys/param.h").write_text("#pragma once\n")
    (root / "sys/sysctl.h").write_text(r'''
#pragma once
#define __unused __attribute__((unused))
#define CTLTYPE_STRING 1
#define CTLFLAG_RD 2
#define CTLFLAG_LOCKED 4
extern "C" int snprintf(char *, size_t, const char *, ...);
struct sysctl_oid {};
struct sysctl_req { char out[320]; };
inline int SYSCTL_OUT(sysctl_req *req, const void *data, size_t n) {
    if (n > sizeof(req->out)) return EINVAL;
    memcpy(req->out, data, n);
    return 0;
}
#define SYSCTL_PROC(parent, id, name, flags, arg1, arg2, fn, fmt, desc) \
    static_assert((flags) == (CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED)); \
    static auto const name __attribute__((used)) = (fn)
''')
    (root / "AppleSMC.generated.h").write_text(generated_header)


def _host_generated_header() -> str:
    """Standalone AppleSMC header with the exact reviewed override signatures for host harness tests."""
    pure_decl = []
    from_types = {
        277: "uint8_t smcReadKeyWithSMC(uint32_t, uint8_t, uint64_t, void *)",
        279: "uint8_t smcWriteKeyWithSMC(uint32_t, uint8_t, uint64_t, void *)",
        281: "uint8_t smcGetKeyFromIndex(uint32_t, uint32_t *)",
        282: "uint8_t smcGetKeyInfo(uint32_t, SMCKeyInfoData *)",
        304: "uint8_t smcReadKeyWithSMCAfterPanic(uint32_t, uint8_t, uint64_t, void *)",
        305: "uint8_t smcWriteKeyWithSMCAfterPanic(uint32_t, uint8_t, uint64_t, void *)",
        306: "uint8_t smcGetKeyInfoAfterPanic(uint32_t, SMCKeyInfoData *)",
        307: "IOReturn _sendNotify(uint8_t, uint8_t, uint8_t, uint8_t)",
        308: "IOReturn _sendNotifyDirect(uint8_t, uint8_t, uint8_t, uint8_t)",
        309: "IOReturn _initKeyEndpoint()",
        310: "IOReturn smcInitKeyInterface()",
    }
    for slot in sorted(from_types):
        pure_decl.append(f"    virtual {from_types[slot]} = 0;")
    inherited_lines = [
        "    const OSMetaClass *getMetaClass() const override { return metaClass; }",
        "    bool init(OSDictionary *) override { return true; }",
        "    IOReturn setProperties(OSObject *) override { return 0; }",
        "    bool start(IOService *) override { return true; }",
        "    void stop(IOService *) override {}",
        "    bool handleOpen(IOService *, IOOptionBits, void *) override { return true; }",
        "    void handleClose(IOService *, IOOptionBits) override {}",
        "    bool handleIsOpen(const IOService *) const override { return true; }",
        "    IOWorkLoop *getWorkLoop() const override { return nullptr; }",
        "    IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) override { return 0; }",
        "    IOReturn setPowerState(unsigned long, IOService *) override { return 0; }",
    ]
    return "\n".join([
        "#pragma once", "#include <stdint.h>", "#include <IOKit/IOService.h>", "#include <IOKit/IOUserClient.h>",
        "class OSSymbol;", "struct SMCParamStruct;",
        "struct SMCKeyInfoData {uint32_t size; uint32_t type; uint8_t attributes; uint8_t pad[3];};",
        "class AppleSMC : public IOService {",
        "public:", *inherited_lines,
        "    virtual IOReturn smcHandleYPCEvent(SMCParamStruct *, SMCParamStruct *, unsigned int, unsigned long long *) { return 0; }",
        *pure_decl,
        "protected:",
        "    explicit AppleSMC(const OSMetaClass *);",
        "    ~AppleSMC() override;",
        "private:",
        "    [[maybe_unused]] uint8_t family[0x600 - sizeof(IOService)];",
        "};",
        'static_assert(sizeof(AppleSMC) == 0x600, "size");',
        'extern "C" bool family_smc_init(AppleSMC *, OSDictionary *) __asm__("__ZN8AppleSMC4initEP12OSDictionary");',
        'extern "C" bool family_service_start(IOService *, IOService *) __asm__("__ZN9IOService5startEPS_");',
        'extern "C" void family_service_stop(IOService *, IOService *) __asm__("__ZN9IOService4stopEPS_");',
        "",
    ])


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
                '    void setProperty(const char *k, unsigned long long v, unsigned) { numProps[k] = v; }\n'
                '    void setProperty(const char *, void *, unsigned) = delete;\n'
                '    void removeProperty(const char *k) { numProps.erase(k); }\n'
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
    tb371fc_smc_table_t initialTable = {};
    assert(!tb371fc_smc_copy_live_table(&initialTable));

    // 2. Populate realistic hardware state and build table.
    stateLock = IOLockAlloc();
    tb371fc_thermal_snapshot_t thermal = {};
    thermal.tsens0_valid_mask = 0x80ffu;
    thermal.tsens1_valid_mask = 0x0101u;
    thermal.has_cpu_max = true; thermal.cpu_max_milli_c = 58000;
    thermal.has_gpu_max = true; thermal.gpu_max_milli_c = 49000;
    thermal.has_soc_max = true; thermal.soc_max_milli_c = 37000;
    gMockBattery.valid = true;
    gMockBattery.charger_known = true;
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
    __atomic_store_n(&stateReady, true, __ATOMIC_RELEASE);
    tb371fc_smc_table_t liveCopy = {};
    assert(tb371fc_smc_copy_live_table(&liveCopy) && liveCopy.count == currentTable.count);

    // 3. Verify IOKit service properties and user client methods.
    Tb371fcSmcService svc;
    svc.publishTelemetry(thermal, batt, currentTable.count);
    assert(svc.numProps["SmcKeyCount"] == 12u);
    assert(svc.numProps.at("FanCount") == 0u);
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
    assert(out.result == TB371FC_SMC_RES_OK && out.value[3] == 12u);

    in = {};
    in.command = TB371FC_SMC_CMD_KEY_AT_INDEX;
    in.index = 12u;
    assert(rawClient->externalMethod(TB371FC_SMC_SEL_EXCHANGE, &args, nullptr, nullptr, nullptr) == kIOReturnSuccess);
    assert(out.result == TB371FC_SMC_RES_PAST_THE_END);

    // 4. Verify read-only sysctl output.
    assert(sysctlThermal(nullptr, nullptr, 0, &req) == 0);
    assert(std::strstr(req.out, "cpu_mc=58000") != nullptr);
    assert(std::strstr(req.out, "batt_mv=3980") != nullptr);
    assert(std::strstr(req.out, "keys=12 gauge_valid=1 charger_known=1") != nullptr);

    // Withdraw properties and keys together when the next poll loses the sensors.
    currentBattery = {};
    currentThermal = {};
    tb371fc_smc_build_table(&currentTable, &currentThermal, &currentBattery);
    svc.publishTelemetry(currentThermal, currentBattery, currentTable.count);
    assert(svc.numProps["SmcKeyCount"] == 3u);
    for (auto name : {"CpuMaxTempMilliC", "GpuMaxTempMilliC", "SocMaxTempMilliC",
                      "BatteryTempMilliC", "BatteryCurrentMa", "BatteryVoltageMv"}) {
        assert(svc.numProps.count(name) == 0);
    }
    assert(sysctlThermal(nullptr, nullptr, 0, &req) == 0);
    assert(std::strstr(req.out, "keys=3 gauge_valid=0 charger_known=0") != nullptr);
    in.command = TB371FC_SMC_CMD_READ;
    in.key = TB371FC_SMC_KEY_B0AV;
    assert(rawClient->externalMethod(TB371FC_SMC_SEL_EXCHANGE, &args, nullptr, nullptr, nullptr) == kIOReturnSuccess);
    assert(out.result == TB371FC_SMC_RES_NO_SUCH_KEY);

    // A registered client may arrive while the first sample is still pending.
    __atomic_store_n(&stateReady, false, __ATOMIC_RELEASE);
    currentTable = {};
    in.key = TB371FC_SMC_KEY_COUNT;
    assert(rawClient->externalMethod(TB371FC_SMC_SEL_EXCHANGE, &args, nullptr, nullptr, nullptr) == kIOReturnSuccess);
    assert(out.result == TB371FC_SMC_RES_OK && out.value[3] == 3u);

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
        self.assertIn("route_a_native_smc as smc", native_input)
        self.assertIn("apple.contract(foreign[smc.SOURCE], known)", native_input)
        self.assertIn('"AppleSMC"', native_input)
        self.assertIn('f"{name}.generated.h"', native_input)
        self.assertIn("tb_thermal", source)
        self.assertIn('"tb371fc-applesmc"', source)

    def test_applesmc_static_slot_and_generator_guards(self):
        smc = _import_generator()
        self.assertEqual(set(smc.INHERITED), EXPECTED_INHERITED_SLOTS)
        self.assertEqual(set(smc.PURE_SLOTS), set(EXPECTED_PURE_SLOTS))
        self.assertEqual(len(smc.HASHES), len(EXPECTED_PURE_SLOTS))
        for slot, diversity in EXPECTED_PURE_SLOTS.items():
            suffix, signature, prefix = smc._PURE_SPECS[slot]
            self.assertEqual(smc.PURE_SLOTS[slot], suffix)
            self.assertEqual(smc.usb.discriminator(prefix + suffix), diversity)
            self.assertEqual(smc.HASHES[diversity], suffix)
            self.assertTrue(smc.PURE[suffix].startswith(("uint8_t ", "IOReturn ")))
        self.assertEqual(smc.DRIVER, "Tb371fcAppleSMC")
        self.assertEqual(smc.FAMILY, "com.apple.driver.AppleSMC")

        source = APPLE_SMC_CPP.read_text()
        self.assertIn("class Tb371fcAppleSMC final : public AppleSMC", source)
        self.assertIn('PE_parse_boot_argn("tb371fc-applesmc"', source)
        self.assertNotIn("OSMetaClass(kParentClass", source)
        self.assertNotIn("AppleSMC10gMetaClassE", source)
        self.assertNotIn("class AppleSMCClient", source)
        self.assertNotIn("class AppleSMC ", source)
        load_pos = source.index("OSKext::loadKextWithIdentifier(kFamilyKext")
        pre_pos = source.index("OSMetaClass::preModLoad(")
        alloc_pos = source.index("new (metaStorage) LateMetaClass(")
        post_pos = source.index("OSMetaClass::postModLoad(handle)")
        self.assertLess(load_pos, pre_pos)
        self.assertLess(pre_pos, alloc_pos)
        self.assertLess(alloc_pos, post_pos)
        self.assertIn("parent->getClassSize() == sizeof(AppleSMC)", source)
        self.assertIn("kIOReturnSuccess", source)
        self.assertNotIn("AppleSMC::start", source.replace("Never call AppleSMC::start/stop", ""))

    def test_applesmc_host_cpp17_binding_harness_sanitizers_and_nm(self):
        cxx = os.environ.get("CXX") or _find_tool("clang++", "c++", "g++")
        nm = _find_tool("nm", "llvm-nm")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            _write_applesmc_mocks(root, _host_generated_header())

            binding_obj = root / "smc_binding.o"
            subprocess.run(
                [cxx, "-std=c++17", "-fno-rtti", "-fno-exceptions", "-Wall", "-Wextra", "-Werror",
                 "-I", str(root), "-I", str(SMC_DIR), "-c", str(APPLE_SMC_CPP), "-o", str(binding_obj)],
                check=True,
            )
            defined = subprocess.run([nm, "--defined-only", str(binding_obj)], capture_output=True, text=True, check=True).stdout
            undefined = subprocess.run([nm, "-u", str(binding_obj)], capture_output=True, text=True, check=True).stdout
            all_symbols = subprocess.run([nm, str(binding_obj)], capture_output=True, text=True, check=True).stdout
            self.assertIn("Tb371fcAppleSMC", defined)
            for forbidden in ("8AppleSMC10gMetaClassE", "ZTV8AppleSMC", "ZTS8AppleSMC", "ZTI8AppleSMC",
                              "AppleSMC9MetaClass", "14AppleSMCClient", "Tb371fcSmcService"):
                self.assertNotIn(forbidden, all_symbols, f"colliding symbol {forbidden} in binding object")
            self.assertNotIn("__ZN8AppleSMC5startEP9IOService", undefined)
            self.assertNotIn("__ZN8AppleSMC4stopEP9IOService", undefined)

            harness = root / "applesmc_harness.cpp"
            harness.write_text(r'''
#include "Tb371fcAppleSmc.cpp"

extern "C" int vprintf(const char *, __builtin_va_list);
void testLog(const char *fmt, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    vprintf(fmt, ap);
    __builtin_va_end(ap);
}

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { testLog("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)

static bool streq(const char *a, const char *b) {
    if (!a || !b) return a == b;
    while (*a && *b && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static void scopy(char *dst, const char *src, unsigned cap) {
    unsigned i = 0;
    if (!cap) return;
    while (i + 1 < cap && src[i]) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}

int gThreadStarts = 0;
bool gThreadFails = false;
static bool gBootArgOn = false;
static bool gKextLoadFails = false;
static bool gParentAvailable = false;
static bool gPostModLoadFails = false;
static bool gFamilyStartFails = false;
static bool gInsideAppleKextLoad = false;
static int gKextLoadCalls = 0, gPostModLoadCalls = 0, gFamilyStartCalls = 0, gFamilyStopCalls = 0;
static bool gUnexpectedAppleMeta = false;
static OSMetaClass *gAppleParent = nullptr;
static OSMetaClass *gAppleFamily = nullptr;
static OSMetaClass *gAppleClient = nullptr;
static OSMetaClass *gPending = nullptr;
static OSMetaClass *gRegistered = nullptr;
static unsigned gPlacements = 0;
static bool gClientAvailable = true;
static bool gWrongOwner = false;
static bool gPlatformAvailable = true;
static IOService gPlatformStorage;
static tb371fc_smc_table_t gLiveTable = {};
static bool gLiveTableValid = false;

static void checkBinding(const char *expected) {
    sysctl_req req = {};
    CHECK(tb_smc_enum(nullptr, nullptr, 0, &req) == 0);
    for (char &ch : req.out) {
        if (ch == ' ') { ch = '\0'; break; }
    }
    CHECK(streq(req.out, expected));
}

OSMetaClass *IOService::metaClass = nullptr;
OSMetaClass *IOUserClient::metaClass = nullptr;
IOService *IOService::getPlatform() { return gPlatformAvailable ? &gPlatformStorage : nullptr; }

void IOService::putProp(const char *k, const char *v) {
    for (int i = 0; i < nprops_; ++i) {
        if (streq(props_[i][0], k)) { scopy(props_[i][1], v, 64); return; }
    }
    if (nprops_ < 4) {
        scopy(props_[nprops_][0], k, 64);
        scopy(props_[nprops_][1], v, 64);
        ++nprops_;
    }
}
const char *IOService::prop(const char *k) const {
    for (int i = 0; i < nprops_; ++i) if (streq(props_[i][0], k)) return props_[i][1];
    return nullptr;
}

OSMetaClass::OSMetaClass(const char *n, const OSMetaClass *p, unsigned s) : name_(n), parent_(p), size_(s) {
    if (!gInsideAppleKextLoad && streq(n, "AppleSMC")) gUnexpectedAppleMeta = true;
    if (streq(n, "Tb371fcAppleSMC")) {
        ++gPlacements;
        gPending = this;
    }
}
const OSSymbol *OSMetaClass::getClassNameSymbol() const {
    static OSSymbol family("AppleSMCFamily");
    return this == gAppleFamily ? &family : nullptr;
}
const OSSymbol *OSMetaClass::getKmodName() const {
    static OSSymbol kernel("com.apple.kernel"), apple("com.apple.driver.AppleSMC");
    if (this == gAppleParent || this == gAppleFamily || (this == gAppleClient && !gWrongOwner)) return &apple;
    return &kernel;
}
void *OSMetaClass::preModLoad(const char *kmod) {
    return kmod ? reinterpret_cast<void *>(0x1234) : nullptr;
}
kern_return_t OSMetaClass::postModLoad(void *handle) {
    ++gPostModLoadCalls;
    if (gPending) {
        // XNU inserts into the dictionary before addClass can fail. A second
        // caller may allocate through that dictionary before registration returns.
        gRegistered = gPending;
        gPending = nullptr;
        CHECK(gRegistered->alloc() == nullptr);
    }
    return (handle && !gPostModLoadFails) ? kOSReturnSuccess : -1;
}
const OSMetaClass *OSMetaClass::getMetaClassWithName(const OSSymbol *sym) {
    if (!sym) return nullptr;
    if (sym->isEqualTo("AppleSMC") && gParentAvailable) return gAppleParent;
    if (sym->isEqualTo("AppleSMCClient") && gClientAvailable) return gAppleClient;
    if (sym->isEqualTo("Tb371fcAppleSMC")) return gRegistered;
    return nullptr;
}
const OSMetaClass *OSMetaClass::copyMetaClassWithName(const OSSymbol *sym) {
    const auto *meta = getMetaClassWithName(sym);
    if (meta) ++meta->pins;
    return meta;
}

OSSymbol::OSSymbol(const char *s) : str(s) {}
bool OSSymbol::isEqualTo(const char *s) const { return streq(str, s); }
const OSSymbol *OSSymbol::withCString(const char *s) { return new OSSymbol(s); }

kern_return_t OSKext::loadKextWithIdentifier(const char *id, bool, bool, unsigned, unsigned) {
    ++gKextLoadCalls;
    if (gKextLoadCalls == 1) checkBinding("binding=registering");
    if (gKextLoadFails || !streq(id, "com.apple.driver.AppleSMC")) return -1;
    if (!gAppleParent) {
        gInsideAppleKextLoad = true;
        gAppleFamily = new OSMetaClass("AppleSMCFamily", IOService::metaClass, 0xc0);
        gAppleParent = new OSMetaClass("AppleSMC", gAppleFamily, 0x600);
        gAppleClient = new OSMetaClass("AppleSMCClient", IOUserClient::metaClass, 0x110);
        gInsideAppleKextLoad = false;
    }
    return kOSReturnSuccess;
}

extern "C" int PE_parse_boot_argn(const char *name, void *buf, int size) {
    if (streq(name, "tb371fc-applesmc") && gBootArgOn && size == (int)sizeof(uint32_t)) {
        *static_cast<uint32_t *>(buf) = 1;
        return 1;
    }
    return 0;
}

extern "C" bool tb371fc_smc_copy_live_table(tb371fc_smc_table_t *out) {
    if (!out || !gLiveTableValid) return false;
    *out = gLiveTable;
    return true;
}

extern "C" bool family_smc_init(AppleSMC *self, OSDictionary *props) {
    return self->IOService::init(props);
}
extern "C" bool family_service_start(IOService *self, IOService *provider) {
    ++gFamilyStartCalls;
    return !gFamilyStartFails && self->IOService::start(provider);
}
extern "C" void family_service_stop(IOService *self, IOService *provider) {
    ++gFamilyStopCalls;
    self->IOService::stop(provider);
}

AppleSMC::AppleSMC(const OSMetaClass *) : IOService() {}
AppleSMC::~AppleSMC() {}

int main(int argc, char **) {
    static OSMetaClass ioServiceMeta("IOService", nullptr, 176);
    IOService::metaClass = &ioServiceMeta;
    static OSMetaClass userClientMeta("IOUserClient", &ioServiceMeta, 200);
    IOUserClient::metaClass = &userClientMeta;

    // 1. Boot-arg gate: default OFF spawns no thread.
    appleSmcStart();
    CHECK(gThreadStarts == 0);
    checkBinding("binding=off");
    gBootArgOn = true;
    gThreadFails = true;
    appleSmcStart();
    CHECK(gThreadStarts == 1);
    checkBinding("binding=thread_failed");
    gThreadFails = false;
    appleSmcStart();
    CHECK(gThreadStarts == 2);
    checkBinding("binding=waiting");

    // 2. Retry unavailable dependencies only before constructing the metaclass.
    gKextLoadFails = true;
    bindingLoop(nullptr, 0);
    checkBinding("binding=registration_failed");
    CHECK(gKextLoadCalls == 120);
    CHECK(registeredMeta() == nullptr);
    gKextLoadFails = false;

    gParentAvailable = false;
    CHECK(registerClass() == Registration::Retry);
    gParentAvailable = true;
    gClientAvailable = false;
    CHECK(registerClass() == Registration::Retry);
    gClientAvailable = true;
    gWrongOwner = true;
    CHECK(registerClass() == Registration::Failed);
    gWrongOwner = false;
    gRegistered = &ioServiceMeta;
    CHECK(registerClass() == Registration::Failed);
    gRegistered = nullptr;
    auto *parent = gAppleParent;
    OSMetaClass unrelated("Other", &ioServiceMeta, 0x600);
    gAppleParent = &unrelated;
    CHECK(registerClass() == Registration::Failed);
    gAppleParent = parent;
    CHECK(gAppleParent->pins == 0 && unrelated.pins == 0 && gPlacements == 0);
    CHECK(gPostModLoadCalls == 5);
    if (argc > 1) {
        gPostModLoadFails = true;
        bindingLoop(nullptr, 0);
        checkBinding("binding=registration_failed");
        CHECK(gPostModLoadCalls == 6 && gPlacements == 1);
        CHECK(registeredMeta() == nullptr && gRegistered && gRegistered->alloc() == nullptr);
        CHECK(gAppleParent->pins == 1 && !IOService::registeredService);
        CHECK(registerClass() == Registration::Failed);
        CHECK(gAppleParent->pins == 1 && gPlacements == 1);
        return failures ? 1 : 0;
    }

    // 3. Successful registration derives from Apple's already-loaded AppleSMC metaclass without replacing it.
    CHECK(registerClass() == Registration::Ready);
    CHECK(registeredMeta() != nullptr && registeredMeta() == gRegistered);
    CHECK(registerClass() == Registration::Ready);
    CHECK(streq(registeredMeta()->getName(), "Tb371fcAppleSMC"));
    CHECK(registeredMeta()->getSuperClass() == gAppleParent);
    CHECK(registeredMeta()->getClassSize() == 0x600);
    CHECK(sizeof(Tb371fcAppleSMC) == 0x600);
    CHECK(!gUnexpectedAppleMeta);
    const OSSymbol *lookup = OSSymbol::withCString("AppleSMC");
    CHECK(OSMetaClass::getMetaClassWithName(lookup) == gAppleParent);
    lookup->release();
    CHECK(gPostModLoadCalls == 6 && gPlacements == 1 && gAppleParent->pins == 1);

    // 4. publishService attaches, starts via IOService::start (not RTBuddy AppleSMC::start), and registers.
    IOService::canSetProperty = false;
    bindingLoop(nullptr, 0);
    checkBinding("binding=publish_failed");
    CHECK(IOService::registeredService == nullptr && gFamilyStartCalls == 0);
    IOService::canSetProperty = true;
    IOService::canAttach = false;
    bindingLoop(nullptr, 0);
    checkBinding("binding=publish_failed");
    CHECK(IOService::registeredService == nullptr && IOService::detachCalls == 0);
    IOService::canAttach = true;
    gFamilyStartFails = true;
    bindingLoop(nullptr, 0);
    checkBinding("binding=publish_failed");
    CHECK(IOService::registeredService == nullptr && IOService::detachCalls == 1);
    gFamilyStartFails = false;
    bindingLoop(nullptr, 0);
    checkBinding("binding=submitted");
    auto *svc = static_cast<Tb371fcAppleSMC *>(IOService::registeredService);
    CHECK(svc != nullptr);
    CHECK(svc->getMetaClass() == registeredMeta());
    CHECK(svc->attached_ && svc->registered_);
    CHECK(gFamilyStartCalls == 2);
    const char *ucClass = svc->prop("IOUserClientClass");
    CHECK(ucClass != nullptr && streq(ucClass, "AppleSMCClient"));
    CHECK(svc->getWorkLoop() == nullptr);
    CHECK(svc->setProperties(nullptr) == kIOReturnSuccess);
    CHECK(svc->callPlatformFunction(nullptr, false, nullptr, nullptr, nullptr, nullptr) == kIOReturnUnsupported);
    CHECK(svc->setPowerState(0, nullptr) == kIOReturnSuccess);
    CHECK(svc->handleOpen(svc, 0, nullptr));
    CHECK(svc->handleIsOpen(svc));
    CHECK(!svc->handleIsOpen(nullptr));
    svc->handleClose(svc, 0);

    // 5. Fallback minimal table before poller starts: #KEY, REV (non-Apple), FNum=0; index 3 -> 0xb8.
    uint32_t key = 0;
    CHECK(svc->smcGetKeyFromIndex(0, &key) == 0 && key == TB371FC_SMC_KEY_COUNT);
    CHECK(svc->smcGetKeyFromIndex(1, &key) == 0 && key == TB371FC_SMC_KEY_REV);
    CHECK(svc->smcGetKeyFromIndex(2, &key) == 0 && key == TB371FC_SMC_KEY_FNUM);
    CHECK(svc->smcGetKeyFromIndex(3, &key) == 0xb8u);
    CHECK(svc->smcGetKeyFromIndex(0xffffffffu, &key) == 0xb8u);
    CHECK(svc->smcGetKeyFromIndex(0, nullptr) == 0x89u);
    uint8_t rev[8] = {};
    CHECK(svc->smcReadKeyWithSMC(TB371FC_SMC_KEY_REV, 0, sizeof(rev), rev) == 0);
    CHECK(rev[0] == 0 && rev[1] == 0 && rev[5] == 1);

    // Read #KEY and walk the entire table through both YPC sizes, including the first past-end index.
    const auto scan = [svc](unsigned size, unsigned count) {
        tb371fc_smc_exchange_t request = {}, reply = {};
        const auto exchange = [&]() {
            return svc->smcHandleYPCEvent(reinterpret_cast<SMCParamStruct *>(&request),
                                          reinterpret_cast<SMCParamStruct *>(&reply), size, nullptr);
        };
        request.command = TB371FC_SMC_CMD_READ;
        request.key = TB371FC_SMC_KEY_COUNT;
        CHECK(exchange() == kIOReturnSuccess);
        CHECK(reply.result == 0 && reply.size == 4 && reply.value[3] == count);
        request = {};
        request.command = TB371FC_SMC_CMD_KEY_AT_INDEX;
        for (request.index = 0; request.index < count; ++request.index) {
            CHECK(exchange() == kIOReturnSuccess);
            CHECK(reply.result == 0 && reply.key != 0);
        }
        CHECK(exchange() == kIOReturnSuccess);
        CHECK(reply.result == 0xb8u);
    };
    scan(80, 3);
    scan(168, 3);

    // 6. Live table with all measured temperatures and PM8150B power path.
    tb371fc_thermal_snapshot_t thermal = {};
    thermal.has_cpu_max = true; thermal.cpu_max_milli_c = 58000;
    thermal.has_gpu_max = true; thermal.gpu_max_milli_c = 49000;
    thermal.has_soc_max = true; thermal.soc_max_milli_c = 37000;
    tb371fc_battery_telemetry_t battery = {};
    battery.valid = true; battery.charger_known = true; battery.external_online = false;
    battery.temp_milli_c = 29500; battery.voltage_mv = 3980; battery.avg_current_ma = -650;
    tb371fc_smc_build_table(&gLiveTable, &thermal, &battery);
    CHECK(gLiveTable.count == 12u);
    gLiveTableValid = true;

    uint32_t enumerated = 0;
    for (uint32_t index = 0; index <= TB371FC_SMC_MAX_KEYS; ++index) {
        uint32_t k = 0;
        uint8_t r = svc->smcGetKeyFromIndex(index, &k);
        if (r == 0xb8u) break;
        CHECK(r == 0 && k != 0);
        ++enumerated;
    }
    CHECK(enumerated == 12u);
    scan(80, 12);
    scan(168, 12);
    sysctl_req counters = {};
    CHECK(tb_smc_enum(nullptr, nullptr, 0, &counters) == 0);
    CHECK(streq(counters.out, "binding=submitted ypc=38 ypc_rejected=0 ypc_bad_cmd=0 ypc_index_ok=30 ypc_end=4 "
                              "direct_index_ok=15 direct_end=3"));

    // A successful #KEY read must contain the entire four-byte count.
    tb371fc_smc_exchange_t in = {}, out = {};
    in.command = TB371FC_SMC_CMD_READ;
    in.key = TB371FC_SMC_KEY_COUNT;
    for (uint32_t length = 0; length < 4; ++length) {
        uint8_t count[4] = {1, 2, 3, 4};
        CHECK(svc->smcReadKeyWithSMC(in.key, 0, length, count) == 0x89u);
        CHECK(count[0] == 1 && count[1] == 2 && count[2] == 3 && count[3] == 4);
        out.key = 42;
        CHECK(svc->smcHandleYPCEvent(reinterpret_cast<SMCParamStruct *>(&in),
                                    reinterpret_cast<SMCParamStruct *>(&out), 48 + length, nullptr) == kIOReturnBadArgument);
        CHECK(out.key == 42);
    }
    CHECK(svc->smcHandleYPCEvent(reinterpret_cast<SMCParamStruct *>(&in),
                                reinterpret_cast<SMCParamStruct *>(&out), 52, nullptr) == kIOReturnSuccess);
    CHECK(out.result == 0 && out.value[3] == 12);
    in.command = TB371FC_SMC_CMD_KEY_INFO;
    CHECK(svc->smcHandleYPCEvent(reinterpret_cast<SMCParamStruct *>(&in),
                                reinterpret_cast<SMCParamStruct *>(&out), 48, nullptr) == kIOReturnSuccess);
    CHECK(out.result == 0 && out.size == 4);

    struct { uint8_t data[80]; uint8_t canary[16]; } legacy = {};
    memset(&legacy, 0xaa, sizeof(legacy));
    in = {};
    in.command = TB371FC_SMC_CMD_READ;
    in.key = TB371FC_SMC_KEY_TC0P;
    memcpy(legacy.data, &in, 80u);
    CHECK(svc->smcHandleYPCEvent(reinterpret_cast<SMCParamStruct *>(legacy.data),
                                reinterpret_cast<SMCParamStruct *>(legacy.data), 80u, nullptr) == kIOReturnSuccess);
    for (int i = 0; i < 16; ++i) CHECK(legacy.canary[i] == 0xaa);
    tb371fc_smc_exchange_t from80 = {};
    memcpy(&from80, legacy.data, sizeof(from80) < 80u ? sizeof(from80) : 80u);
    CHECK(from80.result == 0 && from80.size == 2 && from80.value[0] == 58 && from80.value[1] == 0);

    CHECK(svc->smcHandleYPCEvent(reinterpret_cast<SMCParamStruct *>(&in),
                                reinterpret_cast<SMCParamStruct *>(&out), 40u, nullptr) == kIOReturnBadArgument);
    CHECK(svc->smcHandleYPCEvent(nullptr, reinterpret_cast<SMCParamStruct *>(&out), 168u, nullptr) == kIOReturnBadArgument);
    CHECK(svc->smcHandleYPCEvent(reinterpret_cast<SMCParamStruct *>(&in),
                                reinterpret_cast<SMCParamStruct *>(&out), 200u, nullptr) == kIOReturnBadArgument);

    // Key info, reads, read-only writes, unknown keys/commands, and AfterPanic paths.
    SMCKeyInfoData info = {};
    CHECK(svc->smcGetKeyInfo(TB371FC_SMC_KEY_REV, &info) == 0);
    CHECK(info.size == 6 && info.type == TB371FC_SMC_TYPE_REV && info.attributes == TB371FC_SMC_ATTR_READ);
    CHECK(svc->smcGetKeyInfo(TB371FC_SMC_KEY_B0AV, &info) == 0 && info.size == 2);
    CHECK(svc->smcGetKeyInfo(TB371FC_SMC_KEY_B0AV, nullptr) == 0x89u);
    uint8_t b0av[2] = {};
    CHECK(svc->smcReadKeyWithSMC(TB371FC_SMC_KEY_B0AV, 0, 2, b0av) == 0);
    CHECK(b0av[0] == 0x0f && b0av[1] == 0x8c);
    CHECK(svc->smcWriteKeyWithSMC(TB371FC_SMC_KEY_TC0P, 0, 2, b0av) == TB371FC_SMC_RES_NOT_WRITABLE);
    uint32_t bogus = TB371FC_SMC_FOURCC('Z', 'Z', 'Z', 'Z');
    CHECK(svc->smcReadKeyWithSMC(bogus, 0, 2, b0av) == TB371FC_SMC_RES_NO_SUCH_KEY);
    CHECK(svc->smcWriteKeyWithSMC(bogus, 0, 2, b0av) == TB371FC_SMC_RES_NO_SUCH_KEY);

    in = {}; in.command = 0x42u;
    CHECK(svc->smcHandleYPCEvent(reinterpret_cast<SMCParamStruct *>(&in),
                                reinterpret_cast<SMCParamStruct *>(&out), 168u, nullptr) == kIOReturnSuccess);
    CHECK(out.result == TB371FC_SMC_RES_BAD_CMD);
    CHECK(tb_smc_enum(nullptr, nullptr, 0, &counters) == 0);
    CHECK(streq(counters.out, "binding=submitted ypc=49 ypc_rejected=7 ypc_bad_cmd=1 ypc_index_ok=30 ypc_end=4 "
                              "direct_index_ok=15 direct_end=3"));

    uint8_t fan = 0xff;
    CHECK(svc->smcReadKeyWithSMCAfterPanic(TB371FC_SMC_KEY_FNUM, 0, 1, &fan) == 0 && fan == 0);
    CHECK(svc->smcGetKeyInfoAfterPanic(TB371FC_SMC_KEY_REV, &info) == 0 && info.size == 6);
    CHECK(svc->smcWriteKeyWithSMCAfterPanic(TB371FC_SMC_KEY_FNUM, 0, 1, &fan) == TB371FC_SMC_RES_NOT_WRITABLE);
    CHECK(svc->_sendNotify(0, 0, 0, 0) == kIOReturnUnsupported);
    CHECK(svc->_sendNotifyDirect(0, 0, 0, 0) == kIOReturnUnsupported);
    CHECK(svc->_initKeyEndpoint() == kIOReturnSuccess);
    CHECK(svc->smcInitKeyInterface() == kIOReturnSuccess);

    svc->stop(&gPlatformStorage);
    CHECK(gFamilyStopCalls == 1);
    svc->release();
    CHECK(failures == 0);
    if (!failures) testLog("PASS: Tb371fcAppleSMC host C++17 binding harness\n");
    return failures ? 1 : 0;
}
''')
            binary = root / "applesmc_harness"
            subprocess.run(
                [cxx, "-std=c++17", "-fno-rtti", "-fno-exceptions", "-Wall", "-Wextra", "-Werror",
                 "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                 "-I", str(root), "-I", str(SMC_DIR), str(harness), "-o", str(binary)],
                check=True,
            )
            partial = subprocess.run([str(binary), "partial-registration"], capture_output=True, text=True)
            self.assertEqual(partial.returncode, 0, partial.stdout + "\n" + partial.stderr)
            res = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
            self.assertIn("PASS: Tb371fcAppleSMC host C++17 binding harness", res.stdout)

    def test_applesmc_kernelcache_declaration_vtable_and_import_contract(self):
        raw_path = next((p for p in KERNELCACHE_CANDIDATES if p is not None and p.is_file()), None)
        if raw_path is None:
            self.skipTest("decompressed macOS kernelcache not present (set TB371FC_KERNELCACHE)")
        cxx = shutil.which("clang++")
        if not cxx:
            raise unittest.SkipTest("clang++ is required for cross-compiled vtable verification")

        import copy
        smc = _import_generator()
        raw = raw_path.read_bytes()
        family = smc.Family(raw)
        self.assertEqual(family.size(), 0x600)
        self.assertEqual(len(family.slots), 311)

        decl = family.declaration()
        self.assertIn("class AppleSMC : public IOService {", decl)
        self.assertIn("static_assert(sizeof(AppleSMC) == 0x600);", decl)
        self.assertIn("IOReturn smcHandleYPCEvent(SMCParamStruct *, SMCParamStruct *, unsigned int, unsigned long long *)", decl)
        self.assertEqual(decl.count("= 0;"), 11)
        self.assertNotIn("Tb371fcAppleSMC\n", decl)
        self.assertIn('extern "C" bool family_smc_init(AppleSMC *, OSDictionary *) __asm__("__ZN8AppleSMC4initEP12OSDictionary");', decl)

        # Negative proofs: a shifted kernelcache vtable or instance layout cannot silently pass.
        shifted_pure = copy.copy(family)
        moved_slots = list(family.slots)
        moved_slots[277], moved_slots[280] = moved_slots[280], moved_slots[277]
        shifted_pure.slots = moved_slots
        with self.assertRaises(Exception):
            shifted_pure.declaration()

        shifted_inherited = copy.copy(family)
        altered = list(family.slots)
        altered[100] = (altered[101][0], altered[100][1])
        shifted_inherited.slots = altered
        with self.assertRaises(Exception):
            shifted_inherited.declaration()

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            _write_applesmc_mocks(root, decl, exact_slots_from=family.slots, inherited=smc.INHERITED)
            cross_obj = root / "Tb371fcAppleSmc.cross.o"
            subprocess.run(
                [cxx, "--target=arm64-apple-ios27.0", "-std=c++17", "-fapple-kext", "-fno-exceptions",
                 "-fno-rtti", "-ffreestanding", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
                 "-I", str(root), "-I", str(SMC_DIR), "-c", str(APPLE_SMC_CPP), "-o", str(cross_obj)],
                check=True,
            )
            data = cross_obj.read_bytes()
            replaced = family.check_vtable(data)
            self.assertEqual(replaced, EXPECTED_REPLACED_SLOTS)

            undef = set(smc.display.external_names(data, False))
            defined = set(smc.display.external_names(data, True))
            self.assertNotIn("__ZN8AppleSMC10gMetaClassE", undef | defined)
            self.assertNotIn("__ZN8AppleSMC5startEP9IOService", undef)
            self.assertNotIn("__ZN8AppleSMC4stopEP9IOService", undef)

            # Import contract for symbols supplied by com.apple.driver.AppleSMC (as compile_units merges).
            imports = smc.imports
            smc_symbols = imports.symbols(raw, family.members[smc.FAMILY])
            smc_defs = {n for n, recs in smc_symbols.items() if any(r["kind"] & 0xe == 0xe for r in recs)}
            smc_undef = undef & smc_defs
            self.assertIn("__ZN8AppleSMC4initEP12OSDictionary", smc_undef)
            self.assertTrue(len(smc_undef) >= 10)

            contract = family.contract(smc_undef, set())
            parsed, _fingerprint = imports.read_contract(contract)
            self.assertEqual(parsed["provider"], smc.FAMILY)
            self.assertEqual(set(parsed["bindings"]), smc_undef)
            self.assertTrue(all(rec["provider"] == smc.FAMILY for rec in parsed["bindings"].values()))
            asm = imports.assembly(contract)
            self.assertIn("__ra_imports", asm if isinstance(asm, str) else asm.decode())


if __name__ == "__main__":
    unittest.main()
