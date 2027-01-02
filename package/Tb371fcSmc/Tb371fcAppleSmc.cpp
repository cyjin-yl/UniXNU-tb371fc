/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* AppleSMC LateMetaClass binding backed by the PR-2A SM8250 SMC key-table engine (PR-2B).
 *
 * Opt-in via boot-arg: tb371fc-applesmc=1 (OFF by default).
 *
 * Non-collision design:
 *   com.apple.driver.AppleSMC is loaded FIRST (or already loaded as an IOUSBHostFamily
 *   library dependency), so Apple's own AppleSMC / AppleSMCFamily / AppleSMCClient
 *   metaclasses and __ZN14AppleSMCFamily9metaClassE exist unmolested and IOUSBHostFamily
 *   keeps loading cleanly. Only AFTER that do we placement-construct a LateMetaClass
 *   named "Tb371fcAppleSMC" whose parent metaclass is Apple's "AppleSMC" class, then
 *   instantiate one provider and advertise "IOUserClientClass" = "AppleSMCClient".
 *   Apple's genuine AppleSMCClient user client calls our smcHandleYPCEvent (vtable
 *   slot 287) override, where PR-2A's read-only key table answers kPastTheEnd (0xb8)
 *   at index >= count to signal the end of enumeration.
 *
 * Truthfulness boundary (tier L0):
 *   - Class name is Tb371fcAppleSMC, never "AppleSMC"; no static OSMetaClass("AppleSMC").
 *   - No Apple SMC revision or generation is published; REV is the non-Apple PR-2A marker.
 *   - Only real SM8250 TSENS / battery-backed keys exist; FNum is 0 (fanless board).
 */
#include "AppleSMC.generated.h"
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <kern/startup.h>
#include <libkern/c++/OSKext.h>
#include <pexpert/pexpert.h>
#include <string.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>

#include "Tb371fcSmcCore.h"

namespace {
constexpr char kFamilyKext[] = "com.apple.driver.AppleSMC";
constexpr char kParentClass[] = "AppleSMC";
constexpr char kClientClass[] = "AppleSMCClient";
constexpr char kClass[] = "Tb371fcAppleSMC";
constexpr uint8_t kSmcBadArgument = 0x89u;      // Apple's SMC null-argument result code
constexpr uint32_t kYpcHeaderBytes = offsetof(tb371fc_smc_exchange_t, value);

// Only string literals are published. Registration can finish before the first exchange.
const char *bindingState = "off";

void setBindingState(const char *state) {
    __atomic_store_n(&bindingState, state, __ATOMIC_RELAXED);
}

// Per-boot totals for this binding only. Requests can arrive on several clients.
uint64_t ypcCalls, ypcRejected, ypcBadCommand, ypcIndexOk, ypcEnd, directIndexOk, directEnd;

void countRequest(uint64_t &counter) {
    __atomic_fetch_add(&counter, 1, __ATOMIC_RELAXED);
}

int sysctlSmcEnumeration(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                         struct sysctl_req *req) {
    auto total = [](const uint64_t &counter) -> unsigned long long {
        return __atomic_load_n(&counter, __ATOMIC_RELAXED);
    };
    char text[320];
    const int length = snprintf(text, sizeof(text),
        "binding=%s ypc=%llu ypc_rejected=%llu ypc_bad_cmd=%llu ypc_index_ok=%llu ypc_end=%llu "
        "direct_index_ok=%llu direct_end=%llu",
        __atomic_load_n(&bindingState, __ATOMIC_RELAXED),
        total(ypcCalls), total(ypcRejected), total(ypcBadCommand), total(ypcIndexOk),
        total(ypcEnd), total(directIndexOk), total(directEnd));
    if (length < 0 || static_cast<size_t>(length) >= sizeof(text)) return EINVAL;
    return SYSCTL_OUT(req, text, static_cast<size_t>(length) + 1);
}

static_assert(offsetof(SMCKeyInfoData, size) == 0, "SMCKeyInfoData size offset");
static_assert(offsetof(SMCKeyInfoData, type) == 4, "SMCKeyInfoData type offset");
static_assert(offsetof(SMCKeyInfoData, attributes) == 8, "SMCKeyInfoData attributes offset");
static_assert(offsetof(tb371fc_smc_exchange_t, size) == offsetof(tb371fc_smc_exchange_t, value) - 20,
              "SMC Exchange KeyInfo field alignment");

class LateMetaClass final : public OSMetaClass {
public:
    LateMetaClass(const char *name, const OSMetaClass *parent, unsigned size) : OSMetaClass(name, parent, size) {}
    OSObject *alloc() const override;
    static void *operator new(size_t, void *storage) { return storage; }
};
alignas(LateMetaClass) uint8_t metaStorage[sizeof(LateMetaClass)];
LateMetaClass *lateMeta = nullptr;

LateMetaClass *registeredMeta() {
    return __atomic_load_n(&lateMeta, __ATOMIC_ACQUIRE);
}

// Current sampled table when the PR-2A poller has produced one; otherwise a fresh truthful minimal table.
void currentTableOrBase(tb371fc_smc_table_t &table) {
    if (!tb371fc_smc_copy_live_table(&table)) {
        tb371fc_smc_build_table(&table, nullptr, nullptr);
    }
}

uint8_t keyInfoOnTable(const tb371fc_smc_table_t &table, uint32_t key, SMCKeyInfoData *info) {
    if (!info) return kSmcBadArgument;
    tb371fc_smc_exchange_t in = {}, out = {};
    in.command = TB371FC_SMC_CMD_KEY_INFO;
    in.key = key;
    tb371fc_smc_dispatch(&table, &in, &out);
    if (out.result == TB371FC_SMC_RES_OK) {
        memset(info, 0, sizeof(*info));
        info->size = out.size;
        info->type = out.type;
        info->attributes = out.attributes;
    }
    return out.result;
}

uint8_t keyAtIndexOnTable(const tb371fc_smc_table_t &table, uint32_t index, uint32_t *keyOut) {
    if (!keyOut) return kSmcBadArgument;
    tb371fc_smc_exchange_t in = {}, out = {};
    in.command = TB371FC_SMC_CMD_KEY_AT_INDEX;
    in.index = index;
    tb371fc_smc_dispatch(&table, &in, &out);
    if (out.result == TB371FC_SMC_RES_OK) {
        *keyOut = out.key;
        countRequest(directIndexOk);
    } else if (out.result == TB371FC_SMC_RES_PAST_THE_END) {
        countRequest(directEnd);
    }
    return out.result;
}

uint8_t readKeyOnTable(const tb371fc_smc_table_t &table, uint32_t key, uint64_t size, void *buffer) {
    if (!buffer) return kSmcBadArgument;
    tb371fc_smc_exchange_t in = {}, out = {};
    in.command = TB371FC_SMC_CMD_READ;
    in.key = key;
    tb371fc_smc_dispatch(&table, &in, &out);
    if (out.result == TB371FC_SMC_RES_OK) {
        if (size < out.size) return kSmcBadArgument;
        memcpy(buffer, out.value, out.size);
    }
    return out.result;
}

uint8_t writeKeyOnTable(const tb371fc_smc_table_t &table, uint32_t key) {
    tb371fc_smc_exchange_t in = {}, out = {};
    in.command = TB371FC_SMC_CMD_WRITE;
    in.key = key;
    tb371fc_smc_dispatch(&table, &in, &out);
    return out.result;
}

// Shared YPC Exchange body, bounded to the caller's exact structure size (80-byte legacy or 168-byte modern).
bool ypcExchangeBuffer(const void *input, void *output, uint32_t size) {
    if (!input || !output || size < kYpcHeaderBytes || size > sizeof(tb371fc_smc_exchange_t)) return false;
    tb371fc_smc_exchange_t in = {}, out = {};
    tb371fc_smc_table_t table = {};
    memcpy(&in, input, size);
    currentTableOrBase(table);
    tb371fc_smc_dispatch(&table, &in, &out);
    // KeyInfo reports a length but carries no payload. A read must fit in full.
    if (in.command == TB371FC_SMC_CMD_READ && out.size > size - kYpcHeaderBytes) return false;
    if (in.command == TB371FC_SMC_CMD_KEY_AT_INDEX) {
        if (out.result == TB371FC_SMC_RES_OK) countRequest(ypcIndexOk);
        if (out.result == TB371FC_SMC_RES_PAST_THE_END) countRequest(ypcEnd);
    } else if (out.result == TB371FC_SMC_RES_BAD_CMD) {
        countRequest(ypcBadCommand);
    }
    memcpy(output, &out, size);
    return true;
}

class Tb371fcAppleSMC final : public AppleSMC {
public:
    explicit Tb371fcAppleSMC(const OSMetaClass *meta) : AppleSMC(meta) {
        meta->instanceConstructed();
    }
    ~Tb371fcAppleSMC() override = default;
    static void *operator new(size_t size);
    static void operator delete(void *memory, size_t size);
    const OSMetaClass *getMetaClass() const override { return registeredMeta(); }

    bool init(OSDictionary *properties) override { return family_smc_init(this, properties); }
    IOReturn setProperties(OSObject *properties) override { (void)properties; return kIOReturnSuccess; }
    // Never call AppleSMC::start/stop: those expect an RTBuddyEndpointService provider and create RTBuddy state.
    bool start(IOService *provider) override { return family_service_start(this, provider); }
    void stop(IOService *provider) override { family_service_stop(this, provider); }

    bool handleOpen(IOService *client, IOOptionBits options, void *argument) override {
        (void)options; (void)argument;
        return client != nullptr;
    }
    void handleClose(IOService *client, IOOptionBits options) override { (void)client; (void)options; }
    bool handleIsOpen(const IOService *client) const override { return client != nullptr; }
    IOWorkLoop *getWorkLoop() const override { return nullptr; }
    IOReturn callPlatformFunction(const OSSymbol *name, bool waitForFunction, void *p1, void *p2, void *p3, void *p4) override {
        (void)name; (void)waitForFunction; (void)p1; (void)p2; (void)p3; (void)p4;
        return kIOReturnUnsupported;
    }
    IOReturn setPowerState(unsigned long powerState, IOService *whatDevice) override {
        (void)powerState; (void)whatDevice;
        return kIOReturnSuccess;
    }

    IOReturn smcHandleYPCEvent(SMCParamStruct *input, SMCParamStruct *output, unsigned int size,
                               unsigned long long *scalarOutput) override {
        (void)scalarOutput;
        countRequest(ypcCalls);
        if (ypcExchangeBuffer(input, output, size)) return kIOReturnSuccess;
        countRequest(ypcRejected);
        return kIOReturnBadArgument;
    }

    uint8_t smcReadKeyWithSMC(uint32_t key, uint8_t hw, uint64_t size, void *buffer) override {
        (void)hw;
        tb371fc_smc_table_t table = {};
        currentTableOrBase(table);
        return readKeyOnTable(table, key, size, buffer);
    }
    uint8_t smcWriteKeyWithSMC(uint32_t key, uint8_t hw, uint64_t size, void *buffer) override {
        (void)hw; (void)size; (void)buffer;
        tb371fc_smc_table_t table = {};
        currentTableOrBase(table);
        return writeKeyOnTable(table, key);
    }
    uint8_t smcGetKeyFromIndex(uint32_t index, uint32_t *keyOut) override {
        tb371fc_smc_table_t table = {};
        currentTableOrBase(table);
        return keyAtIndexOnTable(table, index, keyOut);
    }
    uint8_t smcGetKeyInfo(uint32_t key, SMCKeyInfoData *info) override {
        tb371fc_smc_table_t table = {};
        currentTableOrBase(table);
        return keyInfoOnTable(table, key, info);
    }

    // After-panic readers never take locks: serve from a lock-free base table (no fabricated sensors).
    uint8_t smcReadKeyWithSMCAfterPanic(uint32_t key, uint8_t hw, uint64_t size, void *buffer) override {
        (void)hw;
        tb371fc_smc_table_t table = {};
        tb371fc_smc_build_table(&table, nullptr, nullptr);
        return readKeyOnTable(table, key, size, buffer);
    }
    uint8_t smcWriteKeyWithSMCAfterPanic(uint32_t key, uint8_t hw, uint64_t size, void *buffer) override {
        (void)hw; (void)size; (void)buffer;
        tb371fc_smc_table_t table = {};
        tb371fc_smc_build_table(&table, nullptr, nullptr);
        return writeKeyOnTable(table, key);
    }
    uint8_t smcGetKeyInfoAfterPanic(uint32_t key, SMCKeyInfoData *info) override {
        tb371fc_smc_table_t table = {};
        tb371fc_smc_build_table(&table, nullptr, nullptr);
        return keyInfoOnTable(table, key, info);
    }

    IOReturn _sendNotify(uint8_t a, uint8_t b, uint8_t c, uint8_t d) override {
        (void)a; (void)b; (void)c; (void)d;
        return kIOReturnUnsupported;
    }
    IOReturn _sendNotifyDirect(uint8_t a, uint8_t b, uint8_t c, uint8_t d) override {
        (void)a; (void)b; (void)c; (void)d;
        return kIOReturnUnsupported;
    }
    IOReturn _initKeyEndpoint() override { return kIOReturnSuccess; }
    IOReturn smcInitKeyInterface() override { return kIOReturnSuccess; }

    static Tb371fcAppleSMC *publishService() {
        IOService *platform = IOService::getPlatform();
        LateMetaClass *meta = registeredMeta();
        if (!platform || !meta) return nullptr;
        auto *service = static_cast<Tb371fcAppleSMC *>(meta->alloc());
        IOService *base = service;
        if (!base) return nullptr;
        if (base->init(nullptr) && base->setProperty("IOUserClientClass", kClientClass)) {
            // IOService::newUserClient allocates the class named by IOUserClientClass; Apple's own
            // AppleSMCClient safeMetaCasts its provider against AppleSMCFamily (which we derive from)
            // and forwards user-client SMC Exchange calls to our smcHandleYPCEvent slot.
            base->setProperty("UniXNU", "SM8250 non-Apple SMC key provider (LateMetaClass binding)");
            if (base->attach(platform)) {
                if (base->start(platform)) {
                    base->registerService();
                    return service;
                }
                base->detach(platform);
            }
        }
        base->release();
        return nullptr;
    }
};
OSDefineOperatorMethods(Tb371fcAppleSMC)
OSObject *LateMetaClass::alloc() const {
    // postModLoad can expose the class to allocClassWithName before it returns.
    if (registeredMeta() != this) return nullptr;
    return new Tb371fcAppleSMC(this);
}

enum class Registration { Retry, Failed, Ready };

bool compatibleClasses(const OSMetaClass *parent, const OSMetaClass *client) {
    const OSSymbol *owner = parent->getKmodName();
    const OSMetaClass *family = parent->getSuperClass();
    const OSSymbol *familyName = family ? family->getClassNameSymbol() : nullptr;
    return owner && owner->isEqualTo(kFamilyKext) && parent->getClassSize() == sizeof(AppleSMC) &&
           familyName && familyName->isEqualTo("AppleSMCFamily") && family->getKmodName() == owner &&
           family->getSuperClass() == IOService::metaClass && client->getKmodName() == owner &&
           client->getSuperClass() == IOUserClient::metaClass;
}

Registration registerClass() {
    if (registeredMeta()) return Registration::Ready;
    if (OSKext::loadKextWithIdentifier(kFamilyKext, false, true, kOSKextExcludeNone, kOSKextExcludeNone) != kOSReturnSuccess) {
        return Registration::Retry;
    }
    const OSSymbol *kernel = IOService::metaClass->getKmodName();
    if (!kernel) return Registration::Retry;
    void *handle = OSMetaClass::preModLoad(kernel->getCStringNoCopy());
    if (!handle) return Registration::Retry;

    // The kernel holds the kext and metaclass registration locks until postModLoad.
    // Keep the parent pinned as long as the kernel-owned subclass links to it.
    static bool constructed;
    const OSSymbol *parentName = OSSymbol::withCString(kParentClass);
    const OSSymbol *clientName = OSSymbol::withCString(kClientClass);
    const OSSymbol *driverName = OSSymbol::withCString(kClass);
    const OSMetaClass *parent = OSMetaClass::copyMetaClassWithName(parentName);
    const OSMetaClass *client = OSMetaClass::getMetaClassWithName(clientName);
    LateMetaClass *made = nullptr;
    Registration result = Registration::Retry;
    if (parent && client && driverName) {
        result = Registration::Failed;
        if (!constructed && !OSMetaClass::getMetaClassWithName(driverName) && compatibleClasses(parent, client)) {
            made = new (metaStorage) LateMetaClass(kClass, parent, sizeof(Tb371fcAppleSMC));
            constructed = true;
        }
    }
    const auto status = OSMetaClass::postModLoad(handle);
    // A late failure can leave the dictionary pointing into metaStorage. Never
    // reconstruct or destroy a class there after attempting placement.
    if (made && status == kOSReturnSuccess && OSMetaClass::getMetaClassWithName(driverName) == made) {
        __atomic_store_n(&lateMeta, made, __ATOMIC_RELEASE);
        result = Registration::Ready;
    }
    if (parent && !made) parent->releaseMetaClass();
    if (parentName) parentName->release();
    if (clientName) clientName->release();
    if (driverName) driverName->release();
    return result;
}

void bindingLoop(void *, wait_result_t) {
    while (!IOService::getPlatform()) IOSleep(100);
    setBindingState("registering");
    Registration registration = Registration::Retry;
    for (unsigned attempt = 0; attempt < 120 && registration == Registration::Retry; ++attempt) {
        registration = registerClass();
        if (registration == Registration::Retry) IOSleep(500);
    }
    if (registration != Registration::Ready) {
        setBindingState("registration_failed");
        IOLog("TB SMC: AppleSMC metaclass registration failed\n");
        return;
    }
    Tb371fcAppleSMC *service = Tb371fcAppleSMC::publishService();
    setBindingState(service ? "submitted" : "publish_failed");
    tb371fc_smc_table_t table = {};
    currentTableOrBase(table);
    IOLog("TB SMC: AppleSMC binding %s (class=%s, non-Apple SM8250 keys=%u)\n",
          service ? "published" : "failed to publish", kClass, table.count);
}

void appleSmcStart(void) {
    uint32_t on = 0;
    if (!PE_parse_boot_argn("tb371fc-applesmc", &on, sizeof(on)) || on != 1) return;
    setBindingState("waiting");
    thread_t thread;
    if (kernel_thread_start(bindingLoop, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        setBindingState("thread_failed");
    }
}
} // namespace

SYSCTL_PROC(_kern, OID_AUTO, tb_smc_enum, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
            0, 0, sysctlSmcEnumeration, "A", "AppleSMC binding state, exchange and key enumeration totals");
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, appleSmcStart);
