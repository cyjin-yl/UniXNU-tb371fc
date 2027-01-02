/* SPDX-License-Identifier: BSD-2-Clause */
// The system management controller of a Mac, as Apple's programs ask for it: the service AppleSMC with keys for fans, temperatures and power.
// This board has none. Without the service PerfPowerServices counts through the keys and takes the error for "go on", with one core at 100 %,
// forever. So the service is there and has no keys: the number of keys is 0, every index is past the end, every key is not found.
// No value is made up. Temperatures or power that the board really measures can become keys later.
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>
#include <kern/startup.h>
#include <pexpert/pexpert.h>

namespace {
// The one structure of the user client, in and out.
struct Exchange {
    uint32_t key;
    uint8_t version[24];
    uint32_t size, type;            // of the key's value
    uint8_t attributes, pad[3];
    uint8_t result, status, command, pad2;
    uint32_t index;
    uint8_t value[120];
};
static_assert(sizeof(Exchange) == 168 && offsetof(Exchange, size) == 28 && offsetof(Exchange, result) == 40 && offsetof(Exchange, command) == 42, "the library's layout");

constexpr uint32_t kOpen = 0, kClose = 1, kExchange = 2;
constexpr uint8_t kRead = 5, kWrite = 6, kKeyAtIndex = 8, kKeyInfo = 9;
constexpr uint8_t kBadCommand = 0x82, kNoSuchKey = 0x84, kPastTheEnd = 0xb8;
constexpr uint32_t kNumberOfKeys = 0x234b4559;  // '#KEY'
constexpr uint32_t kUnsigned32 = 0x75693332;    // 'ui32'
} // namespace

// Apple's sandbox profiles allow a user client by the name of its class.
class AppleSMCClient final : public IOUserClient {
    OSDeclareFinalStructors(AppleSMCClient)

public:
    bool start(IOService *provider) override {
        if (!IOUserClient::start(provider)) return false;
        setProperty(kIOUserClientDefaultLockingKey, kOSBooleanTrue);
        setProperty(kIOUserClientEntitlementsKey, kOSBooleanFalse);     // nothing to protect
        return true;
    }
    IOReturn clientClose() override {
        terminate();
        return kIOReturnSuccess;
    }
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *arguments, IOExternalMethodDispatch *, OSObject *, void *) override {
        if (selector == kOpen || selector == kClose) return kIOReturnSuccess;
        if (selector != kExchange || !arguments) return kIOReturnUnsupported;
        if (!arguments->structureInput || arguments->structureInputSize != sizeof(Exchange) || !arguments->structureOutput ||
            arguments->structureOutputSize != sizeof(Exchange)) return kIOReturnBadArgument;
        Exchange in, out = {};
        memcpy(&in, arguments->structureInput, sizeof(in));
        out.key = in.key;
        const bool count = in.key == kNumberOfKeys;
        switch (in.command) {
        case kKeyAtIndex: out.result = kPastTheEnd; break;
        case kKeyInfo:
            if (count) { out.size = 4; out.type = kUnsigned32; }
            else out.result = kNoSuchKey;
            break;
        case kRead: out.result = count ? 0 : kNoSuchKey; break;         // the value is 0
        case kWrite: out.result = kNoSuchKey; break;
        default: out.result = kBadCommand; break;
        }
        memcpy(arguments->structureOutput, &out, sizeof(out));
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndFinalStructors(AppleSMCClient, IOUserClient)

// Programs find it by the name of its class.
class AppleSMC final : public IOService {
    OSDeclareFinalStructors(AppleSMC)

public:
    IOReturn newUserClient(task_t task, void *token, UInt32 type, OSDictionary *properties, IOUserClient **handler) override {
        AppleSMCClient *client = OSTypeAlloc(AppleSMCClient);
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
OSDefineMetaClassAndFinalStructors(AppleSMC, IOService)

namespace {
void publish(void *, wait_result_t) {
    while (!IOService::getPlatform() || !IOService::getResourceService()) IOSleep(20);
    AppleSMC *service = OSTypeAlloc(AppleSMC);
    if (!service || !service->init()) return;
    service->setProperty("UniXNU", "no system management controller");
    if (!service->attach(IOService::getResourceService())) return;
    service->registerService();
    IOLog("TB SMC: the service is there and has no keys\n");
}
void begin(void) {
    uint32_t on = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-no-smc", &on, sizeof(on)) && on && kernel_thread_start(publish, nullptr, &thread) == KERN_SUCCESS)
        thread_deallocate(thread);
}
} // namespace
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, begin);
