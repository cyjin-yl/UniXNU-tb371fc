/* SPDX-License-Identifier: BSD-2-Clause */
// The node where Apple's programs look for the key store of the Secure Enclave: IOService:/IOResources/AppleKeyStore.
// This board has no Secure Enclave and there is no software key store yet. Without the node Apple's library reports a plain error, and Setup
// Assistant takes that for a broken security state and stops. So the node is there and refuses: no key, no state and no success is made up.
// The one question that has an answer is the state of the "SIDP" protection of the system volume. The library knows kIOReturnUnsupportedMode as
// the answer of a Mac that has no such protection, which is true here.
// The first requests of each program are logged with their numbers only, as the work list for a real software key store.
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>
#include <kern/startup.h>
#include <pexpert/pexpert.h>
#include <sys/proc.h>

namespace {
constexpr uint32_t kOpen = 0;               // opens the connection, nothing else; the library gives up at once if it fails
constexpr uint32_t kVolume = 0x54;          // the selector of every operation on a FileVault volume, the first number is the operation
constexpr uint64_t kSidpStatus = 0x1a;
constexpr unsigned kLogged = 96;

struct Asked {char who[20]; uint32_t selector; uint64_t first;};
Asked asked[kLogged];
unsigned known;
IOLock *lock;

void note(const char *who, uint32_t selector, uint64_t first) {
    bool fresh = false;
    IOLockLock(lock);
    unsigned i = 0;
    while (i < known && !(asked[i].selector == selector && asked[i].first == first && !strncmp(asked[i].who, who, sizeof(asked[i].who) - 1))) ++i;
    if (i == known && known < kLogged) {
        strlcpy(asked[i].who, who, sizeof(asked[i].who));
        asked[i].selector = selector;
        asked[i].first = first;
        ++known;
        fresh = true;
    }
    IOLockUnlock(lock);
    if (fresh) IOLog("TB KEYSTORE: %s asked %x/%llx, there is none\n", who, selector, (unsigned long long)first);
}
} // namespace

// Apple's sandbox profiles allow a user client by the name of its class.
class AppleKeyStoreUserClient final : public IOUserClient {
    OSDeclareFinalStructors(AppleKeyStoreUserClient)
    char name[20] = {};

public:
    bool initWithTask(task_t task, void *token, UInt32 type, OSDictionary *properties) override {
        proc_name(proc_selfpid(), name, sizeof(name));
        return IOUserClient::initWithTask(task, token, type, properties);
    }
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
        const uint64_t first = arguments && arguments->scalarInputCount ? arguments->scalarInput[0] : 0;
        const bool operation = selector == kVolume;                     // another selector's first number may be a handle
        if (selector == kOpen) return kIOReturnSuccess;
        note(name, selector, operation ? first : 0);
        return operation && first == kSidpStatus ? kIOReturnUnsupportedMode : kIOReturnUnsupported;
    }
};
OSDefineMetaClassAndFinalStructors(AppleKeyStoreUserClient, IOUserClient)

class Tb371fcNoKeyStore final : public IOService {
    OSDeclareFinalStructors(Tb371fcNoKeyStore)

public:
    IOReturn newUserClient(task_t task, void *token, UInt32 type, OSDictionary *properties, IOUserClient **handler) override {
        AppleKeyStoreUserClient *client = OSTypeAlloc(AppleKeyStoreUserClient);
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
OSDefineMetaClassAndFinalStructors(Tb371fcNoKeyStore, IOService)

namespace {
void publish(void *, wait_result_t) {
    while (!IOService::getPlatform() || !IOService::getResourceService()) IOSleep(20);
    IOService *resources = IOService::getResourceService();
    Tb371fcNoKeyStore *service = OSTypeAlloc(Tb371fcNoKeyStore);
    lock = IOLockAlloc();
    if (!service || !lock || !service->init()) return;
    service->setName("AppleKeyStore");
    service->setProperty("UniXNU", "no key store");
    if (!service->attach(resources)) return;
    service->registerService();
    IOLog("TB KEYSTORE: the node is there and refuses\n");
}
void begin(void) {
    uint32_t on = 0;
    thread_t thread;
    if (PE_parse_boot_argn("tb371fc-no-keystore", &on, sizeof(on)) && on && kernel_thread_start(publish, nullptr, &thread) == KERN_SUCCESS)
        thread_deallocate(thread);
}
} // namespace
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, begin);
