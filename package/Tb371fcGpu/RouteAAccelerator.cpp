// SPDX-License-Identifier: BSD-2-Clause-Patent
// The A650's accelerator service for macOS. Metal.framework of macOS 27 matches the class name "IOAccelerator", reads
// MetalPluginName and MetalPluginClassName, and loads /System/Library/Extensions/<name>.bundle. It calls no method of the kernel
// class: all work goes through the user client that the plug-in opens (drivers/Adreno650/NativeAdrenoABI.h). Apple's own
// IOAccelerator comes with IOGPUFamily, which drives AGX and is not in the Route A collection; the class here has only its name.
// The service is registered last, after the driver has seen a fence complete, so a Metal device never appears without a GPU.
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>

extern "C" IOReturn native_adreno_new_user_client(IOService *, task_t, void *, UInt32, OSDictionary *, IOUserClient **, unsigned);
extern "C" IOReturn native_adreno_macos_accelerator_publish(void);

class IOAccelerator : public IOService {
    OSDeclareAbstractStructors(IOAccelerator)
};
OSDefineMetaClassAndAbstractStructors(IOAccelerator, IOService)

class NativeAdrenoAccelerator final : public IOAccelerator {
    OSDeclareDefaultStructors(NativeAdrenoAccelerator)
public:
    IOReturn newUserClient(task_t task, void *security, UInt32 type, OSDictionary *properties, IOUserClient **handler) APPLE_KEXT_OVERRIDE {
        return native_adreno_new_user_client(this, task, security, type, properties, handler, 0);
    }
};
OSDefineMetaClassAndStructors(NativeAdrenoAccelerator, IOAccelerator)

extern "C" IOReturn native_adreno_macos_accelerator_publish(void) {
    NativeAdrenoAccelerator *service = new NativeAdrenoAccelerator;
    if (!service) return kIOReturnNoMemory;
    if (!service->init() || !service->attach(IOService::getPlatform())) {
        service->release();
        return kIOReturnNotAttached;
    }
    service->setProperty("MetalPluginName", "NativeAdrenoMetal");
    service->setProperty("MetalPluginClassName", "NativeAdrenoMetalDevice");
    service->registerService();
    return kIOReturnSuccess;
}
