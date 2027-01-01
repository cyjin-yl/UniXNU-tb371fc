// SPDX-License-Identifier: BSD-2-Clause-Patent
// USB devices for macOS, boot-arg tb371fc-usb-host: 1 the USB-C port (not while it is the computer's console), 2 the second controller.
// The dwc3 in the host role is an xHCI, and the kernelcache has Apple's driver for an xHCI on PCI with everything above it: hubs,
// keyboards, disks. So each controller gets a PCI bus of its own that holds one function, whose memory window is the controller's.
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOInterruptController.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <kern/startup.h>
#include <libkern/c++/OSKext.h>
#include <pexpert/pexpert.h>

#include "PciConfig.h"
#include "PciHostBridge.generated.h"
#include "SharedInterrupts.h"
#include "UsbPort.h"

extern "C" vm_offset_t ml_io_map(vm_offset_t physical, vm_size_t size);
extern "C" bool boot_progress_smmu_bypass(uint32_t stream, uint32_t attributes);
__attribute__((weak)) bool boot_progress_smmu_bypass(uint32_t, uint32_t) {return false;}

// Apple's driver insists on three interrupters (the event rings of ports and commands, of isochronous and of all other transfers) and
// takes an interrupt of its own for each. It expects messages, for which the hardware clears the pending flag itself; here the
// handler does that, so the level is gone before the driver hears of it. Only the first interrupter's line is known to reach the
// GIC (Android gives another to the audio DSP), so the others are looked at every millisecond while something is plugged in.
class Tb371fcUsbInterrupts final : public IOInterruptController {
    OSDeclareFinalStructors(Tb371fcUsbInterrupts)
    enum {VECTORS = 3};
    IOInterruptVector vector[VECTORS];
    volatile uint32_t *xhci;
    IOSimpleLock *delivery;
    unsigned index;

    void deliver(uint32_t pending) {
        for (IOInterruptVector &v : vector) {
            if (!(pending >> (&v - vector) & 1)) continue;
            const IOInterruptState state = IOSimpleLockLockDisableInterrupt(delivery);
            v.interruptActive = 1;
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            if (v.interruptRegistered && !v.interruptDisabledSoft) v.handler(v.target, v.refCon, v.nub, v.source);
            else v.interruptDisabledHard = 1;       // enableVector() makes up for it
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            v.interruptActive = 0;
            IOSimpleLockUnlockEnableInterrupt(delivery, state);
        }
    }
    static void fired(void *context) {
        auto *self = static_cast<Tb371fcUsbInterrupts *>(context);
        self->deliver(tb371fc_usb_acknowledge(self->xhci));
        if (tb371fc_usb_busy(self->xhci)) tb371fc_usb_look_later(self->index);
    }
    static void look(void *context, void *) {fired(context);}

public:
    bool attachTo(IOService *platform, const OSSymbol *name, unsigned port) {
        IORegistryEntry *entry = this;
        index = port;
        xhci = reinterpret_cast<volatile uint32_t *>(ml_io_map(tb371fc_usb_ports[port].base, TB371FC_USB_XHCI_BYTES));
        delivery = IOSimpleLockAlloc();
        vectors = vector;
        if (!xhci || !delivery || !attach(platform)) return false;
        for (IOInterruptVector &v : vector) if (!(v.interruptLock = IOLockAlloc())) return false;
        IOLog("TB USB: host %u has %u interrupters, parameters %08x\n", port, tb371fc_usb_interrupters(xhci), xhci[1]);
        entry->setName(name);
        IOService::getPlatform()->registerInterruptController(const_cast<OSSymbol *>(name), this);
        return tb371fc_usb_look_setup(port, look, this) && tb371fc_interrupt_attach(tb371fc_usb_ports[port].spi, false, fired, this);
    }
    int getVectorType(IOInterruptVectorNumber, IOInterruptVector *) override {return kIOInterruptTypeEdge | 0x10000;}   // a PCI message
    void enableVector(IOInterruptVectorNumber, IOInterruptVector *v) override {
        // A driver that enables its interrupt looks at the event ring anyway when it hears of one that was not there.
        const IOInterruptState state = IOSimpleLockLockDisableInterrupt(delivery);
        if (v->interruptRegistered && !v->interruptDisabledSoft) v->handler(v->target, v->refCon, v->nub, v->source);
        IOSimpleLockUnlockEnableInterrupt(delivery, state);
    }
};
OSDefineMetaClassAndFinalStructors(Tb371fcUsbInterrupts, IOInterruptController)

namespace {
constexpr char kFamily[] = "com.apple.iokit.IOPCIFamily", kClass[] = "Tb371fcUsbHostBridge";

class LateMetaClass final : public OSMetaClass {
public:
    LateMetaClass(const OSMetaClass *parent, unsigned size) : OSMetaClass(kClass, parent, size) {}
    OSObject *alloc() const override;
    static void *operator new(size_t, void *storage) {return storage;}
};
alignas(LateMetaClass) uint8_t metaStorage[sizeof(LateMetaClass)];
LateMetaClass *lateMeta;

class Tb371fcUsbHostBridge final : public IOPCIHostBridge {
    Tb371fcPciConfig *config;
    const OSSymbol *controller;

public:
    Tb371fcUsbHostBridge() : IOPCIHostBridge(lateMeta), config(nullptr), controller(nullptr) {lateMeta->instanceConstructed();}
    static void *operator new(size_t size);
    static void operator delete(void *memory, size_t size);
    const OSMetaClass *getMetaClass() const override {return lateMeta;}

    static bool publish(IOService *provider, const OSSymbol *interrupts, unsigned port) {
        auto *bridge = static_cast<Tb371fcUsbHostBridge *>(lateMeta->alloc());
        if (!bridge) return false;
        static Tb371fcPciConfig configs[TB371FC_USB_PORTS];
        configs[port].reset(uint32_t(tb371fc_usb_ports[port].base), TB371FC_USB_XHCI_BYTES);
        bridge->config = &configs[port];
        bridge->controller = interrupts;
        SInt32 score = 0;
        IOService *service = bridge;
        if (service->init(nullptr) && service->attach(provider)) {
            if (service->probe(provider, &score) && service->start(provider)) return true;
            service->detach(provider);
        }
        bridge->release();
        return false;
    }

    bool configure(IOService *provider) override {
        const uint32_t window = config->words[4];
        return addBridgeMemoryRange(window, TB371FC_USB_XHCI_BYTES, true) && family_configure(this, provider);
    }
    uint8_t lastBusNum() override {return 0;}
    bool initializeNub(IOPCIDevice *device, OSDictionary *from) override {
        if (!family_initializeNub(this, device, from)) return false;
        OSArray *controllers = OSArray::withCapacity(3), *specifiers = OSArray::withCapacity(3);
        bool filled = controllers && specifiers;
        for (uint32_t vector = 0; filled && vector < 3; ++vector) {
            OSData *specifier = OSData::withBytes(&vector, sizeof(vector));
            filled = specifier && controllers->setObject(controller) && specifiers->setObject(specifier);
            OSSafeReleaseNULL(specifier);
        }
        IORegistryEntry *entry = reinterpret_cast<IORegistryEntry *>(device);
        const bool set = filled && entry->setProperty(gIOInterruptControllersKey, controllers) &&
            entry->setProperty(gIOInterruptSpecifiersKey, specifiers);
        OSSafeReleaseNULL(controllers);
        OSSafeReleaseNULL(specifiers);
        return set;
    }
    IODeviceMemory *ioDeviceMemory() override {return nullptr;}         // no I/O ports
    IOPCIAddressSpace getBridgeSpace() override {return {.bits = 0};}
    uint32_t configRead32(IOPCIAddressSpace space, uint8_t offset) override {return config->read(at(space, offset));}
    uint16_t configRead16(IOPCIAddressSpace space, uint8_t offset) override {return uint16_t(config->read(at(space, offset)) >> 8 * (offset & 2));}
    uint8_t configRead8(IOPCIAddressSpace space, uint8_t offset) override {return uint8_t(config->read(at(space, offset)) >> 8 * (offset & 3));}
    void configWrite32(IOPCIAddressSpace space, uint8_t offset, uint32_t data) override {config->write(at(space, offset), data, 0xffffffff);}
    void configWrite16(IOPCIAddressSpace space, uint8_t offset, uint16_t data) override {
        config->write(at(space, offset), uint32_t(data) << 8 * (offset & 2), 0xffffu << 8 * (offset & 2));
    }
    void configWrite8(IOPCIAddressSpace space, uint8_t offset, uint8_t data) override {
        config->write(at(space, offset), uint32_t(data) << 8 * (offset & 3), 0xffu << 8 * (offset & 3));
    }

private:
    static uint32_t at(IOPCIAddressSpace space, uint8_t offset) {return (space.bits & 0x0fffff00) | offset;}
};
OSDefineOperatorMethods(Tb371fcUsbHostBridge)
OSObject *LateMetaClass::alloc() const {return new Tb371fcUsbHostBridge;}

// As in MacHidInput.cpp: the parent class exists only once the family has been started.
bool registerClass() {
    if (OSKext::loadKextWithIdentifier(kFamily, false, true, kOSKextExcludeNone, kOSKextExcludeNone) != kOSReturnSuccess) return false;
    const OSSymbol *parentName = OSSymbol::withCString("IOPCIHostBridge");
    void *handle = OSMetaClass::preModLoad(IOService::metaClass->getKmodName()->getCStringNoCopy());
    if (!handle || !parentName) return false;
    const OSMetaClass *parent = OSMetaClass::getMetaClassWithName(parentName);
    if (parent && parent->getClassSize() == sizeof(IOPCIHostBridge)) lateMeta = new (metaStorage) LateMetaClass(parent, sizeof(Tb371fcUsbHostBridge));
    parentName->release();
    return OSMetaClass::postModLoad(handle) == kOSReturnSuccess && lateMeta;
}

// The bus hangs below an entry of its own in the device tree, because the family puts what it finds there.
IOService *busParent(IOService *platform, const char *name) {
    IOService *parent = new IOService;
    IORegistryEntry *entry = parent, *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const bool there = parent && root && parent->init() && parent->attach(platform) && entry->attachToParent(root, gIODTPlane);
    if (there) entry->setName(name);
    OSSafeReleaseNULL(root);
    return there ? parent : nullptr;
}

void publish(void *argument, wait_result_t) {
    // stream attributes of an access that takes part in the processors' cache coherency, as for Wi-Fi
    constexpr uint32_t kCoherent = 1u << 20 | 0xfu << 16 | 2u << 22 | 2u << 24 | 2u << 26;
    const uintptr_t wanted = reinterpret_cast<uintptr_t>(argument);
    while (!IOService::getPlatform()) IOSleep(100);
    if (!registerClass()) {
        IOLog("TB USB: no PCI family\n");
        return;
    }
    for (unsigned i = 0; i < TB371FC_USB_PORTS; ++i) {
        if (!(wanted >> i & 1)) continue;
        const tb371fc_usb_port &port = tb371fc_usb_ports[i];
        const char *failed = tb371fc_usb_port_start(i);
        if (!failed && !boot_progress_smmu_bypass(port.stream, kCoherent)) failed = "SMMU";
        char name[] = "usb-host-0";
        name[sizeof(name) - 2] = char('0' + i);
        const OSSymbol *symbol = OSSymbol::withCString(name);
        auto *interrupts = new Tb371fcUsbInterrupts;
        IOService *platform = IOService::getPlatform();
        if (!failed && (!symbol || !interrupts || !interrupts->init() || !interrupts->attachTo(platform, symbol, i))) failed = "interrupt";
        IOService *parent = failed ? nullptr : busParent(platform, name);
        if (!failed && (!parent || !Tb371fcUsbHostBridge::publish(parent, symbol, i))) failed = "bridge";
        IOLog("TB USB: host %u %s%s\n", i, failed ? "failed: " : "published", failed ? failed : "");
    }
}
void usb_host_start() {
    uint32_t wanted = 0, console = 0;
    thread_t thread;
    PE_parse_boot_argn("tb371fc-usb-host", &wanted, sizeof(wanted));
    PE_parse_boot_argn("dwc3-console", &console, sizeof(console));
    if (console) wanted &= ~1u;
    if (wanted & 3 && kernel_thread_start(publish, reinterpret_cast<void *>(uintptr_t(wanted)), &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, usb_host_start);
} // namespace
