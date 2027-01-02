// SPDX-License-Identifier: BSD-2-Clause-Patent
// The class behind EthernetPort.h. Its parent's declaration is made from the kernelcache by scripts/route_a_native_network.py and stays in
// the private build output.
#include "EthernetController.generated.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/c++/OSKext.h>
#include <net/ethernet.h>
#include <net/if_media.h>
#include <net/kpi_interface.h>
#include <string.h>
#include <sys/kpi_mbuf.h>

#include "EthernetPort.h"

namespace {
constexpr char kFamily[] = "com.apple.iokit.IONetworkingFamily", kClass[] = "Tb371fcEthernet";
// SystemConfiguration takes a card for Wi-Fi by the class of its driver: IO80211Controller, AirPortPCI or AirPortDriver. The first is a class
// of IO80211Family, which a kernel collection may hold; the other two are of old drivers that are gone.
constexpr char kWifiClass[] = "AirPortDriver";
constexpr UInt32 kLinkValid = 1, kLinkActive = 2, kOutputDone = 0;

bool isWifi(const tb371fc_ethernet *card) {return IFM_TYPE(card->medium) == IFM_IEEE80211;}

class LateMetaClass final : public OSMetaClass {
public:
    LateMetaClass(const char *name, const OSMetaClass *parent, unsigned size) : OSMetaClass(name, parent, size) {}
    OSObject *alloc() const override;
    static void *operator new(size_t, void *storage) {return storage;}
};
alignas(LateMetaClass) uint8_t metaStorage[2][sizeof(LateMetaClass)];
LateMetaClass *lateMeta, *wifiMeta;     // the second derives from the first

class Tb371fcEthernet final : public IOEthernetController {
    const LateMetaClass *const meta;
    tb371fc_ethernet *card;
    IOWorkLoop *loop;
    IONetworkMedium *medium;
    IONetworkInterface *interface;
    volatile bool enabled;

public:
    explicit Tb371fcEthernet(const LateMetaClass *made) : IOEthernetController(made), meta(made), card(nullptr), loop(nullptr), medium(nullptr), interface(nullptr), enabled(false) {
        meta->instanceConstructed();
    }
    static void *operator new(size_t size);
    static void operator delete(void *memory, size_t size);
    const OSMetaClass *getMetaClass() const override {return meta;}

    static Tb371fcEthernet *publish(tb371fc_ethernet *card) {
        auto *port = static_cast<Tb371fcEthernet *>((isWifi(card) ? wifiMeta : lateMeta)->alloc());
        IOService *service = port, *platform = IOService::getPlatform();
        if (!port) return nullptr;
        port->card = card;
        if (service->init(nullptr)) {
            if (service->attach(platform)) {
                if (service->start(platform)) {
                    if (port->open()) return port;
                    service->stop(platform);
                }
                service->detach(platform);
            }
        }
        service->release();
        return nullptr;
    }
    void link(bool up) {setLinkStatus(kLinkValid | (up ? kLinkActive : 0), medium, card->speed, nullptr);}
    void receive(const void *frame, uint32_t size) {
        mbuf_t packet = nullptr;
        unsigned int pieces = 1;        // of two, mbuf_copyback would leave the first empty, and the IP header is looked for there
        if (!enabled) return;
        if (mbuf_allocpacket(MBUF_DONTWAIT, size, &pieces, &packet) || mbuf_copyback(packet, 0, size, frame, MBUF_DONTWAIT)) {
            if (packet) mbuf_freem(packet);
            return;
        }
        mbuf_pkthdr_setlen(packet, size);
        family_inputPacket(interface, packet, 0, 0, nullptr);
    }

    bool infrastructure(char *name) {
        IORegistryEntry *nub = reinterpret_cast<IOService *>(interface);
        OSObject *property;
        while (!(property = nub->copyProperty("BSD Name"))) IOSleep(200);
        OSString *given = OSDynamicCast(OSString, property);
        const bool named = given && given->getLength() < 16;
        if (named) {
            strlcpy(name, given->getCStringNoCopy(), 16);
            nub->setProperty("IO80211InterfaceRole", "Infrastructure");
            nub->setProperty("IOInterfaceName", given);
        }
        OSSafeReleaseNULL(property);
        return named;
    }

    bool createWorkLoop() override {return loop || (loop = IOWorkLoop::workLoop());}
    IOWorkLoop *getWorkLoop() const override {return loop;}
    OSString *newVendorString() const override {return OSString::withCString("TB371FC");}
    OSString *newModelString() const override {return OSString::withCString(card->model);}
    IOReturn enable(IONetworkInterface *) override {enabled = true; return kIOReturnSuccess;}
    IOReturn disable(IONetworkInterface *) override {enabled = false; return kIOReturnSuccess;}
    IOReturn getHardwareAddress(IOEthernetAddress *address) override {
        memcpy(address, card->address, sizeof(card->address));
        return kIOReturnSuccess;
    }
    // Both cards hand over every frame that is for them or for a group.
    IOReturn setMulticastMode(bool) override {return kIOReturnSuccess;}
    IOReturn setMulticastList(IOEthernetAddress *, UInt32) override {return kIOReturnSuccess;}
    IOReturn setPromiscuousMode(bool) override {return kIOReturnSuccess;}
    UInt32 outputPacket(mbuf_t packet, void *) override {
        card->send(packet);
        mbuf_freem(packet);
        return kOutputDone;
    }

private:
    bool open() {
        OSDictionary *media = OSDictionary::withCapacity(1);
        medium = family_medium(card->medium, card->speed, 0, 0, nullptr);
        const bool published = media && medium && family_addMedium(media, medium) && publishMediumDictionary(media) && setSelectedMedium(medium);
        OSSafeReleaseNULL(media);
        if (!published) return false;
        link(false);
        if (!attachInterface(&interface, false)) return false;
        // configd reads these when it picks the name.
        // With it the kernel knows that this is Wi-Fi: SIOCGIFTYPE, by which macOS finds its cards, and the rules for costly networks.
        if (isWifi(card) && !family_setInterfaceSubType(interface, IFNET_SUBFAMILY_WIFI)) return false;
        IOService *nub = reinterpret_cast<IOService *>(interface);
        nub->IORegistryEntry::setProperty("IOBuiltin", card->builtin);
        nub->IORegistryEntry::setProperty("IOPrimaryInterface", card->builtin);
        nub->registerService();
        return true;
    }
};
OSDefineOperatorMethods(Tb371fcEthernet)
OSObject *LateMetaClass::alloc() const {return new Tb371fcEthernet(this);}

// As in MacHidInput.cpp: the parent class exists only once the family has been started. Two cards may come at the same time.
bool registerClass() {
    static IOLock *lock;
    if (!lock) {
        IOLock *fresh = IOLockAlloc();
        if (!OSCompareAndSwapPtr(nullptr, fresh, reinterpret_cast<void *volatile *>(&lock))) IOLockFree(fresh);
    }
    IOLockLock(lock);
    if (!lateMeta && OSKext::loadKextWithIdentifier(kFamily, false, true, kOSKextExcludeNone, kOSKextExcludeNone) == kOSReturnSuccess) {
        const OSSymbol *parentName = OSSymbol::withCString("IOEthernetController");
        void *handle = OSMetaClass::preModLoad(IOService::metaClass->getKmodName()->getCStringNoCopy());
        LateMetaClass *made = nullptr;
        if (handle && parentName) {
            const OSMetaClass *parent = OSMetaClass::getMetaClassWithName(parentName);
            if (parent && parent->getClassSize() == sizeof(IOEthernetController))
                made = new (metaStorage[0]) LateMetaClass(kClass, parent, sizeof(Tb371fcEthernet));
            if (made) wifiMeta = new (metaStorage[1]) LateMetaClass(kWifiClass, made, sizeof(Tb371fcEthernet));
            if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) made = nullptr;
        }
        OSSafeReleaseNULL(parentName);
        lateMeta = made;
    }
    IOLockUnlock(lock);
    return lateMeta;
}
} // namespace

extern "C" bool tb371fc_ethernet_attach(tb371fc_ethernet *card) {
    while (!IOService::getPlatform()) IOSleep(100);
    card->port = registerClass() ? Tb371fcEthernet::publish(card) : nullptr;
    IOLog("TB NET: %s %s\n", card->model, card->port ? "published" : "has no interface");
    return card->port;
}
extern "C" void tb371fc_ethernet_link(tb371fc_ethernet *card, bool up) {
    if (card->port) static_cast<Tb371fcEthernet *>(card->port)->link(up);
}
extern "C" bool tb371fc_ethernet_infrastructure(tb371fc_ethernet *card, char name[16]) {
    return card->port && static_cast<Tb371fcEthernet *>(card->port)->infrastructure(name);
}
extern "C" void tb371fc_ethernet_receive(tb371fc_ethernet *card, const void *frame, uint32_t size) {
    if (card->port) static_cast<Tb371fcEthernet *>(card->port)->receive(frame, size);
}
