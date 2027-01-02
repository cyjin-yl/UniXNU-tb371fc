# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Network cards for macOS: the class that package/Tb371fcInput/EthernetPort.cpp derives from, IOEthernetController of the user's own
IONetworkingFamily. As in route_a_native_usb.py, the declaration and the import contract are made from the user's kernelcache."""
from __future__ import annotations

import route_a_native_input as hid
import route_a_native_usb as usb

# The family as a root: only a root keeps its personalities, and IONetworkStack is where configd names the interfaces.
# IOTimeSync*: WindowServer waits at its start for clocksyncd, and that for these two and for the first interface.
# driverkit.serial: configd names the interfaces only when IOKit is quiet. A driver extension of Apple's for IOUserResources wants this kext,
# and the kernel waits for a missing kext without an end.
KEXTS = ("com.apple.iokit.IONetworkingFamily", "com.apple.iokit.IOTimeSyncFamily", "com.apple.plugin.IOgPTPPlugin",
         "com.apple.driver.driverkit.serial")
SOURCE = "package/Tb371fcInput/EthernetPort.cpp"
OWN, BASE = "20IOEthernetController", "19IONetworkController"


class Family(usb.Family):
    FAMILY, CLASS, DRIVER, SOURCE, NAME = KEXTS[0], "IOEthernetController", "Tb371fcEthernet", SOURCE, "network"
    PREFIXES = ("IONetwork", "IOEthernet")
    PRELUDE = ("#include <IOKit/IOService.h>", "#include <IOKit/IOUserClient.h>", "#include <IOKit/IOWorkLoop.h>", "#include <sys/kernel_types.h>",
               "class IONetworkInterface;", "class IONetworkMedium;", "struct IOEthernetAddress;")
    METHODS = {
        f"__ZN{BASE}12outputPacketEP6__mbufPv": "UInt32 outputPacket(mbuf_t, void *)",
        f"__ZNK{BASE}15newVendorStringEv": "OSString *newVendorString() const",
        f"__ZNK{BASE}14newModelStringEv": "OSString *newModelString() const",
        f"__ZN{BASE}23publishMediumDictionaryEPK12OSDictionary": "bool publishMediumDictionary(const OSDictionary *)",
        f"__ZN{BASE}17setSelectedMediumEPK15IONetworkMedium": "bool setSelectedMedium(const IONetworkMedium *)",
        f"__ZN{BASE}13setLinkStatusEjPK15IONetworkMediumyP6OSData": "bool setLinkStatus(UInt32, const IONetworkMedium *, UInt64, OSData *)",
        f"__ZN{BASE}14createWorkLoopEv": "bool createWorkLoop()",
        f"__ZN{BASE}6enableEP18IONetworkInterface": "IOReturn enable(IONetworkInterface *)",
        f"__ZN{BASE}7disableEP18IONetworkInterface": "IOReturn disable(IONetworkInterface *)",
        f"__ZN{BASE}15attachInterfaceEPP18IONetworkInterfaceb": "bool attachInterface(IONetworkInterface **, bool)",
        f"__ZN{OWN}16setMulticastModeEb": "IOReturn setMulticastMode(bool)",
        f"__ZN{OWN}16setMulticastListEP17IOEthernetAddressj": "IOReturn setMulticastList(IOEthernetAddress *, UInt32)",
        f"__ZN{OWN}18setPromiscuousModeEb": "IOReturn setPromiscuousMode(bool)",
    }
    FUNCTIONS = {
        "__ZN18IONetworkInterface11inputPacketEP6__mbufjjPv": "UInt32 family_inputPacket(IONetworkInterface *, mbuf_t, UInt32, IOOptionBits, void *)",
        "__ZN18IONetworkInterface19setInterfaceSubTypeEj": "bool family_setInterfaceSubType(IONetworkInterface *, UInt32)",
        "__ZN15IONetworkMedium6mediumEjyjjPKc": "IONetworkMedium *family_medium(UInt32, UInt64, UInt32, UInt32, const char *)",
        "__ZN15IONetworkMedium9addMediumEP12OSDictionaryPKS_": "bool family_addMedium(OSDictionary *, const IONetworkMedium *)",
    }
    PURE = {"18getHardwareAddressEP17IOEthernetAddress": "IOReturn getHardwareAddress(IOEthernetAddress *)"}
    HASHES = {usb.discriminator(f"_ZN{OWN}" + name): name for name in PURE}
    INHERITED = {
        0: None, 1: None, 7: "const OSMetaClass *getMetaClass() const", 22: "void free()", 77: "bool init(OSDictionary *)",
        135: "void systemWillShutdown(IOOptionBits)", 190: "bool start(IOService *)", 191: "void stop(IOService *)",
        195: "bool handleOpen(IOService *, IOOptionBits, void *)", 196: "void handleClose(IOService *, IOOptionBits)",
        197: "bool handleIsOpen(const IOService *) const", 236: "IOReturn message(UInt32, IOService *, void *)",
        254: "IOReturn setAggressiveness(unsigned long, unsigned long)",
    }

    def size(self):
        return hid.Family.size(self)
