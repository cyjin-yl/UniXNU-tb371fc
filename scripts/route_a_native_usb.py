# SPDX-License-Identifier: BSD-2-Clause-Patent
"""USB devices for macOS: the class that package/Tb371fcUsbHost/HostBridge.cpp derives from, IOPCIHostBridge of the user's own IOPCIFamily.

route_a_native_input.py compiles it with its other units. As there, the declaration and the import contract are made from the names and
the vtable in the user's kernelcache and stay in the private build output. Everything above the bridge is Apple's: the collection needs
the kexts in KEXTS as further roots.
"""
from __future__ import annotations

import struct

import build_route_a_corecrypto as crypto
import route_a_native_display as display
import route_a_native_input as hid

require = crypto.require
KEXTS = ("com.apple.driver.usb.AppleUSBXHCIPCI", "com.apple.driver.usb.AppleUSBHub", "com.apple.driver.usb.AppleUSBHostCompositeDevice",
         "com.apple.driver.usb.IOUSBHostHIDDevice", "com.apple.iokit.IOUSBMassStorageDriver", "com.apple.iokit.IOSCSIBlockCommandsDevice",
         "com.apple.driver.AppleUSBHostMergeProperties", "com.apple.driver.usb.IOUSBHostHIDDeviceSafeBoot",
         "com.apple.iokit.IOSCSIReducedBlockCommandsDevice",
         # only a root keeps its personalities: the controller waits for ever for AppleUSBHostResources, a disk for the SCSI nub
         "com.apple.iokit.IOUSBHostFamily", "com.apple.iokit.IOSCSIArchitectureModelFamily")
SOURCE = "package/Tb371fcUsbHost/HostBridge.cpp"
BASE = "__ZN11IOPCIBridge"
METHODS = {
    BASE + "10lastBusNumEv": "uint8_t lastBusNum()",
    BASE + "13initializeNubEP11IOPCIDeviceP12OSDictionary": "bool initializeNub(IOPCIDevice *, OSDictionary *)",
    BASE + "20addBridgeMemoryRangeEyyb": "bool addBridgeMemoryRange(unsigned long long, unsigned long long, bool)",
    "__ZN15IOPCIHostBridge9configureEP9IOService": "bool configure(IOService *)",
}
# The same methods as functions: with -fapple-kext a qualified call goes through the parent's vtable, which is not imported.
FUNCTIONS = {
    BASE + "13initializeNubEP11IOPCIDeviceP12OSDictionary": "bool family_initializeNub(IOPCIHostBridge *, IOPCIDevice *, OSDictionary *)",
    "__ZN15IOPCIHostBridge9configureEP9IOService": "bool family_configure(IOPCIHostBridge *, IOService *)",
}
# The pure ones have no symbol. Their slots are signed with a hash of the mangled name, which is compared with these names.
PURE = {
    "14ioDeviceMemoryEv": "IODeviceMemory *ioDeviceMemory()",
    "12configRead32E17IOPCIAddressSpaceh": "uint32_t configRead32(IOPCIAddressSpace, uint8_t)",
    "13configWrite32E17IOPCIAddressSpacehj": "void configWrite32(IOPCIAddressSpace, uint8_t, uint32_t)",
    "12configRead16E17IOPCIAddressSpaceh": "uint16_t configRead16(IOPCIAddressSpace, uint8_t)",
    "13configWrite16E17IOPCIAddressSpaceht": "void configWrite16(IOPCIAddressSpace, uint8_t, uint16_t)",
    "11configRead8E17IOPCIAddressSpaceh": "uint8_t configRead8(IOPCIAddressSpace, uint8_t)",
    "12configWrite8E17IOPCIAddressSpacehh": "void configWrite8(IOPCIAddressSpace, uint8_t, uint8_t)",
    "14getBridgeSpaceEv": "IOPCIAddressSpace getBridgeSpace()",
}
INHERITED = {
    0: None, 1: None, 7: "const OSMetaClass *getMetaClass() const", 22: "void free()", 77: "bool init(OSDictionary *)",
    100: "IOReturn setProperties(OSObject *)", 189: "IOService *probe(IOService *, SInt32 *)", 190: "bool start(IOService *)",
    191: "void stop(IOService *)", 215: "IOWorkLoop *getWorkLoop() const",
    221: "IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *)",
    244: "IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **)",
    259: "IOReturn setPowerState(unsigned long, IOService *)", 260: "unsigned long maxCapabilityForDomainState(IOPMPowerFlags)",
    261: "unsigned long initialPowerStateForDomainState(IOPMPowerFlags)", 262: "unsigned long powerStateForDomainState(IOPMPowerFlags)",
}


def discriminator(name):
    """The hash with which the compiler signs a vtable's pointer to the method of this mangled name: SipHash-2-4 with a fixed key."""
    mask, text = (1 << 64) - 1, name.encode()
    low, high = struct.unpack("<2Q", bytes.fromhex("b5d4c9eb79104a796fec8b1b428781d4"))
    a, b, c, d = low ^ 0x736f6d6570736575, high ^ 0x646f72616e646f6d, low ^ 0x6c7967656e657261, high ^ 0x7465646279746573

    def rotate(value, bits):
        return (value << bits | value >> 64 - bits) & mask

    def mix(a, b, c, d):
        a = a + b & mask
        b, c = rotate(b, 13) ^ a, c + d & mask
        d = rotate(d, 16) ^ c
        a = rotate(a, 32) + d & mask
        d, c = rotate(d, 21) ^ a, c + b & mask
        return a, rotate(b, 17) ^ c, rotate(c, 32), d

    text += bytes(7 - len(text) % 8) + bytes([len(text) & 255])
    for word, in struct.iter_unpack("<Q", text):
        a, b, c, d = mix(*mix(a, b, c, d ^ word))
        a ^= word
    c ^= 255
    for _ in range(4):
        a, b, c, d = mix(a, b, c, d)
    return (a ^ b ^ c ^ d) % 0xffff + 1


class Family(hid.Family):
    FAMILY, CLASS, DRIVER, SOURCE, NAME = "com.apple.iokit.IOPCIFamily", "IOPCIHostBridge", "Tb371fcUsbHostBridge", SOURCE, "PCI"
    HASHES = {discriminator("_ZN11IOPCIBridge" + name): name for name in PURE}
    METHODS, FUNCTIONS, PURE, INHERITED, PREFIXES = METHODS, FUNCTIONS, PURE, INHERITED, ("IOPCI",)
    PRELUDE = ("#include <IOKit/IODeviceMemory.h>", "#include <IOKit/IOService.h>", "#include <IOKit/IOUserClient.h>",
               "class IOPCIDevice;", "union IOPCIAddressSpace {uint32_t bits;};")

    def size(self):
        """The constructors of the two bridge classes' metaclasses share a file: "add x0, x0, #page offset" and "mov w3, #size" in any order."""
        meta = self.address(f"__ZN{len(self.CLASS)}{self.CLASS}10gMetaClassE")
        words = struct.unpack_from("<96I", self.raw, self.members[self.FAMILY].offset(self.address("__GLOBAL__sub_I_IOPCIBridge.cpp"), 384))
        sizes, target, size = [], None, None
        for word in words:
            if word & 0xffc003ff == 0x91000000:
                target = word >> 10 & 0xfff
            elif word & 0xffe0001f == 0x52800003:
                size = word >> 5 & 0xffff
            elif word >> 26 == 0x25 and target == meta & 0xfff:             # bl OSMetaClass::OSMetaClass
                sizes.append(size)
                target = None
        require(len(sizes) == 1 and sizes[0], "the family's static constructor does not register exactly one size for " + self.CLASS)
        return sizes[0]

    def pure_method(self, index):
        name = self.HASHES[self.slots[index][1]]
        return name[:name.index("E")]

    def declaration(self):
        require(len(self.slots) > hid.OWN and all("?" not in names for names, _ in self.slots), "an original slot has no name")
        methods, pure, own, inherited = dict(self.METHODS), dict(self.PURE), [], []
        for index, (names, diversity) in enumerate(self.slots):
            if index < hid.OWN:
                ours = any(prefix in name for name in names for prefix in self.PREFIXES)
                require(ours == (index in self.INHERITED), f"IOService slot {index} is not overridden as reviewed")
                if ours and self.INHERITED[index]:
                    inherited.append(f'    {self.INHERITED[index]} override __asm__("{min(names)}");')
            elif display.PURE in names:
                require(self.HASHES.get(diversity) in pure, f"unknown pure virtual slot {index}")
                own.append(f"    virtual {pure.pop(self.HASHES[diversity])} = 0;")
            else:
                known = [name for name in names if name in methods]
                name = known[0] if known else min(names)
                own.append(f'    virtual {methods.pop(name) if known else f"void slot{index}()"} __asm__("{name}");')
        require(not methods and not pure, "the family lacks a reviewed method: " + ", ".join([*methods, *pure]))
        size = self.size()
        return "\n".join([
            f"// The {self.NAME} family's class, made by scripts/ from the user's kernelcache. Private build output.", "#pragma once", *self.PRELUDE,
            f"class {self.CLASS} : public IOService {{", "public:", *inherited, *own, "protected:",
            f"    explicit {self.CLASS}(const OSMetaClass *);", f"    ~{self.CLASS}() override;", "private:",
            f"    uint8_t family[{size:#x} - sizeof(IOService)];", "};", f"static_assert(sizeof({self.CLASS}) == {size:#x});",
            *(f'{text} __asm__("{name}");' for name, text in self.FUNCTIONS.items()), ""])
