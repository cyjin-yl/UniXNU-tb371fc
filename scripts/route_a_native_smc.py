# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The SMC binding for macOS: Tb371fcAppleSMC derives dynamically from the user's own AppleSMC.

package/Tb371fcSmc/Tb371fcAppleSmc.cpp registers a LateMetaClass whose parent is the metaclass of
com.apple.driver.AppleSMC after that kext has loaded, never a static OSMetaClass named "AppleSMC".
The class declaration and the import contract are made from the user's kernelcache and stay in
private build output; the compiled vtable is compared slot by slot with Apple's.
"""
from __future__ import annotations

import hashlib
import json
import struct

import build_route_a_corecrypto as crypto
import route_a_native_display as display
import route_a_native_input as hid
import route_a_native_provider_imports as imports
import route_a_native_usb as usb
from route_a_fileset_image import function_starts

require = crypto.require
FAMILY = "com.apple.driver.AppleSMC"
CLASS = "AppleSMC"
DRIVER = "Tb371fcAppleSMC"
SOURCE = "package/Tb371fcSmc/Tb371fcAppleSmc.cpp"

# Slots below IOService's end that AppleSMC / AppleSMCFamily override, with the ABI signature we compile against.
INHERITED = {
    0: None, 1: None, 7: "const OSMetaClass *getMetaClass() const",
    77: "bool init(OSDictionary *)", 100: "IOReturn setProperties(OSObject *)",
    190: "bool start(IOService *)", 191: "void stop(IOService *)",
    195: "bool handleOpen(IOService *, IOOptionBits, void *)", 196: "void handleClose(IOService *, IOOptionBits)",
    197: "bool handleIsOpen(const IOService *) const", 215: "IOWorkLoop *getWorkLoop() const",
    221: "IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *)",
    259: "IOReturn setPowerState(unsigned long, IOService *)",
}
# Reviewed non-pure method declared with a readable name; all other non-pure slots keep their original symbol.
METHODS = {
    "__ZN14AppleSMCFamily17smcHandleYPCEventEP14SMCParamStructS1_jPy":
        "IOReturn smcHandleYPCEvent(SMCParamStruct *, SMCParamStruct *, unsigned int, unsigned long long *)",
}
# Pure virtual slots of __ZTV8AppleSMC: exact slot -> (mangled suffix, full signature, owner prefix for the PAC hash).
# Slots 277..282 belong to AppleSMCFamily; slots 304..310 belong to AppleSMC.
_PURE_SPECS = {
    277: ("17smcReadKeyWithSMCEjhyPv", "uint8_t smcReadKeyWithSMC(uint32_t, uint8_t, uint64_t, void *)", "_ZN14AppleSMCFamily"),
    279: ("18smcWriteKeyWithSMCEjhyPv", "uint8_t smcWriteKeyWithSMC(uint32_t, uint8_t, uint64_t, void *)", "_ZN14AppleSMCFamily"),
    281: ("18smcGetKeyFromIndexEjPj", "uint8_t smcGetKeyFromIndex(uint32_t, uint32_t *)", "_ZN14AppleSMCFamily"),
    282: ("13smcGetKeyInfoEjP14SMCKeyInfoData", "uint8_t smcGetKeyInfo(uint32_t, SMCKeyInfoData *)", "_ZN14AppleSMCFamily"),
    304: ("27smcReadKeyWithSMCAfterPanicEjhyPv", "uint8_t smcReadKeyWithSMCAfterPanic(uint32_t, uint8_t, uint64_t, void *)", "_ZN8AppleSMC"),
    305: ("28smcWriteKeyWithSMCAfterPanicEjhyPv", "uint8_t smcWriteKeyWithSMCAfterPanic(uint32_t, uint8_t, uint64_t, void *)", "_ZN8AppleSMC"),
    306: ("23smcGetKeyInfoAfterPanicEjP14SMCKeyInfoData", "uint8_t smcGetKeyInfoAfterPanic(uint32_t, SMCKeyInfoData *)", "_ZN8AppleSMC"),
    307: ("11_sendNotifyEhhhh", "IOReturn _sendNotify(uint8_t, uint8_t, uint8_t, uint8_t)", "_ZN8AppleSMC"),
    308: ("17_sendNotifyDirectEhhhh", "IOReturn _sendNotifyDirect(uint8_t, uint8_t, uint8_t, uint8_t)", "_ZN8AppleSMC"),
    309: ("16_initKeyEndpointEv", "IOReturn _initKeyEndpoint()", "_ZN8AppleSMC"),
    310: ("19smcInitKeyInterfaceEv", "IOReturn smcInitKeyInterface()", "_ZN8AppleSMC"),
}
PURE_SLOTS = {index: spec[0] for index, spec in _PURE_SPECS.items()}
PURE = {spec[0]: spec[1] for spec in _PURE_SPECS.values()}
HASHES = {usb.discriminator(spec[2] + spec[0]): spec[0] for spec in _PURE_SPECS.values()}
# Non-virtual parent calls as C functions (with -fapple-kext a qualified C++ call goes through the parent's vtable).
FUNCTIONS = {
    "__ZN8AppleSMC4initEP12OSDictionary": "bool family_smc_init(AppleSMC *, OSDictionary *)",
    "__ZN9IOService5startEPS_": "bool family_service_start(IOService *, IOService *)",
    "__ZN9IOService4stopEPS_": "void family_service_stop(IOService *, IOService *)",
}
PRELUDE = (
    "#include <stdint.h>", "#include <IOKit/IOService.h>", "#include <IOKit/IOUserClient.h>",
    "class IOWorkLoop;", "class OSSymbol;", "struct SMCParamStruct;",
    "struct SMCKeyInfoData {uint32_t size; uint32_t type; uint8_t attributes; uint8_t pad[3];};",
    'static_assert(sizeof(SMCKeyInfoData) == 12, "SMCKeyInfoData ABI size");',
)


class Family(hid.Family):
    FAMILY, CLASS, DRIVER, SOURCE, NAME = FAMILY, CLASS, DRIVER, SOURCE, "SMC"
    PREFIXES = ("AppleSMC",)
    INHERITED, METHODS, PURE, PURE_SLOTS, HASHES, FUNCTIONS = INHERITED, METHODS, PURE, PURE_SLOTS, HASHES, FUNCTIONS
    PRELUDE = PRELUDE

    def _string_at(self, address):
        for segment in self.root.segments:
            if segment["va"] <= address < segment["va"] + segment["filesize"]:
                offset = segment["fileoff"] + (address - segment["va"])
                end = self.raw.find(b"\0", offset, offset + 64)
                require(end >= 0, "class name string is not terminated")
                return self.raw[offset:end]
        require(False, "class name address is outside file-backed segments")
        return b""

    @staticmethod
    def _target_after_adrp(words, base, reg):
        for index in range(len(words) - 1):
            first, second = words[index], words[index + 1]
            if first & 0x9f00001f == 0x90000000 | reg and second & 0xffc003ff == 0x91000000 | (reg << 5) | reg:
                immediate = ((first >> 5) & 0x7ffff) << 2 | ((first >> 29) & 3)
                if immediate & (1 << 20):
                    immediate -= 1 << 21
                return ((base + index * 4) & ~0xfff) + (immediate << 12) + ((second >> 10) & 0xfff)
        return None

    def size(self):
        """The instance size both AppleSMC::MetaClass constructors pass to OSMetaClass(name, parent, size).

        There is no __GLOBAL__sub_I_AppleSMC.cpp in the kext; the size lives in C1/C2 of the nested
        MetaClass, with x1 = "AppleSMC", x2 = &AppleSMCFamily::gMetaClass and w3 = size.
        """
        sizes = []
        parent_meta = self.address("__ZN14AppleSMCFamily10gMetaClassE")
        for ctor in ("__ZN8AppleSMC9MetaClassC2Ev", "__ZN8AppleSMC9MetaClassC1Ev"):
            image = self.members[self.FAMILY]
            start = self.address(ctor)
            starts = sorted(function_starts(self.raw, image))
            end = next(s for s in starts if s > start)
            blob = self.raw[image.offset(start, end - start):][:end - start]
            words = struct.unpack(f"<{len(blob) // 4}I", blob[:len(blob) // 4 * 4])
            name_addr = self._target_after_adrp(words, start, 1)
            super_addr = self._target_after_adrp(words, start, 2)
            require(name_addr is not None and self._string_at(name_addr) == b"AppleSMC",
                    ctor + " does not name AppleSMC")
            require(super_addr == parent_meta, ctor + " does not name AppleSMCFamily's metaclass as parent")
            found = [word >> 5 & 0xffff for word in words if word & 0xffe0001f == 0x52800003]
            require(len(found) == 1 and found[0] > 0xc0, ctor + " does not register a single plausible size")
            sizes.append(found[0])
        require(sizes[0] == sizes[1], "AppleSMC MetaClass C1 and C2 disagree on instance size")
        return sizes[0]

    def pure_method(self, index):
        name = self.HASHES[self.slots[index][1]]
        return name[:name.index("E")]

    def declaration(self):
        require(len(self.slots) > hid.OWN and all("?" not in names for names, _ in self.slots), "an original slot has no name")
        methods, pure, own, inherited = dict(self.METHODS), dict(self.PURE), [], []
        pure_seen = set()
        for index, (names, diversity) in enumerate(self.slots):
            if index < hid.OWN:
                ours = any(prefix in name for name in names for prefix in self.PREFIXES)
                require(ours == (index in self.INHERITED), f"IOService slot {index} is not overridden as reviewed")
                if ours and self.INHERITED[index]:
                    inherited.append(f'    {self.INHERITED[index]} override __asm__("{min(names)}");')
            elif display.PURE in names:
                pure_seen.add(index)
                require(self.PURE_SLOTS.get(index) in pure and self.HASHES.get(diversity) == self.PURE_SLOTS.get(index),
                        f"pure virtual slot {index} differs from the reviewed AppleSMC slots")
                own.append(f"    virtual {pure.pop(self.PURE_SLOTS[index])} = 0;")
            else:
                require(index not in self.PURE_SLOTS, f"reviewed pure virtual slot {index} is no longer pure")
                known = [name for name in names if name in methods]
                name = known[0] if known else min(names)
                own.append(f'    virtual {methods.pop(name) if known else f"void slot{index}()"} __asm__("{name}");')
        require(pure_seen == set(self.PURE_SLOTS), "the set of pure virtual slots differs from the reviewed AppleSMC slots")
        require(not methods and not pure, "the family lacks a reviewed method: " + ", ".join([*methods, *pure]))
        size = self.size()
        return "\n".join([
            "// Made by scripts/route_a_native_smc.py from the user's kernelcache. Private build output.",
            "#pragma once", *self.PRELUDE,
            f"class {self.CLASS} : public IOService {{", "public:", *inherited, *own, "protected:",
            f"    explicit {self.CLASS}(const OSMetaClass *);", f"    ~{self.CLASS}() override;", "private:",
            f"    uint8_t family[{size:#x} - sizeof(IOService)];", "};",
            f"static_assert(sizeof({self.CLASS}) == {size:#x});",
            *(f'extern "C" {text} __asm__("{name}");' for name, text in self.FUNCTIONS.items()), ""])

    def contract(self, undefined, known):
        """Bind undefined imports to com.apple.driver.AppleSMC's own named functions."""
        image, bindings = self.members[self.FAMILY], {}
        starts = sorted(function_starts(self.raw, image))
        for name in sorted(undefined - known):
            found = [item for item in self.owner.get(name, []) if item[0] == self.FAMILY]
            if len(found) > 1:  # Inline wrappers have several copies: take the one in Apple's own vtable.
                found = [item for item in found if item[1] in self.targets]
            require(len(found) == 1, f"neither the kernel nor the {self.NAME} family uniquely defines " + name)
            target = found[0][1]
            require(target in starts, name + " is not a function start of the SMC family")
            code = next(s for s in image.code if s["addr"] <= target < s["addr"] + s["size"])
            end = min([a for a in starts if a > target] + [code["addr"] + code["size"]])
            blob = self.raw[image.offset(target, end - target):][:end - target]
            bindings[name] = dict(kind="function", provider=self.FAMILY, target=hex(target), function_bytes=end - target,
                                  function_sha256=hashlib.sha256(blob).hexdigest(), evidence=dict(symbol=name))
        return (json.dumps(dict(schema=imports.NAMED_SCHEMA, source_sha256=hashlib.sha256(self.raw).hexdigest(),
                                provider=self.FAMILY, bindings=bindings), indent=1, sort_keys=True) + "\n").encode()
