# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Touch and the keyboard cover for macOS as an increment of the Route A kernel.

package/Tb371fcInput/MacHidInput.cpp subclasses IOHIDDevice of the user's own IOHIDFamily. As for the display
(route_a_native_display.py), the class declaration and the import contract are made from the names and the vtable in the user's
kernelcache, stay in the private build output, and the compiled vtable is compared with the original slot by slot.
The touch controller has no firmware of its own; --touch-firmware names the user's copy of the panel's file.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct

import build_route_a_corecrypto as crypto
import build_route_a_macos_corecrypto as macos
import route_a_native_adreno as adreno
import route_a_native_display as display
import route_a_native_provider_imports as imports
import route_a_native_wifi as wifi
from route_a_fileset_image import function_starts, header, kernel_fixups, member

require = crypto.require
FAMILY, KERNEL = "com.apple.iokit.IOHIDFamily", display.KERNEL
CLASS, DRIVER = "IOHIDDevice", "Tb371fcHidDevice"
PREFIX = f"__ZN{len(CLASS)}{CLASS}"
CONST = PREFIX.replace("__ZN", "__ZNK")
SOURCE = "package/Tb371fcInput/MacHidInput.cpp"
UNITS = {
    "package/Tb371fcInput/InputTestSysctl.c": (),
    "package/Tb371fcInput/CoverSysctl.c": (),
    "package/Tb371fcInput/Battery.cpp": (),
    "package/Tb371fcInput/Haptics.cpp": (),
    "package/Tb371fcInput/Clock.cpp": (),
    "package/Tb371fcInput/UsbNetwork.c": (),
    "package/QcaWifi/Airport.c": (),
    "package/QcaWifi/AirportTest.c": (),
    "package/Tb371fcInput/Backlight.cpp": (),
    "package/Tb371fcKeyStore/NoKeyStore.cpp": (),
    "package/Tb371fcSmc/Tb371fcSmc.cpp": (),
    "package/Tb371fcButtons/Tb371fcButtonsRuntime.cpp": (),
    "package/Tb371fcTouch/Tb371fcTouchRuntime.cpp": ("package/QcomGeniSpi", "package/NovatekProtocol"),
    "package/Tb371fcTouch/Tb371fcTouchPublish.c": (),
    "package/Tb371fcTouch/Tb371fcTouchReport.c": (),
    "package/RootFile/RootFile.c": (),
    "package/QcomDsp/Rpmh.c": (),
    "package/QcomDsp/Dsp.c": (),
    "package/QcomDsp/Host.cpp": (),
    "package/QcomDsp/Sound.c": (),
    "package/QcomDsp/SoundHost.cpp": (),
    "package/QcomDsp/Microphone.c": (),
    "package/QcomDsp/MicrophoneHost.cpp": (),
    "package/QcomDsp/Fastrpc.c": (),
    "package/QcomDsp/SensorsHost.cpp": (),
    "package/QcomDsp/Amplifier.c": (),
    "package/QcomDsp/AmplifierHost.cpp": (),
    "package/QcaBluetooth/Controller.c": (),
    "package/QcaBluetooth/BluetoothHost.c": (),
    "package/QcaBluetooth/BluetoothPort.cpp": (),
    "package/Tb371fcCpu/SharedInterrupts.cpp": (),
    "package/Tb371fcUsbHost/UsbPort.c": (),
}
HEADERS = ("package/Tb371fcInput/EthernetPort.h", "package/QcaWifi/Airport.h", "package/QcaWifi/TestScanFixture.h", "package/QcaWifi/Host.h", "package/Tb371fcInput/Tb371fcPointer.h", "package/Tb371fcInput/Tb371fcTouchpad.h", "package/Tb371fcInput/Tb371fcEngine.h", "package/Tb371fcInput/Tb371fcPmic.h", "package/Tb371fcInput/Charging.h", "package/Tb371fcInput/Tb371fcBatteryTelemetry.h", "package/Tb371fcSmc/Tb371fcThermal.h", "package/Tb371fcSmc/Tb371fcSmcCore.h", "package/Tb371fcCpu/SharedInterrupts.h", "package/Tb371fcButtons/Tb371fcButtonsCore.h",
           "package/Tb371fcTouch/Tb371fcTouchBoard.h", "package/Tb371fcTouch/Tb371fcTouchPublish.h",
           "package/Tb371fcTouch/Tb371fcTouchReport.h", "package/QcomGeniSpi/GeniSpi.h", "package/NovatekProtocol/NvtProtocol.h",
           "scripts/route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.h", "package/RootFile/RootFile.h", "package/QcomDsp/Dsp.h",
           "package/QcomDsp/QcomScm.h", "package/QcomDsp/Rpmh.h", "package/QcomDsp/Sound.h", "package/QcomDsp/SoundHost.h", "package/QcomDsp/Microphone.h", "package/QcomDsp/Fastrpc.h", "package/QcomDsp/SensorsHost.h", "package/QcomDsp/Amplifier.h",
           "package/QcaBluetooth/Controller.h", "package/Tb371fcUsbHost/UsbPort.h", "package/Tb371fcUsbHost/PciConfig.h")
OWN = 272
# The I2C and SPI engines and the Novatek protocol are in the kernel's board archive already.
# The family's methods that the driver replaces or calls. The pure one is signed with this hash and has no symbol.
METHODS = {
    PREFIX + "12handleReportEP18IOMemoryDescriptor15IOHIDReportTypej": "IOReturn handleReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits)",
    PREFIX + "9setReportEP18IOMemoryDescriptor15IOHIDReportTypej": "IOReturn setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits)",
    CONST + "18newTransportStringEv": "OSString *newTransportString() const",
    CONST + "21newManufacturerStringEv": "OSString *newManufacturerString() const",
    CONST + "16newProductStringEv": "OSString *newProductString() const",
    CONST + "17newVendorIDNumberEv": "OSNumber *newVendorIDNumber() const",
    CONST + "18newProductIDNumberEv": "OSNumber *newProductIDNumber() const",
    CONST + "16newVersionNumberEv": "OSNumber *newVersionNumber() const",
}
PURE_HASH, PURE_METHOD = 0x3f76, "IOReturn newReportDescriptor(IOMemoryDescriptor **) const"
# IOService methods that the family overrides, by slot. Slot 12 is the DriverKit RPC entry.
INHERITED = {
    0: None, 1: None, 7: "const OSMetaClass *getMetaClass() const", 12: "kern_return_t Dispatch(const IORPC)", 22: "void free()",
    77: "bool init(OSDictionary *)", 79: "bool setProperty(const OSSymbol *, OSObject *)",
    132: "bool willTerminate(IOService *, IOOptionBits)", 133: "bool didTerminate(IOService *, IOOptionBits, bool *)",
    137: "IOReturn configureReport(IOReportChannelList *, IOReportConfigureAction, void *, void *)",
    138: "IOReturn updateReport(IOReportChannelList *, IOReportUpdateAction, void *, void *)",
    190: "bool start(IOService *)", 191: "void stop(IOService *)",
    195: "bool handleOpen(IOService *, IOOptionBits, void *)", 196: "void handleClose(IOService *, IOOptionBits)",
    197: "bool handleIsOpen(const IOService *) const", 205: "bool matchPropertyTable(OSDictionary *, SInt32 *)",
    236: "IOReturn message(UInt32, IOService *, void *)",
    244: "IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **)",
}


class Family(display.Family):
    FAMILY, CLASS, DRIVER, SOURCE, NAME = FAMILY, CLASS, DRIVER, SOURCE, "HID"

    def __init__(self, raw):
        self.raw, self.root = raw, header(raw)
        self.members = {name: member(raw, self.root, name) for name in (KERNEL, self.FAMILY)}
        self.names, self.owner = {}, {}
        for owner, image in self.members.items():
            for name, records in imports.symbols(raw, image).items():
                for record in records:
                    if record["kind"] & 0xe == 0xe:
                        self.names.setdefault(record["value"], set()).add(name)
                        self.owner.setdefault(name, []).append((owner, record["value"]))
        fixups, table = kernel_fixups(raw, self.root), self.address(f"__ZTV{len(self.CLASS)}{self.CLASS}") + 16
        self.slots, self.targets = [], set()
        while (pointer := fixups.get(table + 8 * len(self.slots))) is not None:
            self.slots.append((self.names.get(pointer[0], {"?"}), pointer[3]))
            self.targets.add(pointer[0])

    def size(self):
        """The size registered with this class's metaclass: "add x0, x0, #page offset" and then "mov w3, #size" before the call."""
        start, meta = self.address(f"__GLOBAL__sub_I_{self.CLASS}.cpp"), self.address(f"__ZN{len(self.CLASS)}{self.CLASS}10gMetaClassE")
        words = struct.unpack_from("<36I", self.raw, self.members[self.FAMILY].offset(start, 144))
        sizes, target = [], None
        for word in words:
            if word & 0xffc003ff == 0x91000000:
                target = word >> 10 & 0xfff
            elif word & 0xffe0001f == 0x52800003 and target == meta & 0xfff:
                sizes.append(word >> 5 & 0xffff)
        require(len(sizes) == 1, "the family's static constructor does not register exactly one size for " + self.CLASS)
        return sizes[0]

    def declaration(self):
        require(len(self.slots) > OWN and all("?" not in names for names, _ in self.slots), "an original slot has no name")
        methods, own, inherited, pure = dict(METHODS), [], [], 0
        for index, (names, diversity) in enumerate(self.slots):
            ours = [name for name in names if CLASS in name]
            if index < OWN:
                require(bool(ours) == (index in INHERITED), f"IOService slot {index} is not overridden as reviewed")
                if ours and INHERITED[index]:
                    inherited.append(f"    {INHERITED[index]} override;")
            elif display.PURE in names:
                require(diversity == PURE_HASH, f"unknown pure virtual slot {index}")
                pure += 1
                own.append(f"    virtual {PURE_METHOD} = 0;")
            else:
                known = [name for name in names if name in methods]
                name = known[0] if known else min(names)
                own.append(f'    virtual {methods.pop(name) if known else f"void slot{index}()"} __asm__("{name}");')
        require(not methods and pure == 1, "the family lacks a reviewed method: " + ", ".join(methods))
        return "\n".join([
            "// Made by scripts/route_a_native_input.py from the user's kernelcache. Private build output.", "#pragma once",
            "#include <IOKit/IOMemoryDescriptor.h>", "#include <IOKit/IOService.h>", "#include <IOKit/IOUserClient.h>",
            "enum IOHIDReportType {kIOHIDReportTypeInput, kIOHIDReportTypeOutput, kIOHIDReportTypeFeature};",
            f"class {CLASS} : public IOService {{", "public:", *inherited, *own, "protected:",
            f"    explicit {CLASS}(const OSMetaClass *);", f"    ~{CLASS}() override;", "private:",
            f"    uint8_t family[{self.size():#x} - sizeof(IOService)];", "};",
            f"static_assert(sizeof({CLASS}) == {self.size():#x});", ""])

    def pure_method(self, index):
        return "newReportDescriptor"

    def check_vtable(self, data):
        """Every slot the compiler wrote is the original's, or the driver's method of the same name."""
        relocations, defined = display.object_relocations(data)
        table, replaced = defined[f"__ZTVN12_GLOBAL__N_1{len(self.DRIVER)}{self.DRIVER}E"] + 16, []
        for index, (names, _) in enumerate(self.slots):
            actual = relocations.get(table + 8 * index)
            require(actual is not None, f"driver vtable slot {index} is empty")
            if actual in names or actual == display.RESERVED.get(index):
                continue
            require(self.DRIVER in actual, f"driver vtable slot {index} is {actual}, the original is {min(names)}")
            if index in (0, 1):
                require("D" in actual[-4:], "destructor slot differs")
            elif display.PURE in names:
                require(self.pure_method(index) in actual, f"pure slot {index} differs")
            else:
                require(any(f"{len(m)}{m}E" in actual for m in map(display.method_name, names)),
                        f"driver vtable slot {index} replaces another method")
            replaced.append(index)
        require(relocations.get(table + 8 * len(self.slots)) is None, "driver vtable is longer than the original")
        return replaced

    def contract(self, undefined, known):
        """Bind what the driver leaves undefined and neither the kernel nor the other new units define."""
        image, bindings = self.members[self.FAMILY], {}
        starts = sorted(function_starts(self.raw, image))
        for name in sorted(undefined - known):
            found = [item for item in self.owner.get(name, []) if item[0] == self.FAMILY]
            require(len(found) == 1, f"neither the kernel nor the {self.NAME} family defines " + name)
            target = found[0][1]
            require(target in starts, name + " is not a function of the family")
            code = next(s for s in image.code if s["addr"] <= target < s["addr"] + s["size"])
            end = min([a for a in starts if a > target] + [code["addr"] + code["size"]])
            blob = self.raw[image.offset(target, end - target):][:end - target]
            bindings[name] = dict(kind="function", provider=self.FAMILY, target=hex(target), function_bytes=end - target,
                                  function_sha256=hashlib.sha256(blob).hexdigest(), evidence=dict(symbol=name))
        return (json.dumps(dict(schema=imports.NAMED_SCHEMA, source_sha256=hashlib.sha256(self.raw).hexdigest(),
                                provider=self.FAMILY, bindings=bindings), indent=1, sort_keys=True) + "\n").encode()


def firmware_source(firmware):
    # Not __const: 240 KiB more in __DATA_CONST reach the collection's first retained kext constants.
    return ("    .section __DATA,__touch_fw\n    .p2align 4\n    .globl _native_touch_firmware, _native_touch_firmware_size\n"
            + (f'_native_touch_firmware:\n    .incbin "{firmware}"\n' if firmware else "_native_touch_firmware:\n    .long 0\n")
            + f"    .p2align 2\n_native_touch_firmware_size:\n    .long {Path(firmware).stat().st_size if firmware else 0}\n")


def compile_wifi(journal, out, record, directory, compiler_sha256, environment):
    """OpenBSD's driver against its own headers, and the two files of ours that see xnu's."""
    sources, units = wifi.checked(directory.resolve()), {}
    generated = wifi.headers(out / "wifi")
    (generated / "machine").mkdir()
    for path in (sources / "arch/arm64/include").glob("*.h"):
        (generated / "machine" / path.name).write_bytes(path.read_bytes())
    for path in (*(crypto.ROOT / name for name in wifi.HEADERS), *generated.rglob("*.h"), *sources.rglob("*.[ch]")):
        journal.protect(path)
    for name in (wifi.PACKAGE + "/Shim.c", *wifi.SOURCES):
        source = crypto.ROOT / name if name.startswith("package/") else sources / name
        journal.protect(wifi.changed(source, sources, generated))
        output = out / ("wifi-" + source.stem + ".input.o")
        argv = wifi.command(record["arguments"][0], source, output, sources, generated)
        require(journal.protect(argv[0], tool=True)["sha256"] == compiler_sha256, "Wi-Fi compiler identity differs")
        journal.protect(source)
        macos.compile_command(journal, argv, "native-input-wifi-" + source.stem, cwd=out, env=environment, timeout=600)
        units["openbsd/" + name if source.is_relative_to(sources) else name] = journal.protect(output)
        bare = [n for n in display.external_names(output.read_bytes(), True) if not n.startswith(("_obsd_", "_tbw_"))]
        require(not bare, f"package/QcaWifi/symbols.txt lacks {bare} of {name}")
    for name, includes in wifi.KERNEL_UNITS.items():
        source = crypto.ROOT / name
        output = out / ("wifi-" + source.stem + ".input.o")
        argv = [*adreno.unit_command(record, source, output, [source.parent, *(crypto.ROOT / path for path in includes)]),
                "-DXNU_ROUTE_A_TB371FC_PCIE0_WIFI=1"]
        journal.protect(source)
        macos.compile_command(journal, argv, "native-input-wifi-" + source.stem, cwd=Path(record["directory"]), env=environment, timeout=300)
        units[name] = journal.protect(output)
    return units


def compile_units(journal, root, environment, compiler_sha256, kernelcache, kernel, rows, shown, *, firmware=None, wifi_sources=None):
    """shown: the display increment's receipt. Its import cells and contract are replaced by the ones of both drivers."""
    out = journal.out / "native-input"
    out.mkdir()
    for path in (Path(__file__), *(crypto.ROOT / name for name in HEADERS)):
        journal.protect(path)
    import route_a_native_network as network        # these build on this module
    import route_a_native_smc as smc
    import route_a_native_usb as usb
    raw = Path(journal.protect(kernelcache.resolve())["path"]).read_bytes()
    family, bridge, cards, apple = Family(raw), usb.Family(raw), network.Family(raw), smc.Family(raw)
    declaration, bridged, carded, appled = (out / f"{name}.generated.h" for name in ("HidDevice", "PciHostBridge", "EthernetController", "AppleSMC"))
    for path, text in ((Path(usb.__file__), None), (Path(network.__file__), None), (Path(smc.__file__), None),
                       (declaration, family.declaration()), (bridged, bridge.declaration()),
                       (carded, cards.declaration()), (appled, apple.declaration())):
        if text:
            path.write_text(text)
        journal.protect(path)
    records = {}
    for suffix, name in adreno.RECIPES.items():
        recipe = root / adreno.RECIPE_DIRECTORY / name
        journal.protect(recipe)
        records[suffix] = json.JSONDecoder().raw_decode(recipe.read_text())[0]
    units, defined, undefined, replaced, foreign = {}, set(), set(), {}, {}
    for name, includes in {SOURCE: (), **UNITS, usb.SOURCE: ("package/Tb371fcCpu",), network.SOURCE: (), smc.SOURCE: ()}.items():
        source, output = crypto.ROOT / name, out / (Path(name).stem + ".input.o")
        record = records[source.suffix]
        argv = adreno.unit_command(record, source, output, [out, source.parent, *(crypto.ROOT / path for path in includes)])
        argv.append("-DXNU_ROUTE_A_TB371FC_I2C=1")
        require(journal.protect(argv[0], tool=True)["sha256"] == compiler_sha256, "input compiler identity differs")
        journal.protect(source)
        macos.compile_command(journal, argv, "native-input-" + Path(name).stem, cwd=Path(record["directory"]), env=environment, timeout=300)
        data = output.read_bytes()
        defined |= display.external_names(data, True)
        units[name] = journal.protect(output)
        for owner in (family, bridge, cards, apple):
            if name == owner.SOURCE:
                replaced[name] = owner.check_vtable(data)
        if name in (usb.SOURCE, network.SOURCE, smc.SOURCE):
            foreign[name] = display.external_names(data, False)
        else:
            undefined |= display.external_names(data, False)
    if wifi_sources:
        added = compile_wifi(journal, out, records[".c"], wifi_sources, compiler_sha256, environment)
        units.update(added)
        for unit in added.values():
            data = Path(unit["path"]).read_bytes()
            defined |= display.external_names(data, True)
            undefined |= display.external_names(data, False)
    assembler = [argv[0], "--no-default-config", "--target=arm64-apple-ios27.0", "-c"]
    blob = out / "touch-firmware.S"
    blob.write_text(firmware_source(journal.protect(firmware.resolve())["path"] if firmware else None))
    journal.protect(blob)
    embedded = out / "touch-firmware.input.o"
    journal.execute([*assembler, str(blob), "-o", str(embedded)], "native-input-firmware", env=environment)
    units["touch-firmware"] = journal.protect(embedded)
    defined |= display.external_names(embedded.read_bytes(), True)
    known = defined | display.external_names(kernel, True)
    contract = imports.merged(family.contract(undefined, known), bridge.contract(foreign[usb.SOURCE], known))
    contract = imports.merged(contract, cards.contract(foreign[network.SOURCE], known))
    contract = imports.merged(contract, apple.contract(foreign[smc.SOURCE], known))
    own = len(json.loads(contract)["bindings"])
    contract = imports.merged(contract, Path(shown["contract"]["path"]).read_bytes())
    require(rows.count(shown["imports"]["path"]) == 1, "the display's import object is not linked once")
    rows = [row for row in rows if row != shown["imports"]["path"]]
    (out / "contract.json").write_bytes(contract)
    assembly, cells = out / "imports.S", out / "imports.display.o"
    assembly.write_text(imports.assembly(contract))
    journal.protect(assembly)
    journal.execute([*assembler, str(assembly), "-o", str(cells)], "native-input-imports", env=environment)
    shown.update(imports=journal.protect(cells), contract=journal.protect(out / "contract.json"))
    return dict(units=units, declaration=journal.protect(declaration), vtable_slots=len(family.slots), replaced_slots=replaced[SOURCE],
                usb_host=dict(declaration=journal.protect(bridged), vtable_slots=len(bridge.slots), replaced_slots=replaced[usb.SOURCE]),
                network=dict(declaration=journal.protect(carded), vtable_slots=len(cards.slots), replaced_slots=replaced[network.SOURCE]),
                apple_smc=dict(declaration=journal.protect(appled), vtable_slots=len(apple.slots),
                               class_size=apple.size(), replaced_slots=replaced[smc.SOURCE],
                               runs_only_with="tb371fc-applesmc=1 boot-arg"),
                bindings=own, touch_firmware=firmware is not None, runs_only_with="tb371fc-touch and tb371fc-keyboard boot-args",
                guest_execution_verified=False), [*rows, *(unit["path"] for unit in units.values()), str(cells)]


def verify(source, checked):
    """Admit the input objects during relinking."""
    units = source["native_input"]["units"]
    for unit in units.values():
        checked(unit)
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    require(sorted(row for row in rows if row.endswith(".input.o")) == sorted(unit["path"] for unit in units.values()),
            "macOS final link does not select exactly the recorded input objects")
