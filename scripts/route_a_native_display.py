# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The macOS display service as an increment of the Route A kernel.

package/Tb371fcDisplay/MobileFramebuffer.cpp subclasses IOMobileFramebufferLegacy of the user's
own IOMobileGraphicsFamily. Apple publishes no header for it, but the macOS kernelcache carries the
kext's full symbol table. From those names and the class's vtable this module writes

- the class declaration the driver is compiled against (private build output), and
- the import contract that binds the driver to the family's code (route_a_native_provider_imports).

Nothing of the kext is copied: the family stays a member of the collection. The compiled vtable is
then compared with the original one slot by slot, so a changed release cannot shift a method.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct

import build_route_a_corecrypto as crypto
import build_route_a_macos_corecrypto as macos
import route_a_native_adreno as adreno
import route_a_native_provider_imports as imports
from route_a_fileset_image import function_starts, header, kernel_fixups, member

require = crypto.require
FAMILY, SURFACE, KERNEL = "com.apple.iokit.IOMobileGraphicsFamily", "com.apple.iokit.IOSurface", "com.apple.kernel"
SOURCE, HEADER = "package/Tb371fcDisplay/MobileFramebuffer.cpp", "package/Tb371fcDisplay/MobileFramebufferCopy.h"
DPU_HEADER = "package/Tb371fcDisplay/MobileFramebufferDpuFlip.h"
CLASS, DRIVER = "IOMobileFramebufferLegacy", "Tb371fcMobileFramebuffer"
PREFIX = f"__ZN{len(CLASS)}{CLASS}"
PURE = "___cxa_pure_virtual"
# Optional macOS 27.3 timing ABI. Only the original family can publish the
# dictionary. Older collections still build with the inherited timing query.
TIMING_SIGNATURE = "27get_timing_attributes_gatedEPN5IOMFB23RefreshTimingAttributesEb"
TIMING_QUERY = f"__ZNK{len(CLASS)}{CLASS}{TIMING_SIGNATURE}"
PUBLISH_REFRESH = PREFIX + "27setDisplayRefreshPropertiesEv"
# The slot where IOService ends and the display family's own methods begin.
OWN = 272
# Methods of the family the driver replaces or calls, as this build's C++ ABI sees them.
METHODS = {
    PREFIX + "14start_hardwareEv": "bool start_hardware()",
    PREFIX + "19stop_hardware_gatedEv": "int stop_hardware_gated()",
    PREFIX + "13get_dot_pitchEPj": "int get_dot_pitch(unsigned *)",
    PREFIX + "21swap_set_color_matrixEP21IOMFBColorFixedMatrix24IOMFBColorMatrixFunctionj":
        "int swap_set_color_matrix(void *, unsigned, unsigned)",
    PREFIX + "16swap_begin_gatedEv": "void swap_begin_gated()",
    PREFIX + "11verify_swapEP18IOMFBSwapIORequest": "bool verify_swap(void *)",
    PREFIX + "11swap_submitEP12IOMFBSwapRecP12IOUserClientPj": "int swap_submit(void *, IOUserClient *, unsigned *)",
    PREFIX + "14swap_layer_mapEP18IOMFBSwapIORequestj": "int swap_layer_map(void *, unsigned)",
    PREFIX + "17surface_layer_mapEPN5IOMFB2AP13DisplayedDataEjP9IOSurface":
        "int surface_layer_map(void *, unsigned, IOSurface *)",
    PREFIX + "27do_power_state_change_gatedEv": "int do_power_state_change_gated()",
    PREFIX + "34do_power_state_change_action_gatedEPNS_12pstatechgreqEb":
        "int do_power_state_change_action_gated(void *, bool)",
    PREFIX + "26check_swap_unblocked_gatedEP18IOMFBSwapIORequest": "bool check_swap_unblocked_gated(void *)",
}
# Pure virtual slots have no symbol. Their pointers are signed with a hash of the method's mangled name; six of the nine hashes
# match a method name of the same family. The other three (frame_info_dispatch, swap_frame_info, timing_enabled) are named here
# after what their callers pass and expect.
PURE_METHODS = {
    0xd5cf: "int set_notify_tag_mask_gated(unsigned, void *, unsigned)",
    0x7dc3: "int supported_frame_info(unsigned, unsigned *, char (*)[64], unsigned *)",
    0xf329: "int factory_portal(void *, task_t)",
    0xcd03: "int executeFactoryConfigurations_gated()",
    0x795c: "int set_frame_info_notification_state_gated(void *, bool)",
    0xa688: "void frame_info_dispatch(void *, void *)",
    0x13ff: "void swap_frame_info(unsigned, uint64_t, uint64_t, unsigned)",
    0x0122: "void notify_crc_ready_gated(unsigned)",
    0x1a07: "bool timing_enabled()",
}
# The public XNU build leaves this slot reserved; Apple's kernel has the DriverKit RPC entry (OSMetaClassBase::Dispatch) there.
RESERVED = {16: "__ZN15OSMetaClassBase25_RESERVEDOSMetaClassBase3Ev"}
# IOService methods the family itself overrides, by slot.
INHERITED = {
    0: None, 1: None, 7: "const OSMetaClass *getMetaClass() const", 22: "void free()", 77: "bool init(OSDictionary *)",
    100: "IOReturn setProperties(OSObject *)", 135: "void systemWillShutdown(IOOptionBits)",
    189: "IOService *probe(IOService *, SInt32 *)", 190: "bool start(IOService *)", 191: "void stop(IOService *)",
    215: "IOWorkLoop *getWorkLoop() const",
    245: "IOReturn newUserClient(task_t, void *, UInt32, IOUserClient **)",
    259: "IOReturn setPowerState(unsigned long, IOService *)",
}
FUNCTIONS = {
    PREFIX + "19swap_complete_gatedEb": "void legacy_swap_complete(void *, bool)",
    PREFIX + "11swap_submitEP12IOMFBSwapRecP12IOUserClientPj": "int legacy_swap_submit(void *, void *, IOUserClient *, unsigned *)",
    PREFIX + "26swap_notify_dispatch_gatedEyyy": "void legacy_vsync(void *, uint64_t, uint64_t, uint64_t)",
    "__ZN9IOSurface17deviceLockSurfaceEj": "int surface_lock(IOSurface *, unsigned)",
    "__ZN9IOSurface19deviceUnlockSurfaceEj": "int surface_unlock(IOSurface *, unsigned)",
    "__ZN9IOSurface7prepareEv": "int surface_prepare(IOSurface *)",
    "__ZN9IOSurface8completeEv": "int surface_done(IOSurface *)",
    "__ZNK9IOSurface8getWidthEv": "uint32_t surface_width(const IOSurface *)",
    "__ZNK9IOSurface9getHeightEv": "uint32_t surface_height(const IOSurface *)",
    "__ZNK9IOSurface14getBytesPerRowEv": "uint32_t surface_stride(const IOSurface *)",
    "__ZNK9IOSurface14getPixelFormatEv": "uint32_t surface_format(const IOSurface *)",
    "__ZNK9IOSurface11getLockSeedEv": "uint32_t surface_lock_seed(const IOSurface *)",
    "__ZNK9IOSurface13getUnlockSeedEv": "uint32_t surface_unlock_seed(const IOSurface *)",
    "__ZNK9IOSurface12getAllocSizeEv": "uint64_t surface_size(const IOSurface *)",
    "__ZNK9IOSurface14getAllocOffsetEv": "uint64_t surface_offset(const IOSurface *)",
    "__ZNK9IOSurface19getMemoryDescriptorEv": "IOMemoryDescriptor *surface_memory(const IOSurface *)",
}


class Family:
    """The class's vtable and the named functions of its kext and of IOSurface."""

    def __init__(self, raw):
        self.raw, self.root = raw, header(raw)
        self.members = {name: member(raw, self.root, name) for name in (KERNEL, FAMILY, SURFACE)}
        self.names, self.owner = {}, {}
        for owner, image in self.members.items():
            for name, records in imports.symbols(raw, image).items():
                for record in records:
                    if record["kind"] & 0xe == 0xe:
                        self.names.setdefault(record["value"], set()).add(name)
                        self.owner.setdefault(name, []).append((owner, record["value"]))
        fixups = kernel_fixups(raw, self.root)
        table = self.address(f"__ZTV{len(CLASS)}{CLASS}") + 16
        self.slots, self.targets = [], set()
        while (pointer := fixups.get(table + 8 * len(self.slots))) is not None:
            self.slots.append((self.names.get(pointer[0], {"?"}), pointer[3]))
            self.targets.add(pointer[0])

    def address(self, name):
        found = self.owner.get(name, [])
        require(len(found) == 1, "the kernelcache does not define exactly one " + name)
        return found[0][1]

    def size(self):
        """The class size that the family's static constructor registers: mov w3, #size before the OSMetaClass constructor."""
        image = self.members[FAMILY]
        start = self.address(f"__GLOBAL__sub_I_{CLASS}.cpp")
        words = struct.unpack_from("<26I", self.raw, image.offset(start, 104))
        sizes = [word >> 5 & 0xffff for word in words if word & 0xffe0001f == 0x52800003]
        require(len(sizes) == 1, "the family's static constructor does not register exactly one class size")
        return sizes[0]

    def supports_refresh(self):
        for symbol in (TIMING_QUERY, PUBLISH_REFRESH):
            owners = self.owner.get(symbol, [])
            if len(owners) != 1 or owners[0][0] != FAMILY:
                return False
        return sum(TIMING_QUERY in names for names, _ in self.slots[OWN:]) == 1

    def declaration(self):
        require(len(self.slots) > OWN and all("?" not in names for names, _ in self.slots), "an original slot has no name")
        methods, pure, own, inherited = dict(METHODS), dict(PURE_METHODS), [], []
        refresh = self.supports_refresh()
        if refresh:
            methods[TIMING_QUERY] = "int get_timing_attributes_gated(IOMFB::RefreshTimingAttributes *, bool) const"
        for index, (names, diversity) in enumerate(self.slots):
            ours = [name for name in names if CLASS in name]
            if index < OWN:
                require(bool(ours) == (index in INHERITED), f"IOService slot {index} is not overridden as reviewed")
                if ours and INHERITED[index]:
                    inherited.append(f"    {INHERITED[index]} override;")
            elif PURE in names:
                require(diversity in pure, f"unknown pure virtual slot {index}")
                own.append(f"    virtual {pure.pop(diversity)} = 0;")
            else:
                known = [name for name in names if name in methods]
                name = known[0] if known else min(names)
                own.append(f'    virtual {methods.pop(name) if known else f"void slot{index}()"} __asm__("{name}");')
        require(not methods and not pure, "the family lacks a reviewed method: " + ", ".join([*methods, *map(hex, pure)]))
        functions = [f'extern "C" {text} __asm__("{name}");' for name, text in FUNCTIONS.items()]
        if refresh:
            # -mkernel turns a qualified virtual call into a reference to the
            # parent's vtable. Bind the two functions directly, as for swap_submit.
            functions.extend(["namespace IOMFB { struct RefreshTimingAttributes; }",
                              'extern "C" int legacy_query_timing(const void *, IOMFB::RefreshTimingAttributes *, '
                              f'bool) __asm__("{TIMING_QUERY}");',
                              f'extern "C" bool legacy_publish_refresh(void *) __asm__("{PUBLISH_REFRESH}");'])
        return "\n".join([
            "// Made by scripts/route_a_native_display.py from the user's kernelcache. Private build output.", "#pragma once",
            "#include <IOKit/IOMemoryDescriptor.h>", "#include <IOKit/IOService.h>", "#include <IOKit/IOUserClient.h>",
            f"#define TB371FC_IOMFB_REFRESH {int(refresh)}",
            "class IOSurface;", *functions, f"class {CLASS} : public IOService {{", "public:", *inherited, *own, "protected:",
            f"    explicit {CLASS}(const OSMetaClass *);", f"    ~{CLASS}() override;", "private:",
            f"    uint8_t family[{self.size():#x} - sizeof(IOService)];", "};",
            f"static_assert(sizeof({CLASS}) == {self.size():#x});", ""])

    def check_vtable(self, data):
        """Every slot the compiler wrote is the original's, or the driver's method of the same name."""
        relocations, defined = object_relocations(data)
        table = defined[f"__ZTVN12_GLOBAL__N_1{len(DRIVER)}{DRIVER}E"] + 16
        replaced = []
        for index, (names, diversity) in enumerate(self.slots):
            actual = relocations.get(table + 8 * index)
            require(actual is not None, f"driver vtable slot {index} is empty")
            if TIMING_QUERY in names and self.supports_refresh():
                require(actual == f"__ZNK12_GLOBAL__N_1{len(DRIVER)}{DRIVER}{TIMING_SIGNATURE}",
                        "driver refresh query ABI differs from the reviewed family slot")
            if actual in names or actual == RESERVED.get(index):
                continue
            require(DRIVER in actual, f"driver vtable slot {index} is {actual}, the original is {min(names)}")
            if index in (0, 1):
                require("D" in actual[-4:], "destructor slot differs")
            elif PURE in names:
                require(re.search(r"\b(\w+)\(", PURE_METHODS[diversity])[1] in actual, f"pure slot {index} differs")
            else:
                require(any(f"{len(m)}{m}E" in actual for m in map(method_name, names)),
                        f"driver vtable slot {index} replaces another method")
            replaced.append(index)
        require(relocations.get(table + 8 * len(self.slots)) is None, "driver vtable is longer than the original")
        return replaced

    def contract(self, undefined, kernel_names):
        """Bind what the driver leaves undefined and the kernel does not define."""
        if self.supports_refresh():
            require({TIMING_QUERY, PUBLISH_REFRESH} <= undefined - kernel_names,
                    "display refresh functions must bind directly to IOMobileGraphicsFamily")
        starts = {owner: sorted(function_starts(self.raw, self.members[owner])) for owner in (FAMILY, SURFACE)}
        bindings = {}
        for name in sorted(undefined - kernel_names):
            found = [item for item in self.owner.get(name, []) if item[0] != KERNEL]
            if len(found) > 1:  # An inline method has a copy in several units: take the one in this class's vtable.
                found = [item for item in found if item[1] in self.targets]
            require(len(found) == 1, "neither the kernel nor the display family defines " + name)
            owner, target = found[0]
            image = self.members[owner]
            require(target in starts[owner], name + " is not a function of the family")
            code = next(s for s in image.code if s["addr"] <= target < s["addr"] + s["size"])
            end = min([a for a in starts[owner] if a > target] + [code["addr"] + code["size"]])
            end = min(end, code["addr"] + code["size"])
            blob = self.raw[image.offset(target, end - target):][:end - target]
            bindings[name] = dict(kind="function", provider=owner, target=hex(target), function_bytes=end - target,
                                  function_sha256=hashlib.sha256(blob).hexdigest(), evidence=dict(symbol=name))
        return (json.dumps(dict(schema=imports.NAMED_SCHEMA, source_sha256=hashlib.sha256(self.raw).hexdigest(),
                                provider=FAMILY, bindings=bindings), indent=1, sort_keys=True) + "\n").encode()


def method_name(mangled):
    """"start" of __ZN25IOMobileFramebufferLegacy5startEP9IOService."""
    found = re.match(r"__ZNK?(\d+)", mangled)
    rest = mangled[found.end() + int(found[1]):] if found else ""
    found = re.match(r"\d+", rest)
    return rest[found.end():found.end() + int(found[0])] if found else "?"


def object_relocations(data):
    """(address -> symbol of each pointer relocation, defined symbol -> address, undefined names) of an arm64 object."""
    magic, _, _, kind, count, _, _, _ = struct.unpack_from("<8I", data)
    require(magic == 0xfeedfacf and kind == 1, "expected an arm64 object")
    at, sections, table = 32, [], None
    for _ in range(count):
        command, size = struct.unpack_from("<II", data, at)
        if command == 0x19:
            for index in range(struct.unpack_from("<I", data, at + 64)[0]):
                section = at + 72 + 80 * index
                sections.append(struct.unpack_from("<QQIIII", data, section + 32))
        elif command == 2:
            table = struct.unpack_from("<4I", data, at + 8)
        at += size
    symbols, names, defined = table, [], {}
    for index in range(symbols[1]):
        string, kind, _, _, value = struct.unpack_from("<IBBHQ", data, symbols[0] + 16 * index)
        end = data.index(b"\0", symbols[2] + string)
        names.append((data[symbols[2] + string:end].decode(), kind))
        if not kind & 0xe0 and kind & 0xe == 0xe:
            defined[names[-1][0]] = value
    found = {}
    for address, _, _, _, offset, number in sections:
        for index in range(number):
            where, info = struct.unpack_from("<II", data, offset + 8 * index)
            if info >> 28 == 0 and info >> 27 & 1 and info >> 25 & 3 == 3:
                found[address + where] = names[info & 0xffffff][0]
    return found, defined


def external_names(data, defined):
    """The defined, or the undefined, external symbols of an object or a linked kernel."""
    at, count = 32, struct.unpack_from("<I", data, 16)[0]
    for _ in range(count):
        command, size = struct.unpack_from("<II", data, at)
        if command == 2:
            offset, number, strings, _ = struct.unpack_from("<4I", data, at + 8)
            return {data[strings + string:data.index(b"\0", strings + string)].decode()
                    for string, kind, _, _, _ in struct.iter_unpack("<IBBHQ", data[offset:offset + 16 * number])
                    if not kind & 0xe0 and kind & 0x11 and bool(kind & 0xe) == defined}
        at += size
    raise ValueError("Mach-O file has no symbol table")


def compile_units(journal, root, environment, compiler_sha256, kernelcache, kernel, rows, *, storage=None):
    """storage: the receipt of the block root, when it has imports too. Its cells move into this increment's object."""
    out = journal.out / "native-display"
    out.mkdir()
    for path in (Path(__file__), Path(imports.__file__), crypto.ROOT / HEADER, crypto.ROOT / DPU_HEADER):
        journal.protect(path)
    cache = journal.protect(kernelcache.resolve())
    family = Family(Path(cache["path"]).read_bytes())
    declaration = out / "LegacyFramebuffer.generated.h"
    declaration.write_text(family.declaration())
    journal.protect(declaration)
    recipe = root / adreno.RECIPE_DIRECTORY / adreno.RECIPES[".cpp"]
    journal.protect(recipe)
    record = json.JSONDecoder().raw_decode(recipe.read_text())[0]
    journal.protect(crypto.ROOT / SOURCE)
    source, output = crypto.ROOT / SOURCE, out / "MobileFramebuffer.display.o"
    argv = adreno.unit_command(record, source, output, [out, source.parent])
    require(journal.protect(argv[0], tool=True)["sha256"] == compiler_sha256, "display compiler identity differs")
    macos.compile_command(journal, argv, "native-display", cwd=Path(record["directory"]), env=environment, timeout=300)
    data = output.read_bytes()
    replaced = family.check_vtable(data)
    contract = family.contract(external_names(data, False), external_names(kernel, True))
    own = len(json.loads(contract)["bindings"])
    if storage is not None and "contract" in storage:
        contract = imports.merged(contract, Path(storage["contract"]["path"]).read_bytes())
        replaced_object = storage.pop("imports")["path"]
        require(rows.count(replaced_object) == 1, "the block root's import object is not linked once")
        rows = [row for row in rows if row != replaced_object]
        del storage["units"][Path(replaced_object).name]
    (out / "contract.json").write_bytes(contract)
    assembly, cells = out / "imports.S", out / "imports.display.o"
    assembly.write_text(imports.assembly(contract))
    journal.protect(assembly)
    journal.execute([argv[0], "--no-default-config", "--target=arm64-apple-ios27.0", "-c", str(assembly), "-o", str(cells)],
                    "native-display-imports", env=environment)
    return dict(source=journal.protect(source), object=journal.protect(output), imports=journal.protect(cells),
                declaration=journal.protect(declaration), contract=journal.protect(out / "contract.json"), kernelcache=cache,
                vtable_slots=len(family.slots), replaced_slots=replaced, bindings=own, refresh_abi=family.supports_refresh(),
                runs_only_with="tb371fc-display boot-arg", guest_execution_verified=False), [*rows, str(output), str(cells)]


def verify(source, checked):
    """Admit the display objects during relinking."""
    display = source["native_display"]
    for name in ("object", "imports", "contract"):
        checked(display[name])
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    require(sorted(row for row in rows if row.endswith(".display.o")) ==
            sorted(display[name]["path"] for name in ("object", "imports")),
            "macOS final link does not select exactly the recorded display objects")
