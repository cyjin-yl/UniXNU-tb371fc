"""Frozen inputs and narrow commpage coordinates; no runtime qualification."""
from __future__ import annotations

import hashlib
import struct

from route_a_syscall38.runtime_contract import KERNEL_SHA256, require

BASE_COMMIT = "a3a396f0f87d0735996192495da510ffca1dee07"
BASE_TREE = "992221fb7b8dcb38155802e2a485fc70d2e47007"
DYLD_BYTES = 1447088
DYLD_SHA256 = "ab9887ed96c9c08ad68d4c6a5c27e8289fb0c9e55ec3e134547292a1ec579608"
MANAGER_SHA256 = "5b5ff1d3acc76f5376beec745a7b2ef370cf9617dea3c57ba93f5a7691656219"
BASE_OBSERVER_SHA256 = "e42ad7c795db5e7ed79ede7e73949f9d3b31086dfe393dc688c81a5b45be6680"
BASE_SEALER_SHA256 = "05853b1d70943774feeffb615af909bc4dc9fbcd53a3ae5b747946a88760e759"
USER_BASE = 0x0000000FFFFFC000
USER_RO = 0x0000000FFFFF4000
WINDOWS = ((0x000, 0x28), (0x100, 0x10), (0x160, 8))
GLOBALS = {
    "kernel_rw": ("_commpage_rw_addr", 0xFFFFFFF007E0B7D0),
    "kernel_ro": ("_commpage_kernel_ro_addr", 0xFFFFFFF007E0B7D8),
    "cpu_capabilities": ("__cpu_capabilities", 0xFFFFFFF007E0B7E0),
    "dyld_flags": ("_dyld_flags", 0xFFFFFFF00B90E808),
}
FUNCTIONS = {
    "_commpage_populate": (0xFFFFFFF00AEF86F0, 2656, "ed82c0d6af024491e8026e48864178fdd3515557e58c784ba799b82601981a08"),
    "_pmap_create_commpages": (0xFFFFFFF00AED1A84, 592, "3fa7ac55db20cdb07f51cd4b19328ecffb3094e1bfc0d3f27472e35208b2a080"),
    "_pmap_update_tt3e": (0xFFFFFFF00AED1CD4, 408, "c390c44e26948a1fa6b3023ad20127e7605462737254eab0b78e2298f23e0597"),
    "_pmap_insert_commpage_internal": (0xFFFFFFF00AED1E6C, 284, "261b74e6c8f2c930e133de9c286ffaa30dfa179f071d0b2905fda51b85af4229"),
    "_pmap_insert_commpage": (0xFFFFFFF00AED1F88, 100, "925ff48753c7d85735528d38384d02ce12dcb123d0534f83b5409fdbfac0f8fa"),
    "_commpage_update_dyld_flags": (0xFFFFFFF00AEF93B4, 16, "bf3ecfd7bf5ef6de5825819a852b81134d0d854b7cb834346586f2a2a71d8980"),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bind_contract(kernel, dyld):
    """Recompute owner/function/global bindings from the exact original files."""
    from arm64_lowering.macho import parse_macho
    from audit_route_a_nontpro import function_starts as dyld_starts
    from audit_route_a_tpro import read_at_va
    from route_a_fileset_image import header, member, function_starts

    require(sha(kernel) == KERNEL_SHA256, "different current collection")
    require(len(dyld) == DYLD_BYTES and sha(dyld) == DYLD_SHA256, "different original dyld")
    image = parse_macho(dyld)
    require(not image.blockers, "original dyld Mach-O is blocked")
    starts = sorted(dyld_starts(dyld, image))
    require(0x713c in starts and next(v for v in starts if v > 0x713c) == 0x7208,
            "MemoryManager is not the complete original function")
    manager = read_at_va(dyld, image, 0x713c, 204)
    require(sha(manager) == MANAGER_SHA256, "original MemoryManager bytes differ")
    native = member(kernel, header(kernel), "com.apple.kernel")
    commands = native.commands[2]
    require(len(commands) == 1, "ambiguous native symbol table")
    so, count, strings, size = struct.unpack_from("<4I", kernel, commands[0][0] + 8)
    wanted = set(FUNCTIONS) | {value[0] for value in GLOBALS.values()}
    found = {}
    for index in range(count):
        si, kind, section, desc, value = struct.unpack_from("<IBBHQ", kernel, so + 16 * index)
        require(si < size, "native string index leaves table")
        end = kernel.find(b"\0", strings + si, strings + size)
        require(end >= strings + si, "unterminated native symbol")
        name = kernel[strings + si:end].decode()
        if name not in wanted or kind & 0xe0 or kind & 0x0e != 0x0e:
            continue
        require(name not in found and 1 <= section <= len(native.sections) and not desc & 0xc0,
                "ambiguous selected commpage symbol")
        owner = native.sections[section - 1]
        extent = FUNCTIONS[name][1] if name in FUNCTIONS else 8
        require(owner["addr"] <= value and value + extent <= owner["addr"] + owner["size"],
                "selected commpage symbol leaves its section")
        found[name] = value
    require(set(found) == wanted, "missing selected commpage symbol")
    starts = sorted(function_starts(kernel, native))
    functions = {}
    for name, (address, length, digest) in FUNCTIONS.items():
        require(found[name] == address and address in starts and
                next(v for v in starts if v > address) == address + length,
                "complete final commpage function extent differs: " + name)
        require(any(s["addr"] <= address and address + length <= s["addr"] + s["size"]
                    for s in native.code), "comm page function lacks executable ownership")
        at = native.offset(address, length)
        require(sha(kernel[at:at + length]) == digest, "final commpage function differs: " + name)
        functions[name] = dict(address=hex(address), bytes=length, sha256=digest)
    globals_ = {}
    for role, (name, address) in GLOBALS.items():
        require(found[name] == address, "final commpage global differs: " + name)
        require(not any(s["addr"] <= address < s["addr"] + s["size"] for s in native.code),
                "commpage global is executable code")
        globals_[role] = dict(symbol=name, address=hex(address), bytes=8)
    return dict(schema="route-a-commpage-static-contract-v1",
        kernel_sha256=KERNEL_SHA256, original_dyld_sha256=DYLD_SHA256,
        original_dyld_bytes=DYLD_BYTES,
        manager=dict(start="0x713c", end="0x7208", bytes=204, sha256=MANAGER_SHA256,
            load_pc="0x71e0", branch_pc="0x71e4", tested_bit=7,
            clear_store_pc="0x71e8", unchanged_field_pc="0x71ec"),
        user_base=hex(USER_BASE), user_ro=hex(USER_RO),
        windows=[dict(offset=offset, bytes=size) for offset, size in WINDOWS],
        functions=functions, globals=globals_,
        static_mapping_implementation_bound=True, runtime_mapping_verified=False,
        debugger_virtual_bytes_observed=False, runtime_page_table_permissions_verified=False,
        el0_load_access_verified=False, actual_dyld_branch_executed=False,
        a01_closed=False, full_original_apple_userspace=False)
