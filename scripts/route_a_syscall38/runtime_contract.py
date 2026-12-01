"""Exact current TB371FC bindings for the owned namespace-zero syscall-38 run.

These static bindings describe expected observations. They do not establish
that a guest ran, that arm_init expanded sysent, or that a syscall dispatched.
"""
from __future__ import annotations

import hashlib
import struct

KERNEL_SHA256 = "94b59a06f36e6f37b0d7a869430372816aaf2c376ddec7f6ec24b02db045255a"
NATIVE_SHA256 = "bf59b716caae3f5541affa40ca501a252c44bcd50248ec11a689d536416e73ec"
INIT_SHA256 = "b960ceca64c7d988b2b19728c51f7e5693868a258cdbec76eecf70fb1c506100"
CODE_SHA256 = "d81687c3dc1129e8b37daf1c29720f29994531ec0eadf508f9c431b901d6d635"
CODE_BYTES = 700
PRE_OFFSET, POST_OFFSET = 200, 204
RETURN_OFFSETS = {5: (44,), 20: (76, 412), 38: (204,), 93: (400, 544), 4: (580,)}
ORDINARY_SEQUENCE = (5, 20, 4, 4, 38, 4, 4, 93, 20, 4, 4)
HANDLER = bytes.fromhex("290040b9c80280523f010071a90580522001881ac0035fd6")
GETTER = bytes.fromhex("00401a91c0035fd6")
FUNCTIONS = {
    "_unix_syscall": (1120, "92a01c27f5ebc999bc1aaddf7fef34c23b501b2dc051d3ba6be0c0423f594806"),
    "_arm_prepare_syscall_return": (416, "acfee133f324c1fab71b6efc3652a252b914fa489ddee845ba7a1549ae8c7a6c"),
    "_sys_crossarch_trap": (24, "91e655e45640718bb0c93580c552954fae543808d9820903b5288da9c0adcc0e"),
}
CALL_OFFSET, HELPER_CALL_OFFSET, GETTER_CALL_OFFSET = 772, 812, 44
UTHREAD_OFFSET, RETVAL_OFFSET = 0x690, 0x40


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def direct_call(word, pc):
    require(word >> 26 == 0b100101, "bound dispatcher call is not BL")
    displacement = word & 0x3ffffff
    if displacement & (1 << 25):
        displacement -= 1 << 26
    return pc + 4 * displacement


def bind_contract(kernel, init):
    from route_a_fileset_image import header, member, function_starts
    require(sha(kernel) == KERNEL_SHA256 and sha(init) == INIT_SHA256,
            "namespace-zero observation requires the frozen current kernel and fresh owned init")
    code = init[0x4000:0x4000 + CODE_BYTES]
    require(len(code) == CODE_BYTES and sha(code) == CODE_SHA256,
            "complete owned code differs from the independently signed input")
    require(code[PRE_OFFSET:POST_OFFSET] == bytes.fromhex("011000d4") and
            code[POST_OFFSET:POST_OFFSET + 4] == bytes.fromhex("09423bd5"),
            "the actual post-SVC observation must precede MRS NZCV")
    outer = header(kernel)
    native = member(kernel, outer, "com.apple.kernel")
    names = (*FUNCTIONS, "_sysent", "_nsysent", "_munge_w", "_get_bsdthread_info")
    commands = native.commands[2]
    require(len(commands) == 1, "ambiguous native symbol table")
    so, count, strings, size = struct.unpack_from("<4I", kernel, commands[0][0] + 8)
    found = {}
    for index in range(count):
        si, kind, section, desc, value = struct.unpack_from("<IBBHQ", kernel, so + index * 16)
        require(si < size, "native string index outside table")
        end = kernel.find(b"\0", strings + si, strings + size)
        require(end >= strings + si, "unterminated native symbol")
        name = kernel[strings + si:end].decode()
        if name not in names or kind & 0xe0 or kind & 0x0e != 0x0e:
            continue
        require(name not in found and 1 <= section <= len(native.sections) and not desc & 0xc0,
                "ambiguous selected native symbol")
        owner = native.sections[section - 1]
        require(owner["addr"] <= value < owner["addr"] + owner["size"],
                "native symbol outside its section")
        found[name] = value
    require(set(found) == set(names), "missing selected native symbol")
    starts = sorted(function_starts(kernel, native))
    functions = {}
    for name, (length, digest) in FUNCTIONS.items():
        base = found[name]
        require(base in starts and next(v for v in starts if v > base) == base + length,
                "selected complete function extent differs: " + name)
        require(any(s["addr"] <= base and base + length <= s["addr"] + s["size"]
                    for s in native.code), "selected function lacks executable ownership")
        offset = native.offset(base, length)
        body = kernel[offset:offset + length]
        require(sha(body) == digest, "selected complete function bytes differ: " + name)
        functions[name] = dict(base=hex(base), bytes=length, sha256=digest, code_hex=body.hex())
    getter = found["_get_bsdthread_info"]
    require(getter in starts and next(v for v in starts if v > getter) == getter + len(GETTER),
            "uthread getter is not its complete eight-byte function")
    require(kernel[native.offset(getter, 8):native.offset(getter, 8) + 8] == GETTER,
            "unsupported actual thread-to-uthread getter")
    unix = found["_unix_syscall"]
    body = bytes.fromhex(functions["_unix_syscall"]["code_hex"])
    call = unix + CALL_OFFSET
    require(body[CALL_OFFSET - 16:CALL_OFFSET + 4] == bytes.fromhex(
        "c80240f9e00315aae10313aae20318aa00013fd6"),
        "handler dispatch is not the exact sysent load and BLR x8")
    for offset, name in ((HELPER_CALL_OFFSET, "_arm_prepare_syscall_return"),
                         (GETTER_CALL_OFFSET, "_get_bsdthread_info")):
        require(direct_call(struct.unpack_from("<I", body, offset)[0], unix + offset) == found[name],
                "dispatcher direct-call target differs: " + name)
    slot = found["_sysent"] + 38 * 24
    encoded = kernel[native.offset(slot, 24):native.offset(slot, 24) + 24]
    require(encoded.hex() == "6cb31d0400001000d83af203000020000100000001000400",
            "current format-8 sysent encoding differs from the independently bound collection")
    require(struct.unpack_from("<I", kernel, native.offset(found["_nsysent"], 4))[0] == 558,
            "native syscall count differs")
    require(bytes.fromhex(functions["_sys_crossarch_trap"]["code_hex"]) == HANDLER,
            "namespace-zero handler changed")
    return dict(schema="route-a-owned-syscall38-runtime-contract-v1",
        kernel_sha256=KERNEL_SHA256, native_sha256=NATIVE_SHA256,
        init_sha256=INIT_SHA256, code_bytes=CODE_BYTES, code_sha256=CODE_SHA256,
        pre_offset=PRE_OFFSET, post_offset=POST_OFFSET,
        functions=functions, getter=dict(base=hex(getter), code_hex=GETTER.hex(),
            uthread_offset=UTHREAD_OFFSET), sysent_slot=hex(slot),
        nsysent_address=hex(found["_nsysent"]), nsysent=558,
        expected_expanded_slot_hex=(struct.pack("<QQihH", found["_sys_crossarch_trap"],
            found["_munge_w"], 1, 1, 4)).hex(),
        dispatch_call=hex(call), handler_return=hex(call + 4),
        helper_return=hex(unix + HELPER_CALL_OFFSET + 4),
        encoded_slot_hex=encoded.hex(), runtime_observed=False)
