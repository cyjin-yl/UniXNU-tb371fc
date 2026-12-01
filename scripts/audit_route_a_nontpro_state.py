#!/usr/bin/env python3
"""Conditional, byte-bound MM bootstrap analysis; never an A01 completion gate.

This small abstract interpreter follows the pinned constructor -> init -> cold
call context. It does not execute target instructions. Only explicitly modeled
instruction semantics preserve facts. Unknown calls erase memory facts and
caller-saved values; their ordinary-return continuation is considered only for
the local CFG, while the callee and possible re-entry remain open obligations.

The leaf lookup and syscall models are named assumptions in the output, not
observed XNU behavior. In particular, no report produced here proves runtime
boot, all entries, callback effects, cached-image identity, or all 236 TCHANGE
sites. A conditional local exclusion is not a recursive call-graph closure.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct

SOURCE_SHA256 = 'ab9887ed96c9c08ad68d4c6a5c27e8289fb0c9e55ec3e134547292a1ec579608'
SOURCE_SIZE = 1447088
PINS = {
    'mm_init': (0x6f50, 0x713c, '8622dd85d0b0849624ff75d3d934479ba3dbed7c6b02f740ffc3af199a0edeb6'),
    'mm_constructor': (0x713c, 0x7208, '5b5ff1d3acc76f5376beec745a7b2ef370cf9617dea3c57ba93f5a7691656219'),
    'mm_init_cold': (0x4c988, 0x4cb74, 'd9ee132ccf4c0e89ab5d03b56c9518f6a141b285b68a4f0c8d00119074fdb831'),
    'apple_lookup': (0x6e78, 0x6f20, '2c70b90f21a792aa097f0e186de9f8b44d68b9070d25b797bcdc7d4c065365a0'),
    'strlen': (0x1f00, 0x1f60, '5b4dd36f9820a758339e268e6dcfaa2f4f71a9ecde057eb08ef559aea9aecffa'),
    'crossarch_wrapper': (0xa99c, 0xa9d0, '8ec7f497c6b92b8122106cf58133365625d6722b2800e656035977214db909b6'),
    'crossarch_trap': (0xa9d0, 0xa9dc, '0a93fea11555ed8a905577afd8e8cb1c16f7159d619bee2b0438e622ed0395c8'),
    'lock': (0x99cc, 0x9a44, 'b60fec429ba0519288082d8731091a1980b769d3fa4c4d79a668aa40a1474582'),
}
PRIMARY = ('mm_init', 'mm_constructor', 'mm_init_cold')
PREMISES = {
    'entry_context': 'Entry is the primary MM::init address 0x6f50, without an interior or re-entrant entry.',
    'ordinary_call_returns': 'Local call continuations and RET use the ordinary ARM64 ABI; asynchronous/non-local transfers are outside this context.',
    'fresh_stack': 'The fresh aligned stack is disjoint from input vectors, image memory and external objects; bounds cover these frames.',
    'initial_flag_zero': 'Byte at unslid image address 0xcc080 is zero at this invocation.',
    'apple_hw_absent': 'The complete readable apple vector contains no dyld_hw_tpro key, regardless of string value.',
    'apple_sec_absent': 'The complete readable apple vector contains no has_sec_transition key.',
    'lookup_readonly': 'The pinned apple_lookup/strlen model only reads the supplied vector/strings and preserves non-frame memory; lookup returns null for absent keys.',
    'syscall38_bounded': 'The pinned syscall-38 wrapper returns normally and may write only the one-byte output referenced through x3; it does not retain aliases.',
    'pauth_control': 'PAuth prologue/return instructions preserve the modeled local call/return structure; correspondence to lowered output is a separate proof.',
}
_MASK64 = (1 << 64) - 1
_GPR = re.compile(r'(?:[xw](?:[0-9]|[12][0-9]|30)|[xw]zr|sp)')


def scalar(operand):
    return _GPR.fullmatch(operand) is not None


def require(condition, message):
    if not condition:
        raise ValueError('MM conditional state: ' + message)


@dataclass(frozen=True)
class Pointer:
    region: str
    offset: int

    def add(self, delta):
        result = self.offset + delta
        low, high = (0, 1 << 64) if self.region == 'image' else (-(1 << 63), 1 << 63)
        return Pointer(self.region, result) if low <= result < high else None

    def covers(self, width):
        # These are arithmetic bounds, not a claim that an allocation exists.
        # The fresh-stack and input-readability premises supply allocation bounds.
        low, high = (0, 1 << 64) if self.region == 'image' else (-(1 << 63), 1 << 63)
        return low <= self.offset < high and 0 < width <= high - self.offset


def display(value):
    if isinstance(value, Pointer):
        return {'object': value.region, 'offset': value.offset}
    return hex(value) if isinstance(value, int) else 'unknown'


@dataclass
class State:
    registers: dict = field(default_factory=dict)
    memory: dict = field(default_factory=dict)
    flags: dict | None = None
    frames: tuple = ()

    def clone(self):
        return State(dict(self.registers), dict(self.memory),
                     None if self.flags is None else dict(self.flags), self.frames)

    def get(self, register):
        if register in ('xzr', 'wzr'):
            return 0
        key = ('sp' if register == 'wsp' else
               'x' + register[1:] if register.startswith('w') else register)
        value = self.registers.get(key)
        if register.startswith('w'):
            return value & 0xffffffff if isinstance(value, int) else None
        return value

    def put(self, register, value):
        if register in ('xzr', 'wzr'):
            return
        if register.startswith('w'):
            value = value & 0xffffffff if isinstance(value, int) else None
            register = 'sp' if register == 'wsp' else 'x' + register[1:]
        elif isinstance(value, int):
            value &= (1 << (128 if register.startswith('q') else 64)) - 1
        self.registers[register] = value

    def load(self, address, width):
        require(width in (1, 2, 4, 8, 16), 'unsupported load width')
        if isinstance(address, int):
            address = Pointer('image', address)
        if not isinstance(address, Pointer) or not address.covers(width):
            return None
        cells = [self.memory.get((address.region, address.offset + i), (None, None))[0]
                 for i in range(width)]
        if all(isinstance(value, int) for value in cells):
            return sum(value << (8 * i) for i, value in enumerate(cells))
        if width == 8 and cells and isinstance(cells[0], tuple):
            pointer = cells[0][0]
            if all(value == (pointer, index) for index, value in enumerate(cells)):
                return pointer
        return None

    def store(self, address, width, value, pc):
        require(width in (1, 2, 4, 8, 16), 'unsupported store width')
        if isinstance(address, int):
            address = Pointer('image', address)
        if not isinstance(address, Pointer):
            self.invalidate(all_registers=True)
            return 'unknown_alias_write'
        if not address.covers(width):
            self.invalidate(all_registers=True)
            return 'invalid_store_interval'
        if isinstance(value, Pointer) and value.region == 'stack' and address.region != 'stack':
            self.invalidate(all_registers=True)
            return 'stack_pointer_escape'
        for index in range(width):
            byte = (value >> (index * 8)) & 255 if isinstance(value, int) else None
            if isinstance(value, Pointer) and width == 8:
                byte = (value, index)
            self.memory[(address.region, address.offset + index)] = (byte, pc)
        return None

    def invalidate(self, all_registers=False):
        self.memory.clear()
        self.flags = None
        for name in tuple(self.registers):
            if name != 'sp' and (all_registers or name.startswith('q') or
                                 name.startswith('x') and int(name[1:]) <= 18):
                self.registers[name] = None

    def call_clobbers(self):
        self.flags = None
        for index in range(19):
            self.put('x' + str(index), None)
        for index in range(32):
            self.put('q' + str(index), None)

    def fact(self, pointer, width):
        value = self.load(pointer, width)
        origins = sorted({self.memory[(pointer.region, pointer.offset + i)][1]
                          for i in range(width) if (pointer.region, pointer.offset + i) in self.memory and
                          self.memory[(pointer.region, pointer.offset + i)][1] is not None})
        return {'value': display(value), 'width': width, 'writes': [hex(pc) for pc in origins]}


@dataclass(frozen=True)
class Instruction:
    pc: int
    word: int
    mnemonic: str
    operands: str
    owner: int


class Program:
    def __init__(self, functions):
        # Word/state semantics do not need a disassembler. Byte-bound programs
        # still require the real Capstone decoder; there is no fallback decoder.
        global capstone
        import capstone

        self.instructions, self.functions = {}, {}
        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.skipdata = True
        for name, start, blob in functions:
            require(start % 4 == 0 and len(blob) % 4 == 0 and blob, 'invalid function byte extent')
            end = start + len(blob)
            decoded = list(decoder.disasm(blob, start))
            require(len(decoded) == len(blob) // 4 and
                    all(item.address == start + index * 4 and item.size == 4
                        for index, item in enumerate(decoded)), 'incomplete instruction decoding')
            self.functions[start] = {'name': name, 'start': start, 'end': end,
                                     'sha256': hashlib.sha256(blob).hexdigest()}
            for item in decoded:
                require(item.address not in self.instructions, 'overlapping function bytes')
                word = struct.unpack('<I', item.bytes)[0]
                self.instructions[item.address] = Instruction(item.address, word, item.mnemonic,
                                                              item.op_str, start)


def pinned_program(source):
    require(source.identity.get('sha256') == SOURCE_SHA256 and
            source.identity.get('size') == SOURCE_SIZE, 'wrong standalone input identity')
    functions = []
    for name, (start, end, expected) in PINS.items():
        blob = source.read(start, end - start)
        require(len(blob) == end - start and hashlib.sha256(blob).hexdigest() == expected,
                name + ' bytes differ from the reviewed function')
        functions.append((name, start, blob))
    require(source.read(0xa62f7, 13) == b'dyld_hw_tpro\0' and
            source.read(0xa5e36, 19) == b'has_sec_transition\0', 'lookup key identity changed')
    return Program(functions)


def hazard(word):
    return word in (0xd5900040, 0xd5940000) or word & 0xffffffe0 in (
        0xd53b4060, 0xd53ef1a0, 0xd51ef1a0)


def number(operand):
    return int(operand.removeprefix('#'), 0)


def plus(left, right, subtract=False, width=64):
    if isinstance(right, int):
        delta = -right if subtract else right
        if isinstance(left, Pointer):
            return left.add(delta)
        if isinstance(left, int):
            return (left + delta) & ((1 << width) - 1)
    if subtract and isinstance(left, Pointer) and isinstance(right, Pointer) and left.region == right.region:
        return (left.offset - right.offset) & ((1 << width) - 1)
    return None


def compare(left, right, width, add=False):
    if not isinstance(left, int) or not isinstance(right, int):
        return None
    mask, sign = (1 << width) - 1, 1 << (width - 1)
    left, right = left & mask, right & mask
    full = left + right if add else left - right
    result = full & mask
    overflow = (~(left ^ right) & (left ^ result) & sign) if add else ((left ^ right) & (left ^ result) & sign)
    return {'z': result == 0, 'n': bool(result & sign),
            'c': full > mask if add else left >= right, 'v': bool(overflow)}


def signed(value, width):
    """Interpret the low width bits as a signed integer, without guessing bits."""
    if not isinstance(value, int):
        return None
    value &= (1 << width) - 1
    return value - (1 << width) if value & (1 << (width - 1)) else value


def gpr(index, width=64, *, sp=False):
    if index == 31 and sp:
        return 'sp' if width == 64 else 'wsp'
    return ('x' if width == 64 else 'w') + ('zr' if index == 31 else str(index))


def extended(value, option, width, shift=0):
    """ExtendReg's integer bits; symbolic pointers survive only identity forms."""
    bits = min((8, 16, 32, 64)[option & 3], width)
    if isinstance(value, Pointer):
        return value if bits == width == 64 and shift == 0 else None
    if not isinstance(value, int):
        return None
    value = signed(value, bits) if option & 4 else value & ((1 << bits) - 1)
    return (value << shift) & ((1 << width) - 1)


def add_subtract(state, word):
    """Allocated ADD/SUB immediate, shifted and extended register families.

    This includes CMP/CMN/NEG and SP move aliases. Operand roles come from the
    encoding, so register 31 is SP only where that form allows it. Reserved
    shifts/options are not accepted through a disassembler alias.
    """
    immediate = word & 0x1f800000 == 0x11000000
    shifted = word & 0x1f200000 == 0x0b000000
    extend = word & 0x1fe00000 == 0x0b200000
    if not (immediate or shifted or extend):
        return False
    width = 64 if word & (1 << 31) else 32
    subtract, set_flags = bool(word & (1 << 30)), bool(word & (1 << 29))
    left = state.get(gpr((word >> 5) & 31, width, sp=not shifted))
    if immediate:
        right = ((word >> 10) & 0xfff) << (12 if word & (1 << 22) else 0)
    else:
        right = state.get(gpr((word >> 16) & 31, width))
        if extend:
            shift = (word >> 10) & 7
            if shift > 4:
                return False
            right = extended(right, (word >> 13) & 7, width, shift)
        else:
            shift, kind = (word >> 10) & 63, (word >> 22) & 3
            if kind == 3 or shift >= width:
                return False
            if isinstance(right, int):
                right &= (1 << width) - 1
                right = ((right << shift) if kind == 0 else
                         (right >> shift) if kind == 1 else
                         (signed(right, width) >> shift)) & ((1 << width) - 1)
            elif shift or kind:
                right = None
    if set_flags:
        state.flags = compare(left, right, width, add=not subtract)
    # Register offsets are bit-vectors. Use their signed representative for a
    # relative symbolic object, while retaining Pointer.add's no-wrap bound.
    delta = signed(right, width) if isinstance(left, Pointer) and isinstance(right, int) else right
    state.put(gpr(word & 31, width, sp=not shifted and not set_flags),
              plus(left, delta, subtract, width))
    return True


def rotate_right(value, amount, width):
    mask = (1 << width) - 1
    value &= mask
    amount %= width
    return ((value >> amount) | (value << (width - amount))) & mask


def decode_bit_masks(n, imms, immr, width, *, immediate):
    """A64 DecodeBitMasks, including its unallocated immediate encodings.

    The logical-immediate form permits repeated 2..64-bit elements. Bitfield
    callers additionally require N == sf and in-range R/S for their full-width
    element. All-ones elements are reserved only for logical immediates.
    """
    if width not in (32, 64) or n not in (0, 1) or not (0 <= imms < 64 and 0 <= immr < 64):
        return None
    length = ((n << 6) | (~imms & 63)).bit_length() - 1
    if length < 1 or 1 << length > width:
        return None
    levels = (1 << length) - 1
    s, r = imms & levels, immr & levels
    if immediate and s == levels:
        return None
    element = 1 << length
    write = rotate_right((1 << (s + 1)) - 1, r, element)
    top = (1 << (((s - r) & levels) + 1)) - 1
    return (sum(write << offset for offset in range(0, width, element)),
            sum(top << offset for offset in range(0, width, element)))


def shifted_scalar(value, kind, amount, width):
    """ShiftReg on known bits; only a whole X-register identity keeps a pointer."""
    if isinstance(value, Pointer):
        return value if width == 64 and amount == 0 else None
    if not isinstance(value, int):
        return None
    mask = (1 << width) - 1
    value &= mask
    if kind == 0:
        return (value << amount) & mask
    if kind == 1:
        return value >> amount
    if kind == 2:
        return (signed(value, width) >> amount) & mask
    return rotate_right(value, amount, width)


def logical_data(state, word):
    """AND/ORR/EOR/ANDS and inverted register forms, from the encoded word."""
    immediate = word & 0x1f800000 == 0x12000000
    register = word & 0x1f000000 == 0x0a000000
    if not (immediate or register):
        return False
    width, opcode = (64 if word & (1 << 31) else 32), (word >> 29) & 3
    if immediate:
        masks = decode_bit_masks((word >> 22) & 1, (word >> 10) & 63,
                                 (word >> 16) & 63, width, immediate=True)
        if masks is None:
            return False
        right = masks[0]
    else:
        amount, kind = (word >> 10) & 63, (word >> 22) & 3
        if amount >= width:
            return False
        right = shifted_scalar(state.get(gpr((word >> 16) & 31, width)),
                               kind, amount, width)
        if word & (1 << 21):
            right = (~right & ((1 << width) - 1)) if isinstance(right, int) else None
    left = state.get(gpr((word >> 5) & 31, width))
    result = None
    if isinstance(left, int) and isinstance(right, int):
        result = ((left & right) if opcode in (0, 3) else
                  (left | right) if opcode == 1 else (left ^ right))
        result &= (1 << width) - 1
    elif opcode == 1 and not immediate:
        # The ordinary MOV/ORR identity may copy a symbolic X-register pointer.
        # Other bit operations must not invent the unknown numerical bits of it.
        if left == 0 and isinstance(right, Pointer):
            result = right
        elif right == 0 and isinstance(left, Pointer):
            result = left
    if opcode == 3:
        state.flags = ({'n': bool(result & (1 << (width - 1))), 'z': result == 0,
                        'c': False, 'v': False} if isinstance(result, int) else None)
    # Logical immediate permits SP as the destination except when setting NZCV;
    # every source and every shifted-register destination use ZR for index 31.
    state.put(gpr(word & 31, width, sp=immediate and opcode != 3), result)
    return True


def bitfield_data(state, word):
    """SBFM/BFM/UBFM and EXTR, including their shift/extend/insert aliases."""
    bitfield = word & 0x1f800000 == 0x13000000
    extract = word & 0x7fa00000 == 0x13800000
    if not (bitfield or extract):
        return False
    width = 64 if word & (1 << 31) else 32
    if ((word >> 22) & 1) != int(width == 64):
        return False
    s, r = (word >> 10) & 63, (word >> 16) & 63
    if s >= width:
        return False
    destination = gpr(word & 31, width)
    source = state.get(gpr((word >> 5) & 31, width))
    result = None
    if extract:
        low = state.get(gpr((word >> 16) & 31, width))
        if s == 0:
            result = low
        elif isinstance(source, int) and isinstance(low, int):
            mask = (1 << width) - 1
            result = (((source & mask) << width) | (low & mask)) >> s
    else:
        opcode = (word >> 29) & 3
        if opcode == 3 or r >= width:
            return False
        masks = decode_bit_masks((word >> 22) & 1, s, r, width, immediate=False)
        if masks is None:
            return False
        write, top = masks
        old = state.get(destination)
        if r == 0 and s == width - 1:
            result = source
        elif isinstance(source, int):
            bottom = rotate_right(source, r, width) & write
            if opcode == 0:
                extension = ((1 << width) - 1) if source & (1 << s) else 0
                result = (extension & ~top) | (bottom & top)
            elif opcode == 2:
                result = bottom & top
            elif isinstance(old, int):
                result = (old & ~top) | (((old & ~write) | bottom) & top)
    state.put(destination, result)
    return True


def multiply_data(state, word):
    """Ordinary scalar multiply/add/subtract, widening and high-half forms.

    Register 31 is ZR in every role. Canonical SMULH/UMULH encodings require
    Ra == 31 here; other should-be-one Ra encodings remain unsupported. These
    integer operations never derive numerical bits from symbolic pointers or
    update NZCV, memory or SP. The accumulator is read before any destination
    write, including when Rd aliases a source.
    """
    if word & 0x7f000000 != 0x1b000000:
        return False
    width, opcode = (64 if word & (1 << 31) else 32), (word >> 21) & 7
    subtract, accumulator = bool(word & (1 << 15)), (word >> 10) & 31
    high = opcode in (2, 6)
    if (opcode not in (0, 1, 2, 5, 6) or (opcode and width != 64) or
            (high and (subtract or accumulator != 31))):
        return False
    source_width = 32 if opcode in (1, 5) else width
    source_mask = (1 << source_width) - 1
    left = state.get(gpr((word >> 5) & 31, source_width))
    right = state.get(gpr((word >> 16) & 31, source_width))
    result = None
    if isinstance(left, int) and isinstance(right, int):
        if opcode in (1, 2):
            left, right = signed(left, source_width), signed(right, source_width)
        else:
            left, right = left & source_mask, right & source_mask
        product = left * right
        if high:
            result = product >> 64
        else:
            addend = state.get(gpr(accumulator, width))
            if isinstance(addend, int):
                result = addend - product if subtract else addend + product
    state.put(gpr(word & 31, width), result)
    return True


def variable_shift(state, word):
    """The four allocated scalar variable shifts; the count is modulo width."""
    if word & 0x7fe0f000 != 0x1ac02000:
        return False
    width = 64 if word & (1 << 31) else 32
    amount = state.get(gpr((word >> 16) & 31, width))
    source = state.get(gpr((word >> 5) & 31, width))
    result = (shifted_scalar(source, (word >> 10) & 3, amount % width, width)
              if isinstance(amount, int) else None)
    state.put(gpr(word & 31, width), result)
    return True


def move_wide(state, word):
    """Keep existing MOV-immediate support independent of disassembler aliases."""
    if word & 0x1f800000 != 0x12800000:
        return False
    width, opcode, halfword = (64 if word & (1 << 31) else 32), (word >> 29) & 3, (word >> 21) & 3
    if opcode == 1 or halfword * 16 >= width:
        return False
    destination = gpr(word & 31, width)
    shift = halfword * 16
    value = ((word >> 5) & 0xffff) << shift
    if opcode == 0:
        value = ~value
    elif opcode == 3:
        old = state.get(destination)
        value = ((old & ~(0xffff << shift)) | value) if isinstance(old, int) else None
    state.put(destination, value)
    return True


@dataclass(frozen=True)
class MemoryAccess:
    registers: tuple
    address: object
    width: int
    load: bool
    sign_extend: bool = False
    writeback: tuple | None = None


def memory_access(state, insn):
    """Decode ordinary GPR transfers and the existing whole-Q transfers.

    Return one effective byte interval before effects. Unprivileged, atomic,
    exclusive, authenticated, prefetch and other SIMD forms stay unsupported.
    In particular a signed X-register load still reads only 1/2/4 bytes.
    """
    word = insn.word
    rn, rt = (word >> 5) & 31, word & 31
    base = gpr(rn, sp=True)
    original = state.get(base)
    pre = post = sign_extend = False
    vector = bool(word & (1 << 26))
    registers = None
    if word & 0x3f000000 == 0x18000000:  # GPR literal, not SIMD/PRFM.
        opc = word >> 30
        if opc == 3:
            return None
        width = 8 if opc == 1 else 4
        register = gpr(rt, 32 if opc == 0 else 64)
        address = plus(insn.pc, signed((word >> 5) & 0x7ffff, 19) * 4)
        return MemoryAccess((register,), address, width, True, opc == 2)
    if word & 0x3a000000 == 0x28000000:  # Pair, including non-temporal hints.
        opc, mode = word >> 30, (word >> 23) & 3
        load = bool(word & (1 << 22))
        if vector:
            if opc != 2:
                return None
            width = 16
            registers = ('q' + str(rt), 'q' + str((word >> 10) & 31))
        else:
            if opc == 3 or (opc == 1 and (not load or mode == 0)):
                return None
            width = 8 if opc == 2 else 4
            sign_extend = opc == 1
            regwidth = 64 if opc else 32
            registers = (gpr(rt, regwidth), gpr((word >> 10) & 31, regwidth))
        offset = signed((word >> 15) & 127, 7) * width
        pre, post = mode == 3, mode == 1
    elif word & 0x3a000000 == 0x38000000:
        size, opc = word >> 30, (word >> 22) & 3
        if vector:
            if size != 0 or opc not in (2, 3):
                return None
            width, load, register = 16, bool(opc & 1), 'q' + str(rt)
        else:
            if (opc == 2 and size == 3) or (opc == 3 and size >= 2):
                return None
            width, load = 1 << size, opc != 0
            sign_extend = opc >= 2
            register = gpr(rt, 64 if size == 3 or opc == 2 else 32)
        registers = (register,)
        if word & (1 << 24):  # Unsigned scaled immediate.
            offset = ((word >> 10) & 0xfff) * width
        elif word & (1 << 21):
            # Register offset is the sole supported bit-21 form. Keep the
            # adjacent atomics/authenticated encodings and SIMD forms closed.
            if vector or (word >> 10) & 3 != 2:
                return None
            option = (word >> 13) & 7
            if not option & 2:
                return None
            index = state.get(gpr((word >> 16) & 31))
            offset = extended(index, option, 64, size if word & (1 << 12) else 0)
            offset = signed(offset, 64)
        else:
            mode = (word >> 10) & 3
            if mode == 2:  # LDTR/STTR use a different access privilege.
                return None
            offset = signed((word >> 12) & 0x1ff, 9)
            pre, post = mode == 3, mode == 1
    else:
        return None
    # GPR writeback overlaps (including Wn/Xn) and duplicate pair load targets
    # are constrained-unpredictable. Qn never aliases an Xn base.
    if ((pre or post) and not vector and rn != 31 and
            any(register[1:] == str(rn) for register in registers)):
        return None
    if load and len(registers) == 2 and registers[0] == registers[1]:
        return None
    address = original if post else plus(original, offset)
    writeback = (base, plus(original, offset)) if pre or post else None
    return MemoryAccess(registers, address, width, load, sign_extend, writeback)


def condition(flags, code):
    # A64 ConditionHolds treats both 1110 (AL) and 1111 (NV) as always.
    if code in ('al', 'nv'):
        return True
    if flags is None:
        return None
    z, n, c, v = (flags[key] for key in ('z', 'n', 'c', 'v'))
    values = {'eq': z, 'ne': not z, 'hs': c, 'lo': not c, 'hi': c and not z,
              'ls': not c or z, 'ge': n == v, 'lt': n != v,
              'gt': not z and n == v, 'le': z or n != v, 'mi': n,
              'pl': not n, 'vs': v, 'vc': not v, 'al': True}
    return values.get(code)


_CONDITIONS = ('eq', 'ne', 'hs', 'lo', 'mi', 'pl', 'vs', 'vc',
               'hi', 'ls', 'ge', 'lt', 'gt', 'le', 'al', 'nv')


def conditional_data(state, word):
    """Interpret allocated integer conditional-select/compare encodings.

    Decode the actual word so CSET/CINC/CNEG aliases use the encoded condition,
    including their inversion. Equal alternatives can be joined when NZCV is
    unknown; otherwise the destination or flags become unknown. No path or
    capability premise is added. Encoding tables: Arm DDI0602, Data Processing
    -- Register, conditional select and conditional compare.
    """
    select = word & 0x3fe00800 == 0x1a800000
    comparison = word & 0x3fe00410 == 0x3a400000
    if not (select or comparison):
        return False
    width = 64 if word & (1 << 31) else 32
    prefix = 'x' if width == 64 else 'w'

    def reg(index):
        return prefix + ('zr' if index == 31 else str(index))

    take = condition(state.flags, _CONDITIONS[(word >> 12) & 15])
    left = state.get(reg((word >> 5) & 31))
    right_index = (word >> 16) & 31
    right = state.get(reg(right_index))
    if select:
        if word & (1 << 30):
            right = ~right if isinstance(right, int) else None
        if word & (1 << 10):
            right = plus(right, 1, width=width)
        if isinstance(right, int):
            right &= (1 << width) - 1
        result = (left if take is True else right if take is False else
                  left if type(left) is type(right) and left == right else None)
        state.put(reg(word & 31), result)
    else:
        if word & (1 << 11):
            right = right_index
        compared = compare(left, right, width, add=not bool(word & (1 << 30)))
        fallback = {key: bool(word & (1 << bit))
                    for key, bit in (('n', 3), ('z', 2), ('c', 1), ('v', 0))}
        state.flags = (compared if take is True else fallback if take is False else
                       compared if compared == fallback else None)
    return True


class Analyzer:
    def __init__(self, program, assumptions, *, max_steps=50000, max_states=1024):
        self.program, self.assumptions = program, assumptions
        self.max_steps, self.max_states = max_steps, max_states
        self.events, self.branches, self.checkpoints = [], [], []
        self.visited, self.reached_hazards, self.unmodeled = set(), set(), []
        self.returned, self.steps = 0, 0
        self.bootstrap = Pointer('stack', -0xf0 + 0x20)

    def event(self, kind, pc, **extra):
        self.events.append({'kind': kind, 'pc': hex(pc), **extra})

    def opaque_call(self, state, insn, target):
        self.event('unresolved_callee', insn.pc, target=hex(target),
                   arguments={f'x{i}': display(state.get(f'x{i}')) for i in range(8)},
                   effects='all memory facts killed; ordinary-return continuation only')
        state.invalidate()

    def inline_target(self, state, insn, target):
        return target in (0x713c, 0x4c988, 0xa99c, 0xa9d0) or (
            target == 0x99cc and state.load(plus(state.get('x0'), 8), 8) == 0)

    def modeled_effect(self, state, insn):
        """Additional byte-bound semantics must be supplied explicitly by a subclass."""
        return False

    def lookup(self, state, insn):
        if not self.assumptions.get('lookup_readonly') or state.get('x0') != Pointer('apple', 0):
            return False
        key = state.get('x1')
        name = {0xa62f7: 'apple_hw_absent', 0xa5e36: 'apple_sec_absent'}.get(key)
        if name is None:
            return False
        result = 0 if self.assumptions.get(name) else None
        state.call_clobbers()
        state.put('x0', result)
        self.event('conditional_lookup_model', insn.pc, key=hex(key), premise=name,
                   result=display(result), dependency_hashes={name: PINS[name][2] for name in ('apple_lookup', 'strlen')})
        return True

    def syscall(self, state, insn):
        output = state.load(state.get('x3'), 8)
        allowed = (self.assumptions.get('syscall38_bounded') and insn.pc == 0xa9d4 and
                   insn.word == 0xd4001001 and state.get('x16') == 38 and
                   all(state.get('x' + str(index)) == 0 for index in range(3)) and
                   isinstance(output, Pointer) and output.region == 'stack' and
                   not self.bootstrap.offset <= output.offset < self.bootstrap.offset + 0x58)
        if not allowed:
            self.event('unresolved_syscall', insn.pc, effects='all memory facts killed')
            state.invalidate()
        else:
            state.store(output, 1, None, insn.pc)
            state.call_clobbers()
            self.event('conditional_syscall38_model', insn.pc, output=display(output), width=1,
                       result='unknown', premise='syscall38_bounded')

    def checkpoint(self, state, insn):
        if insn.pc in (0x7204, 0x6fa8, 0x4c9a8):
            self.checkpoints.append({'pc': hex(insn.pc),
                                     'hardware': state.fact(self.bootstrap.add(0x20), 1),
                                     'protected_stack': state.fact(self.bootstrap.add(0x30), 8),
                                     'security_transition': state.fact(self.bootstrap.add(0x22), 1)})

    def memory_allowed(self, state, insn, access):
        """Subclasses constrain the decoded interval before any memory effect."""
        return True

    def memory(self, state, insn):
        access = memory_access(state, insn)
        if access is None or not self.memory_allowed(state, insn, access):
            return False
        for index, register in enumerate(access.registers):
            at = plus(access.address, index * access.width)
            if access.load:
                value = state.load(at, access.width)
                if access.sign_extend:
                    value = signed(value, access.width * 8)
                state.put(register, value)
            else:
                invalidation = state.store(at, access.width, state.get(register), insn.pc)
                if invalidation:
                    self.event(invalidation, insn.pc)
                    if invalidation == 'invalid_store_interval':
                        return False
        if access.writeback:
            state.put(*access.writeback)
        return True

    def run(self, entry, state):
        queue = [(entry, state)]
        while queue:
            require(len(queue) <= self.max_states, 'path-state budget exceeded')
            pc, current = queue.pop()
            while pc is not None:
                require(len(queue) <= self.max_states, 'path-state budget exceeded')
                self.steps += 1
                require(self.steps <= self.max_steps, 'instruction-step budget exceeded')
                insn = self.program.instructions.get(pc)
                if insn is None:
                    self.unmodeled.append({'pc': hex(pc), 'reason': 'edge outside supplied function bytes'})
                    break
                self.visited.add(pc)
                self.checkpoint(current, insn)
                if hazard(insn.word):
                    self.reached_hazards.add(pc)
                    break
                mnemonic, operands = insn.mnemonic, insn.operands
                args = [item.strip() for item in operands.split(',')]
                next_pc = pc + 4
                handled = True
                if mnemonic in ('nop', 'dmb', 'isb'):
                    pass
                elif mnemonic in ('pacibsp', 'autibsp'):
                    handled = bool(self.assumptions.get('pauth_control'))
                elif mnemonic in ('ret', 'retab', 'retaa'):
                    handled = (bool(self.assumptions.get('ordinary_call_returns')) and operands in ('', 'x30') and
                               (mnemonic == 'ret' or bool(self.assumptions.get('pauth_control'))))
                    if handled:
                        if current.frames:
                            next_pc = current.frames[-1]
                            current.frames = current.frames[:-1]
                        else:
                            self.returned += 1
                            next_pc = None
                elif insn.word & 0x0a000000 == 0x08000000:  # Loads/stores major class.
                    handled = self.memory(current, insn)
                elif (mnemonic in ('adr', 'adrp') and len(args) == 2 and
                      re.fullmatch(r'x(?:[0-9]|[12][0-9]|30)', args[0]) and args[1].startswith('#')):
                    current.put(args[0], number(args[1]))
                elif add_subtract(current, insn.word):
                    pass
                elif (logical_data(current, insn.word) or bitfield_data(current, insn.word) or
                      variable_shift(current, insn.word) or move_wide(current, insn.word) or
                      multiply_data(current, insn.word)):
                    pass
                elif (mnemonic == 'movi' and len(args) == 2 and re.fullmatch(r'v(?:[0-9]|[12][0-9]|3[01])\.2d', args[0]) and
                      args[1].startswith('#') and number(args[1]) == 0):
                    current.put('q' + args[0][1:].split('.')[0], 0)
                elif conditional_data(current, insn.word):
                    pass
                elif mnemonic == 'b':
                    next_pc = number(operands)
                elif mnemonic.startswith('b.') or mnemonic in ('cbz', 'cbnz', 'tbz', 'tbnz'):
                    target = number(args[-1])
                    if mnemonic.startswith('b.'):
                        take = condition(current.flags, mnemonic[2:])
                    else:
                        value = current.get(args[0])
                        if mnemonic.startswith('tb'):
                            take = not bool(value & (1 << number(args[1]))) if isinstance(value, int) else None
                        else:
                            take = value == 0 if isinstance(value, int) else False if isinstance(value, Pointer) else None
                        if mnemonic in ('cbnz', 'tbnz') and take is not None:
                            take = not take
                    self.branches.append({'pc': hex(pc), 'word': hex(insn.word), 'target': hex(target),
                                          'taken': take})
                    if take is None:
                        queue.append((target, current.clone()))
                    elif take:
                        next_pc = target
                elif mnemonic == 'bl':
                    target = number(operands)
                    if target == 0x6e78 and self.lookup(current, insn):
                        pass
                    elif self.inline_target(current, insn, target):
                        if target in self.program.functions:
                            current.put('x30', pc + 4)
                            current.frames += (pc + 4,)
                            next_pc = target
                        else:
                            self.opaque_call(current, insn, target)
                    else:
                        self.opaque_call(current, insn, target)
                elif mnemonic == 'svc':
                    self.syscall(current, insn)
                elif mnemonic in ('brk', 'udf', 'hlt'):
                    self.event('terminating_exception', pc, instruction=mnemonic)
                    next_pc = None
                elif self.modeled_effect(current, insn):
                    pass
                else:
                    handled = False
                if not handled:
                    current.invalidate(all_registers=True)
                    self.unmodeled.append({'pc': hex(pc), 'word': hex(insn.word),
                                           'instruction': mnemonic + ' ' + operands,
                                           'reason': 'unmodeled effect; all facts killed'})
                    break
                pc = next_pc
        return self


def analyze_mm_init(source, assumptions=None):
    """Analyze one explicitly assumed bootstrap context, preserving open gates."""
    import capstone

    assumptions = {} if assumptions is None else dict(assumptions)
    require(set(assumptions) <= set(PREMISES) and all(type(value) is bool for value in assumptions.values()),
            'unknown or non-boolean premise')
    program = pinned_program(source)
    initial = State(registers={'sp': Pointer('stack', 0), 'x0': Pointer('env', 0),
                               'x1': Pointer('apple', 0), 'x2': Pointer('cache_input', 0)})
    if assumptions.get('initial_flag_zero'):
        initial.store(0xcc080, 1, 0, None)
    analysis = Analyzer(program, assumptions)
    context_ready = all(assumptions.get(key) for key in
                        ('entry_context', 'ordinary_call_returns', 'fresh_stack', 'pauth_control'))
    if context_ready:
        analysis.run(0x6f50, initial)
    else:
        analysis.unmodeled.append({'reason': 'primary entry/stack/ABI context premises are incomplete'})
    sites = sorted(pc for pc, insn in program.instructions.items()
                   if program.functions[insn.owner]['name'] in PRIMARY and hazard(insn.word))
    require(len(sites) == 16, 'pinned primary-function hazard census changed')
    cutpoints = {}
    for pc, expected in ((0x6fa8, 0x70f8), (0x4c9a8, 0x4cb04)):
        observations = [item for item in analysis.branches if item['pc'] == hex(pc)]
        cutpoints[hex(pc)] = {'target': hex(expected), 'observations': len(observations),
                              'all_taken': bool(observations) and
                              all(item['taken'] is True and item['target'] == hex(expected) for item in observations)}
    conditional = (context_ready and not analysis.unmodeled and not analysis.reached_hazards and
                   analysis.returned > 0 and all(item['all_taken'] for item in cutpoints.values()))
    unresolved = [event for event in analysis.events
                  if event['kind'] in ('unresolved_callee', 'unresolved_syscall',
                                       'unknown_alias_write', 'stack_pointer_escape', 'invalid_store_interval')]
    return {
        'schema': 'route-a-nontpro-mm-conditional-v1',
        'input': dict(source.identity),
        'scope': 'one primary standalone MM::init invocation and its constructor/cold frames; ordinary-return continuations',
        'status': 'conditional_local_exclusion' if conditional else 'unresolved',
        'assumptions': [{'id': name, 'statement': statement, 'assumed': bool(assumptions.get(name)),
                         'discharged_by_runtime': False} for name, statement in PREMISES.items()],
        'functions': [{**value, 'start': hex(value['start']), 'end': hex(value['end'])}
                      for value in program.functions.values()],
        'object': {'id': 'bootstrap_mm', 'address': display(analysis.bootstrap), 'extent': 0x58,
                   'hardware_offset': 0x20, 'protected_stack_offset': 0x30, 'security_offset': 0x22},
        'cutpoints': cutpoints, 'state_observations': analysis.checkpoints,
        'local_hazards': [{'pc': hex(pc), 'word': hex(program.instructions[pc].word),
                           'verdict': 'unreachable_in_this_frame_under_premises' if conditional else 'unresolved'}
                          for pc in sites],
        'conditional_excluded_count': len(sites) if conditional else 0,
        'abstract_hazard_paths': [hex(pc) for pc in sorted(analysis.reached_hazards)],
        'unmodeled': analysis.unmodeled,
        'events': analysis.events, 'open_effect_obligations': unresolved,
        'analysis': {'steps': analysis.steps, 'ordinary_return_paths': analysis.returned,
                     'capstone': capstone.__version__, 'checker_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
        'entry_coverage_complete': False, 'nested_callees_closed': False,
        'cached_handoff_verified': False, 'all_a01_hazards_closed': False,
        'runtime_execution_observed': False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--conditional-bootstrap', action='store_true',
                        help='explicitly assume the listed bootstrap/leaf/ABI premises; does not discharge them')
    arguments = parser.parse_args()
    from audit_route_a_nontpro import Standalone
    source = Standalone(arguments.input)
    report = analyze_mm_init(source, {name: True for name in PREMISES} if arguments.conditional_bootstrap else {})
    require(source.recheck(), 'standalone input changed during analysis')
    with arguments.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')


if __name__ == '__main__':
    main()
