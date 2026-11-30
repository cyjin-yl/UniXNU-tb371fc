# Conditional MM bootstrap state analysis

`scripts/audit_route_a_nontpro_state.py` adds a bounded abstract analysis of one
primary standalone `MemoryManager::init` call. It binds the original 24A446 dyld
identity, complete function byte hashes and the two lookup strings. It does not
execute dyld instructions or publish an A01 completion receipt.

The supported context follows the constructor at `0x713c`, init at `0x6f50`, and
its cold function at `0x4c988`. Byte-level stores distinguish the hardware byte
at `+0x20`, the security-transition byte at `+0x22`, and the protected-stack
pointer at `+0x30`. Overlapping stores preserve only the unaffected bytes. A
pointer stored in memory retains its object identity only while all eight bytes
still belong to that pointer.

The constructor's stores cover `+0x30` with zero. Under the explicit absent-key
lookup premise, the hardware byte remains zero. The interpreter checks the
resulting branches at `0x6fa8` and `0x4c9a8`; the expected local successors are
`0x70f8` and `0x4cb04`. Complete primary-function hashes bind the census of
16 local TPRO hazards. A missing or altered byte sequence, unsupported reachable
instruction, incomplete context, or possible path to a hazard cannot produce
the conditional exclusion result.

## Read-only static invocation

Run in the admitted development environment, with the existing resource gate:

```sh
python3 scripts/audit_route_a_nontpro_state.py \
  --input /absolute/path/to/original/24A446/dyld \
  --output /absolute/new/path/mm-conditional.json \
  --conditional-bootstrap
```

The output path must be new. Omitting `--conditional-bootstrap` leaves the
context premises unassumed and the result unresolved. Supplying it records all
assumptions, including complete readable input vectors, absence of both keys,
a fresh disjoint stack, the initial flag, ordinary call/return behavior, the
pinned lookup's read-only effect, and a bounded syscall-38 output effect. The
option does not establish those premises in XNU or in a running process.

## What remains open

Unknown calls clear memory facts, caller-saved values and flags. Their
ordinary-return continuations are explored conservatively to cover the local
function frames. The output lists the unresolved callee sites and arguments;
it does not claim that callees cannot invoke another entry or mutate the MM.
Unknown alias writes and pointer escape discard all affected knowledge. Only
explicitly supported operand forms are interpreted; unmodeled SIMD, atomic,
exclusive and authenticated-memory operations remain unresolved rather than
silently preserving facts.

The integer conditional-select families (including CSET/CINC/CINV/CNEG aliases)
and CCMP/CCMN are decoded from their allocated A64 instruction words. The
encoded condition controls which value or NZCV result survives; an unknown
condition retains a fact only when both alternatives agree. W-register results
zero-extend, zero-register operands stay zero, and condition aliases cannot
reverse the selected path. AL and NV follow A64's unconditional condition
semantics. Pre/post-index memory transfers with a base/destination overlap and
LDP with duplicate destinations remain unresolved because their architectural
behavior is constrained-unpredictable. SIMD registers do not alias GPRs with
the same index.

These semantics follow Arm's [conditional instruction encoding tables](https://support.arm.com/documentation/ddi0602/2025-09/Index-by-Encoding/Data-Processing----Register)
and [CCMP immediate definition](https://support.arm.com/documentation/100069/0608/A64-General-Instructions/CCMP--immediate-).
`tests/test_route_a_nontpro_conditionals.py` exercises independently assembled
ordinary A64 programs and synthetic memory only; it does not read or execute
Apple firmware, original dyld bytes, or an XNU candidate.

The ordinary address-generation paths decode ADD/SUB immediate, shifted-register
and extended-register words, including CMP/CMN/NEG and SP-move aliases. The model
applies the shift or signed/unsigned extension before arithmetic and NZCV
calculation. Register 31 is SP or ZR according to the encoded form; WSP accesses
the low 32 bits of SP and writes zero-extend back to SP. Symbolic object pointers
survive only known address arithmetic, and an overflowing object interval stays
unknown. Reserved shift amounts and encoding fields do not fall through to an
unshifted operation.

GPR loads/stores support unsigned-scaled and signed-unscaled immediates,
pre/post-index writeback, register offsets and PC-relative loads. Register
offsets use the encoded UXTW/SXTW/LSL/SXTX and transfer-size scaling. Signed
byte/halfword loads extend to the selected W or X destination; signed word loads
and LDPSW extend to X. LDPSW reads two four-byte words, even though its two
destinations are X registers. Ordinary pairs, non-temporal pair hints and the
existing whole-Q transfers share the same access description. Other SIMD
transfers, unprivileged accesses and prefetch operations remain unsupported.

The memory interpreter computes one effective interval before applying effects.
ProtectedStack's live-object check consumes that same interval, including
register-indexed and literal accesses; it does not infer access size from the
destination register or independently parse disassembly text. Both words of a
pair must fit in the named object. An unknown or out-of-bounds load remains
unresolved even when its destination is ZR. Unknown stores retain the existing
alias-invalidation diagnostic, and base/transfer writeback overlap or duplicate
pair-load destinations still stop analysis.

These address and transfer semantics follow Arm's
[ADD/SUB encoding tables](https://support.arm.com/documentation/ddi0602/2025-09/Index-by-Encoding/Data-Processing----Register),
[load/store addressing definitions](https://support.arm.com/documentation/ddi0487/mb/-Part-C-The-AArch64-Instruction-Set/-C1-3-Address-generation/-C1-3-3-Load-store-addressing-modes)
and [signed-load definitions](https://support.arm.com/documentation/100076/0100/A64-Instruction-Set-Reference/A64-Data-Transfer-Instructions/LDURSB?lang=en).
`tests/test_route_a_nontpro_addressing.py` uses independently authored synthetic
programs; its checked-in instruction fixture was assembled with both LLVM MC
and GNU as. The checks cover operand extensions, flags, SP/ZR roles, access
widths, object boundaries, unknown aliases and reserved forms. They do not
execute original Apple instructions or discharge a runtime premise.

The scalar bit-operation paths also decode instruction words rather than
disassembler aliases. Logical immediates use A64 `DecodeBitMasks`, including
repeated elements and the reserved all-ones element. Shifted register logical
operations apply LSL/LSR/ASR/ROR before optional operand inversion; ANDS/BICS/TST
replace NZCV and clear C/V. Logical immediate destinations may be SP/WSP only
when the instruction does not set flags; register forms always interpret 31 as
ZR. Existing MOV-immediate support uses the allocated MOVZ/MOVN/MOVK words, so
reserved halfword positions cannot enter through a textual MOV alias.

SBFM/UBFM/BFM cover extraction, insertion, sign/zero extension and immediate
shift aliases. BFM preserves the destination bits outside the selected field.
EXTR concatenates Rn above Rm before shifting, including the zero-shift case
that reads only Rm's value. The four variable shifts reduce their register count
modulo 32 or 64. W results always zero-extend; these families preserve NZCV unless
they explicitly set it. The encoded N/sf, immediate ranges and reserved opcode
bits are checked before applying any effect.

Unknown values overwrite their destinations with unknown facts; unknown logical
flag results discard prior NZCV. A symbolic pointer survives only a proven
whole-register identity, not a numerical mask, changed bitfield or nonzero
shift. Unsupported or unallocated encodings still stop the path. The shared
ProtectedStack interpreter uses these same semantics without gaining any new
caller, object-lifetime or capability assumptions.

The definitions are documented in Arm's
[logical and variable-shift encoding tables](https://support.arm.com/documentation/ddi0602/2025-09/Index-by-Encoding/Data-Processing----Register),
[bitfield definition](https://support.arm.com/documentation/ddi0602/2025-03/Base-Instructions/BFM--Bitfield-move-?lang=en)
and [variable-shift definition](https://support.arm.com/documentation/ddi0602/2022-03/Base-Instructions/LSLV--Logical-Shift-Left-Variable-?lang=en).
`tests/test_route_a_nontpro_bitops.py` exercises independent ordinary A64
programs and synthetic state, with instruction encodings checked by LLVM MC and
GNU as. Its checks include aliases, width truncation, flags, unknown inputs,
reserved forms and branches to synthetic hazards. They do not read original
Apple instruction fragments or establish runtime non-TPRO coverage.

The ordinary scalar multiply family is also decoded from instruction words:
MADD/MSUB and MUL/MNEG cover W and X operands; SMADDL/SMSUBL and UMADDL/UMSUBL
use signed or unsigned low W inputs and a full X accumulator, including their
multiply/negate aliases. Results wrap to the destination width, and W writes
zero the upper half of X. SMULH/UMULH select the upper half of the signed or
unsigned 128-bit product. Every register-31 operand is ZR, never SP; sources
are read before an aliased destination is written, and NZCV is unchanged.

Only the canonical high-multiply form with Ra=31 is modeled. Other Ra values
are conservatively unsupported: an implementation comment that hardware may
ignore this field is not treated as proof of portable architectural behavior.
Reserved opcode/width combinations and the separate FEAT_CPA pointer-multiply
family also remain unsupported. Unknown inputs, including symbolic pointers,
produce an unknown destination without inventing pointer bits or retaining a
stale value. Unknown multiplication by zero is deliberately conservative.

The encoding and arithmetic references are Arm's
[data-processing (three-source) table](https://support.arm.com/documentation/ddi0602/2025-09/Index-by-Encoding/Data-Processing----Register),
the fixed LLVM
[multiply formats](https://github.com/llvm/llvm-project/blob/cd708029e0b2869e80abe31ddb175f7c35361f90/llvm/lib/Target/AArch64/AArch64InstrFormats.td),
and QEMU's fixed
[canonical encodings](https://github.com/qemu/qemu/blob/7c949c53e936aa3a658d84ab53bae5cadaa5d59c/target/arm/tcg/a64.decode)
and [integer operations](https://github.com/qemu/qemu/blob/7c949c53e936aa3a658d84ab53bae5cadaa5d59c/target/arm/tcg/translate-a64.c).
No upstream code is copied into the implementation.

`tests/test_route_a_nontpro_multiply.py` runs with Python's standard library. It
checks authored words, synthetic state, an independent 16-bit-limb arithmetic
oracle, and the real Analyzer with explicit instruction records. It does not
exercise byte disassembly. `tests/test_route_a_nontpro_multiply_decode.py`
separately requires real Capstone and uses Program's byte-bound decoder; a
missing dependency fails rather than skipping or substituting a decoder.
Capstone is imported when decoding or producing an input report, while the
word/state helpers remain usable without it. Existing byte-extent, input-pin,
unsupported-instruction and report-version checks remain in force. Both suites
use only authored ordinary instructions and do not execute a guest. Assembler
cross-checks and actual test counts, if run, belong to a source-bound receipt;
these definitions alone do not qualify any original binary or runtime path.

`conditional_local_exclusion` means the 16 hazards in these function frames
are excluded under the listed premises. It leaves all-entry coverage, nested
callee closure, post-call object invariants, cache handoff and runtime execution
unverified. It does not close the remaining startup, callback, API, protected
stack, or private-cache groups, and does not turn a 236-site census into a boot
proof. Ordinary VM protection and later global-object publication need their
own byte-bound contracts and input evidence.

`tests/test_route_a_nontpro_state.py` uses only independently assembled synthetic
instruction words. It covers partial writes, pointer identity, unknown calls,
NZCV invalidation, escape, arithmetic bounds, unsupported operand forms,
resource bounds, and the conditional leaf models. Actual execution counts and
the static report belong in a separate run receipt; no test pass or runtime
result is asserted by this document.
