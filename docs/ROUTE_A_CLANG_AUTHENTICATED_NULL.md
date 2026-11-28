# Clang authenticated-null support for the RELEASE comparison build

The retained Clang 24 source at
[llvm/llvm-project@58c46bae21181fb4240cf964461bea738d96d50e](https://github.com/llvm/llvm-project/commit/58c46bae21181fb4240cf964461bea738d96d50e)
accepted only three arguments to __ptrauth. XNU's OS_PTRAUTH_SIGNED_PTR_AUTH_NULL
uses a fourth "authenticates-null-values" argument for ucred.cr_label.
The actual RELEASE-LTO comparison build stopped in security/mac_audit.c because
the included credential declaration could not compile.

The patch in patches/llvm-ptrauth-authenticated-null.patch implements this
specific pointer option. It retains signing and authentication, including for
zero. It does not implement the separate strip, sign-and-strip or isa-pointer
options; unknown options, nonliteral options and authenticated-null integer
qualifiers fail with diagnostics.

## Implementation

The parser count and generated parsed-attribute metadata both admit the fourth
argument. Sema places the option in the existing pointer-authentication qualifier,
and type printing retains it. Code generation handles both directions:

- From an authenticated-null schema to an ordinary nullable schema, authenticate
  first, then test the raw result for null before signing the destination.
- From an ordinary nullable schema to an authenticated-null schema, preserve its
  null behavior while reading, then sign the resulting raw value unconditionally.
- Between authenticated-null schemas, never take the raw-zero shortcut.
- Local constant-expression and zero-initialization handling signs the null
  value through the normal store path.
- Static-storage definitions containing authenticated-null pointers fail with
  an explicit code-generation diagnostic. The check includes nested records,
  arrays, C++ bases, tentative definitions and thread-local objects. Declaration-only
  extern objects and ordinary pointers to such records remain supported.

The static-storage check is necessary: changing isZeroInitializable alone left
some global and static initializers as raw zero. The final patch rejects those
definitions until signed-null static initialization and loader support are
implemented. It does not silently change their representation.

Atomic types containing authenticated-null subobjects are also rejected when
Sema constructs the atomic type. Direct _Atomic(authptr_t) already fails Clang's
qualified-type check, but wrapping the pointer inside a record previously escaped
that check. Actual IR showed an atomic store signing for one temporary and the
matching atomic load authenticating for a different temporary address. Rejecting
the wrapper covers automatic objects as well as static definitions until atomic
lowering handles member authentication and address resigning correctly. Ordinary
atomic records remain accepted.

The existing equalAuthPolicies comparison already includes authenticatesNullValues;
same-key/discriminator schemas with different null semantics are not treated as
equivalent.

## Actual validation

The isolated compiler was linked from nine recompiled translation units and
the retained build's other archives. The installed compiler, retained source tree
and original archives were not modified. The final compiler SHA-256 is:

    e7103a30a15a3193da0d589db89153b0c7d2858e9a697ebfaba14ffdc932d8a5

Thirty-eight compiler/IR checks passed, including twelve static-storage rejection
cases, six atomic-wrapper rejection cases, and allowed declaration/pointer and
ordinary-atomic-record controls. A separate bare-metal AArch64 program compiled
by that compiler and linked with LLD ran in QEMU virt / max:

- The positive program exited 0 after stores, loads, copies, aggregate and array
  initialization, nullable-schema conversions, and same-address same-key/schema
  conversions.
- The negative program overwrote an authenticated-null field with raw zero.
  QEMU reported EC 0x1c, ESR 0x72000002, at the autda x8, x0 instruction in get().
  The exception handler exited 42.

The old GNU linker rejected the emitted AArch64 PAuth GNU property. LLD was used
without stripping that property. The -nodefaults option makes the small QEMU probe
independent of optional network boot ROM packages.

The first patched compiler passed the original mac_audit.c failure site and
continued compiling real XNU BSD/VFS sources. That comparison attempt then stopped
at sysctl.c: the arm64e compilation enabled ptrauth_calls while the retained
BCM2837 configuration did not define HAS_APPLE_PAC. Its exact compiler identity
is retained separately in the evidence; the static-storage guard was completed
after that attempt. The fresh reference005 comparison profile uses the static-guard
compiler (SHA-256 2e3abaa716beafbe026bc44e66230526cdaeb0b204c048b9ca37cfe152eccbb9)
and the pinned upstream native-PAC source configuration in a private source copy.
That build continued independently while the later atomic-wrapper fix was built
and qualified; its recorded compiler identity must not be confused with the final
atomic-guard compiler above.
Complete comparison-kernel linking is recorded separately when finished. A comparison kernel is not a
runtime kernel. This change does not qualify Image4/AMFI provider conversion,
TB371FC kernel entry, Darwin userspace, or an operating-system boot.

## Reproduction

Apply the patch to a separate copy of the pinned LLVM source. Keep the existing
XNU type-builtin patch used by the retained compiler. A normal Clang build must
regenerate parsed-attribute tables from the modified Attr.td; changing only the
parser/Sema is insufficient.

After building the compiler, run the probes with fresh output directories:

    python3 scripts/check_route_a_clang_authnull.py \
      --compiler "$XNU_CLANG" --resource-dir "$XNU_CLANG_RESOURCES" \
      --out "$XNU_PROBE_WORK/ir"

    python3 scripts/probe_route_a_clang_authnull.py \
      --compiler "$XNU_CLANG" --resource-dir "$XNU_CLANG_RESOURCES" \
      --out "$XNU_PROBE_WORK/runtime" --linker ld.lld \
      --qemu qemu-system-aarch64

These probes test this pointer option; they are not the complete Clang test suite
or an operating-system qualification. Runtime code generation for all other
ptrauth extensions remains outside this patch. Static-storage definitions with
authenticated-null subobjects are explicitly unsupported and fail compilation;
the tested local aggregate cases do not imply loader support for static objects.

## Sources and license

The patch modifies LLVM/Clang and retains its Apache-2.0 WITH LLVM-exception
license, reproduced in LICENSES/LLVM-Apache-2.0-with-LLVM-exception.txt.
The integration probes use this repository's default BSD-2-Clause-Patent license.

Clang's [pointer authentication documentation](https://clang.llvm.org/docs/PointerAuthentication.html)
explains the distinction between ordinary null pointers and schemas that sign
and authenticate null values. The public
[options-parameter proposal](https://github.com/llvm/llvm-project/pull/136828)
was inspected for this change; its stated scope covers parsing the null option but
does not supply its code generation. This patch implements the tested null
semantics locally rather than treating parse acceptance as implementation.
