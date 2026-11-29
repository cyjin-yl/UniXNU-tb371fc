# Fileset PRELINK protection: extracted-source host check

The production patch excludes the native kernel's already RNX __TEXT from the
final aggregate PRELINK permission update. It leaves every other aggregate page
subject to the original RNX operation. Overflow, partial overlap and alignment
checks use release_assert so they are evaluated with ordinary assertions
enabled, disabled at runtime, or removed by the build.

The test has one implementation: the helper extracted from the patched,
SHA-256-pinned prepared osfmk/arm64/arm_vm_init.c. Its release_assert,
assert and mach_assert_enabled_expr macros are extracted from the pinned real
osfmk/kern/assert.h. The C fixture supplies only host adapters, independent
inputs and a per-page coverage oracle. It contains no copy of the helper.

Run from a checkout containing these four files:

    python3 scripts/route_a_fileset_vm.py \
      --prepared-source-root PREPARED_XNU_ROOT \
      --output NEW_DIRECTORY_OUTSIDE_THE_REPOSITORY \
      --cc gcc --sanitize

PREPARED_XNU_ROOT is the existing ordinary-kernel source tree before this
patch. The tool verifies both source identities, copies only arm_vm_init.c
into a fresh output overlay, applies the minimal patch with zero fuzz, verifies
the resulting source identity, and compiles the extracted helper. The prepared
tree is never edited. No kernel or guest is built or executed by this command.

The 19 named cases cover the observed boot030 ranges, legacy and disjoint
behavior, endpoint equality, empty segments, partial overlap, integer overflow
and page alignment. The bounded set oracle checks 73,656 layouts per assertion
configuration; these are input scenarios for the same invariants, not 73,656
independently designed tests. A volatile side effect verifies that each selected
ordinary-assert policy is actually active. Failure inputs must be rejected
before any mapping request is emitted.

ASan and UBSan are enabled by --sanitize. Leak checking is disabled for this
host fixture, which uses no dynamic production allocation. This preserves the
known host ptrace compatibility condition rather than claiming a leak audit.
Compiler failures and execution failures remain in separate logs.

The unittest discovery hook is explicitly selected by:

    ROUTE_A_FILESET_VM_SOURCE=PREPARED_XNU_ROOT \
    ROUTE_A_FILESET_VM_CC=gcc \
    ROUTE_A_FILESET_VM_SANITIZE=1 \
      python3 -m unittest discover -s tests -p test_route_a_fileset_vm.py -v

Without ROUTE_A_FILESET_VM_SOURCE the actual-source test is reported as skipped;
a successful unrelated CI job must not be described as exercising it.

This host check validates requested RNX ranges and assertion behavior. Actual
page-table permissions, contiguous hints, physical ownership and kernel
progression require the separate real guest readback. For the observed
collection both split boundaries are 16 KiB aligned, so software-page rounding
does not expand them. Original protection assertions and access permissions
are not removed.
