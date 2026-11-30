# TB371FC firmware manifest and owned UFS-root execution

Two actual TB371FC QEMU runs, b009 and b010, loaded an external
`OwnerRootManifest`, authenticated its private kernel snapshot, mounted the
owned APFS image through UFS and the real IOStorage path, and executed the owned
`/sbin/launchd` as EL0 PID 1. The manifest changed between these runs while the
native kernel, fileset collection, original APFS provider and owned init stayed
the same. The result demonstrates the firmware-input path and the corrected
small-root writer against the original APFS consumer.

The root policy is an explicitly enabled development owner policy. The original
Apple root-authentication ioctl still returned error 80 in both runs. Neither
run demonstrates an Apple root seal or complete Apple userspace. The separately
built public CLI defaults to **audit**, and its audit image has not been
executed in these two runs. These distinctions are recorded in the unchanged
[b009 proof](evidence/route-a-tb371fc-owner-manifest-b009.json),
[b010 proof](evidence/route-a-tb371fc-owner-manifest-b010.json) and
[public firmware-build receipt](evidence/route-a-tb371fc-owner-firmware-build-cli.json).

## Recorded runtime results

| Observation | b009 | b010 |
| --- | --- | --- |
| Root image | Original owned 64 MiB APFS image | New 64 MiB image from writer03 |
| Policy generation | 1 | 2 |
| Manifest bytes | 524,832 | 524,832 |
| Bytes copied into the private kernel snapshot | 524,832 | 524,832 |
| Rounded firmware reservation | 540,672 bytes | 540,672 bytes |
| Manifest physical address | `0x95c1c000` | `0x95c1c000` |
| Final manifest stage | 6 | 6 |
| Captured actual EL0 syscall returns | 12 | 12 |
| Serial heartbeat lines | 29 | 27 |
| Recorded process interval | 289.290279 seconds | 289.028147 seconds |
| QEMU exit / reaped | 0 / true | 0 / true |

Each proof matches ten kernel function-entry/return pairs using the saved stack
pointer and callee-saved registers. UFS open, `vr_open`, verified open/read,
block publication, IOStorage root selection, `IOFindBSDRoot`, the retained APFS
mount-root routine and `vfs_mountroot` returned zero. The real
`native_verified_block_root_authorized` query returned one. The selected and
mounted device were both `0x01000002`, with one read-only media match and the
expected selected-media/block-device ancestry. The exact per-run volume UUIDs
remain in the two proof files.

The twelve captured syscall returns in each run comprise one successful
`open` of the init's console path, three `getpid` calls returning one, six
successful writes, and two `select` calls returning zero. The writes include
the PID 1 marker and two sampled heartbeat sequences. Each captured return is
bound to the actual EL0 code hash and raw register state. The larger 29/27
heartbeat counts are separate serial observations; the proofs do not claim a
captured register-return pair for every later heartbeat.

At root authorization, each run recorded 53 verified 4 KiB blocks and 217,088
transport bytes. At the final recorded checkpoint, each had 56 transport reads,
253,952 transport bytes and 62 verified blocks. Integrity failures, verified
I/O failures and IOStorage read failures remained zero at both recorded
checkpoints. These counters describe the observed reads, not a runtime scan of
every block in the image. Both proofs record no RAMDisk, unchanged bound
inputs and no observer modification of guest bytes.

## Manifest transport and trust boundary

The entry probe takes an explicit `--owner-root-manifest PATH` only with native
TB371FC, an explicit read-only 4 KiB UFS LUN0 and no RAMDisk. It records the input
identity, plans a 16 KiB-aligned reservation and rechecks the inputs at the end.
Its geometry checks do not authenticate a signature. No public key comes from
the device tree, the manifest or the disk.

The firmware device tree carries a 16-byte physical range under
`/chosen/memory-map/OwnerRootManifest`. The native reader checks the exact
capacity-derived length, alignment and reserved-memory bounds, then completes
an `IOMalloc`/`ml_nofault_copy` snapshot before calling `vr_open`. For the 64 MiB
fixture the length is `544 + 16,384 * 32 = 524,832` bytes. Both actual proofs
record a private pointer distinct from the firmware payload, the complete copy,
the matching parser length, successful kernel signature/table authentication
and retention of the snapshot for the root lifetime. There is no embedded
manifest fallback.

The trust anchor is the independently supplied public key compiled into the
native image's immutable data. The root query also checks the read-only
published media, exact mounted/selected device, UUID and ancestry. The original
Apple ioctl runs first and its error is retained. The subsequent owner result
describes this explicitly enabled development policy; it does not replace the
Apple result with a successful Apple authorization.

The earlier embedded-manifest experiment and its separate limits remain in
[the b008 record](route-a-tb371fc-owned-ufs-root.md). The preceding RAMDisk and
UFS mount-only milestones remain in
[the boot-chain record](route-a-tb371fc-ufs-userspace.md).

## Writer03 against the original APFS consumer

b010 used the new root produced by writer03, with the same payload and owned
init as b009. The original root and original APFS provider were unchanged. The
raw superblock comparison retained transaction 3 and `fs_alloc_count=14`;
cumulative data allocation/free counters changed from 18/4 to 9/0, and the empty
document-index transaction changed from 0 to 3. The volume UUID changed with
the new image, and the separately supplied manifest used generation 2.

The three previously observed APFS warning counts each changed from one to
zero: allocation mismatch, document-index rebuild and stale document index.
The original APFS mount and owned PID 1 path then completed again. This is a
consumer check of the specific small root, not a general qualification of all
APFS writer operations or larger operating-system images. The complete facts
are retained under `apfs_writer_original_consumer` in
[the unchanged b010 proof](evidence/route-a-tb371fc-owner-manifest-b010.json).

The [writer source package](../scripts/route_a_apfs_writer/README.md) includes
the fixed upstream commit, both patches, the original GPLv3 license, the host
fixture and its original receipts. Reproduction starts with pristine
`NSSpiral/libdmg-apfs` commit
`66c4edaf50d24a5a94ed3a04bd5b421b8b4da330`, applies the tar-root metadata patch,
then applies the allocation/document-index patch. Neither patch is represented
as part of the unchanged upstream commit. The writer's historical host
readback report remains 104 assertions across 69 commands; this documentation
update did not rerun it.

## Actual public CLI firmware build

The public owner-root CLI was executed with `--manifest-source firmware` and
without a `--mode` argument. Its default therefore remained `audit`. All six
compile commands and the native link returned zero. The resulting native has
SHA-256 `079c9dd3461532d88d4eabb35ee81c7e677d5819c57238ad39ddd3a0ab5dabd9`
and size 22,923,328 bytes. The actual trust global is zero in `S_ZEROFILL`.

The [unchanged public build summary](evidence/route-a-tb371fc-owner-firmware-build-cli.json)
pins CLI source `43cb4dcc0bf5e31617920ac6f397a4aa93a411f838b96e9bd133b4a9f65b6b6c`
and build report
`778f727c803bbb4c23f012969ef76581c87fcd1f78da71b65f34b499a9e84aa7`.
It records 1,085 unchanged baseline inputs, 1,089 unchanged final link inputs,
preserved prior symbols/bindings/sections and the original Apple ioctl. Only
the independent public key is embedded; the linked native has no embedded
manifest fallback. This build did not execute a kernel, perform a signing
operation or run a cryptographic verification test.

b009 and b010 instead used the previously built, explicitly trusted native
`bf59b716caae3f5541affa40ca501a252c44bcd50248ec11a689d536416e73ec`, in fileset
collection `94b59a06f36e6f37b0d7a869430372816aaf2c376ddec7f6ec24b02db045255a`.
The public audit build and the runtime trust build remain distinct artifacts.
The [CLI README](../scripts/route_a_tb371fc_owner_root/README.md) describes the
fixed input identities, explicit trust selection and separate fileset-binding
step. The current public CLI is a fixed 64 MiB fixture, not an arbitrary-root
build interface.

## Preserved termination and qualification limits

Both generic entry reports retain `status=failed`,
`EntryError: debugger snapshot was not complete; inspect partial evidence`,
`os_boot_verified=false` and `userland_execution_observed=false`. The independent
proofs establish the narrower function-return, manifest, root and EL0 facts
from the raw captured evidence. They do not rewrite the generic reports.
The recorded stop reason is `debugger-snapshot-incomplete`; QEMU was terminated
with SIGTERM and reaped with exit code zero. This is not a guest shutdown claim.

The proofs explicitly leave complete Apple userspace, physical hardware, SMP,
firmware handoff, RTC wall-clock behavior and general APFS-writer correctness
unqualified. The init is an owned test program at `/sbin/launchd`; it is not
Apple launchd. This record does not include a later 896 MiB run or make a
larger-root qualification claim.

## Executed post-run verifiers

The exact independent verifier sources that produced the finalized receipts are
included as [seal_b009.py](../scripts/route_a_tb371fc_owner_root/seal_b009.py)
and [seal_b010.py](../scripts/route_a_tb371fc_owner_root/seal_b010.py). Their
SHA-256 values are respectively
`2f004bbd82174fbaab1e8a53fdf638e7f1e74c33abdd7728975e209f65e90b6d` and
`67d8c5e74cf4a15cff8c7feb65b3ad56aabe3c2cb6a071c7d679ffbc87a4a9e5`,
matching each proof's `verifier_sha256`. They inspect already completed runs,
pin the original inputs, check raw saved state and actual EL0 bytes, and create
a new proof receipt; they do not start a guest or create an Apple root seal.
They retain the fixed integration-directory/input layout and require the
original saved artifacts. This packaging task did not execute them again.

The initial b009 verifier refused the evidence because it compared key/crypto
pointers using pre-fileset native symbol addresses. That failed verifier and
stderr were preserved in the integration scope. The shipped version resolves
those symbols in the actual relocated fileset before checking the pointers;
the finalized b009 receipt records the resulting successful verification.

## Exact evidence identities

The following three files are copied byte-for-byte from the integration
thread's finalized receipts. Their historical fields and scope are unchanged.

| File | SHA-256 |
| --- | --- |
| [b009 proof](evidence/route-a-tb371fc-owner-manifest-b009.json) | `bd7e80aed5eda40276c685aa2e855e8f21e4eb6e8b044b4e45c2abc7361f021a` |
| [b010 proof](evidence/route-a-tb371fc-owner-manifest-b010.json) | `ecf21def75483bfbc7df745f6cc4245cd8d731494462edb12ba20da3e3345f65` |
| [Public audit/firmware build](evidence/route-a-tb371fc-owner-firmware-build-cli.json) | `7deac99546a939690b323ddee2966eb212abb037973e8b1cd413058929960984` |

The [publication source manifest](evidence/route-a-tb371fc-owner-manifest-package.json)
records the documentation preimage, exact copied writer/receipt files and
prerequisite patch. The package contains no root image, Apple binary, manifest
envelope or key bytes.

## Combined host regression

The [integration gate receipt](evidence/route-a-tb371fc-owner-integration-gate.json) preserves the original 923-test run: 12 skips and two subprocess timeout errors. Both affected tests subsequently passed individually with their original timeouts and unchanged sources. The RPC diagnostic used an owned SSD temporary directory and observed substantial compiler I/O waits; it does not establish temporary-directory placement as the only cause. The original full-suite result remains failed, and no later full-suite rerun is claimed. Runtime UFS/APFS/EL0 evidence remains in the independent b008–b011 receipts above.

## Large-manifest consumer

The subsequent [24 GiB b012 experiment](route-a-tb371fc-large-owner-manifest.md) uses the same native/collection and independent key with a newly signed 192 MiB plus 544-byte envelope. Actual private copy, table authentication, original APFS root mount and minimal owned PID 1 are verified. It does not yet qualify the complete original Apple userspace.
