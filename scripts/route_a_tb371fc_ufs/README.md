# Route A read-only UFS BSD front end

This package connects a real UFS transport to the prepared XNU 12377.120.4 BSD
block interface. The transport is supplied separately by the root integration;
this front end neither implements nor simulates SCSI/DMA/SMMU completion.

## Interface and selection

`include/route_a_tb371fc_ufs.h` is the common C ABI. The transport implements
`RouteATb371fcUfsOpen` and `RouteATb371fcUfsRead`, returning zero or a positive
errno. The media structure is `{uint32_t block_size, lun; uint64_t block_count,
capacity_bytes;}`. This version requires native 4 KiB blocks, LUN0, a nonzero
consistent capacity, and a capacity representable by the BSD signed offset.
The transport handles 512-byte aligned byte ranges by reading/slicing native
4 KiB SCSI blocks.

The compile guard is `XNU_NATIVE_TB371FC_UFS=1`. At runtime,
`RouteATb371fcUfsRootRequested` requires both `native-ufs-apfs-root=1` and an
explicit, exactly terminated `rd=ufs0`. It does not accept the `rootdev` alias,
name prefixes, or truncated nonterminated names. Without both values it does
not call the transport or register device nodes.

`tb371fc-ufs-bsd-hooks.patch` changes only the corresponding guarded include
and selection branch in `iokit/bsddev/IOKitBSDInit.cpp`. The original IOBSD
resource wait completes before this branch. A selected UFS setup failure
panics with its errno, instead of silently choosing another root device.
Success enters the existing `iofrootx` path with `service=NULL`, following the
same direct-BSD root-media exit used by the memory disk path. Other root
selection behavior remains outside the new branch.

## BSD behavior

The driver registers actual block and character switches plus `/dev/ufs0` and
`/dev/rufs0` mode-0400 nodes. Partial registration failure unwinds nodes and
switch registrations; readiness is published last. It keeps the original
memory disk driver intact. The front end has no media detach path.

The initial logical block size is 512. `DKIOCSETBLOCKSIZE` on the block device
can select a power of two from 512 through the native 4096-byte block size.
This changes the BSD addressing unit only. The strategy callback computes its
byte offset from `buf_blkno * sector_size`, as the prepared `memdev.c` does.
Physical size remains 4096, and capacity/block-count responses remain exact.
The maximum advertised and accepted strategy read is 128 KiB.

The `d_psize` callback returns the current logical sector size in **bytes**.
The prepared `bsd/miscfs/specfs/spec_vnops.c`, lines 270–285, assigns its
positive return value directly to `vp->v_specsize`; it is not a partition
capacity callback in this XNU. `memdev.c` lines 466–477 returns `mdSecsize`
for the same reason. The original target001 C used a capacity count and is
retained as a superseded result. Target002 corrects only this callback; its
checks cover 512 bytes, a switch to 4096 bytes, and an invalid device.

Target003 also completes the required query sequence in the prepared
`vfs_init_io_attributes` (`bsd/vfs/vfs_subr.c`, lines 4519–4599). That routine
queries read **and write** limits even for a read-only mount and returns any
query error immediately. The four write-limit queries therefore return zero,
leaving its existing default limits in place; the one-byte segment alignment
reports that the CPU-copy destination has no further address alignment rule.
These are metadata queries, not write requests. `DKIOCISWRITABLE=0` and all
actual write callbacks still reject writes. The host fixture checks the exact
twelve required queries, including their 32-bit versus 64-bit output widths.

Strategy reads use `buf_map`, call the real transport, then unmap and complete
exactly once. EOF and partial end-of-media reads retain the correct residual.
Invalid offsets, multiplication overflow, misalignment, mapping errors and
transport errors are returned. An error never reports the whole buffer as
successful. Write opens, block writes, raw writes, and supported mutating disk
ioctl names return `EROFS`; unknown commands return `ENOTTY`. No write transport
function exists. Querying a formatted block medium does not assert an APFS
filesystem or a decryptable encrypted volume.

Transport requests are serialized with an XNU mutex. Raw character reads use
a private 512-byte stack buffer and release that mutex before `uiomove`, so a
user page fault can read from the same root device without recursively holding
the transport lock. The block callback releases the mutex before `buf_biodone`.

## Actual source and target build

`source-pins.json` identifies the untouched prepared source. The exact C
compile recipe was `bsd/DEVELOPMENT/memdev.o.json`, SHA-256
`23d80186e85e8d1ef11675144df81ed1822e477bd2eb8792e68f54caec82ad9b`.
The C++ recipe was `iokit/DEVELOPMENT/IOKitBSDInit.cpo.json`, SHA-256
`e32237d62467f47155bdaf9d168c040c6ba8becfc327c51f8a22e3c3d356cf6e`.
Both recipes ran from their actual original build working directories, with
only the owned source/output paths, package include directory and enable guard
changed. Original source, recipe and object pins were unchanged afterward.
There was no full kernel link or guest launch by this package.

The real target compilation produced:

| Use | Object SHA-256 |
|---|---|
| Add `target003/route_a_tb371fc_ufs_bsd.o` | `6cfc521a4c0c96a68869b4e9856a0b923e541a827e096046d659928cc1cb1ffc` |
| Replace `iokit/DEVELOPMENT/IOKitBSDInit.cpo` | `ee531f763bb13e01a3f90ffefbd3ac722bbca880fac0fdd6e20cf753889d610d` |

Do not replace `memdev.o`: it supplied the C recipe only. The complete target
receipt for the preserved C++ object is retained remotely in the owned
`xnu-ufs-bsd-11e/target001` directory; its SHA-256 is
`db18dd056f01f4a4853fccd38c3516187a5749dc4f0d63355f739deb7754d659`.
The final corrected C receipt is `target003/report.json`, SHA-256
`905bcb668d630c3824e0e96f24eb65005dd16129ccee5d5a5b4ad590b47b2df9`.
Its frozen source is `target003/inputs/source/route_a_tb371fc_ufs_bsd.c`,
SHA-256 `28a9997f23ed73219753a407adc6fa17f69ff0a74b05759f7bc8ed731277e600`.
All attempts preserve the original prepared inputs and old target001/002 files.
`target001-summary.json` reports the object and source pins plus the real
compiler diagnostics; `target003-summary.json` identifies the corrected C
object and unchanged C++ object. Warnings were not suppressed. They include existing
header/unsafe-buffer diagnostics and the hook's generic formatted-IOLog warning;
the new C file has no non-header-shadow diagnostic.

## Focused host checks

`tests/test_ufs_bsd.c` compiles the exact front-end C with host callbacks in
`ufs_bsd_test_shim.h`. This is a semantics test, not an XNU ABI or hardware
execution claim. The independent target compile above checks the real headers.
The final host run passed 115 assertions for selection, lifecycle rollback, capacity,
512/4096 addressing, EOF/residuals, errors, read-only behavior and raw-user-copy
lock release. The disabled source compiled with no defined global symbols.

Run from a fresh, caller-owned output directory:

```sh
cc -std=gnu11 -O2 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
  -I include -I tests tests/test_ufs_bsd.c -o "$FRONTEND_TEST_OUT/test_ufs_bsd"
ASAN_OPTIONS=detect_leaks=0 "$FRONTEND_TEST_OUT/test_ufs_bsd"
cc -std=gnu11 -O2 -Wall -Wextra -Werror -c source/route_a_tb371fc_ufs_bsd.c \
  -o "$FRONTEND_TEST_OUT/disabled.o"
nm -g --defined-only "$FRONTEND_TEST_OUT/disabled.o"
```

The local execution environment runs under ptrace, which made LeakSanitizer
fail during process shutdown. The final run retained AddressSanitizer and
UndefinedBehaviorSanitizer with leak detection explicitly disabled. No
LeakSanitizer success is claimed. The one initial host-only signedness warning
was corrected in the test shim. The final host003 result tests the same corrected
C bytes as target003; the earlier host001/002 and target001/002 results remain
preserved. The independent review in `reviews/target002-readonly-review.json`
is pinned to target002; it is not presented as a review of the later query delta.

Actual UFS/APFS root mounting and userspace remain the root integration's next
guest validation. Host callback data is never used by the target driver.
