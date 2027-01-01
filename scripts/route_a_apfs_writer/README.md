# APFS writer allocation and empty document-index repair

This patch fixes two on-disk contracts in `libdmg-apfs` commit
`66c4edaf50d24a5a94ed3a04bd5b421b8b4da330`. It preserves the previously qualified
tar root-directory metadata patch, whose SHA-256 is
`2e54e85df75add1c1a3f148bef1fdde52d8e8c6aa00565083387f37de6caf950`.

The new writer was compiled and exercised on disposable images. Its SHA-256 is
`ca87212597f6f3f69b103ec7786f6b9c8e7831645308cce63730bc750e1de9b3`.
The bounded image readback completed 104 assertions across 69 commands, with no
failures or changed tool inputs. No guest, original media write, cryptographic
test, signing operation, or key operation was performed by this fixture.

## Allocation contract

The original small root had a correct current allocation count of 14 blocks:
nine file-data blocks and five volume metadata blocks. Its cumulative counters
were 18 allocated and four freed, incorrectly including metadata. The original
APFS consumer uses their difference as user data, then adds the separately
counted tree and object-map blocks. That caused the observed `14 != 19` warning.

The patch keeps `apfs_fs_alloc_count` as the total current volume allocation.
Only data allocations increment `apfs_total_blocks_alloced`. A new data-free
entry point increments `apfs_total_blocks_freed` only when the last physical
reference is actually released. It is used at the two extent-release sites and
the snapshot extent-merge release site; metadata free paths retain the existing
space-manager behavior. Snapshots and hard links do not prematurely free data.

The verifier now compares the cumulative difference with the actual physical
data extents collected from the live volume and snapshots. A newly created image
from the old writer reproduces the old verifier's false acceptance; the patched
verifier rejects its inconsistent data counters.

This agrees with the primary [Apple File System Reference, page 56](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf):
the cumulative counters are monotonic and equal when the volume has no files.
The independent original-consumer summary records the pinned function bytes and
the specific APSB accesses that establish the same data-versus-metadata contract.

## Empty document-ID index

The original consumer compares `apfs_doc_id_index_xid` with the volume's expected
transaction. In the ordinary live-volume path that expected value is the APSB
object transaction ID. A role-0 volume does not need an invented document-ID tree
to represent an empty index.

Before committing a volume or copying a snapshot superblock, the writer scans
the actual inode records. It updates the empty-index transaction only when no
inode has a `DOCUMENT_ID` extended field and the current/previous tree OIDs,
tree type, flags, and fixup cursor are all zero. If an inode carries such a field,
the absent index remains explicitly stale with XID zero. This also covers a
field imported after an earlier flush in the same transaction. Unknown or
existing index states are preserved, and malformed inode records reject the
commit. This is empty-index maintenance, not a nonempty document-index builder.

The snapshot-copy path uses the same check so the snapshot's saved superblock
does not retain an earlier empty-index XID.

## Actual readback results

| Case | Allocated | Freed | Current data blocks | Result |
|---|---:|---:|---:|---|
| Empty volume and metadata-only change | 0 | 0 | 0 | Passed |
| Two files, five data blocks | 5 | 0 | 5 | Passed |
| Snapshot retains replaced data | 6 | 0 | 6 | Passed |
| Last live reference removed, snapshot remains | 6 | 1 | 5 | Passed |
| Last snapshot removed | 6 | 6 | 0 | Passed |
| 181 tar files in a multi-node tree | 182 | 0 | 182 | Passed |
| All tar files removed | 182 | 182 | 0 | Passed |

The multi-node case has 17 catalog nodes, three extent-reference nodes, one
object-map node and one snapshot-metadata node, plus the object-map header:
23 metadata blocks. Its actual `fs_alloc_count` is 205, equal to 182 + 23.
The result therefore does not depend on adding a fixed five-block correction.

The fixture also checks snapshot content, updated hard-link content, selected tar
file bytes, tar root ownership/mode, imported document IDs, all five unsupported
index-state fields, and rejection of a malformed inode without replacing the
last valid checkpoint. Raw superblock reads independently verify the fields
reported by the small library inspection helper.

## New minimal root for original-consumer verification

A separate 64 MiB image was created with the same original owned payload tar:
`/dev` and `/sbin` mode 0755, `/tmp` mode 1777, and the exact 33,161-byte
`/sbin/launchd` (mode 0755, UID/GID zero). The launchd SHA-256 remains
`766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b`.

The new image SHA-256 is
`28b0b5ee2b5e841645bedfad9ffe440aa10b1d0b60b641dd1d46a5f3de9e3a74`.
Readback retains `fs_alloc_count=14` and transaction 3. The cumulative data
counters become 9 allocated / 0 freed; the empty document-index XID becomes 3.
The fresh volume UUID is recorded in the evidence. The old root is unchanged.
This package does not claim the new image has been guest-validated; the original
consumer run is owned by the main integration thread.

## Applying and reproducing

Apply `patches/apfs-data-accounting-docid.patch` to an isolated copy of the fixed
upstream source. Apply the separate tar-root metadata patch as well if it is not
already present. This patch does not touch `tar.c`. `manifest.json` records all
six source preimages and postimages and the inherited tar source hash.

`patches/untar-keep-metadata.patch` is only for `make_full_root.py` (`scripts/route_a_tb371fc_hw_loader`). With
`APFS_UNTAR_KEEP=1` in the environment, `untar` gives a regular file the owner, mode, flags, times and attributes of the
regular file it replaces. Without the variable nothing changes.

Build the patched tool using the upstream Makefile in a fresh build directory.
The exact qualified build receipt is included: it compiled five changed C units
against the fixed headers and replaced those members in the already qualified
tar-patched archive. It reused the unchanged application object. The header delta
adds declarations and does not change structure layout.

Compile `tests/writer_probe.c` against those same patched headers and archive,
using the build's existing include definitions and libraries (`json-c` and zlib
on the tested host). Then run:

```sh
python3 tests/test_writer_accounting.py \
  --tool /fresh/build/apfs-tool \
  --baseline /preserved/tar-patched-old/apfs-tool \
  --probe /fresh/build/writer-probe \
  --out /fresh/scratch/accounting-readback
```

The output directory must not exist. The fixture creates only disposable images
there. The baseline is used only to create and read a fresh regression image;
there is no original-media argument.

Earlier local dependency and quote-local-header build failures are preserved in
the private working scope. A minimal-root preflight initially omitted `/tmp`
from its expected member list and rejected before creating output; the actual
original tar membership was then preserved exactly. These failures were not
reclassified as runtime or filesystem failures.

## Package contents and limits

`evidence/` contains the actual build receipt and compact readback/consumer/root
summaries. Full raw fixture output remains in the owned working scope, identified
by its receipt hash. No Apple binary, original root image, private boot argument,
or key is included. `LICENSE.upstream` preserves the fixed project's GPLv3
license; the patch is a modification of that project.

## Subsequent integration record

The text above and the original evidence retain the scope of publication01:
the writer's own fixture ran only on disposable host images. The complete
original README is preserved byte-for-byte in
[evidence/publication01-README.md](evidence/publication01-README.md).
`package-files.json` remains the historical publication01 index, including the
hash of that original README; it is not a regenerated index for this later
documentation addition. [integration.json](integration.json) records the exact
original files and the added prerequisite patch.

The prerequisite is now included at
[patches/apfs-tar-root-metadata.patch](patches/apfs-tar-root-metadata.patch),
SHA-256 `2e54e85df75add1c1a3f148bef1fdde52d8e8c6aa00565083387f37de6caf950`.
Start from pristine upstream commit
`66c4edaf50d24a5a94ed3a04bd5b421b8b4da330`; apply this tar-root patch first,
then [apfs-data-accounting-docid.patch](patches/apfs-data-accounting-docid.patch).
The first patch changes only `apfs/tar.c`, from
`3543298f7455e00737f5a6819fab19426f7b058f7d534ccdb4fd0121d6b8dfb3` to
`0ffb9da8f55e4ec9d542ecfdc2ac7b3768ad2de850213316c18e12e1fa6e6a41`.
The second changes the six files already pinned in `manifest.json` and does
not touch `tar.c`. This is the source combination used by writer03. The upstream
source and build dependencies remain external inputs; no binary is included.

After the host package was frozen, the main integration thread booted the
new small root through UFS and the unchanged original APFS provider in b010.
The [runtime record](../../docs/route-a-tb371fc-owner-manifest.md) and
[unchanged b010 proof](../../docs/evidence/route-a-tb371fc-owner-manifest-b010.json)
record successful mount/root authorization, actual owned EL0 PID 1, twelve
captured syscall returns and 27 serial heartbeat lines. Relative to b009,
the allocation-mismatch, document-index-rebuild and stale-index warning counts
each fell from one to zero. The preserved b009 root image was not modified;
the original APFS provider and init payload were unchanged in b010. This later
consumer check applies to the specific 64 MiB image;
general APFS writer correctness and complete Apple userspace remain unqualified.
