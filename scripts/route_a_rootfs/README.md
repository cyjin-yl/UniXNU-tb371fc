# Original APFS root export

This directory builds a read-only exporter for the pinned iPadOS 27.0.1
24A446 media. It keeps complete original media, logical file bytes, and raw
filesystem metadata as separate artifacts. It does not convert Mach-O code,
mount an image, install a trust cache, or claim that an Apple userspace booted.

## Build from the pinned sources

`sources.json` fixes the Go toolchain and both dependency archives by complete
SHA-256. Download those exact archives to a source directory, then use a new
output directory outside that directory and outside the repository:

```sh
python3 scripts/route_a_rootfs/build.py \
  --go-archive /absolute/sources/go1.27.4.linux-amd64.tar.gz \
  --ipsw-archive /absolute/sources/ipsw-v3.1.750.tar.gz \
  --apfs-archive /absolute/sources/go-apfs-v1.0.32.tar.gz \
  --output /absolute/work/rootfs-build
```

The builder extracts its own toolchain, dependency trees and caches, applies
the two reader patches with zero fuzz, and checks every production overlay
against the actual qualified source hashes. Go runs with one worker and a
1536 MiB heap target. Module checksums must already exist in the two pinned
upstream `go.sum` files; the build uses `-mod=readonly`. `--stage-only` stops
before compiling or testing and records that limited result explicitly.
`--module-proxy` can select an existing local module mirror before the HTTPS
proxy without accepting new checksums. The builder uses `GODEBUG=goindex=0`
to bypass Go's optional module index cache on the mounted workspace, while
retaining the same source loading, checksums and read-only module policy.

The zlib-resource patch extends the earlier, separately preserved reader used
for the original launchd extraction. It now validates a bounded resource
table and lazily decodes requested 64 KiB chunks, with at most 128 cached
chunks. It does not allocate a logical file's entire decoded size. The same
64 GiB logical-size bound used by the other resource readers also bounds its
table at 2^20 entries. Per-block geometry, exact output size and zlib checksum
checks remain active. The patch is applied to the pristine pinned archive;
historical prepared reader hashes are not presented as upstream hashes.
Upstream license files remain in the extracted sources.

## Obtain and verify one original component

The fetch helper reads the ZIP directory and the selected member by
HTTPS ranges. It requires an exact device, build variant, component and outer
archive size. This matters because the same device also has a recovery
identity with a different OS image.

```sh
python3 scripts/route_a_rootfs/fetch_member.py \
  --url "$ORIGINAL_IPSW_URL" --archive-bytes 11654176243 \
  --build-manifest /absolute/original/BuildManifest.plist \
  --device j820ap --variant 'Customer Erase Install (IPSW)' \
  --component OS --output /absolute/work/original-os \
  --digest-domain aea-plaintext \
  --reader /absolute/work/rootfs-build/route-a-rootfs \
  --reader-sha256 "$ROOTFS_READER_SHA256" \
  --decoded-output /absolute/work/original-os-plaintext \
  --max-decoded-bytes 10737418240 --max-source-read-bytes 68719476736
```

Use `Cryptex1,SystemOS` or `Cryptex1,AppOS` to select those distinct components.
Stored and raw-DEFLATE ZIP members are supported. The latter are decompressed
in bounded chunks, require an exact end of stream and declared output length,
and reject trailing compressed bytes. The receipt separately records the ZIP
compressed-byte SHA-256 and the recovered original-member SHA-256. The complete
recovered member must match the ZIP size and CRC in every mode; ZIP compression
does not change the BuildManifest digest domain.

The BuildManifest SHA-384 domain is explicit: `member` is the default
for a component whose digest covers the ZIP member, while `aea-plaintext`
requires a pinned authenticated reader and compares the entire authenticated
plaintext. A filename suffix never selects or relaxes that contract.

For the original OS AEA, its ciphertext matches the ZIP CRC but its
BuildManifest digest covers the full 9,613,344,768-byte plaintext. This was
verified against the exact original manifest after authenticated AEA decode.
The initial attempt that compared the ciphertext digest remains a failed
receipt; it is not silently relabelled or discarded.

The plaintext mode currently requires AEA to contain the raw APFS stream
directly. The actual reader receipt must say AEA=true, UDIF=false and
DecodedImageBytes=APFSBytes, with a complete raw artifact whose actual size,
SHA-256 and SHA-384 all agree. An inner decoded container or partial stream
cannot stand in for the full manifest plaintext. Original media is published
only after these checks; decode outputs live in a separate fresh directory.
Media and decode capacity are checked together when they share a filesystem.

The helper also records the exact identity, ranges, immutable HTTP validators,
reader identity and unmodified input generation. It rejects changed range
generations, truncated responses, mismatched ZIP headers and existing output.
Failed media remains a `.partial` artifact and is never labelled verified.
The original BuildManifest is an explicit input, not a claim that its
signature or an Apple root seal was independently authenticated by this helper.

## Inspect, archive, or retain the raw APFS stream

```sh
/absolute/work/rootfs-build/route-a-rootfs \
  --local /absolute/work/original-os/043-68950-668.dmg.aea \
  --mode inspect --max-read-bytes 268435456

/absolute/work/rootfs-build/route-a-rootfs \
  --local /absolute/work/original-os/043-68950-668.dmg.aea \
  --mode archive --output /absolute/work/os-archive \
  --max-output-bytes 68719476736 --max-read-bytes 137438953472

/absolute/work/rootfs-build/route-a-rootfs \
  --local /absolute/work/original-os/043-68950-668.dmg.aea \
  --mode raw-apfs --output /absolute/work/os-raw \
  --max-output-bytes 10737418240 --max-read-bytes 68719476736
```

Every output directory must be fresh and outside the local input directory.
The byte limits are explicit bounds, not a claim that each component has the
same size. Capacity is checked before output creation. Optional `--pem-db`
selects an existing public AEA key database. AEA chunk authentication and the
pinned reader's APFS validation remain active. Reading a sealed-volume flag
does not verify the whole volume seal; the report keeps that claim false.

Archive mode produces:

| Artifact | Contents and restoration contract |
| --- | --- |
| `root.tar` | Logical regular-file bytes, numeric UID/GID and mode, symlinks, hardlink classes, directories, supported special-file metadata, ordinary xattrs, BSD flags and available timestamps. |
| `metadata.tar` | Original inode bytes and extended fields, original flags/protection class, and every original xattr, including compression data and symlink metadata. |
| `entries.jsonl` | Per-path identity, type, content digest, link relation and the corresponding metadata member. |
| `result.json` | Input geometry, limits, completion state, source reads, exact output sizes and digests. |

Compressed regular files in `root.tar` contain their decompressed logical
bytes. Its PAX metadata omits `com.apple.decmpfs`, the compression resource
fork, and `UF_COMPRESSED`, while `metadata.tar` retains those original bytes
and flags. Reapplying compressed-file metadata to the logical bytes would be
incorrect. Raw APFS mode is the path for retaining the exact original
filesystem stream, including its storage representation.

The archive walker never follows an image symlink into the host filesystem.
It rejects dataless files without a source, missing compression metadata,
unknown persistent inode types, directory cycles, excessive depth and PAX
metadata outside the pinned writer's bounds. `--path` selects a bounded subset
and makes `CompleteTree` false. Omit it for a complete volume traversal. Keep
OS and Cryptex archives separate until their actual mount and symlink layout
has been inspected; concatenating them does not establish a complete boot root.

## APFS writer correction

The pinned NSSpiral/libdmg-apfs writer previously ignored the tar root `.`
entry. That lost the original root directory's mode, UID/GID and timestamps
even though child metadata was preserved. Apply
`patches/apfs-tar-root-metadata.patch` to commit
`66c4edaf50d24a5a94ed3a04bd5b421b8b4da330` in a separate writable checkout,
verify the `tar.c` pre/post hashes in `sources.json`, and use that project's
normal build. The patch reuses its existing metadata application and deferred
directory updates. A non-directory root is rejected during the initial read
pass, before any archive entry mutates the target image.

The actual roundtrip used a fresh 64 MiB owned APFS image. The old writer
reproduced six root-only metadata differences; the patched writer preserved
all compared importable metadata, regular-file content, hardlink equivalence,
symlink target and binary xattrs across the five fixture paths. A malformed
root archive left the target image byte-for-byte unchanged. Inode change time
is retained in the sidecar; the writer does not restore it. This is not a
claim that arbitrary filesystem identifiers, allocation layout, compression
layout or a sealed volume can be reconstructed identically from the tar.

## Verification boundary

The exporter was compiled and tested against the pinned real dependencies.
It also extracted the original `/sbin/launchd` and `/usr/lib/dyld` with exact
known hashes and mode 0755, UID/GID 0. The metadata roundtrip uses an actual
APFS filesystem, not only a tar fixture. Python tests additionally exercise
the complete-member and AEA-plaintext digest domains, reader binding, wrong
inner-container rejection, checksum failures and range rejection paths.
The large-resource test crosses the old 64 MiB limit while checking that
construction reads only the table and later reads retain a bounded chunk
cache. Build, extraction, conversion, signature acceptance and guest execution
remain distinct facts.

```sh
python3 -m unittest discover -s scripts/route_a_rootfs -p 'test_*.py' -v
```

The source package contains no Apple executable, original disk image, AEA
key, generated archive or trust-cache binary. See `NOTICE.md` and the linked
evidence in `docs/evidence/route-a-original-root-metadata-20261129.json`.
