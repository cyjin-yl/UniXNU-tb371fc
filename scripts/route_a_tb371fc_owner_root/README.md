# Fixed TB371FC owner-root build CLI

`../build_route_a_tb371fc_owner_root.py` makes the previously executed
development build's inputs explicit. It compiles and links the pinned UFS
owner-root implementation with an existing signed policy and an independently
supplied public trust anchor. **The default is `audit`.** Selecting `trust`
requires an explicit argument and retains the original Apple root-authentication
ioctl and the existing development-only owner gate.

`--manifest-source embedded` remains the default. The explicit `firmware`
mode compiles the separately pinned firmware-reader source and embeds only the
independent public key. It requires an `OwnerRootManifest` boot payload and
has no embedded-manifest fallback. Manifest source and owner trust mode are
independent choices; selecting `firmware` does not enable `trust`.

The initial package handoff performed static source review only; its archived
`source-review.json` retains that scope. Parent integration subsequently ran
this CLI with its default `audit` mode: all six compile commands and the native
link returned zero, with the fixed inputs unchanged. The
[public CLI build receipt](../../docs/evidence/route-a-tb371fc-owner-build-cli.json)
records that separate execution. It does not claim a guest run of the audit
image. The [historical build evidence](historical-build.json) continues to bind
the earlier `native-owner002` build. Its later independent UFS-root PID 1
result is documented in the [b008 runtime record](../../docs/route-a-tb371fc-owned-ufs-root.md).


The firmware CLI increment has eleven ordinary Python argument and planning
checks. Its separate [source review](firmware-source-review.json) and
[historical firmware build](historical-firmware-build.json) retain their
original scope. The latter binds private `native-owner003`; it does not claim
a build or guest run of this public CLI revision.

Parent integration subsequently executed this public revision with
`--manifest-source firmware` and no `--mode` argument. The separate
[default-audit firmware build receipt](../../docs/evidence/route-a-tb371fc-owner-firmware-build-cli.json)
records six successful compile commands and a successful native link, with the
actual trust global zero in `S_ZEROFILL`. Only the independent key is embedded;
the manifest symbols and fallback are absent. That audit image was not booted.
The [b009/b010 firmware-manifest runtime record](../../docs/route-a-tb371fc-owner-manifest.md)
documents separate executions of the previously built explicit-trust native:
524,832-byte private manifest copies, actual UFS-root PID 1 and 29/27 heartbeat
lines. The original Apple root-authentication error remains recorded.
The exact already-executed post-run verifiers are preserved as
[seal_b009.py](seal_b009.py) and [seal_b010.py](seal_b010.py). They require the
fixed saved run/input layout and do not execute a guest; their names do not
denote an Apple root-sealing operation. The runtime record also retains the
initial b009 pointer-comparison refusal and its subsequent correction.

## Deliberately fixed inputs

This fixed CLI accepts one reviewed fixture, not arbitrary root images,
policies or trust anchors. Input paths are parameters; the required content
hashes remain fixed. A different fixture requires a separately reviewed pin
update. There is no skip-validation option, automatic key discovery, private
key argument, image-signing path or receipt-generation path.

The fixed fixture has a 67,108,864-byte image, 16,384 authenticated 4096-byte
blocks, a 524,832-byte policy envelope and a separately supplied 395-byte
RSA-3072 public key. The CLI checks the existing verification receipt against
its exact SHA-256 as well as its recorded image/key identities, geometry and
qualification fields. It does not accept a different JSON document merely
because that document says verification succeeded. It does not read the root
image or perform fresh signature/block verification itself.

Only fingerprints and source are published here. The policy envelope,
public-key bytes, private keys, image, compiler outputs and original-provider
binaries are not part of this package. The public key is always a separate
required input; it is never selected from the manifest or the disk.

## Arguments

| Argument | Required input / behavior |
| --- | --- |
| `--baseline-stage` | The external, fixed `native-iostorage002` stage. It must retain `prepare-report.json`, `provider.o`, `inputs/include/` and the complete `link/` receipts and native. |
| `--prepared-build-root` | The existing prepared kernel-build root containing `build/xnu/` and the same prepared XNU source referenced by the two pinned compile recipes. |
| `--verified-root-source` | External VerifiedRoot source at commit `974f043d0c71ba2e60331483a41c6c6d35274ee3`; the header, parser and XNU crypto adapter are individually pinned. |
| `--owner-policy` | The existing fixed signed manifest envelope. |
| `--trusted-public-key` | The independently supplied, fixed public trust anchor. This is not a PEM private key and is not extracted from another input. |
| `--verification-receipt` | The exact existing C signature-and-block-verification receipt. |
| `--output` | A fresh directory whose parent already exists, outside input trees and Git worktrees. Existing paths and dangling symlinks are rejected. |
| `--source-package` | Optional override for this pinned source/include package; defaults to the sibling `route_a_tb371fc_owner_root` directory. |
| `--common-scripts` | Optional override for the pinned Route A support scripts; defaults to the build CLI's directory. |
| `--mode audit\|trust` | Defaults to `audit`. `trust` must be selected explicitly. |
| `--manifest-source embedded\|firmware` | Defaults to `embedded`. `firmware` embeds only the independent key and requires the separately supplied `OwnerRootManifest` at boot. |

For a build, first set these variables to the already
available, reviewed inputs and to a fresh output location. The following is
an invocation example, not a record of a run performed for this package:

```sh
python3 -B scripts/build_route_a_tb371fc_owner_root.py \
  --baseline-stage "$OWNER_NATIVE_IOSTORAGE_STAGE" \
  --prepared-build-root "$OWNER_PREPARED_KERNEL_BUILD" \
  --verified-root-source "$OWNER_VERIFIED_ROOT_SOURCE" \
  --owner-policy "$OWNER_SIGNED_POLICY" \
  --trusted-public-key "$OWNER_PUBLIC_TRUST_ANCHOR" \
  --verification-receipt "$OWNER_PRIOR_VERIFICATION_RECEIPT" \
  --output "$OWNER_FRESH_BUILD_OUTPUT"
```

Add `--mode trust` only when that development build mode is intended. Both
modes set `XNU_OWNER_ROOT_AUDIT=1`; `audit` keeps
`XNU_OWNER_ROOT_TRUST=0`, and explicit `trust` selects `1`. Each replaces the
unique existing `=0` token in the actual BSD compile recipe rather than
appending a conflicting definition. The firmware source selection adds
`XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD=1` to the five C/C++ commands, exactly
as in the separately recorded firmware build. Any pre-existing definition of
that feature is rejected rather than stacked or silently overridden. The
embedded profile adds no manifest feature definition and keeps its original
verified-reader source bytes.

To build the firmware variant, add `--manifest-source firmware` to the example.
The fixed `--owner-policy`, independent `--trusted-public-key` and prior
`--verification-receipt` remain required and pinned. In that mode the policy
is a receipt/transport identity input, not a linked data object. No policy file
is copied into the compilation snapshot, and the generated assembly has only
the public key. At boot, pass the same fixed policy through the entry probe's
separate `--owner-root-manifest` option, together with native TB371FC and an
explicit read-only UFS LUN0, without a RAMDisk. The build CLI does not launch
that probe or authenticate the policy itself.

The frozen compile/link receipts contain absolute paths to their original
inputs. This version does not silently rebase those paths or invent equivalent
receipts. Those referenced inputs must remain available at their recorded
locations. Selecting another directory does not make a different build tree
or a relocated receipt valid. Output/debug paths also change, so byte equality
with the historical linked native is not claimed.

## Preserved build and security contracts

Preflight pins the baseline native and receipts, the source package, upstream
VerifiedRoot files, both compile recipes, the prepared source, baseline include
snapshot, policy, independent public key, existing verification receipt and
support modules before creating an output directory. It checks resolved and
lexical output placement against protected input roots and rejects Git
worktree output. Original inputs remain read-only; compilation uses an owned
source snapshot and owned output/dependency/map files.

The existing UFS provider and the selected verified-read source are copied
unchanged. Embedded uses the original `source/route_a_tb371fc_ufs_verified.cpp`;
firmware uses `source/firmware/route_a_tb371fc_ufs_verified.cpp`, whose bytes
exactly match the executed `native-owner003` source. Its firmware branch reads
the precise 16-byte device-tree range, checks manifest geometry against UFS
capacity, validates the 16 KiB reservation within boot memory, and completes a
private `IOMalloc`/`ml_nofault_copy` snapshot before calling the real `vr_open`.
No failure path selects the embedded branch. The key remains native immutable
data. These are source contracts and historical build facts, not a new runtime
qualification of this CLI.

The prepared `bsd_init.c` receives the same single-expression adjustment used
by the historical build: the mounted device must equal `rootdev` before the
existing owner query can authorize it. The original
`VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH, ...)` call remains in the pinned
source and its original order. This build does not substitute an Apple
authorization result or edit the Apple APFS provider.

The compiled path uses the unchanged VerifiedRoot parser and XNU RSA adapter.
The native UFS integration retains authenticated per-request snapshots, real
volume/device/media checks and sticky integrity failure behavior. Those are
pinned source contracts here, not new cryptographic or runtime test results.
The original BSD and UFS transport objects stay in the baseline filelist;
only the IOStorage provider and `bsd_init.o` are replaced, and the verified
reader, parser, crypto adapter and policy objects are added.

Every new target object must use ordinary ARM64 and have no early static
constructor. The provider must retain the exact nine family imports. At link
completion, all prior native symbol definitions, binding kinds and section
shapes must remain. Required real owner/parser/crypto symbols must be uniquely
defined. All embedded policy inputs must match their supplied bytes in regular
`__TEXT,__const` data, with one `__TEXT` segment whose maximum and initial
protections are read-only and non-executable. Policy extents must remain
inside that section and the linked file. In embedded mode the manifest's end
symbol is checked as part of the same constant-data contract. In firmware mode
only the key is checked as embedded data, and both embedded-manifest symbols
must be absent from the linked native. The original manifest-plus-key extent
assumption is not applied to the key-only object.

## Output and interpretation

A completed invocation writes compiler/link logs, object metadata,
the exact owned input snapshot, a filelist, link plan, linked native and
`report.json`. Failures retain their logs and a failed report once output
creation has begun. Preflight failures occur before output creation.

The report schema is `route-a-tb371fc-owner-root-portable-v1`. Successful link
status remains `linked-pending-fileset-import-binding`, with
`native_bootable=false`, `kernel_executed=false` and
`requires_fileset_import_binding=true`. The linked image still contains the
reviewed IOStorage import tokens; the separate strict fileset binder and
runtime observer own the next stages. A successful link is not root mounting,
root authentication, PID 1, Apple userspace or physical hardware qualification.

Reports identify `manifest_source` and the exact `embedded_policy_inputs`.
Firmware additionally records `requires_manifest_firmware_payload`, the fixed
transport geometry, `independent_public_key_only_embedded=true` and
`manifest_embedded_fallback_present=false` only after the linked symbols have
been checked. Those fields describe the built input contract, not an
authentication result. Build execution qualification of this new CLI revision
is supplied separately by the default-audit firmware build receipt linked
above; its ordinary Python planning tests alone do not establish it. Different
inputs or modes still require their own qualification, and the actual audit
build does not claim a guest run.

## Provenance and licenses

The source pins are in [source-pins.json](source-pins.json). The unchanged
VerifiedRoot files are external build inputs from
[UniXNU/VerifiedRoot](https://github.com/UniXNU/VerifiedRoot/tree/974f043d0c71ba2e60331483a41c6c6d35274ee3).
The existing owner-volume/media query design was reviewed against
[UniXNU/VirtioMmioBlock](https://github.com/UniXNU/VirtioMmioBlock/tree/4e1013eb8c45077b57f8d38d61b389fe899ea1c3).
The latter is attribution for that component contract; this package uses the
native UFS transport, not the VirtIO transport.

Both upstream components carry BSD-2-Clause-Patent. Their exact notices are
preserved in [VerifiedRoot's license](licenses/VerifiedRoot.BSD-2-Clause-Patent.txt)
and [VirtioMmioBlock's license](licenses/VirtioMmioBlock.BSD-2-Clause-Patent.txt),
including the existing ArmVirtPlatform contributor attribution in the latter.
The UFS adaptation source retains its MIT SPDX headers. See [NOTICE](NOTICE)
for the division between unchanged upstream sources and this adaptation.

## Large firmware manifest evidence

The [b012 runtime qualification](../../docs/route-a-tb371fc-large-owner-manifest.md) extends the historical external-manifest experiment to a 24 GiB owned-init LUN and a 201,327,136-byte envelope. The existing firmware native input and 896 MiB profile completed real copy/authentication, APFS root and actual PID 1 EL0 returns. `seal_b012.py` requires the separately frozen preflight SHA and hashes the full logical image with bounded memory. This preserves the builder fixed-input and audit-default policy.
