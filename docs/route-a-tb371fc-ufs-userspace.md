# TB371FC: RAMDisk PID 1 and UFS APFS root progress

**Later result:** [Run b008](route-a-tb371fc-owned-ufs-root.md) subsequently reached the owned Darwin init as PID 1 through an authenticated UFS root and produced 30 heartbeat lines. The b004–b007 observations and initial compilation records below retain their original historical scope.

Two different milestones have been observed on the QEMU `tb371fc` machine.
Run `b004` mounted the owned APFS RAMDisk and executed the project's static
`/sbin/launchd` as PID 1. Run `b007` mounted that owned filesystem through the
real native UFS transport and retained IOStorageFamily, then stopped at the
kernel's root-authentication check. The UFS run has not reached PID 1.

These are diagnostic executions of an ordinary ARM64 fileset with synthetic
firmware inputs. They do not establish a physical-tablet boot, a complete
Apple userspace, SMP operation, or a qualified firmware/UEFI handoff. The
[public evidence summary](evidence/route-a-tb371fc-ufs-userspace.json) records
the exact input and receipt hashes without redistributing original binaries,
register dumps, private paths, or disk contents.

## Observed progression

| Run | Root path | Verified observation | Remaining boundary |
| --- | --- | --- | --- |
| `b004` | 64 MiB owned APFS RAMDisk, `md0` | APFS mount returned zero; the owned executable reached EL0, opened its console, returned PID 1 and completed two writes | This run did not exercise a UFS root. No heartbeat was captured. |
| `b005` | Read-only UFS LUN0 through the original C BSD front end | `RouteATb371fcUfsOpen` and `RouteATb371fcUfsBsdRoot` returned zero; `ufs0` was selected | APFS could not find a corresponding IOMedia and returned `ENOENT` (2); `vfs_mountroot` returned 19. |
| `b006` | UFS plus the first real IOStorage provider | `RouteATb371fcUfsBlockPublish` returned zero and a non-null service | An empty matching result was incorrectly returned as `ENOMEM` (12); zero provider reads had occurred. |
| `b007` | UFS plus the provider's matching-retry revision | The real media was selected as `disk0`; retained APFS mountroot and `vfs_mountroot` both returned zero | Root authentication rejected the mounted volume before userspace execution. |

All four processes were stopped and reaped. Their receipts preserve the
input-recheck result, and the observers record no guest-byte modification.
This archive consumes those existing runs; it does not rerun a guest or
re-hash unrelated original media.

## RAMDisk execution: what `b004` proves

The dedicated `b004-owned-init-proof.json` has status
`actual-el0-and-pid1-verified`. Its return observations belong to the actual
owned executable: `open` (syscall 5) returned file descriptor 0, `getpid`
(syscall 20) returned 1, and two `write` calls (syscall 4) returned 30 and
17 bytes. The observed EL0 code was checked against the pinned executable.
The normal kernel exec path and real syscalls supplied these observations.
The program at `/sbin/launchd` is a project-authored static test init, not
Apple's launchd.

The RAMDisk image is 67,108,864 bytes, with SHA-256
`9c4dba817eacf17e088ffe2c574f955517f4294b68f093200d8d359ab1a25388`.
The executable's SHA-256 is
`766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b`.
`b004` used an instruction-clock setting of 1 ns; its timing is not a
performance measurement. The captured GENI counters report zero TX and RX
errors. No heartbeat is asserted for this TB371FC run.

The generic runtime report remains `status: failed`, with
`debugger-snapshot-incomplete` and its broad qualification flags unset. That
report was not rewritten to claim a successful complete boot. The separate
owned-init proof supports the narrower PID 1 result above; readers must not
treat either document as a substitute for the other.

## UFS transport and genuine IOMedia

Runs `b005` through `b007` attached the same owned image as a read-only raw
device on `ufs0`, LUN 0, with 4096-byte native blocks and 16,384 blocks.
Their firmware payload list contains a trust cache and no RAMDisk. The QEMU
binary was the pinned `full19` build, SHA-256
`a8122d00b3148e967674a816f71ea55faf1c7fd024f3f327f45af35b7b10b3eb`,
with a 512 MiB machine and an instruction-clock setting of 4 ns. This is
one owned LUN, not an original six-LUN Android-media qualification.

The [transport source and build contract](../scripts/route_a_tb371fc_ufs/README.md)
describe cold clock/PHY/UIC initialization and the NativeUfs queue path.
The [cold SMMU qualification](route-a-sm8250-cold-ufs.md) separately records
the SM8250 geometry and address-width adaptations. Both stream IDs `0xe0`
and `0x4e0` are installed and read back; the modeled UFS transactions use
`0xe0`. Configuration of `0x4e0` is not evidence of DMA on that stream.

`b005` demonstrated why a BSD block device alone was insufficient for the
retained APFS implementation: its log explicitly reported a missing
IOMedia. The subsequent
[IOStorage provider](../scripts/route_a_tb371fc_ufs/README-iokit-provider.md)
is a real `IOBlockStorageDevice` subclass. It lets the retained family's
driver and BSD client publish their actual media and BSD properties. The
input alias `ufs0` does not rename the resulting device: in `b007`, the
whole media was `disk0`, major 1, minor 0. APFS subsequently reported its
container and volume as `disk1` and `disk1s1`.

The [original-provider ABI audit](../scripts/route_a_iostorage_abi/README.md)
binds the eight family methods and the real parent vtable. Its 193 words
include two header words, 190 function slots and the final zero vcall
offset. The initial `target003` object remains a historical compile result;
it is not relabeled as either later linked native input.

In `b006`, publication succeeded, but `getMatchingServices` returned a
legitimate empty result before asynchronous matching produced the media.
The first provider mapped that null iterator to `ENOMEM`. The
[matching-retry evidence](evidence/route-a-tb371fc-iostorage/matching-retry-summary.json)
records the narrow correction: a null iterator produces `EAGAIN`, while a
failed matching-dictionary allocation still produces `ENOMEM`. The existing
bound of 300 sleeps of 100 ms remains. The selected root path does not fall
back to a different device.

## `b007`: successful mount, rejected root authentication

The matched return observations show `RouteATb371fcUfsIokitRoot = 0`, a
non-null IOMedia, `IOFindBSDRoot = 0`, retained APFS mountroot = 0 and
`vfs_mountroot = 0`. At the subsequent debugger stop, the actual counters
recorded 53 transport reads, 200,192 bytes and 53 provider reads with zero
provider read failures. The transport and provider error globals were both
zero. These counters describe the captured interval, not an exhaustive
filesystem or storage test.

The serial log also preserves the next unsatisfied contract. APFS could not
retrieve `system-volume-auth-blob` from the device tree, reported missing
root-snapshot input and a null authentication payload, completed the mount,
and stated that root-hash authentication was required. The stopped kernel
provided the panic format:

```text
rootvp not authenticated after mounting @%s:%d
```

Mount completion and root authorization are separate results. No UFS-root
`bsdinit_task`, exec, console-open or PID 1 result is claimed by this run.
The image also emitted filesystem-accounting and stale document-index
warnings, retained in the serial-log receipt; mount success does not certify
general APFS image correctness. Separate owner-signed root work is outside
these four runtime receipts. No later native build or planned authentication
path is credited here as a successful guest boot or Apple authorization.

## Source gate and version accounting

`route-a-integration-gate002` completed with return code zero for
`check_repository.py`, `check_catalog.py` and `check_route_a.py`. The last
command ran 885 tests with 12 skips and no failures or errors. The repository
check reported 454 source/license files matching their manifest. This is a
source and host-test gate; it does not close the runtime root-authentication
boundary.

At this documentation review, the integration repository's HEAD was
`6c10a26ebf09581c0da2bd37b5807ed7266f0b90`, with committed tree
`21957b95b433ba362b3e93f8aee6044ddf2ec7a5` and uncommitted integration work.
Those Git identities are review-base metadata, not a claim that the
runtime inputs or gate are exactly that committed tree. The evidence JSON
records each run's native, emitted fileset, QEMU and receipt hashes, plus
the observed source-file hashes. It preserves every generic failure status
and keeps build, host-test, filesystem-mount and userspace claims distinct.
