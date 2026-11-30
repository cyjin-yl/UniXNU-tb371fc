# TB371FC: authenticated owned UFS root reaches Darwin PID 1

Run `b008` completed the QEMU TB371FC path from cold UFS initialization through
the retained IOStorageFamily and APFS implementations to the project's static
Darwin init at EL0. The observed process opened `/dev/console`, returned PID 1,
completed writes, returned from two `select` calls and continued printing
heartbeats. There was no RAMDisk payload.

The [sealed receipt](evidence/route-a-tb371fc-owned-ufs-root.json) is an
independently checked projection of the actual debugger packets, bounded
memory replies, syscall contexts and serial log. Its source progress and
runtime reports remain unchanged. This establishes the owned test root and
test init on the modeled board; Apple launchd, complete Apple userspace,
physical hardware, SMP and a qualified firmware handoff remain separate work.

## Actual root and storage results

| Observation | Result |
| --- | --- |
| Cold UFS open | Return 0 |
| Real RSA signature and full hash-table parser, `vr_open` | Return 0 |
| Verified UFS provider open | Return 0 |
| Real IOStorage provider publication and root selection | Return 0 |
| Retained APFS mountroot and native `vfs_mountroot` | Both return 0 |
| Original Apple root-authentication ioctl | Errno 80, preserved |
| Independent owner-root authorization | Return 1 |
| Mounted root, selected root and queried media device | All `0x01000002` |
| Actual volume UUID | `AF2058A3-8163-424F-B52E-A31142AC313C` |
| Read-only mount and media | Required and observed |
| Matching media and provider ancestry | One matching media; seven ancestors, including the exact selected whole media and published block provider |

The initial whole media was `disk0`. APFS subsequently selected its actual
volume device. The owner query checks that mounted device against `rootdev`,
then checks the real IOMedia's BSD identity, UUID, write-protection property
and exact provider ancestry. It does not create an alternate IOMedia or
rewrite its properties.

At root authorization there had been 53 UFS read calls, 53 authenticated
4096-byte block observations and 217,088 transported bytes. The final stop
recorded 56 read calls, 62 block verifications and 253,952 bytes. Integrity,
transport and provider-read failure counters were zero. These are observations
of the guest's requested reads, including possible repeated blocks. The
separate host C verifier previously checked all 16,384 blocks of the image.

## Independent owner policy

The [owner-root source package](../scripts/route_a_tb371fc_owner_root/README.md)
binds the unchanged, pinned VerifiedRoot parser and native XNU crypto adapter
to the real UFS transport. The independent RSA-3072 public anchor and signed
manifest are embedded in read-only, non-executable native `__TEXT` constants
for this run. The manifest authenticates the image geometry, UUID, generation
and complete ordered SHA-256 block table. Each requested read is copied from
completed DMA into a private CPU-owned snapshot and checked before exposure
to its caller. A transport or integrity error closes future admission.

The original Apple root-authentication ioctl runs first. Its errno 80 remains
visible in the checkpoint. The existing development owner-root gate accepts
this separately signed, read-only test root after the actual policy and media
checks pass. This is an independent owner policy, not an Apple seal or ticket.
The ordinary build keeps the gate disabled; the public build command defaults
to `audit` and requires explicit `--mode trust` to enable this development
path.

The first embedded-manifest build was rejected because its larger
`__DATA_CONST` segment overlapped a retained component. Moving the pure data
to the existing read-only `__TEXT` constant section fixed the layout; the
original no-overlap check remained unchanged. The failed collection005
receipt is retained. Collection006 passed the same strict emitter and
ordinary loader before `b008` ran. A separate firmware-manifest path being
developed for larger roots is outside this run's qualification.

## Actual userspace evidence

The verifier independently decodes each 268-byte GDB core packet and verifies
the original reply hash. Function returns must match their observed entry
return address, stack pointer and callee-saved registers. At actual EL0 stops,
all 472 bytes of the test init's code must match the pinned executable;
observed SVC instructions and post-SVC PCs must also match.

The 12 successful syscall returns were:

| Sequence | Syscalls and actual results |
| --- | --- |
| Initial console and identity | `open → 0`, `getpid → 1` |
| Initial message | `write → 30`, `write → 17` |
| First observed sleep and heartbeat | `select → 0`, `getpid → 1`, `write → 36`, `write → 17` |
| Second observed sleep and heartbeat | `select → 0`, `getpid → 1`, `write → 36`, `write → 17` |

The serial log contains 30 complete
`ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001` lines. The final scheduler
tick was 1449. The instruction clock was 4 ns, so these observations do not
provide a hardware performance measurement or validate wall-clock RTC time.

The guest stopped at the observer's timed interrupt, with no observed kernel
panic checkpoint. QEMU ran for 289.466077 seconds, received the harness's
SIGTERM, exited with code 0 and was reaped. The original input files, observer
and pinned executable were unchanged; the observer modified no guest bytes.

## Reproducibility and remaining scope

| Input or receipt | SHA-256 |
| --- | --- |
| Native owner002 | `b91fab2242524a541dfbadd2e2ee738887403e1b9db4ac8dc007cedf79658347` |
| Collection006 | `2d981a8bc7eb765a41a420dbae5f393e9602e2657320c29c4dcabf04f9802735` |
| Loaded image | `f969fedea25967bf945924e47f25441c6ca2963831b87219a5c7161ee6d7d8dd` |
| Read-only 64 MiB root | `9c4dba817eacf17e088ffe2c574f955517f4294b68f093200d8d359ab1a25388` |
| Owned static init | `766f541e83f31ea3665925afcec68791cbe48f3f23887322f93ba03421a98e4b` |
| Independent public anchor | `969ab5a99d58140194bd7ff7861c38d4d0eee9cd1024038b7638f9de9e435398` |
| Sealed b008 proof | `15660f05fc123f97417e76a3def38c58cc0540568e6336e0d8df78cbc4551391` |

The [receipt verifier](../scripts/route_a_tb371fc_owner_root/seal_b008.py)
contains the fixed input and observation checks. It consumes the retained
private raw run and writes a separate receipt; it does not alter the generic
runtime report. The public repository carries source and sanitized evidence,
not original system binaries, disk images, private keys or raw register dumps.

The generic debugger-snapshot report still says `failed` with
`debugger-snapshot-incomplete`, `os_boot_verified: false` and
`userland_execution_observed: false`; that interface expects a different
debugger endpoint. The dedicated receipt above proves the narrower actual
owned-init result. Neither report is rewritten to imply a complete Apple OS
boot. The older [b004–b007 progression](route-a-tb371fc-ufs-userspace.md)
continues to document its original failures and separate RAMDisk result.

APFS accounting and stale document-index warnings from the old small image
also remain in the source log. A successful mount and init do not qualify
general filesystem-writer correctness. Full-root reconstruction, original
dyld/cache execution and physical-device validation require their own
evidence.
