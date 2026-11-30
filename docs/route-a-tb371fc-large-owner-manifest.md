# 24 GiB UFS root and large owner manifest

The b012 run qualifies a 24 GiB owned APFS LUN and a 192 MiB plus 544-byte
signed manifest with the existing native kernel, original retained APFS,
and explicit 896 MiB guest profile. The root contains the same minimal owned
init as b010/b011. It does not contain the complete original Apple userspace.

## Fixed inputs and host authentication

The [builder receipt](evidence/route-a-tb371fc-large-owner-manifest-builder.json)
binds the existing writer03, unchanged owned-init tar, exact metadata readback
and complete logical image hash. The image contains 6,291,456 4 KiB blocks
(25,769,803,776 bytes), has volume UUID
`F41B6A4A-1970-4137-97DD-20A5EC0D9FA7`, and SHA-256
`19a78c9da67c2eb207ee2ce75b2879a1957f5b3a4fb33a8ea63746ee02b0f3eb`.
Its sparse allocation is an implementation detail of host storage; the entire
logical image was hashed, signed and subsequently read by the actual C block
verifier. No original LUN or small-root image was changed.

The [policy generation receipt](evidence/route-a-tb371fc-large-owner-manifest-policy.json)
and [C verification receipt](evidence/route-a-tb371fc-large-owner-manifest-host-verification.json)
record generation 3 with the existing independent owner key. All 6,291,456
blocks passed the pinned C verifier and real RSA3072 PKCS1v1.5 SHA256 provider.
The private key was used in place and is not part of this source repository.
The manifest is 201,327,136 bytes, SHA-256
`dd239ac6422b8be7d7031d45dddf702faea82505d3a935e82833d1bd4b95020c`.
Generation and verification took 53.100 and 59.242 host seconds respectively;
these are observations for this fixture and host, not general performance claims.

## Actual guest result

The [preflight](evidence/route-a-tb371fc-large-owner-manifest-preflight.json)
and independent verifier were fixed before the guest started. The invocation
changed only the UFS image, external manifest and result/pin-file paths from
b011. Native `bf59b716...`, collection `94b59a06...`, observer `345fa0a2...`,
owned init, TrustCache, boot arguments and the 896 MiB profile remained fixed.

The [sealed runtime receipt](evidence/route-a-tb371fc-large-owner-manifest.json)
checks actual entry and matched return registers, SP and callee-saved registers.
The original UFS/IOStorage/APFS path reached root authorization and userspace:

| Observation | Result |
| --- | --- |
| Original APFS container geometry | 4 KiB blocks, 6,291,456 blocks |
| Manifest firmware reservation | 201,342,976 bytes, 16 KiB aligned |
| Kernel private copy | All 201,327,136 bytes, distinct retained allocation |
| Real `vr_open` and verified-root open | Return 0; final manifest stage 6 |
| Original APFS mountroot and `vfs_mountroot` | Return 0 |
| Root device and unique selected media | `0x01000002`; exact original IOMedia/block ancestry |
| Original Apple root ioctl | EAUTH 80 retained; independent owner policy accepted separately |
| Root authorization reads | 317 requests, 317 verified blocks, 1,298,432 bytes |
| Final reads | 320 requests, 326 verified blocks, 1,335,296 bytes |
| Integrity, transport and IOKit read failures | All zero |
| Actual successful EL0 returns | 12, with original owned-init instruction bytes checked |
| PID 1 heartbeat lines | 24 |
| Prior writer allocation/doc-id warnings | All absent after a completed original APFS mount |
| QEMU observation | 288.826 seconds; timed interrupt, SIGTERM, exit 0 and reaped |

The observed `vr_open` entry-to-matched-return host interval was 3.262 seconds.
It includes debugger observation overhead and excludes the preceding allocation
and copy. It is not a pure hashing benchmark or a measurement of guest CPU time.

## Scope and reproduction

The private copy and boot reservation together account for at least 402,670,112
bytes before other kernel memory. This actual run establishes that the fixed
896 MiB layout can carry this envelope and continue through the minimal owned
PID 1. The planner's half-memory structural bound alone does not establish
allocation success or the memory budget of a full original userspace workload.

The [independent sealer](../scripts/route_a_tb371fc_owner_root/seal_b012.py)
streams the entire logical root with an 8 MiB buffer, rechecks all fixed inputs,
checks the actual APSB at block 25304, and uses nonzero/monotonic read counters
with verified-block/byte consistency. It retains the exact raw-register and
successful EL0-return checks from b011. Its fixed historical invocation is:

```sh
python3 -B scripts/route_a_tb371fc_owner_root/seal_b012.py OWNED_RUN_ROOT \
  --preflight OWNED_RUN_ROOT/b012-preflight.json \
  --preflight-sha256 fc401c3bf8caaae37704a8c324777525bc34ca873a01f2aed6462a2c4e6792a1
```

The generic debugger-snapshot report remains failed because this diagnostic
intentionally observed progress and actual userspace returns instead of the
generic debugger terminal condition. Its full-OS and full-Apple-userspace flags
remain false. The separate sealed receipt qualifies only the checks above.
This does not qualify physical hardware, SMP, an original Apple seal, full
Apple userspace, a complete firmware handoff or arbitrary APFS writer behavior.
The public native builder retains its existing fixed input policy and audit
default; this runtime experiment does not silently generalize its build admission.
