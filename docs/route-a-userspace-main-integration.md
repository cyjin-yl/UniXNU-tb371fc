# Native userspace integration with the current main branch

The `6f936d2` native-UFS userspace branch and main's native-GIC work had overlapping changes to the same boot adapters. Selecting either side of those conflicts would drop supported behavior. The integration combines them in a separate worktree and leaves the original developer's worktree untouched.

## Resulting behavior

- The `512m` and `896m` TB371FC memory profiles retain their fixed kernel placement and firmware-hole bound. The 192 MiB external owner-root manifest is still reserved, authenticated by the existing kernel path, and kept separate from its read-only UFS LUN.
- Native devices select the native GIC profile, GENI console and absent-CTRR firmware declaration together. The command line contains exactly one `armcpu-skip-gic=1`, and the kernel candidate must define the required GENI and unsafe-text symbols before execution is attempted.
- The legacy adapter field `tb371fc_native_devices` and canonical field `native_devices` produce the same selection. Non-Boolean values and disagreeing simultaneous fields reject.
- The fileset adapter forwards the memory profile and the native-GIC and native-device choices through one shared platform selection. The instruction clock retains both 1 ns and 4 ns modes.
- The default observation limit stays 60 seconds. The existing userspace window stays explicitly bounded to 300 seconds; the existing heartbeat window stays explicitly bounded to 720 seconds. The two extended CLI options are mutually exclusive.

The authored report fixture now supplies real Mach-O symbol-table entries for its synthetic native-device candidate. Production symbol eligibility is still checked; it was not mocked away to make UFS tests pass.

## Validation

[The integration record](evidence/route-a-userspace-main-integration-20261130.json) contains the source hashes and exact log hashes for 199 tests, all passed with zero skips: entry/report lifecycle 79, board ADT 15, external owner manifest 15, memory profiles 12, combined fileset platform 10, native options/budgets 9, fileset placement 4, GIC 15 and CoreCrypto adapters 40.

The new combined test checks the native 896 MiB profile and a large owner-manifest reservation together, including rejection of the same reservation in the 512 MiB profile. Other new cases check conflicting option spellings and mutually exclusive observation windows. Existing byte-level default-ADT checks continue to pass.

The tested source remains unchanged when the already merged physical Android EL0 probe is added. The source manifest reconciles the two parent inventories and updates only the explicitly merged or adapted source identities. Original upstream hashes and unrelated evidence are retained.

The source-integration record above predates the guest replay below. Earlier UFS/APFS/owned-init runtime results retain their original input and source bindings.

## Independent bounded replay on 2026-11-30

A new run of adapter commit `3a18cf9` used the frozen kernel and 64 MiB owned PACGA root, with native devices, the 896 MiB profile and the 4 ns instruction clock. The merged branch commit `2983875` has the same source tree. This replay did not rebuild the kernel. [The separate runtime record](evidence/route-a-integrated-userspace-runtime-20261130.json) binds the new inputs, invocation, raw trace and lifecycle.

The guest reached the original APFS mount path and the owned PID 1. Its 54 PACGA transition predicate passed, including the ordinary getpid control, five-second select control and the one-shot x18 behavior. The serial stream contained the completed-case marker and 28 subsequent PID 1 heartbeats. QEMU ran for 290.778 seconds within the 300-second guest budget, exited with code 0 and was reaped; no owned process remained.

**The complete frozen sealer rejected this run.** Its generic syscall-chain check requires every final EL0 register to equal the C return helper's saved frame. Ten of the twelve observed ordinary returns satisfy that predicate. Two differ only in x18:

| Actual EL0 event | Syscall | Helper-frame x18 | Final EL0 x18 |
| --- | --- | --- | --- |
| 186 | getpid (20) | `0x1818` | `0` |
| 197 | write (4) | `0x1100000000000112` | `0` |

The linked locore object's source and patch identity establish the final exception-return policy: ordinary returns clear x18 unless the platform preservation flag allows it, while a successfully handled PACGA consumes a one-shot marker and restores x18 for that return. The C helper frame precedes this final assembly policy. The same frozen sealer rejected the earlier PACGA run at this identical comparison; this is not new evidence of a regression from the adapter merge.

The PACGA-specific check already expects x18 to clear on its ordinary getpid control. Its successful result does not make the contradictory full-frame check pass. The next validation change needs explicit observation of the final-return preservation flag and marker context. No production return policy or sealer was changed in this replay, and neither rejected receipt was relabeled.

The general adapter result also remains `failed / debugger-snapshot-incomplete`, with `os_boot_verified=false`. These bounded owned-user-program observations do not qualify the original Apple launchd/dyld/shared-cache domain or physical XNU boot.

## Final-return policy replay on 2026-11-30

A subsequent fresh replay, boot006 at observer source 9f7999a, passed the
[version-4 owned-program return proof](evidence/route-a-pacga-el0-policy-proof-20261130.json).
It used the same production kernel, QEMU and signed program. The verifier
captured the final marker and TPIDR policy, the actual EL1t/SP0 path, and the
source-defined FAR sanitization in an interposed EL0 FIQ return.

All 54 PACGA cases and 12 ordinary syscall chains passed. The PACGA result
endpoints were 53 actual post core packets and one original FIQ-entry saved
EL0 state, in case 45. That FIQ's independent return chain had a zero
preservation flag and correctly returned x18 as zero after the PACGA had
preserved it at its own return. The guest produced 23 subsequent PID 1
heartbeats; the [16 derived negative cases](evidence/route-a-pacga-el0-policy-negatives-20261130.json)
were all rejected without modifying the original trace or replaying a guest.

The [runtime record](evidence/route-a-pacga-el0-policy-runtime-20261130.json)
binds the 387-file preflight, real execution container, inputs, complete proof
and lifecycle. QEMU exited with code 0 and was reaped, with no owned process
left behind. The generic debugger endpoint remains failed and
os_boot_verified remains false. The older rejected runs retain their original
results in the [preserved failure record](evidence/route-a-x18-observer-failures-20261130.json).
Original Apple userspace and physical XNU boot remain outside this result.
