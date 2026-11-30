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

This integration does not replay the XNU guest or create a new original-Apple-userspace milestone. Earlier UFS/APFS/owned-init runtime results retain their original input and source bindings; a run using the combined adapter needs its own report.
