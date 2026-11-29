# Fixed TB371FC low-RAM profiles

The raw-entry and fileset probes accept the optional
`--tb371fc-memory-profile 512m|896m`. Omitting it preserves the original
512 MiB profile. An explicit TB371FC profile is rejected with `--machine virt`.
Arbitrary RAM sizes and profiles crossing the SM8250 firmware hole are not
accepted. This change selects QEMU firmware inputs; it does not rebuild or
change the native kernel.

| Quantity | Default / `512m` | Explicit `896m` |
| --- | --- | --- |
| QEMU `-m`, MiB | 512 | 896 |
| RAM interval | `[0x80000000, 0xa0000000)` | `[0x80000000, 0xb8000000)` |
| ADT `/chosen/dram-size` | `0x20000000` | `0x38000000` |
| Kernel physical start | `0x90004000` | `0x90004000` |
| `boot_args.memSize` and actual-memory field | `0x0fffc000` | `0x27ffc000` |
| Conservative bootstrap mapping end | `0x9fe00000` | `0xb7e00000` |

`boot_args.memSize` counts memory beginning at the kernel physical start,
not the entire QEMU RAM object. The larger value is 640 MiB minus 16 KiB.
The complete kernel, size-derived boot arguments, TrustCache and optional
OwnerRootManifest reservations must still fit the conservative initial
mapping. The manifest's separate half-boot-memory limit remains in force.

## Why these addresses are valid for the fixed QEMU source

The source evidence is pinned in
[route-a-tb371fc-memory-profiles.json](evidence/route-a-tb371fc-memory-profiles.json).
The full19 source snapshot names base commit
`f8fae28e55ce44a264593337aee103ec7c197593` and exact source tree
`adbedc63701c77ec40b3493f586290efbd800d6a`. That tree's
`hw/arm/lenovo-tb371fc.c` accepts 128 MiB through 8 GiB, starts RAM at
`0x80000000`, and excludes `[0xbbb00000, 0xc0000000)` from its usable
firmware memory description. The 896 MiB profile ends at `0xb8000000`,
59 MiB below the hole. The new CLI admits only the two reviewed low windows;
the board's wider range is not exposed as a free-form option.

The existing machine argument still explicitly sets
`kernel-load-base=0x80000000`. The entry trampoline remains in
`[0x80080000, 0x80090000)`. In the fixed `hw/arm/boot.c`, the raw AArch64
image path chooses the initrd position from the larger of the loaded image
end and `loader_start + min(ram_size / 2, 128 MiB)`. There is no initrd in
this probe. Rounding the result to the AArch64 DTB alignment therefore keeps
the generated Linux FDT at `0x88000000` for both profiles, below the separately
loaded XNU kernel. The QEMU machine arguments and native-device choices are
otherwise unchanged.

This is a contract for the listed fixed QEMU machine and source, not the
physical tablet's complete RAM map or an admission of arbitrary additional
machine properties.

## One selection feeds all consumers

The fileset adapter forwards the explicit choice to the raw-entry planner.
The shared platform profile supplies the same RAM size to the ADT encoder,
boot-argument layout and QEMU `-m`. An explicitly selected profile is checked
again against the final layout's RAM base, RAM size, kernel physical start
and boot memory size before a QEMU process can be launched. The ADT encoder
also rejects sizes outside the two fixed profiles.

All existing alignment, trampoline/kernel separation, size-derived boot-args
placement, payload overlap, overflow and conservative-mapping checks remain.
OwnerRootManifest still requires native TB371FC, explicit UFS LUN0 and no
RAMDisk. Its SHA256 identity and end-of-run recheck are unchanged. This RAM
option has no key, signing, authentication or policy-selection behavior.

For a previously qualified native/UFS invocation, select the larger profile
by adding only:

```text
--tb371fc-memory-profile 896m
```

## Planning verification and limits

The focused ordinary Python run passed 40 tests: 12 new profile/argument/
boundary cases plus the 28 existing manifest, layout and UFS cases. Tests
capture the actual launcher argument list with a fake process and use authored
files for the input-recheck path. They do not run a compiler or QEMU.

Seven separate preimage-versus-candidate comparisons preserve every default
profile field, ADT byte, boot-argument byte, layout field and QEMU argument
(apart from normalizing the temporary output-directory name). These cover
virt, TB371FC entry firmware and TB371FC native-device firmware, with the
existing payloads and the OwnerRootManifest case.

The planner additionally evaluates manifest lengths for 16 and 24 GiB images
without allocating those images or their envelopes. The 896 MiB geometry has
room for their reservations and a private-copy budget in the authored test
layout. This arithmetic does not establish that all real kernel or Apple
userspace allocations will succeed. A real larger-RAM boot and its final
immutable-input receipt are separate runtime gates. The initial planning
receipt retains its source-only scope; the following record adds an actual
small-root run.


## Actual 896 MiB runtime

The subsequent `b011` run used this explicit profile with the same native,
fileset, signed manifest, 64 MiB read-only UFS root and owned init as the
512 MiB `b010` control. It ran for 288.822490 seconds and reached actual EL0
PID 1, with 28 complete serial heartbeats and twelve independently checked
ordinary successful system-call returns. The selected UFS/APFS root, the
full 524,832-byte private manifest copy, actual RSA/table acceptance and root
volume identity checks all passed. There were no integrity, transport or
IOStorage-provider read failures. The original APFS allocation/document-index
warnings remained absent.

The [runtime proof](evidence/route-a-tb371fc-memory-profile-runtime.json)
has SHA256 `012e3ee4e56056445e8abc673ac6e4e92339fcad3c4bb5891fbdf2ed75dcf20c`.
The [independent verifier](../scripts/route_a_tb371fc_owner_root/seal_b011.py)
checks actual register replies and bounded memory observations, all twelve
returns, immutable inputs and the exact profile's source hashes. It also
checks that QEMU `-m 896`, ADT `dram-size`, both native boot memory-size fields
and the final reservation geometry agree. Kernel PA, firmware entry and
selected root inputs remain identical to the paired 512 MiB run.

| Measured item | b011 result |
| --- | --- |
| QEMU RAM | 939,524,096 bytes |
| Native `memSize` / actual-memory field | 671,072,256 bytes, both equal |
| Physical RAM end | `0xb8000000`, 59 MiB before the firmware hole |
| Final UFS calls / authenticated block observations | 56 / 62 |
| Final UFS bytes | 253,952 |
| Final scheduler tick | 1,398 |
| QEMU process | SIGTERM after the observation window, exit 0, reaped |
| Guest writes by observer / changed protected inputs | 0 / 0 |

The generic debugger report remains its original
`failed/debugger-snapshot-incomplete`, because that endpoint expects a panic
snapshot. Its full-OS and generic userland flags remain false. The separate
proof qualifies the actual owned-init execution; it does not rewrite that
historical report. The original Apple root-authentication ioctl still returns
EAUTH 80, and the independent owner signature policy authorizes this owned
read-only volume.

This run verifies the larger memory profile with a 512.53125 KiB manifest.
The 192 MiB manifest for a 24 GiB root, complete Apple userspace, physical
hardware, SMP and real firmware handoff remain separate execution gates.
See the [external manifest and writer runtime records](route-a-tb371fc-owner-manifest.md)
for the preceding 512 MiB controls and their complete root-identity checks.

## Subsequent large-manifest runtime check

The separate [b012 24 GiB root run](route-a-tb371fc-large-owner-manifest.md) now verifies a 201,327,136-byte private manifest copy and real authentication with this fixed 896 MiB profile, followed by 12 actual EL0 returns and 24 PID 1 heartbeats. The earlier b011 receipt remains unchanged and describes its small manifest. Full original Apple userspace and physical memory-map qualification remain separate.
