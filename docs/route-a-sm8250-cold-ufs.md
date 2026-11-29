# SM8250 cold UFS transport qualification

The frozen native transport policy completed a cold UFS command sequence against
the full19 QEMU device model. This check used a separate 128 MiB QTest instance
and an owned 64 MiB disk, with both block nodes opened read-only. It did not run
an XNU or Android guest and did not attach original LUNs.

The machine profile was `tb371fc,ufs-embedded-ref-clock=on`; SMMU handoff was not
enabled. The source pins, exact commands and results are recorded in
[`route-a-sm8250-cold-ufs.json`](evidence/route-a-sm8250-cold-ufs.json).

## Actual command path

The run executed the transport's GCC enable sequence, 158 ordered SM8250 PHY
writes, symbol clocks and UIC link startup. It then stopped the transfer queue,
planned cold SMMU activation, installed and read back both stream contexts,
performed global TLB invalidation and synchronization, and cleared only
`CLIENTPD`: `SCR0` changed from `0x101` to `0x100`.

| Stream | Context bank | Match slot | Qualification |
| --- | ---: | ---: | --- |
| `0xe0` | 95 | 127 | Configuration, readback and actual UFS DMA |
| `0x4e0` | 94 | 126 | Configuration and readback only |

The full19 board connects actual UFS DMA to `0xe0`. Installing the second context
does not establish that the model sends a second traffic class through it.

NOP, `fDeviceInit`, active-power handling, TEST UNIT READY and READ CAPACITY(10)
completed through actual descriptors and responses. Capacity was 16,384 sectors
of 4,096 bytes. READ(10) returned the first 128 KiB and final 4 KiB sector; both
were compared byte for byte with the owned disk. Both reads observed the slot
doorbell set before it cleared with OCS zero.

The final HCI status was ready, with no fatal status or outstanding doorbell.
Global SMMU fault status was zero. Both raw context FSR reads were `0x400`:
the pinned model adds this AArch64 format bit from `CBA2R.VA64`; the model's fault
mask `0x800001fe` yields zero. The receipt retains the raw value.

The disk hash and pinned inputs were unchanged. QEMU was reaped with exit code
zero and empty stderr. This verifies the block transport in the device model;
XNU execution, APFS root mounting and PID1 require their separate guest evidence.
The transport intentionally uses exclusive bypass contexts, so this run does
not qualify UFS page-table translation or physical hardware.

## Boundary checks

The exact frozen `sm8250_smmu.h` passed 11 groups and 231 predicates under ASan
and UBSan. Cases cover separate UBS decoding, reserved encodings, 64-bit shift
avoidance, DMA overflow, geometry/aperture bounds, dormant unknown stream
rejection, exact independent contexts, cold activation order, policy and fault
preservation, warm activation without global writes, state drift, synchronization
timeout and failed activation readback. These are host policy tests with a mock
register store. Leak checking was disabled and is not claimed.

To reproduce those host checks, choose a new output directory outside the source
tree. The test stages the header under its original include name; the header and
test contents must match the pins in the evidence file.

```sh
ufs_test_output=/absolute/fresh/scratch/smmu-boundaries
mkdir -- "$ufs_test_output"
mkdir -- "$ufs_test_output/reference"
cp -- scripts/route_a_tb371fc_ufs/source/sm8250_smmu.h "$ufs_test_output/reference/"
c++ -std=c++17 -O1 -g -Wall -Wextra -Werror \
  -fsanitize=address,undefined -fno-sanitize-recover=all \
  -I "$ufs_test_output" tests/route_a_tb371fc_sm8250_smmu_boundaries.cpp \
  -o "$ufs_test_output/test-sm8250-smmu"
ASAN_OPTIONS=detect_leaks=0 "$ufs_test_output/test-sm8250-smmu"
```

## Retained failures

The first run timed out on one large QTest memory request, after PHY/UIC success
and before stream configuration or NOP. Bounded memory requests fixed that
harness issue; no universal QTest request-size limit is inferred.

The second run reached the original helper's real width rejection for IDR2
`0x1f55`. The successful third run used the explicit SM8250 adapter, including
separate UBS decoding, the larger context aperture and controlled cold
activation. Neither failure was rewritten as success, and no success response,
interrupt or descriptor completion was injected.
