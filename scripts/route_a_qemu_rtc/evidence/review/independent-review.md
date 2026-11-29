# Independent review: Route A QEMU PL031 RTC

Reviewer: `/root/ufs_lun`. Scope: read-only source and hook review; no source edits, compilation, new tests, or guest launch by this reviewer.

## Reviewed revisions

| Item | SHA-256 | Scope |
| --- | --- | --- |
| Initial RTC translation unit | `3194a84fb4aadd187bf8a9150bd380f486db750eaa5476a632416ece7c1647b2` | MMIO, UTC, publication, lifetime and PE routing |
| Corrected RTC translation unit | `6a05580e161173dad258265884d9a08eea95fd1f51e8633c99f4cea93729872f` | Parent address translation and strict fixture binding |
| PE and IOKit hooks | `d6d3b0a575e07b36d83218105f61a91d38c17c0574e7b8ceec4ed05809f30d6f` | Original platform path and C linkage |
| QEMU 10.0.13 PL031 implementation | `a0fc22732c84c54c8ca9692c1afb3b289333ebc68a13895d3206b02d3735d2e2` | Independent MMIO consumer/provider comparison |

## Initial lifecycle and UTC review

No blocking issue was found in the reviewed lifecycle and UTC behavior. The fixture is explicitly identified by the root model and arm-io device type. All eight PL031 identification words and the enabled control register are checked before the backend is exposed. The initial time comes from the actual data register. The MMIO mapping and the release-published backend-ready flag precede publishing `IORTC`, so a newly awakened calendar consumer can already use the getter.

Invalid device-tree data, mapping failure, identification mismatch, and allocation/attach/start failure do not publish `IORTC`. Failure before readiness releases the resources already acquired. If publication itself fails after readiness, the code retains the working backend and mapping for concurrent readers; it records the failure and does not fabricate the missing resource. The backend has kernel lifetime.

The getter returns the real unsigned 32-bit seconds counter with zero fractional microseconds. The setter rejects seconds outside that counter and microseconds outside the PE argument range. It does not truncate an invalid time or route an active-backend rejection to an unrelated platform setter. Valid fractional input has the documented whole-second hardware resolution. Readback accepts the requested second or the immediately following second, including the counter wrap. The PE setter's void ABI is preserved, with rejection recorded in the exposed error state.

The implementation publishes an IOService-backed calendar resource. It does not claim to implement the abstract IORTC alarm API. The PE hook declarations are inside their existing C linkage blocks. An inactive fixture or an existing platform resource preserves the original PE path.

This initial review did not validate the then-absolute RTC child register against the actual parent address translation. The owner subsequently identified and corrected that binding before dispatching the target build. The initial source is historical evidence, not the approved final binding.

## Corrected address-binding review

The final revision requires `/arm-io/rtc@1010000`, a 16-byte little-endian `reg` pair, and a 24-byte little-endian parent `ranges` triple. It verifies non-null properties and their exact lengths before decoding. It rejects an address below the child base, a zero or excessive size, a device window extending beyond the bus range, and overflow while adding the parent base to the child displacement.

The finite fixture contract is:

| Field | Value |
| --- | --- |
| Child range base | `0` |
| Parent physical base | `0x08000000` |
| Range length | `0x04000000` |
| RTC child offset | `0x01010000` |
| RTC register size | `0x1000` |
| Resolved RTC physical address | `0x09010000` |

The resolved address is used both for the actual mapping and the published physical-address metadata. These strict constants also bound the end of the mapping. Failed translation exits before mapping or publication. The remaining lifecycle, getter, setter and hook behavior is preserved. No blocking issue was found in this corrected delta.

## Validation boundary

The owner reports 41 host groups for the initial revision and 48 for the corrected binding, preserving the earlier evidence separately. This reviewer did not rerun them. This source review does not assert a successful target compile, an observed calendar initialization, or a later userspace milestone. Those require the owner's separately pinned build and native-run receipts.
