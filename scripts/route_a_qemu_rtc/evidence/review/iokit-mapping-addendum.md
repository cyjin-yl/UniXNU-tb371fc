# RTC final IOKit mapping ownership review

Date: 2026-11-29\
Reviewer: ufs_lun, read-only independent review\
Scope: the final IOMemoryDescriptor / IOMemoryMap ownership change, without compiling, running tests, starting a guest, or changing implementation files.

## Result

No blocking lifecycle or ABI issue was found in the reviewed source. This addendum applies to route_a_qemu_rtc.cpp SHA-256 **47993b6dfc03847d46f4b23cf8b919cc885cb21153ea14040e88473928ab12e5**. It supersedes the earlier private-API mapping choice, not the preserved historical review or failed target-build records.

The final implementation uses the prepared XNU IOKit interfaces: IOMemoryDescriptor::withPhysicalAddress, map(kIOMapInhibitCache), and the documented OSPtr / OSSharedPtr ownership mechanism. It does not add handwritten private API declarations or require the earlier MACH_KERNEL_PRIVATE / PEXPERT_KERNEL_PRIVATE mapping flags.

## Lifetime and publication checks

1. The physical descriptor and map are initially local owning shared pointers. The descriptor is declared first, so a normal early return destroys the mapping before the local descriptor. Descriptor failure, null mapping, zero mapping VA, short mapping, ID mismatch, and backend creation/attach/start failures return before ownership transfer. The existing backend cleanup pairs remain intact.
2. The actual IOMemoryDescriptor header states that IOMemoryMap retains its descriptor, and that callers must retain the map for as long as they access the mapping. The actual implementation makes the map release its mapping and descriptor in IOMemoryMap::free.
3. On success, mapping.detach() transfers the already owned map reference into rtc_memory_map. The remaining local descriptor reference can then be released without invalidating the retained map or its MMIO address.
4. The working MMIO address, backend pointer, and map reference are stored before the release store to rtc_backend_ready. UTC readers acquire that flag. The ready store precedes IORTC resource publication, which can immediately wake readers.
5. A publication-verification failure deliberately preserves the already exposed backend and map. Releasing them there could invalidate a concurrent UTC reader. The implementation records RA_RTC_PUBLISH_FAILED and does not claim that the missing resource was successfully published.
6. Successful ownership is explicitly kernel lifetime. This bounded backend has no unload or alarm-handler lifecycle; the change does not pretend to implement the IORTC alarm ABI.

The strict fixture and translated DT binding, eight PL031 ID words, control-register check, whole-second UTC behavior, and original-platform fallback remain as reviewed previously.

## Actual prepared-source API pins

| Prepared source | SHA-256 | Relevant contract |
| --- | --- | --- |
| iokit/IOKit/IOMemoryDescriptor.h | f55ae31c85a90790731b943898a8ad8bf7123c96604b3b12a8f055d519f3189e | withPhysicalAddress returns an owned OSPtr; map lifetime must cover access; map retains descriptor |
| libkern/libkern/c++/OSPtr.h | bf9909387748721dd796a0466bf5b58c72fea51b77a32c7bcbec50be31764d3b | IOKIT_ENABLE_SHARED_PTR selects the supported shared-pointer interface |
| libkern/libkern/c++/OSSharedPtr.h | 760920935fcb2964dd9a6b78071658a4728d333e7c2f162b92240203d1fc31ad | OSSharedPtr ownership and detach transfer |
| iokit/Kernel/IOMemoryDescriptor.cpp | f23c7cf1eec80f39d751f34e2a37b83f577350e54e629f6dbea103701e8b309f | map delegates to kernel-task mapping; map creation returns the existing retain; free unmaps and resets fMemory |

These pins refer to the actual prepared source used by the target build, not an assumed newer SDK.

## Validation boundary and preserved history

The implementation owner separately reports the final target compile004 succeeded, with source SHA-256 47993b6d… and object SHA-256 beginning bcfa4b13…, and that the 51 host checks plus disabled-feature guard passed. This document is source-level review evidence; it does not replace those build/test receipts or claim a runtime RTC observation.

Earlier reports remain immutable:

- independent-review.md: ba4e0bd9a5b70691cc9cc5d740756d8f2ad2b2928e71cbb98415e7d543ed272c
- target-api-addendum.md: 956592b0a629558a98c8cadfb7a3958d003db353b5fd02ebc2b248f5c3586c31

The private-flag target attempts and their failures must remain historical evidence. The final IOKit mapping source is the applicable implementation.
