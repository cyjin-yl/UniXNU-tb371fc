# Retained CoreCrypto startup ownership

This change repairs an observed duplicate PRNG registration during ordinary ARM64 collection execution. It does not weaken `register_and_init_prng`, replace a provider, or turn an initialization failure into success.

## Observed failure and cause

The first executed collection reached the native `register_and_init_prng` assertion `!prng_ready`. Two entry observations showed the same retained CoreCrypto PRNG context and return address. The prepared XNU source already contained a strict `source_corecrypto14_start_once` owner and an OSKext guard, but the retained `OSKext.cpo` had been compiled without `XNU_SOURCE_CORECRYPTO14`. The early bootstrap object had the define. The linked `OSKext::start(bool)` therefore called the original module entry a second time.

The failure was reproduced and isolated at the translation unit boundary:

| Object | Executable section | `OSKext::start` | Required helper calls |
| --- | ---: | ---: | --- |
| Retained original | 107,328 bytes | 1,364 bytes | Absent |
| Same source and original recipe, independently compiled | 107,328 bytes | 1,364 bytes | Absent |
| Same source with the owner define enabled | 107,360 bytes | 1,396 bytes | Both present |

The baseline executable section and C string section exactly match the retained object. The guarded function adds 32 bytes. The existing strict pointer identity, atomic once state, recursive-start panic, cached failure result, and PRNG duplicate-registration assertion remain unchanged.

## Build integration

For a source-provider native build that will retain the original CoreCrypto collection member, add:

```text
--retain-original-corecrypto
```

to the existing `scripts/build_route_a_corecrypto.py` build invocation.

The option replays the pinned OSKext source and compiler recipe with `-DXNU_SOURCE_CORECRYPTO14=1`, writes a separate object, and substitutes exactly that object in the ordered link list. It verifies both strong ARM64 `BL` relocations inside the actual `OSKext::start` function. After linking, it independently decodes the function's branch targets and requires calls to both `source_corecrypto14_original` and `source_corecrypto14_start_once`.

The default build keeps its previous ordered object list. Builds without the early source/original bootstrap do not need this two-stage ownership gate. The separately callable `retained_startup_native_contract` checks ordinary chained native inputs for collection producers without changing the flat loader's accepted load commands.

The compile receipt, dependency file, source and recipe identities, actual object call sites, and final linked calls participate in build receipt verification. Reproduction comparison includes the additional owner object when the option is selected.

## Verification

Five new tests cover the recipe boundary, real object relocations, final linked branch targets, default versus retained-provider link ordering, and the unchanged real once function. The last test extracts the pinned reconstructed XNU function and compiles it in a host harness. Its five cases check successful reuse, cached failure propagation, a null module, a different module, and recursive initialization. These are local ownership tests, not a claim of kernel execution.

The clean source CI prepares this test input independently of `ROUTE_A_XNU_PREPARED_DIR`, whose existing contract contains only four pager files:

```sh
python3 scripts/prepare_route_a_retained_startup.py --output /absolute/new/bootstrap-source
ROUTE_A_RETAINED_STARTUP_SOURCE=/absolute/new/bootstrap-source/prng_random.c \
  python3 -m unittest discover -s tests -p test_route_a_retained_startup.py -v
```

The preparation downloads the public original, append patch, and patch license at the exact revisions already recorded in `scripts/route_a_corecrypto/sources.json`. It validates their digests, applies the existing exact-context append parser, and requires the reconstructed whole-file digest used by the real native build. A selected source with a missing file, changed bytes, or missing host compiler fails the test. CI always supplies the independently prepared source; the pager fixture is unchanged.

The initial clean CI run for commit `663fb80a313ac38be2da7c8928f1a9705655a319` failed this test because it incorrectly looked for `prng_random.c` inside the four-file pager fixture (803 other tests passed). The separate input preparation repairs that fixture mismatch; it does not replace or disable the real once-body test. The original failure remains available in [the CI run](https://github.com/cyjin-yl/UniXNU-tb371fc/actions/runs/46226760916).

The 39 existing CoreCrypto tests also pass. An actual compilation through the new production helper consumed 484 declared dependency entries, rechecked 7,042 protected inputs unchanged, and produced the same owner instructions and call sites as the executed candidate. The new object gate rejects the old object, and the final native gate rejects the previous kernel while accepting the corrected one.

A separate full link retained all 64,488 existing defined names and rechecked 1,077 link inputs unchanged. Fresh collection mapping had no remaining selected references, and the unchanged production C loader loaded the new 95,010,816-byte collection.

## Actual execution boundary

The corrected collection was executed on QEMU `cortex-a76` with ordinary ARM64 pointers. The entry observer single-stepped the unchanged kernel entry branch. Subsequent hardware breakpoint observations recorded:

1. One call to `register_and_init_prng`.
2. The later OSKext call to `source_corecrypto14_start_once` with the exact cached original module pointer.
3. At that later call, `prng_ready=1`, once state `2`, and the actual cached module status `KERN_SUCCESS`.

The kernel continued beyond the former assertion. The next observed fault is in retained AppleImage4 code while reading a property from a null IORegistryEntry receiver. The actual requested property is `40A0DDD2-77F8-4392-B4A3-1E7304206516:krn.zine`. This later firmware/provider initialization issue is separate from the repaired duplicate start.

The final diagnostic run captured the complete debugger snapshot, including a fixed window above the actual stopped stack pointer and the raw exception saved state. These bounded virtual reads do not expand the declared linear image mapping.

The committed evidence summary binds the exact source, objects, kernel, collection, loader, and diagnostic receipts: [retained startup evidence](evidence/route-a-retained-corecrypto-startup-20261129.json).

## Qualification limits

`kernel_executed` and the complete debugger snapshot are observed. Operating-system boot, Darwin userspace, TB371FC hardware execution, and full target ISA coverage remain unverified. Ordinary pointer conversion does not preserve PAC authentication. The existing ordinary Image4 nonce API still reports unsupported status 8; this startup fix does not add a PPL or TXM backend.
