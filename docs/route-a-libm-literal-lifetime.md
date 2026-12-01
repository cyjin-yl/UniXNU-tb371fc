# Route A: libsystem_m literal-address lifetime

The original `_coshf` PAuth-shaped word remains **unproven**. The new tool
records why an observed 32-byte load is insufficient to remove its address
from the existing potential-entry checks. It does not change the cache prover,
standalone rewriter, independent proof consumer or their admission rules.

[The evidence summary](evidence/route-a-libm-literal-lifetime-20261201.json)
binds the original atom identities, tested source bytes, rejected research
prototype, regression results and final read-only observations.

## Original input and current blocker

Both original functions have a declared `LC_FUNCTION_STARTS` entry and a
zero unwind encoding. The existing strict bare-start walk reaches 95
instructions in each 440-byte atom. An exact `ADR X0` followed by
`LD1 {V16.1D, V17.1D, V18.1D, V19.1D}, [X0]` reads the final 32 bytes of the
atom. The word `0xf8e397b6` inside that range resembles an authenticated load.

| Input | Function start | ADR X0 | LD1 | Return with live X0 | Unproven word |
| --- | --- | --- | --- | --- | --- |
| System | `0x2c28fe3d8` | `0x2c28fe4ec` | `0x2c28fe4f4` | `0x2c28fe528` | `0x2c28fe578` |
| DriverKit | `0x1815cbe98` | `0x1815cbfac` | `0x1815cbfb4` | `0x1815cbfe8` | `0x1815cc038` |

The machine-level lifetime trace reaches the indicated `RETAB` with X0 still
holding the block address. No exact full-register clear, overwrite or other
use changes that conclusion along the traced path. A caller-clobbered register
designation does not prove that its old value cannot be used after the return.
No caller ABI or function-name assumption is added.

Each final diagnostic retains the existing materialized-address entry and the
unproven candidate. It applies zero edits. Whole-owner proof, cache-wide entry
coverage, conversion-domain admission, cache rewriting, target execution and
OS boot remain unverified.

## Why the first research prototype was rejected

The unmerged prototype treated the ADR as exclusively a data-address producer
after finding one matching LD1. Independent review found two counterexamples:

- `STR X0, [X2]` and `MOV X2, X0` can export the address while preserving X0.
  The same issue occurs after LD1, on only one branch, and at a return where
  the value is still live. Nine real-encoding cases reproduced acceptance by
  that prototype, including MOVK and conditional-write cases.
- Two ADR/LD1 pairs can name the same suffix. Checking each producer separately
  rejects the other producer's entry evidence. A forged report containing
  both claims was nevertheless accepted when the prototype consumer removed
  both producers together.

That prototype was not merged. Its exact source snapshot, failed first
original-input attempt, later candidate-only observations and counterexample
reports are retained. The candidate observations are explicitly rejected as
admission evidence; their historical JSON is not rewritten into a later result.
The final patch adds diagnostics and regression coverage. Production proof
sources match the reviewed main-tree blobs.

## Diagnostic contract

The pattern observer requires an original metadata function start already
accepted by the existing prover, the next original start, a bounded atom of
at most 64 KiB, and a separate strict local CFG walk. It recognizes only the
exact no-writeback, non-SP, four-register `.1D` load. The ADR target must
agree with its raw displacement, be 8-byte aligned and describe exactly
32 bytes ending at the next function start. It grants no new roots.

The value-lifetime check follows the straight-line path from that ADR through
the known LD1. It refuses any other read, copy or store of the address,
an unknown effect, a branch, an indirect transfer, a call, or a return before
an exact clear. Branch paths are deliberately not inferred from a favorable
successor.

Only exact zero-producing `MOVZ Xn/Wn, #0` and `MOV Xn/Wn, XZR/WZR` words
can close this local lifetime. W/X aliases are handled together. MOVK,
conditional writes and an arbitrary reported destination write cannot establish
a full-register clear. Even a closed local lifetime has **no data-admission
effect**: the tool leaves all potential-entry evidence in place and always
reports `data_exclusion_admitted: false`.

The synthetic regressions use real AArch64 encodings and byte-backed Mach-O
function-start / compact-unwind metadata. They cover STR/MOV before and after
the load, W-register aliases, MOVK, conditional writes, one-sided branches,
unknown words, wrong load forms, missing boundaries and the original consumer's
rejection of single and paired forged data claims.

The encoding basis is Arm's
[LD1 multiple structures](https://support.arm.com/documentation/111108/2026-03/SIMD-FP-Instructions/LD1--multiple-structures---Load-multiple-single-element-structures-to-one--two--three--or-four-registers-),
[MOVZ](https://support.arm.com/documentation/111108/2026-03/Base-Instructions/MOVZ--Move-wide-with-zero-),
[MOV register alias](https://support.arm.com/documentation/ddi0596/2021-03/Base-Instructions/MOV--register---Move--register---an-alias-of-ORR--shifted-register--),
and [MOVK](https://support.arm.com/documentation/ddi0596/2021-06/Base-Instructions/MOVK--Move-wide-with-keep-) definitions.

## Reproduce against owned original inputs

Install the dependencies in `requirements-route-a.txt`. Keep the original
main cache and its subcaches together. The output path must be new.

```sh
python3 scripts/probe_route_a_literal_pool.py \
  --cache /path/to/system/dyld_shared_cache_arm64e \
  --owner /usr/lib/system/libsystem_m.dylib \
  --start 0x2c28fe3d8 --end 0x2c28fe590 \
  --atom-sha256 293c0d9ee5a73b02bffde343f2850bc81f78bb648c9f8c127b3a8a7caaf11803 \
  --output /path/to/new/system-literal-lifetime.json

python3 scripts/probe_route_a_literal_pool.py \
  --cache /path/to/driverkit/dyld_shared_cache_arm64e \
  --owner /System/DriverKit/usr/lib/system/libsystem_m.dylib \
  --start 0x1815cbe98 --end 0x1815cc050 \
  --atom-sha256 2fbdc57ca8b92373131b4ae933e55794bf6e3e7ea2c4b278687ab97379b5de3c \
  --output /path/to/new/driverkit-literal-lifetime.json
```

For these inputs, exit 1 records a completed diagnostic with an unproven
candidate. Exit 2 records a diagnostic/input error. Exit 0 is still only a
diagnostic result and never grants rewriting permission. The command rechecks
the actual owner, function boundaries, atom digest, opened-file generations
and source pins. It never changes the original cache bytes.

Run the synthetic guard regressions with:

```sh
PYTHONPATH=tests python3 -m unittest -v \
  test_route_a_literal_pool test_route_a_declared_guard_entries test_route_a_proof
```

The ordinary repository and public CI checks remain the validation gates for
the source changes. The evidence file distinguishes the initial local timeout
from the unchanged retry and records the actual result of each attempt.
