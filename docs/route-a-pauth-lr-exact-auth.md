# Exact fixed-register PAuth-LR authentication support

The original system-cache proof completed with two unproven words and a separate, correctly rejected cross-owner exclusive-monitor domain. One unproven word was PACIB in libunwind because the strict walk stopped at the preceding AUTIB171615. The actual 36-byte function was read from the pinned original cache and its LC_FUNCTION_STARTS interval, without changing it.

This change recognizes only AUTIA171615 (0xdac1bbfe) and AUTIB171615 (0xdac1bffe). Arm specifies X17 as the authenticated pointer and X16 and X15 as the two modifier inputs. They have fixed encodings and no explicit operands. The existing process-wide plain-pointer compatibility ABI lowers these two authentication operations to NOP and records both modifiers. This is not preservation of pointer authentication, authentication failures, or the source architecture's authentication-failure exceptions. The existing requires_plain_pointers=true and authentication_preserved=false contract remains mandatory.

The vectorized census includes the two exact words. The CFG's normal LLVM feature set is unchanged. Only those exact words are submitted to the same held LLVM session with the additional +pauth-lr feature; the returned mnemonic and empty operands are checked. Other words continue through the previous feature set. No other PAuth-LR, GCS or return family is added. Capstone's unknown register-write result remains unknown, so this decode cannot become an invented register-preservation certificate.

The instruction-delta monitor classification is the existing compatibility-ABI no-memory/monitor-operation class. No load, store, syscall or monitor clear is added. A live reservation at a return is still recorded, and mixing such an owner with another owner that introduces a PACGA SVC is still rejected.

## Evidence and limits

The held Debian LLVM 19.1.7 probe recognized the two exact words only after +pauth-lr was requested; 0xdac1bfff and 0xffffffff remained hard failures. CI's analysis decoder dependency is updated from LLVM 18 to LLVM 19 to match the exercised feature family. No public CI run is claimed here.

Thirteen new tests passed with the final test file. Twenty-eight existing instruction and exclusive-effect tests passed with the identical three production files. The first 41-test run had one test-only error: an authored fixture passed a NumPy int64 PC to the intentionally strict built-in-int monitor API. The fixture now converts its census index to int, matching the real cache caller. The original failure and test sources remain in the owned scope; no production guard was loosened.

The nine-word original function shape is exercised through the actual LLVM oracle and strict CFG walk. The tests also keep missing roots, reserved neighbors, unknown register effects, wrong oracle mnemonics/operands, changed monitor effects, and mixed-domain SVC hazards rejected.

The earlier full system-cache proof is not requalified by these tests. Its two unproven words, 19 live-state escapes, and 728 introduced exceptions remain recorded in that immutable result. The mathematical-library site has an empty LC_DATA_IN_CODE table and is still unresolved. No original-cache rewrite, root installation, signing, guest execution, kernel change or public branch update is performed by this source delivery.

## Reproduction

Use the repository's Route A Python dependencies and an LLVM 19 llvm-mc on PATH:

    python3 -B -m unittest discover -s tests -p test_route_a_pauth_lr_auth.py -v
    python3 -B -m unittest discover -s tests -p test_route_a_instructions.py -v
    python3 -B -m unittest discover -s tests -p test_route_a_exclusive_edits.py -v

The delivery records each changed preimage and output hash. The integration owner must update the aggregate source inventory and approve the entire new producer source set before a new complete cache run or any joint-root admission. Prior summaries bound to the old source hashes cannot be reused as new-source proof.

## Primary references

- Arm A64 instruction set, AUTIA171615/AUTIB171615, FEAT_PAuth_LR:
  https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85
- LLVM AArch64 instruction definitions, SignAuthFixedRegs:
  https://github.com/llvm/llvm-project/blob/029d9fab2445abc6459ee3cf7f1100e332b7f0ac/llvm/lib/Target/AArch64/AArch64InstrInfo.td
- GNU exact encoding table, independent fixed-word reference:
  https://github.com/bminor/binutils-gdb/blob/d8696b878076811bee536aa1001725e6155fcade/opcodes/aarch64-tbl.h

The actual LLVM decoder identity, oracle results, original-function read, complete test receipts, and the limited independent text review are bound in the accompanying evidence.

## Integration and bounded original-input check

The 2026-12-01 integration restores commit `1591139209a753c62bfa0f62e13094c1eb652278` onto `ee75f293095744e82dfac93dc1b8effcc8a4c674` from its existing publication02 patch and bundle. The bundle SHA-256 is `afdb9bef616660ef6c122cc3b4c102b03e8a7320e34f18ed1fdd444eda72e1c6`; the patch SHA-256 is `be69f757866ada36dfb6fff86e7cd539c024a7aa95161885cf50e4949b245dde`. The production preimages match the new base exactly. The two existing integration entries in `upstream/source-manifest.json` record their new output identities and retain the old identities and delivery provenance. Original upstream hashes, licenses and historical receipts remain unchanged.

The new exact-slice regression caught one transcription error in the delivered nine-word test fixture: the recorded original bytes `09 00 04 91` encode `ADD x9,x0,#0x100` (`0x91040009`), while that fixture used `0x91000409` (`#1`). The current test uses the recorded word. This changes the fixture only; the restored production delta and the historical 13+28 test receipts retain their original identities and scope.

`scripts/probe_route_a_pauth_lr_cache_function.py` prepares a narrow check against the original CacheSet. It bounds the main header identity and inventory size before opening its declared subcaches. It obtains the libunwind image from that inventory, requires the selected VA to be a real `Image.roots()` unwind-covered `LC_FUNCTION_STARTS` entry, and obtains the 36-byte end from the next declared entry within the same instruction section. The fixed observation address alone cannot create a root. Each original word is read at its VA and the complete slice must match the recorded SHA-256.

The existing `dc.Cache` reader opens all 78 runtime members and maps approximately 5.945 GB of cache files read-only. It enumerates their metadata and sparsely reads the selected image's metadata and function bytes; it does not restrict file opens to the main file and `.73`. The runner's virtual-address-space limit must accommodate these mappings and the analysis runtime. The planned container invocation uses an 8 GiB address-space limit, with resident/container memory limits kept separate, and one OpenBLAS/OMP worker thread. A 4 GiB address-space limit would reject this metadata-only use before the function analysis.

An identified LLVM 19 session supplies the exact PAuth-LR decode to the existing strict CFG walker. All nine instructions must prove within this interval. The report records their actual decodings, the two proposed NOP edits and the fragment's exclusive-effect result. It creates only a JSON report; it does not write a cache output or execute target instructions. It does not scan cache-wide slide targets or declarations, hash complete cache members, or substitute empty pointer sets for a full owner proof. Full owner/cache verification, conversion-domain admission and boot remain false even on success.

After creating an owned output directory and placing the reviewed source in `PAUTH_LR_SOURCE`, run inside the existing analysis container:

```sh
PATH=/usr/lib/llvm-19/bin:$PATH PYTHONDONTWRITEBYTECODE=1 \
  /work/route-a-venv/bin/python3 -B \
  "$PAUTH_LR_SOURCE/scripts/probe_route_a_pauth_lr_cache_function.py" \
  --cache /work/continuation-20261126-de594/lab/a03-006b-largest-001/input/dyld_shared_cache_arm64e \
  --output "$PAUTH_LR_RUN/libunwind-function.json" \
  --plain-pointers
```

The report path must be new. Exit status zero means only `original_function_static_verified=true` after the input generations, slice, decoder, source identities and cleanup have all passed. A failed check emits a failed report and returns one. The script's metadata/identity negative tests can be run with `python3 -B -m unittest discover -s tests -p test_route_a_pauth_lr_cache_function.py -v`. Preparing this script does not establish that the original-input check has executed.

## CI integration follow-up

PR #57 CI run `46585660923` ran 1,260 tests with one error and one skip. The error was the existing `OracleProtocolTests.test_control_and_transaction_forms_remain_unknown_after_oracle` regression. Its mocked decoder returns the supplied control/transaction records for every call. `llvm_oracle()` unnecessarily called the additional `+pauth-lr` decoder with an empty fixed-auth partition, then correctly rejected those unrelated returned records in the exact-pair check. The failure was reproduced locally before the fix.

The follow-up calls the additional oracle only when the fixed-auth partition is nonempty. The exact word, mnemonic and empty-operands checks remain unchanged, and no test assertion is weakened. The full 13-test `OracleProtocolTests` class and nine PAuth-LR tests that do not require a real LLVM executable passed locally: 22 tests, no failures or skips. Those nine cover the plain-pointer contract, exact encoding census, reserved neighbors, oracle feature selection and rejection, unknown register writes, replacement effects and cross-owner exception rejection. A subsequent complete CI run and original-cache qualification remain separate results. The source manifest retains the delivered producer's original bytes and SHA-256 alongside this follow-up; historical evidence files are unchanged.
