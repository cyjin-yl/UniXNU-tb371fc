# Ordinary A64 scalar multiply qualification

This change adds word-decoded scalar multiply semantics to the non-TPRO state
analyzer and its shared protected-stack interpreter. The qualification used
public repository source and independently authored A64 vectors. It did not
read Apple binaries, execute an XNU or dyld fragment, start a guest, or establish
an operating-system boot milestone.

## Source and behavior

The source baseline is
`22d4b705d0228d24e83e5bf8a5a0bd148b293d53` in
`cyjin-yl/UniXNU-tb371fc`. The two candidate manifests bind the exact source
bytes, including the unchanged regression dependencies. Candidate v2 changes
six repository paths: the interpreter, its documentation, two new test suites,
one authored vector fixture, and one existing bit-operation test expectation.

The implementation handles 32/64-bit `MADD` and `MSUB`, their `MUL` and `MNEG`
aliases, signed/unsigned widening multiply-add/subtract and their aliases, and
64-bit `SMULH`/`UMULH`. It preserves the architectural width, modular result,
zero-register semantics, operand aliasing, and unchanged NZCV/memory state.
Unknown or pointer-valued multiplicands remain unknown. Unsupported allocation
shapes are rejected without manufacturing a concrete result.

High-half multiply support is deliberately limited to canonical `Ra=31`
encodings. Other `Ra` values are rejected conservatively; this evidence does
not classify them as portable supported forms. The fixed
[QEMU decoder](https://github.com/qemu/qemu/blob/7c949c53e936aa3a658d84ab53bae5cadaa5d59c/target/arm/tcg/a64.decode)
and [LLVM instruction definitions](https://github.com/llvm/llvm-project/blob/cd708029e0b2869e80abe31ddb175f7c35361f90/llvm/lib/Target/AArch64/AArch64InstrFormats.td)
provide independent encoding references. The tests include a mathematical
16-bit-limb product oracle rather than reusing the implementation's arithmetic.

Capstone is imported when a real `Program` is constructed, so standard-library
semantic tests can import the state interpreter without a native decoder.
Real-byte decoding still requires Capstone and fails if it is unavailable.
The real-decoder tests also verify the existing `core.capstone` metadata access
used by the stack analyzer. No alternate decoder or skip was introduced.

## Final qualification

[qualification03.json](qualification03.json) is the unchanged final runner
receipt. All seven suites passed with **145 tests and zero skips**. The 31 new
tests are included in that total; the separate earlier local 26-test run is
not added to it.

| Suite | Tests | Result |
| --- | ---: | --- |
| Addressing | 27 | Pass, zero skips |
| Bit operations | 27 | Pass, zero skips |
| Conditional operations | 14 | Pass, zero skips |
| Protected stack | 23 | Pass, zero skips |
| State analysis | 23 | Pass, zero skips |
| Scalar multiply semantics | 26 | Pass, zero skips |
| Scalar multiply through real Capstone decoding | 5 | Pass, zero skips |

LLVM MC 19.1.7 and GNU AArch64 assembler/binutils 2.44 independently assembled
the same 18 authored instructions. Both 72-byte text sections exactly match
the checked-in words, with SHA256
`f237527982baed9ba58fb67dcf82b40a24fef539aa998f179d2e1ecce72c37b5`.
This is an encoding comparison, not guest execution.

The final run used Python 3.13.5 and Capstone 5.0.6. Its 14 child commands all
exited zero and were reaped; their recorded nice values were 10. The runner
recorded nice 10 and best-effort I/O priority 7 under the shared heavy-job
scheduler. All 13 input hashes were checked before and after the run and were
unchanged. The final tmux process independently exited zero.

| Bound artifact | SHA256 |
| --- | --- |
| Final qualification receipt | `7eb4ad8bc06849812027106a59d145e84c72bc84a0f4e4cd590dfa6d4551ae3b` |
| Candidate v2 manifest | `a47cef597683a3699015dd572d051f02a7e64b38808f17464133d0aeac7a80c3` |
| Frozen validation runner | `dd46e518322b939fc5be6b0362d5ba398382d2a44b5ebd24961b4a69665612be` |
| Interpreter | `82ca8563043f1d4bbb4bf739d356c703c44f2de14cb8e51b68da6ab803ee79e1` |
| Private dependency environment receipt | `11ab0b8f09d29c5c9653f60f0e65d7eeef749aaa140297d20d6edbfa62269bd8` |
| Original capture archive (outside the current Git tree) | `c8effbd9b841203d3d7795ee153f01478f89258d717e0d77c8b393db276fa8a1` |

## Preserved failed attempts

The earlier records remain failed and have not been rewritten:

1. [qualification01.json](qualification01.json) stopped at the dependency
   version guard. The shared interpreter had Capstone 5.0.7, whereas the
   repository requires 5.0.6. No unit suite or instruction assembly ran in
   that attempt. The prior PR48 receipt did not record Capstone's version;
   this report makes no retrospective version claim for that run.
2. [qualification02.json](qualification02.json) used the private 5.0.6
   environment. Both assemblers agreed and the 27 addressing tests passed.
   The old bit-operation suite then failed because one test explicitly
   required `MUL` to remain unmodeled. Candidate v2 changes only that retained
   regression expectation: all four bit-operation handlers must still reject
   the word without changing state, while the analyzer must return the exact
   product 72. The existing UDIV/SDIV/ADC/vector-ORR rejection assertions and
   the suite's 27-test count remain intact. Production logic did not change.

The isolated environment was created under the task directory. The official
PyPI release JSON selected
`capstone-5.0.6-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl`, whose
downloaded bytes were verified against SHA256
`0358855773100bb91ae6681fabce7299df83156945ba943f6211061a592c54a6`
before installation with `--no-index --no-deps --only-binary=:all:`.
[environment.json](environment.json) records the exact creation/install/probe
commands, native package location, and successful exits. The system and shared
Python environments were not modified.

## Raw records and continuing CI

The first publication head, `a1ad89a3501548a51f3089175048ec960e0898bd`,
failed the repository-content check because its compressed evidence archive
contained binary data. The independent kernel-source and ordinary PACGA
fixture jobs passed. The original
[failure log](ci-first-failure.log) and
[CI run](https://github.com/cyjin-yl/UniXNU-tb371fc/actions/runs/46357117001)
remain visible. This delivery-only follow-up removes that archive from the
current Git tree and expands its UTF-8 text members. It does not change the
six qualified source/test/documentation paths or rerun/relabel the 145-test
qualification.

[raw-text/](raw-text/) contains **68** byte-exact UTF-8 records, totaling
99,011 bytes: the three attempt receipts and their command stdout/stderr,
authored assembly source, dependency metadata/logs, and staging receipts.
[public-text-manifest.json](public-text-manifest.json) binds those 68 actual
public text files. Each JSON receipt beside this README is an identical copy
of the corresponding raw-text record.

[raw-file-manifest.json](raw-file-manifest.json) is the **original 72-member
archive manifest**, not a claim that all 72 members were expanded into Git.
Its four 72-byte assembler text outputs remain in the original archive
outside the current Git tree. Their SHA256 values remain in both manifests
and the qualification receipts, and the authored instruction words remain in
the source fixture. The original 22,144-byte archive is also retained in the
first publication commit's history; no history was rewritten. No dependency
wheel, guest image, system binary or original device log is added here.

The existing `source-check.yml` installs `requirements-route-a.txt` and runs
`scripts/check_route_a.py`, which uses unittest discovery with
`test_route_a_*.py`. Both new suites are therefore included without a workflow
change. The exact publication head still needs its own public CI result.
These 145 targeted tests are not a claim that every repository test, a full
XNU build, launchd, or a desktop has been qualified.
