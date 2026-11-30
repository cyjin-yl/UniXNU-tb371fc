# Reproduce the reviewed IOStorageFamily ABI contract

This package verifies the exact 24A446 IOStorageFamily input and reconstructs the already reviewed import contract with SHA-256 `14775fed27ee3b34c5fa72ea90b62fada1632b52e7de52ad87d6ae0d2352aa19`. The public `metadata-only.json` is a projection for review and reproduction. It is **not a binding approval or an input to the fileset binder**.

The projection contains names, source pins, full-function hashes and extents, class identity chains, compiler slot labels, and all original vtable pointer metadata. It omits all 14 instruction arrays, including the 23 raw instruction words present in the private full contract. The extractor reads the original input supplied by the operator and reconstructs those arrays in a fresh scratch output. It refuses any output whose complete JSON bytes do not have the exact approved digest. No original kernelcache, instruction byte array, or private full contract is distributed here.

## Identity and ABI evidence

The stripped IOStorageFamily member has 563 declared function starts and no usable named function symbols or export trie. Its real `__mod_init_func` entry, the `IOBlockStorageDevice` class name, class size `0x90`, parent metaclass reference, and actual `getMetaClass` return identify the class. The constructor writes this class's instance vptr after the real parent constructor. A real derived class supplies independent constructor and complete/deleting destructor call chains.

The compiler's base-class vtable has 193 entries: two header words, 190 function slots, and one trailing zero vcall offset. The original full 1544-byte table and every chained/authenticated pointer tuple are verified. The imported address point is the table base plus 16. The six method identities come from class-anchored slots and the pinned public source ABI, including the three distinct methods whose implementations happen to have identical Unsupported return bodies.

The original family base destructor is an eight-byte tail to the real parent destructor. It does not retain its own vptr store. The transitive original IOService destructor writes its sentinel. The metadata preserves the existing `reference-order` provenance for the parent's name mapping and separately records the actual parent GOT target, full body hash, and derived-class use. This package does not upgrade that historical naming provenance or interchange destructor variants.

Official source baseline: [IOStorageFamily commit 7edb88fbae296fb7c8ce2f64e115e116e566d51c](https://github.com/apple-oss-distributions/IOStorageFamily/tree/7edb88fbae296fb7c8ce2f64e115e116e566d51c), tagged `IOStorageFamily-337.100.1`. The exact header, implementation and actual target compiler layout are pinned below and in the tool. The previous real target compilation and full import analysis produced exactly eight missing family functions and this vtable. This extraction command does not run a compiler.

## Inputs

| Input | SHA-256 |
|---|---|
| Original 24A446 kernelcache, 80,035,840 bytes | `38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a` |
| Existing `kc_image.py` image reader | `0827ad4e5eabcfeca74aa8606cbc1e0cd56dfba577be0334b662c930b11355c5` |
| Actual target `exact-provider-layout.txt` | `3ff6a491849be9d08edca6e8ee186c65ac26e6bb7d4cf96d36857de8114b890d` |
| Official `IOBlockStorageDevice.h` | `afe6609327355c84a70f764c55291d41931e47dedbfb49dc9a2b3601902cdd9c` |
| Official `IOBlockStorageDevice.cpp` | `91391448f3abced8238f71cce6b9f1062bd22e43994243e25c86df3e73ffd848` |
| Public metadata-only projection | `4e216818e99fd03921a6d7b5aad6d94b11c010ceb84043a22af993d1f10626db` |

The exact extraction environment uses Capstone **5.0.7**. An earlier assumption of 5.0.6 was corrected by reading the installed version before this reproducer was qualified. The exact output digest remains the final decoder/serialization check. The source reader is executed from its pinned bytes and is not modified or copied over an upstream checkout.

## Run

Supply explicit paths to the existing inputs and a new output directory whose parent already exists outside every source checkout and input directory:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/route_a_iostorage_abi/extract.py \
  --kernelcache /assets/24A446/kernelcache.release.iPad17,1_2_3_4 \
  --kc-image /sources/pinned-fileset-tools/kc_image.py \
  --layout /evidence/provider-target/exact-provider-layout.txt \
  --header /sources/IOStorageFamily/IOBlockStorageDevice.h \
  --implementation /sources/IOStorageFamily/IOBlockStorageDevice.cpp \
  --output /scratch/iostorage-abi-reproduction-001
```

Only the explicit CLI paths are opened. Historical path strings retained in the metadata are inert provenance text needed to preserve the exact reviewed JSON identity; they are not resolved or opened. The command pins all regular input files before executing the reader or creating output, refuses FIFOs and devices, protects source/input and enclosing Git trees, and never reuses an output directory. It checks input file identities again after analysis. The generated full contract is mode 0600 and must remain outside the public repository. A separate report records input hashes, all verified spans, the 190 vtable slots, exact output identity, and the absence of compiler or guest execution.

Small output-isolation and metadata boundary tests use only authored temporary files:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_route_a_iostorage_abi.py
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest discover -s tests -p test_route_a_iostorage_abi.py
```

## Recorded verification

The real reconstruction passed on the pinned 80,035,840-byte input in one execution. It verified 20 unique complete function/auth-stub spans, 196 unique chained-pointer sites, and all 190 table slots, then reconstructed the 14 arrays/155 instructions and reproduced the exact 129,967-byte approved contract. The complete actual report has SHA-256 `7bbc26b3d144a25f9fbde6fc9395513c09679f787798f5042b5d844d9a888e5f`; the public metadata-only receipt is [evidence/reconstruction001.json](evidence/reconstruction001.json). No compiler or guest was executed by that run.

All 12 authored boundary tests passed both in normal Python and with `python -O`; their original tool outputs are retained in [evidence/boundary-tests001.json](evidence/boundary-tests001.json). These tests cover source/Git/output isolation, symlinks, FIFO refusal, exclusive writes, file pins, and the distinction between projection and binding approval. They do not replace the separate real-input reconstruction gate.

Neither the extractor nor these tests establish provider matching, a mounted APFS root, or guest userspace; those require the separately recorded real boot.
