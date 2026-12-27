# TB371FC macOS Real-Hardware Readiness: Shader Specialization, DPU Page Flip, and UFS Root

Status on 2026-12-26: **host- and QEMU-model-verified engineering increments; NOT executed on the physical TB371FC tablet.** Physical hardware runs require the owner physically present at the tablet (see [First Light Runbook](ROUTE_A_TB371FC_FIRST_LIGHT.md)).

## Scope & Honesty Boundary

This document tracks the three software blockers between the QEMU `loginwindow`/Desktop bring-up loop ([`ROUTE_A_MACOS_METAL_BUNDLE.md`](ROUTE_A_MACOS_METAL_BUNDLE.md)) and practical execution on the physical Lenovo TB371FC (Snapdragon 870 / SM8250, Adreno 650, SM8250 DPU 6.0, 2944x1840 dual-DSI DSC panel, UFS LUN0):

| Track | Deliverable | Verification Scope | Hardware Verified |
| --- | --- | --- | --- |
| **A. Compositor Shader Specialization** | Full pointer-lattice SCCP (`SccpPtr`) in `scripts/route_a_native_metal/nativemetal-a650-macos.patch` (`cpp/air-to-nir/src/air_to_nir.cpp`), cache rev bump `-sc2-fcspec`, cold-miss/large-IR3 telemetry in `NativeAdrenoMetalV2.mm`, standalone C++17 reference/verifier `drivers/AdrenoMetal/FcSpecializationSccp.h` | Patch applies cleanly to `cyjin-yl/NativeMetal` (`232a723`); synthetic QuartzCore-style 16-feature / 12-helper-call uber-shader benchmark & soundness suite (`tests/test_route_a_native_metal_fc_spec.py`) | `false` (no Apple shaders committed; real QuartzCore `default.metallib` precompile runs privately) |
| **B. SM8250 DPU Hardware Page Flip** | `package/Tb371fcDisplay/MobileFramebufferDpuFlip.h` + opt-in `tb371fc-dpu-flip=1` integration in `package/Tb371fcDisplay/MobileFramebuffer.cpp` & `scripts/route_a_native_display.py` | Host C11 tests (`tests/test_route_a_native_display.py`) covering single-pipe, dual-LM 2944x1840 split-SSPP, parallel multirect, and fail-closed fallback; cross-verified live against `qemu-tb371fc` `hw/display/qcom-dpu-linear-core.c` + `qcom-dpu-sspp.c` (real 2944px dual-LM DMA pixel readback before/after flip & boot-FB restore) | `false` |
| **C. macOS Root on UFS LUN0 (`rootdev=ufs0` + GPT Slice)** | `scripts/route_a_owner_ufs_root/` (`route_a_tb371fc_ufs_gpt_slice.c/.h`, `ufs_normal_root.cpp`, `gpt_image.py`, `__init__.py`), `patches/route-a-owner-ufs-root-12377.patch`, `build_route_a_macos_startup.py --with-ufs-normal-boot`, `pack.py --ufs-root --ufs-normal-boot --ufs-part-guid/--ufs-lba-range`, `make_launchd_root.py --root-medium ufs`, `qemu_check.py --ufs-lun0 --ufs-part-guid` | Standalone C11/UBSan + C++17 GPT-slice & end-to-end synthetic VROOT01 tests (`tests/tb371fc_ufs_gpt_slice_test.c`, `tests/test_route_a_ufs_gpt_slice.py`), `tests/test_route_a_tb371fc_hw_loader.py`, 0-fuzz patch replay on staged XNU 12377; Stage 6A frozen pins untouched | `false` |

---

## Track A: Compositor Shader Function-Constant Specialization

### Root Cause Audited in `NativeMetal/cpp/air-to-nir/src/air_to_nir.cpp`

QuartzCore's compositor fragment shader (`fixed_frag_*`) packs its feature flags into a static-init constant struct (`fc_fragment_shader_config`), selects between `@fc_fragment_shader_config` and a runtime buffer via a Function Constant `select`, reads fields at non-zero struct offsets (`getelementptr`), and passes the config pointer into an internal `noinline` helper called ~12 times.

The prior SCCP FC-pruning pre-pass in `air_to_nir.cpp` had four specific blind spots that prevented dead-branch pruning before NIR/IR3 emission (causing ~48,577 IR3 instructions / ~398 KiB and multi-GB cold LLVM/Mesa memory spikes):

1. **Offset-0-only global pointer tracking:** `sccp_global_ptr` stored only `uint32_t gvid`, and both `InstKind::Gep` and `ConstExprGep` dropped any GEP with non-zero indices (`if (all_zero)`).
2. **No pointer lattice on `Select` or `Phi`:** `InstKind::Select` and `InstKind::Phi` checked `sccp_int_bits(inst.type_id)` and immediately collapsed pointer selects/PHIs to `Bottom`, dropping `select i1 %use_fc, ptr @fc_config, ptr %runtime_buf`.
3. **False mutation on `constant` globals passed to helper calls:** `sccp_mutated_globals` marked any global passed to `InstKind::Call` as mutated, even when `gv->is_const || gv->addr_space == 2u` (Metal `constant` address space is immutable after static initialization).
4. **No incoming pointer-argument seeding for helpers:** `inline_call_target` seeded scalar integer constants from `vals` into the callee's SCCP, but never seeded constant-global pointer arguments (`PtrKind::FuncConstGlobal` / `PtrKind::ConstGlobalData` + constant `byte_offset`).

### Implemented Fix

- **`scripts/route_a_native_metal/nativemetal-a650-macos.patch`**:
  - Replaces `sccp_global_ptr` with a full `SccpPtr { kind, gvid, byte_off, pointee_tid }` lattice supporting non-zero struct/array/vector GEPs (`sccp_step_gep`), pointer `Select`/`Phi`/`Cast`, offset-aware readback from `global_to_fc_index`, `const_global_shadow_`, and flattened `ConstAggregate`/`ConstDataSeq` constant globals.
  - Preserves immutability of `gv->is_const || gv->addr_space == 2u` across `Call` operands while keeping direct `Store`/`AtomicRmw`/`CmpXchg` fail-closed.
  - Records `orig_global_vid` on `PointerRef` and seeds incoming constant-global pointer arguments into helper SCCP passes before NIR emission.
  - Bumps the `air-to-nir` compiler revision tag from `-sc1` to `-sc2-fcspec` so specialized IR3 cache entries never collide with unspecialized cache entries.
  - Adds opt-in cold-compile/large-IR3 telemetry (`NATIVE_METAL_LOG_FC_MISS=1` or `ir3_byte_count > 16384`) in `NativeAdrenoMetalV2.mm` logging `fn`, `fc_count`, `ir3_bytes`, and `key` prefix.
- **`drivers/AdrenoMetal/FcSpecializationSccp.h` + `tests/test_route_a_native_metal_fc_spec.py`**:
  - Exercises the exact pointer-lattice algorithm on a synthetic 16-feature compositor uber-shader with 12 `noinline` helper calls: live work drops from **4,600 -> 178 units (-96.1%)**, live basic blocks from **322 -> 52 (-83.9%)**, and live helper calls from **12 -> 3**.
  - Verifies soundness (runtime `select` and mutable globals keep all branches live) and canonical `MTLFunctionConstantValues` cache-key normalization (named vs indexed equivalence, index override precedence, undeclared index filtering).

---

## Track B: Real SM8250 DPU Hardware Page Flip

### Design (`package/Tb371fcDisplay/MobileFramebufferDpuFlip.h` & `MobileFramebuffer.cpp`)

- Guarded behind explicit opt-in boot-arg **`tb371fc-dpu-flip=1`** (default OFF so QEMU firmware-framebuffer and First Light keep identical behavior with zero regression).
- On `start_hardware()` with `tb371fc-dpu-flip=1`:
  1. Maps MDSS MMIO (`0x0ae00000`, size `0x85000`, uncached).
  2. Runs fail-closed read-only `tb371fc_dpu_probe()`: checks SM8250 DPU revision (`0x60000000`), locates an active `CTL` + active timing-engine `INTF`, and discovers 1 or 2 active linear 8-bit 4B/px (`(SRC_FORMAT & ~0x100) == 0x236ff`) unscaled SSPP pipes/rectangles matching `video.v_baseAddr` and `video.v_rowBytes` (supporting both single-pipe and TB371FC's 2944x1840 dual-LM split-SSPP / parallel-multirect layouts).
  3. If clocks/GDSC are off or no linear scanout pipe matches, unmaps MDSS cleanly and stays on CPU copy.
- On `present()`:
  - When a swap has a single full-screen `BGRA` layer whose `IOMemoryDescriptor::getPhysicalSegment()` yields a single contiguous physical buffer inside the 32-bit DMA aperture (`pa + stride * height <= 0x100000000`):
    - Retains and prepares the `IOMemoryDescriptor`, writes `SSPP_SRC0_ADDR`/`SRC2_ADDR` and `SSPP_SRC_YSTRIDE0` across all active pipes/rects, issues `dsb sy`, and writes `CTL_FLUSH` (`ctl_base + 0x18`).
    - Retires the previous frame's `IOMemoryDescriptor` on a subsequent `verticalBlank()` only after `CTL_FLUSH` clears (`!tb371fc_dpu_flip_pending()`), preventing scanout use-after-free.
  - On any multi-layer blend, half-float `RGhA` surface, partial rect, or non-contiguous IOSurface: calls `tb371fc_dpu_restore_boot_fb()` to flip the DPU back to the boot framebuffer and falls back transparently to `tb371fc_copy_layer()`.

### Verification Evidence

- `tests/test_route_a_native_display.py`: verifies fail-closed probe rejection, 2944x1840 dual-SSPP split-LM flip + restore, parallel multirect flip, and fallback gates under `-std=c11 -Wall -Wextra -Werror`.
- Direct C cross-verification against `cyjin-yl/qemu-tb371fc` `hw/display/qcom-dpu-linear-core.c` + `qcom-dpu-sspp.c` (`-DQCOM_DPU_LINEAR_STANDALONE -DQCOM_DPU_SSPP_STANDALONE`): probed a live 2944px dual-LM (VIG0+VIG1, LM0+LM1, INTF1+INTF2) DPU instance, flipped from `0x9c000000` to `0xd0000000`, latched on vsync, confirmed `INTF_FRAME_COUNT` advance and 47,104 bytes of exact flipped DMA pixel readback with 0 faults, and restored `0x9c000000` cleanly.

### Full-frame model acceptance (2026-12-27)

[UniXNU c7afc447](https://github.com/cyjin-yl/UniXNU-tb371fc/commit/c7afc447d3274390ab2bdce0cee287bad16f6887) passed 9 focused tests (0 failures, 0 skips) and the repository check (860 source/license entries) in an isolated Crater CPU job on Ubuntu 24.04 x86-64, Python 3.12.3, GCC/G++ 13.2.0. The [scanout test](../tests/test_route_a_scanout_consistency.py) verifies the SHA-256 of all ten external model files before compilation. To reproduce with the same public inputs, run these commands from the repository root.

```sh
export ROUTE_A_SCANOUT_QEMU="$(mktemp -d)"
git -C "$ROUTE_A_SCANOUT_QEMU" init -q
git -C "$ROUTE_A_SCANOUT_QEMU" fetch --depth=1 --no-tags https://github.com/cyjin-yl/qemu-tb371fc.git b1d84f5d5efbe820af6846669a54448e4ada13f1
git -C "$ROUTE_A_SCANOUT_QEMU" checkout -q FETCH_HEAD -- hw/display include/hw/display
python3 -B scripts/check_repository.py
python3 -B -m unittest discover -s tests -p 'test_route_a_*display*.py' -v
python3 -B tests/test_route_a_scanout_consistency.py -v
```

Without `ROUTE_A_SCANOUT_QEMU` the A650/DPU test explicitly skips. The other eight run offline. The fixture uses synthetic pixels and bounded memory callbacks, with no firmware or captured screen data.

- **CPU and cache range.** The Metal frontend's `cleanToCoherency` loop visits 340,400 successive 64-byte lines of an 11,840-byte pitch source. Host callbacks model `dc cvac` by copying each line to separate DMA-visible storage and check that `dsb sy` ends the pass. The CPU layer copy matches all 1,840 active rows at the 11,776-byte boot pitch. The two checks exercise the address walk and byte layout independently of real cache hardware.
- **Boot and A650 frames.** The synthetic boot image at `0x9c000000` and the blit input have complementary RGB values at every pixel. QEMU's standalone A650 2D engine writes 21,667,840 active bytes to a different buffer at `0xd0000000`, leaving each 64-byte padding region intact. The DPU consumes that same buffer through two 1,472-pixel VIG/LM paths. Each successful read checks all 5,416,960 RGBA pixels against the coordinate pattern, including the seam, bottom row and opaque XRGB output. The driver requires `UNPACK=0x03020001` for [linear XRGB/ARGB](https://github.com/tem423/android_kernel_lenovo_tb371fc/blob/9d8abebf4ac4d45cf4cc11b5b6bc5e4483d10fd1/techpack/display/msm/sde/sde_formats.c) and contiguous source coverage. A swapped right rectangle and a o…
- **Handoff.** The test checks the barrier callbacks on either side of `CTL_FLUSH`. Before latch the previous buffer remains visible in both directions. After latch the scanout matches the blit, then the restored boot image. A separate fetch fails at the very last pixel after 21,667,836 bytes. Both interfaces signal underrun and advance their counters. Counting boundaries alone cannot establish a complete frame.

This run exercises standalone components. It leaves the guest producer's cache maintenance calls, noncoherent GPU/DPU visibility, SMMU mappings, fence and IRQ delivery, WindowServer composition, DSC/DSI transmission and the physical panel unverified. The direct-flip helper orders MMIO with barriers. Those barriers alone cannot clean a cacheable producer's dirty lines.

---

## Track C: macOS Root on UFS LUN0 & Exact Gap Audit

### Why UFS Root Solves the 2.3 GiB Tablet RAM Ceiling

- A loginwindow/Desktop root with a cut `dyld_shared_cache` is ~2.3 GiB. Putting it in `RAMDisk` overflows the tablet's physical `load_window()` above XNU's RAM window (`0xc0000000 + ram_size` to `0x1f8c00000`).
- With `OwnerRootManifest` (VROOT01: 160 B header + 384 B RSA-3072 signature + 32 B SHA-256 per 4 KiB block):
  - **2.3 GiB UFS root -> `544 + (2300 MiB / 4 KiB) * 32 = 18,842,144 B` (~18.0 MiB) manifest** in RAM!
  - Total kexec image (kernel collection ~150 MiB + TrustCache ~1 MiB + OwnerRootManifest ~18 MiB = ~170 MiB) fits comfortably inside the tablet's real `load_window()` (`0x140000000..0x1f8c00000`, 2.95 GiB free) with `--ram-size 0x80000000` (2 GiB) or `0xc0000000` (3 GiB), touching zero reserved Android/modem/panel ranges.

### Exact Remaining Gaps Between Stage 6A (`rd=ufs0` bash/syslogd) and Full UFS Desktop

1. **Tooling & Packing (closed in this change):**
   - `pack.py --ufs-root --owner-manifest <root.vroot> --trust-cache <TrustCache.bin>`: previously hard-rejected `--owner-manifest` without `--ramdisk`. Now validates VROOT01 geometry, packs `TrustCache` + `OwnerRootManifest` into `/chosen/memory-map` without `RAMDisk`, sets `signed_ramdisk=False`, and ensures `rd=ufs0` / `rootdev=ufs0`.
   - `make_launchd_root.py --normal-boot --root-medium ufs`: installs `ufs_fsck.sh` (accepts read-only APFS on `/dev/disk[0-9]+s[0-9]+` mounted on `/` instead of rejecting non-`md0`) and `ufs_volumes.sh` (verifies `/private/var`, `/private/tmp`, `/Library` tmpfs overlays).
   - `qemu_check.py --ufs-lun0 <root.raw>`: attaches a read-only 4 KiB-sector raw UFS LUN0 image to QEMU `tb371fc,ufs-embedded-ref-clock=on`.
2. **Kernel `rootdev=ufs0` normal-boot bridge (implemented in `scripts/route_a_owner_ufs_root/` + `patches/route-a-owner-ufs-root-12377.patch`):**
   - Keeps all Stage 6A frozen pins (`scripts/route_a_tb371fc_ufs/**` and `scripts/route_a_tb371fc_owner_root/**`) 100% untouched.
   - `build_route_a_macos_startup.py --with-launchd --owner-ram-root-key <owner.vrkey> --verified-root <VerifiedRoot> --with-ufs-normal-boot` builds a unified macOS 27 kernel supporting `rootdev=ufs0` (normal multi-user boot without `rd=`), `rd=ufs0` (Stage 6A restore compatibility), and `rootdev=md0` (RAM root).
   - `IOKitBSDInit.cpp` (`IOFindBSDRoot`): when `native-ufs-apfs-root=1` and (`rootdev=ufs0` with `rd=` absent, or `rd=ufs0`), loads `com.apple.filesystems.tmpfs` (for `rootdev=ufs0`), publishes the read-only VerifiedRoot `RouteATb371fcUfsBlock` `IOBlockStorageDevice`, and fails closed (`panic`) on any UFS/GPT/manifest error without falling back to another disk.
   - `bsd_init.c` (`route_a_owner_root_post_mount()`): after Apple's `FSIOC_KERNEL_ROOTAUTH` and owner-policy verification succeed on `rootdev=ufs0` (or `rootdev=md0`), sets `native_owner_rosv_state = 1`, mounts writable `tmpfs` overlays on `/private/var`, `/private/tmp`, `/Library`, `/Volumes`, copies `/System/Library/Templates/Data/` entries listed in `/usr/libexec/route-a/data.list`, and publishes `IOPlatformUUID` derived from the verified UFS APFS volume UUID (skipped on `rd=ufs0` restore mode).
   - `security/mac_base.c` + `pexpert/gen/bootargs.c`: during `Sandbox` `mpo_policy_init` on that thread only, answers `PE_parse_boot_arg_str("rd", ...)` from `rootdev=ufs0` (when `native-ufs-apfs-root=1`) or `rootdev=md0`, keeping `launchd` in normal multi-user mode and keeping `bsd_init.c` root authentication strictly enforced.
3. **Safe Read-Only GPT Partition-Slice Reader (`route_a_tb371fc_ufs_gpt_slice.c/.h`, physical tablet partition safety):**
   - **NEVER overwrite raw UFS LUN 0 on the physical tablet** (LUN 0 holds Android's GPT table, `super`, `userdata`, etc.).
   - Selects a dedicated macOS partition on UFS LUN 0 via boot-arg and/or ADT `/chosen`:
     - `ufs-root-part-guid=<UUID>` (or `ufs-root-part-guid=boot-uuid` to resolve `/chosen/boot-uuid`), and/or
     - `ufs-root-lba=<start_lba>:<block_count>` (4 KiB logical blocks).
     - Conflict between boot-arg and ADT, or between GUID and LBA range, fails closed (`EINVAL`).
     - Leaving both unset preserves raw LUN 0 (`[0, lun_block_count)`) for existing Stage 6A / QEMU raw APFS tests.
   - **Fail-closed safety invariants (verified by standalone C11/UBSan tests in `tests/tb371fc_ufs_gpt_slice_test.c`):**
     - Strictly read-only: zero write callbacks and zero write paths anywhere in the GPT parser, slice reader, or `RouteATb371fcUfsBlock`.
     - Validates Protective MBR (LBA 0: `0x55AA`, single `0xEE` entry at LBA 1, rejects hybrid MBRs), Primary GPT header (LBA 1: `"EFI PART"`, revision `0x00010000`, header size `92..4096`, `reserved == 0`, IEEE 802.3 header CRC32, usable LBA geometry), full partition-entry array IEEE CRC32, usable-LBA bounds of every active entry, unique target match, and a second full-array pass confirming **zero overlap** against every other active partition and detecting TOCTOU mutation.
     - Clamps every read strictly to `[slice.byte_offset, slice.byte_offset + slice.byte_length)` with overflow checks and 512-byte alignment enforcement; `OwnerRootManifest` (`VROOT01`) signs and verifies logical blocks `0..N-1` of the **partition slice** (NOT raw LUN 0 LBA 0).
     - `RouteATb371fcUfsBlock` reports only `slice.byte_length` to `IOStorageFamily` / `IOMedia` / `APFS`, so macOS cannot address Android partitions or LUN 0 GPT sectors.
   - Physical tablet partitioning/flashing remains strictly **owner-gated** (`hardware_boot_verified: false`).
4. **Other Desktop blockers (tracked in `cyjin-yl/tb371fc-index#1`):**
   - `opendirectoryd` password verification without a Secure Enclave (`SecureToken` crash on `dscl -authonly` / `dscl -passwd`).
   - Full `WindowServer` -> `loginwindow` -> `Dock`/`Finder` pixel & session-agent completion in QEMU.

---

## Commands: Build, Sign, Pack, and Verify UFS Root in QEMU (Private Inputs Outside Repo)

```sh
# 1. Build UFS-ready APFS root (outside repo; private Apple inputs)
python3 scripts/route_a_tb371fc_hw_loader/make_launchd_root.py \
  --image "$EXT/RestoreRamDisk.dmg" --image-sha256 "$IMG_SHA" \
  --overlay "$EXT/os-tree" --own-tree "$METAL_OUT/tree" \
  --apfs-tool "$APFS_TOOL" --sosetta "$SOSETTA_BIN" --pacga-kernel "$KERNEL_MACHO" \
  --shared-cache "$DSC_SEALED" --shared-cache-report "$DSC_SEALED/report.json" \
  --normal-boot --root-medium ufs --mib 2400 --output "$WORK/ufs-root"

# 2. Sign the UFS root image into VROOT01 OwnerRootManifest (~18.8 MiB)
python3 scripts/route_a_owner_ram_root/sign_root.py sign \
  --private "$OWNER_KEY_PEM" --image "$WORK/ufs-root/root.raw" \
  --volume-uuid "$ROOT_UUID" --output "$WORK/ufs-root/root.vroot"

# 0. Build macOS 27 kernel with rootdev=ufs0 normal-boot + GPT slice bridge
python3 scripts/build_route_a_macos_startup.py ... --with-launchd \
  --owner-ram-root-key "$OWNER_KEY_VRKEY" --verified-root "$VERIFIED_ROOT" \
  --with-ufs-normal-boot --output "$WORK/startup-ufs"

# 3. Pack kexec image WITHOUT RAMDisk for normal multi-user UFS boot (rootdev=ufs0 + GPT partition GUID)
#    (Omit --ufs-part-guid only for raw LUN0 QEMU images; ALWAYS set --ufs-part-guid on GPT disks!)
python3 scripts/route_a_tb371fc_hw_loader/pack.py \
  --kernel "$KERNEL_COLLECTION" --ufs-root --ufs-normal-boot \
  --ufs-part-guid "$MACOS_GPT_PART_GUID" \
  --owner-manifest "$WORK/ufs-root/root.vroot" \
  --trust-cache "$WORK/ufs-root/TrustCache.bin" \
  --placeholder-boot-policy --boot-uuid "$ROOT_UUID" \
  --command-line "-v debug=0x14e -noprogress tb371fc-display=1 tb371fc-gpu-pool=16" \
  --qemu-serial --output "$WORK/xnu-ufs.img" --report "$WORK/xnu-ufs.pack.json"

# 4. Boot in QEMU with read-only GPT-partitioned UFS LUN0 attached (pre-validates GPT GUID before boot)
python3 scripts/route_a_tb371fc_hw_loader/qemu_check.py \
  --qemu "$QEMU_BIN" --image "$WORK/xnu-ufs.img" \
  --ufs-lun0 "$WORK/ufs-root/lun0-gpt.raw" \
  --ufs-part-guid "$MACOS_GPT_PART_GUID" \
  --clock-mode instruction-1ns --seconds 180 --output "$WORK/qemu-ufs-run"
```

---

## Real TB371FC Tablet First Light & macOS UFS Readiness Checklist (Owner Physically Present ONLY)

> **SAFETY GATE:** Do NOT run any step below remotely or unattended. The owner must be physically at the tablet with a camera recording the panel and ready to hold Power for forced recovery if needed.

- [ ] **Step 1 — First Light (read-only kexec, zero storage access):** Follow [`ROUTE_A_TB371FC_FIRST_LIGHT.md`](ROUTE_A_TB371FC_FIRST_LIGHT.md#start-from-the-boot-menu) via `tb-bootmenu` (`bootmenu.once` on exFAT SD card; flashes nothing). Record video of the 5 loader bands + 8 kernel progress blocks + expected `image4 interface not available` panic + watchdog reset (~33 s).
- [ ] **Step 2 — Verify EL1/GIC/cache/hypervisor behaviour from Step 1:** Confirm no magenta stub fault, no `DC IVAC` trap, Group 1 timer IRQ fires, and watchdog resets cleanly back to Android/Linux.
- [ ] **Step 3 — Precompile specialized A650 `air-cache.nmpack`:** Rebuild `NativeAdrenoMetal.bundle` with the updated `-sc2-fcspec` `nativemetal-a650-macos.patch` and precompile QuartzCore/CoreAnimation/AppKit shaders on a cloud host (kept private) so `WindowServer` has zero cold-LLVM OOMs.
- [ ] **Step 4 — Validate `tb371fc-dpu-flip=1` after Step 1:** Verify bootloader/Linux MDSS/DPU state (`0x0ae00000`) stays clocked across kexec before enabling `tb371fc-dpu-flip=1`; keep default CPU copy (`tb371fc-display=1` without `tb371fc-dpu-flip=1`) for initial macOS panel bring-up.
- [ ] **Step 5 — Dedicated GPT partition slice for UFS root (NEVER raw LUN0 on tablet):** Kernel `rootdev=ufs0` normal-boot bridge (`build_route_a_macos_startup.py --with-ufs-normal-boot`) and read-only GPT partition-slice reader (`route_a_tb371fc_ufs_gpt_slice.c/.h`) are implemented and host-verified; owner-gated next step is booting the full ~2.3 GiB GPT-sliced UFS root in QEMU first, then (only with owner physically present) provisioning a dedicated non-overlapping GPT partition on the tablet and passing `--ufs-part-guid`.
