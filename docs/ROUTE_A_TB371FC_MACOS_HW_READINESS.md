# TB371FC macOS Real-Hardware Readiness: Shader Specialization, DPU Page Flip, and UFS Root

Status on 2026-12-26: **host- and QEMU-model-verified engineering increments; NOT executed on the physical TB371FC tablet.** Physical hardware runs require the owner physically present at the tablet (see [First Light Runbook](ROUTE_A_TB371FC_FIRST_LIGHT.md)).

## Scope & Honesty Boundary

This document tracks the three software blockers between the QEMU `loginwindow`/Desktop bring-up loop ([`ROUTE_A_MACOS_METAL_BUNDLE.md`](ROUTE_A_MACOS_METAL_BUNDLE.md)) and practical execution on the physical Lenovo TB371FC (Snapdragon 870 / SM8250, Adreno 650, SM8250 DPU 6.0, 2944x1840 dual-DSI DSC panel, UFS LUN0):

| Track | Deliverable | Verification Scope | Hardware Verified |
| --- | --- | --- | --- |
| **A. Compositor Shader Specialization** | Full pointer-lattice SCCP (`SccpPtr`) in `scripts/route_a_native_metal/nativemetal-a650-macos.patch` (`cpp/air-to-nir/src/air_to_nir.cpp`), cache rev bump `-sc2-fcspec`, cold-miss/large-IR3 telemetry in `NativeAdrenoMetalV2.mm`, standalone C++17 reference/verifier `drivers/AdrenoMetal/FcSpecializationSccp.h` | Patch applies cleanly to `cyjin-yl/NativeMetal` (`232a723`); synthetic QuartzCore-style 16-feature / 12-helper-call uber-shader benchmark & soundness suite (`tests/test_route_a_native_metal_fc_spec.py`) | `false` (no Apple shaders committed; real QuartzCore `default.metallib` precompile runs privately) |
| **B. SM8250 DPU Hardware Page Flip** | `package/Tb371fcDisplay/MobileFramebufferDpuFlip.h` + opt-in `tb371fc-dpu-flip=1` integration in `package/Tb371fcDisplay/MobileFramebuffer.cpp` & `scripts/route_a_native_display.py` | Host C11 tests (`tests/test_route_a_native_display.py`) covering single-pipe, dual-LM 2944x1840 split-SSPP, parallel multirect, and fail-closed fallback; cross-verified live against `qemu-tb371fc` `hw/display/qcom-dpu-linear-core.c` + `qcom-dpu-sspp.c` (real 2944px dual-LM DMA pixel readback before/after flip & boot-FB restore) | `false` |
| **C. macOS Root on UFS LUN0** | `pack.py --ufs-root` (packs `OwnerRootManifest` + `TrustCache` without `RAMDisk` + validates VROOT01 geometry), `make_launchd_root.py --root-medium ufs` + `ufs_fsck.sh`/`ufs_volumes.sh`, `qemu_check.py --ufs-lun0` | Host unit tests (`tests/test_route_a_tb371fc_hw_loader.py`); Stage 6A previously proved zero-RAMDisk UFS LUN0 `/dev/disk1s1` launchd+bash+syslogd in QEMU (`ROUTE_A_MACOS_STAGE6A_UFS_LUN0_VERIFIED_ROOT.md`) | `false` |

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
2. **Kernel `rootdev=ufs0` normal-boot bridge (next kernel increment):**
   - Stage 6A boots `rd=ufs0` (which puts Apple's `launchd` into restore environment). For full multi-user `WindowServer`/`loginwindow` off UFS without `RAMDisk`:
     - Teach `RouteATb371fcUfsRootRequested()` to accept `rootdev=ufs0` (when `rd=` is absent) in a new macOS27 UFS normal-boot increment (keeping Stage 6A's frozen `scripts/route_a_tb371fc_ufs/source/*` pins untouched!).
     - Combine the UFS verified-root `IOBlockStorageDevice` (`scripts/route_a_tb371fc_owner_root`) with `route_a_owner_ram_root`'s post-mount tmpfs overlay (`/private/var`, `/private/tmp`, `/Library` + `/System/Library/Templates/Data/` copy) and Sandbox `mac_policy_init` read-only root handling.
     - Note on `storagekitd` / `diskarbitrationd`: both run against the published read-only `IOMedia` (`/dev/disk0` -> APFS `/dev/disk1s1`) once `DiskManagement`, `StorageKit`, and `DiskArbitration` framework `Resources` are present in the root (already proven in `l1.env`).
3. **Physical UFS partition / LUN placement on TB371FC (owner-gated):**
   - Stage 6A and `route-a-sm8250-cold-ufs` target raw **UFS LUN 0** (`lun == 0`, 4 KiB logical blocks). On the physical tablet, UFS LUN 0 holds Android's GPT partition table (`userdata`, `super`, etc.). **NEVER overwrite raw UFS LUN 0 on the tablet!** Before real-tablet UFS root boot, add a GPT partition-offset / named-partition slice reader (`gpt` partition UUID or explicit LBA range in `RouteATb371fcUfsBlock`) so macOS reads a dedicated partition without touching Android partitions.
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

# 3. Pack kexec image WITHOUT RAMDisk (~170 MiB total; fits tablet load_window!)
python3 scripts/route_a_tb371fc_hw_loader/pack.py \
  --kernel "$KERNEL_COLLECTION" --ufs-root \
  --owner-manifest "$WORK/ufs-root/root.vroot" \
  --trust-cache "$WORK/ufs-root/TrustCache.bin" \
  --placeholder-boot-policy --boot-uuid "$ROOT_UUID" \
  --command-line "-v debug=0x14e -noprogress rd=ufs0 tb371fc-display=1 tb371fc-gpu-pool=16" \
  --qemu-serial --output "$WORK/xnu-ufs.img" --report "$WORK/xnu-ufs.pack.json"

# 4. Boot in QEMU with read-only UFS LUN0 attached (zero RAMDisk)
python3 scripts/route_a_tb371fc_hw_loader/qemu_check.py \
  --qemu "$QEMU_BIN" --image "$WORK/xnu-ufs.img" \
  --ufs-lun0 "$WORK/ufs-root/root.raw" \
  --clock-mode instruction-1ns --seconds 180 --output "$WORK/qemu-ufs-run"
```

---

## Real TB371FC Tablet First Light & macOS UFS Readiness Checklist (Owner Physically Present ONLY)

> **SAFETY GATE:** Do NOT run any step below remotely or unattended. The owner must be physically at the tablet with a camera recording the panel and ready to hold Power for forced recovery if needed.

- [ ] **Step 1 — First Light (read-only kexec, zero storage access):** Follow [`ROUTE_A_TB371FC_FIRST_LIGHT.md`](ROUTE_A_TB371FC_FIRST_LIGHT.md#start-from-the-boot-menu) via `tb-bootmenu` (`bootmenu.once` on exFAT SD card; flashes nothing). Record video of the 5 loader bands + 8 kernel progress blocks + expected `image4 interface not available` panic + watchdog reset (~33 s).
- [ ] **Step 2 — Verify EL1/GIC/cache/hypervisor behaviour from Step 1:** Confirm no magenta stub fault, no `DC IVAC` trap, Group 1 timer IRQ fires, and watchdog resets cleanly back to Android/Linux.
- [ ] **Step 3 — Precompile specialized A650 `air-cache.nmpack`:** Rebuild `NativeAdrenoMetal.bundle` with the updated `-sc2-fcspec` `nativemetal-a650-macos.patch` and precompile QuartzCore/CoreAnimation/AppKit shaders on a cloud host (kept private) so `WindowServer` has zero cold-LLVM OOMs.
- [ ] **Step 4 — Validate `tb371fc-dpu-flip=1` after Step 1:** Verify bootloader/Linux MDSS/DPU state (`0x0ae00000`) stays clocked across kexec before enabling `tb371fc-dpu-flip=1`; keep default CPU copy (`tb371fc-display=1` without `tb371fc-dpu-flip=1`) for initial macOS panel bring-up.
- [ ] **Step 5 — Dedicated GPT partition slice for UFS root (NEVER raw LUN0 on tablet):** Add and test a read-only GPT partition offset adapter in `RouteATb371fcUfsBlock` + `rootdev=ufs0` normal-boot kernel increment before placing the ~2.3 GiB APFS root on a dedicated partition of the tablet.
