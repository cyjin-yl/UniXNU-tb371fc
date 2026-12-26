# Route A TB371FC Phase 2G: Read-Only SDCC2 Multi-Block, NT36532 HID Bridge, and 2944x1840 Display Handoff

## Scope
Cloud-only clean-room engineering readiness for booting a multi-GiB macOS 27 APFS rootfs from a
256 GB microSD (`rootdev=sd0`) with display-safe SPI14 Novatek NT36532 multi-touch and 2944x1840
`IOMobileFramebufferLegacy` scanout handoff on Lenovo TB371FC (SM8250 / Snapdragon 870).

## 1. Read-Only SDCC2 Multi-Block Read (`CMD18` + `CMD12`) & 256 GiB Readiness
- **Closed read-only command whitelist**: `scripts/route_a_owner_ufs_root/sdcc2.c` issues ONLY
  `CMD0`, `CMD2`, `CMD3`, `CMD7`, `CMD8`, `CMD9`, `CMD12`, `CMD13`, `CMD17`, `CMD18`, `CMD41`,
  and `CMD55`. Zero card writes (`CMD24`/`CMD25`), zero erase (`CMD38`), and zero switch commands
  exist anywhere in the driver.
- **Multi-block PIO transfer**: `sdcc2_read()` issues `CMD18` (`READ_MULTIPLE_BLOCK`,
  `TRNMOD = 0x0032`: `MULTI | READ | BLK_CNT_EN`, up to `SDCC2_MAX_MULTI_BLOCKS = 128` blocks =
  64 KiB matching `ufs_normal_root.cpp`'s `kReadChunk`) followed by explicit `CMD12`
  (`STOP_TRANSMISSION`, `R1b`, waiting on `CMD_INHIBIT` clear and DAT0 busy release).
- **Last-sector `CMD12` `OUT_OF_RANGE` avoidance**: If a `CMD18` chunk would touch the final
  physical sector (`lba + chunk == h->sectors`), the chunk is trimmed by one block so the final
  sector is read via `CMD17`, preventing SD-spec `R1_OUT_OF_RANGE` on `CMD12`.
- **Automatic safe fallback**: On any `CMD18` R1 error, mid-transfer data error, or `CMD12` error,
  the driver issues best-effort `CMD12` + SDHCI `SW_RST_CMD | SW_RST_DAT` (`0x06`), latches
  `SDCC2_HOST_SINGLE_BLOCK_ONLY`, and seamlessly completes the transfer via single-block `CMD17`.
- **QEMU `tb371fc` (`sdcc2-reference=on`) verification**: Verified end-to-end against QEMU
  `tb371fc,ufs-enabled=off,gcc-boot-configured=off,sdcc2-reference=on` (`hw/sd/qcom-sm8250-sdhci.c`
  inheriting `hw/sd/sdhci.c` + `hw/sd/sd.c`). QEMU natively executes PIO `CMD18` + `CMD12`
  multi-block reads with zero fallback and zero model delta.
- **64-bit / 256 GiB multi-GiB audit**:
  - `sdcc2_read()` enforces `h->sectors <= (1ULL << 32)` (2 TiB SDXC 32-bit block-address limit)
    and `lba + rem <= h->sectors` in 64-bit arithmetic before converting `lba` to `uint32_t`.
  - `scripts/route_a_owner_ram_root/sign_root.py` adds constant-memory 1 MiB streaming
    (`header_file()` / `sign_file()`) so multi-GiB APFS rootfs images can be signed without
    loading the entire image into RAM.
  - Host tests verify 256 GiB sparse GPT layout and multi-block slice reads well above LBA
    `0x00800000` (> 4 GiB byte offset).

## 2. Display-Safe SPI14 Novatek NT36532 10-Finger Decode & Zero-Allocation IOKit HID Bridge
- **Display-safety invariants**: `scripts/route_a_tb371fc_touch_hw/` remains strictly read-only on
  bringup and report polling. It never writes TLMM GPIO 38 (decimal guard), GPIO 56 (`0x38` hex
  touch reset), or GPIO 69 (`0x45` hex shared display panel reset), never writes `ENG_RST`
  (`0x7fff80`) or `SWRST_N8` (`0x1fb43e`), and never writes touch flash/OTP/firmware.
- **Clock & hardware alignment**: Supports both non-DFS and DFS QUPv3 Wrapper-2 S0 RCG tables
  (selecting the highest valid SPI clock `<= 9.6 MHz`), BOE (`GPIO82=0`) and Tianma (`GPIO82=1`)
  panels, real-hardware Tianma `NT36532` trim (`20 00 00 32 65 03`), and `tb371fc-mainline`
  patches `0069` / `0078` / `0079` / `0092` (inverted-X + swapped-X-Y -> 2944x1840 landscape).
- **Zero-allocation IOKit HID bridge (`tb371fc_touch_hid_bridge_t`)**:
  - Encodes exact 62-byte HID Report ID 3 (`[0x03, 10 * 6B finger slots, contact_count]`)
    normalized to `0..32767` matching `package/ShengHidInput/NativeHidInput.cpp`.
  - Tracks all 10 contacts by Contact Identifier (not slot index) across slot compaction, emitting
    explicit Tip-Up (`0x02`) transitions at last-known coordinates on lift or ESD recovery and
    dropping checksum-corrupted / floating-MISO (`0xFF`) reports without disturbing held touches.

## 3. 2944x1840 `boot_args.Video` -> `IOMobileFramebufferLegacy` Handoff Audit
- **Real hardware geometry**: `HW_BOOT_VIDEO = (0x9c000000 | 1, 1, 11776, 2944, 1840, 32)` matches
  the ABL MDSS `cb73` simple-framebuffer (`reg = 0x9c000000 0x2300000`, `2944x1840`, stride
  `0x2e00 = 11776`, `a8r8g8b8` / `BGRA8888`, 273 PPI, dual-DSI DSC video mode).
- **Fixed handoff gaps**:
  1. **SM8250 DPU 6.0 video-mode timing engine (`MobileFramebufferDpuFlip.h`)**: TB371FC's dual-DSI
     DSC panel runs in `MIPI_DSI_MODE_VIDEO` (`tb371fc-mainline` patches `0001-18`/`0001-22`),
     where `INTF_TIMING_ENGINE_EN` (`+0x000` bit 0) is active rather than CMD-mode `INTF_TE_ENABLE`
     (`+0x26c`). `tb371fc_dpu_probe()` now accepts either `INTF_TIMING_ENGINE_EN` or `INTF_TE_ENABLE`
     while failing closed when neither is active.
  2. **Physical-address flag normalization (`v_baseAddr & ~3ull`)**: Aligned `DisplayLifecycle.cpp`,
     `DisplaySupport.cpp`, `NativeGOPPresenter.cpp`, and `NativeLegacyDisplay.cpp` with
     `MobileFramebuffer.cpp` and `boot_progress.c` so bit 0 of `boot_args.Video.v_baseAddr`
     (`0x9c000001`) can never fail physical-address equality checks or create an unaligned range.
  3. **Stride overflow guard (`MobileFramebuffer.cpp`)**: Added `video.v_rowBytes > UINT32_MAX ||
     video.v_rowBytes > UINT64_MAX / video.v_height` checks before narrowing `panelStride` and
     mapping `IODeviceMemory`.
  4. **SMMU `cb73` DMA boundary**: Confirmed `TB371FC_DPU_DMA_LIMIT = 0x100000000` (4 GiB) safely
     fails closed to CPU copy whenever an `IOSurface` physical segment lies `>= 4 GiB`, preventing
     32-bit SSPP `SRC0_ADDR` truncation under ABL's identity/bypass MDSS SMMU configuration.
