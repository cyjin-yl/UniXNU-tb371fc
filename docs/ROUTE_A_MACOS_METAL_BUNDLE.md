# The A650 as a Metal device of macOS 27 (QEMU, in progress)

WindowServer needs a Metal device and stops without one
([services section](ROUTE_A_TB371FC_HW_LOADER.md)). This page puts the project's own driver there: the kernel driver
in `drivers/Adreno650`, and NativeMetal as the Metal bundle. Nothing of Apple's check is changed, and nothing says
"a Metal device is present" without a device that executes work.

## Parts

| Part | Source | What it does |
| --- | --- | --- |
| Kernel service | `package/Tb371fcGpu/RouteAAccelerator.cpp` | An `IOAccelerator` service. macOS has `IOAccelerator` in a kext that this collection lacks, so the abstract class is defined here. It names the bundle (`MetalPluginName`) and opens the driver's user client |
| User client | `drivers/Adreno650` | Unchanged in its work. WindowServer gets the rights that backboardd has on iOS (one render server) |
| Metal bundle | `scripts/route_a_native_metal` | Builds NativeMetal (read only here; our changes are a patch) for macOS on Linux |
| Root | `make_launchd_root.py --own-tree DIR` | Adds our own files: plain arm64 code gets an ad hoc signature, an entry in the trust cache and the restricted flag |

**Why the bundle is trusted.** Metal accepts a bundle in `/System/Library/Extensions` if the Sandbox refuses to
write there. Apple's `rootless.conf` protects that path, and the root gives our files the same flag as Apple's. So
no check is patched.

**Why the code is plain arm64.** The Cortex-A77 cores of the SM8250 have no pointer authentication, and the
converted Apple libraries pass plain pointers. dyld asks for `arm64` in these processes and refuses an arm64e label.

## Limits found

- The driver takes its GPU memory pool as one contiguous block. With the default pool this kernel panics with
  "preemption disable timeout exceeded" (9.4 ms, limit 6.25 ms) at 96 MiB. `tb371fc-gpu-pool=16` boots.
- The A650 has no concurrent binning, no A7xx packets and other register numbers than the A740 that NativeMetal
  was written for. The patch makes the A650 always render without tiles (sysmem).
- The A650 path refuses, rather than fakes: tiled rendering, LRZ, occlusion queries and timestamps, clearing of a
  multisampled target.

## State on 2026-12-24 (work paused here)

**WindowServer does not yet have a Metal device.** What ran in QEMU, in order:

1. The bundle loads in WindowServer and opens the driver's user client. It closed it again, because `GetStatus`
   returned `e00002c7`: no status object was attached on this board. `drivers/Adreno650/NativeAdrenoPublish.cpp`
   now has one, and it counts real faults of the GPU SMMU and jobs that were given up.
2. With that kernel `metal_check` passes service, open, selector, query, device info, queue and status. Metal then
   goes on to `IOSurfaceClientCopyGPUPolicies` and waits for the `IOSurfaceRoot` service for ever. The kernel
   collection did not hold Apple's IOSurface kext. No result of the step "device" exists yet.
3. Two collections with `--root com.apple.iokit.IOSurface` were built. The one that also has
   `com.apple.iokit.IOMobileGraphicsFamily` and `com.apple.iokit.IOHIDFamily` booted to launchd's `rc.server` task
   before it was stopped. The one with IOSurface alone was stopped during its boot. Neither has run `metal_check`.

**The A650 model.** NativeMetal's emitter test writes about 110 registers that the model refused, and `CP_BLIT` was not
modelled. `patches/qemu-tb371fc-a650-metal-state.patch` (base `9db0d4bc1f` of qemu-tb371fc) adds, behind
`qcom-adreno-a650.extended-3d-g6=on` (needs g1 to g5 too):

- the driver state: it is stored, and a draw stops with the register's name if a value selects something that the
  model lacks. No draw has run with this property yet;
- the 2D engine: solid fills and unscaled copies, linear or TILE6_3, no UBWC. The unchanged SQE microcode runs
  `CP_BLIT` as `CP_2D_EVENT_START`, event 0x2a and event 0x2b (each to HLSQ and PC), `CP_2D_EVENT_END`, with an
  alternating state id. `tb371fc/tests/test_adreno_a650_2d_blit.py` passes with it.

**Next steps**

1. Boot the IOSurface collection with a root that has the present bundle, and run
   `/usr/local/bin/metal_check /usr/local/share/a650_compute.metallib`. Use the patched QEMU with
   `extended-3d-g6=on` and `-d guest_errors,unimp`: the log names each register or value that is still missing.
2. Likely gaps of the 3D model: BGRA8 (color swap), sRGB, RGBA16F and 10-bit targets, vertex formats other than
   F32, positions off the 1/256 grid, UBWC.
3. When clear, copy, compute and render steps pass, look at WindowServer again, and give it an IOMobileFramebuffer service with
   one mode that copies the swapped surface to the boot framebuffer.
4. CoreAnimation's own `default.metallib` (QuartzCore) is not in the root yet.

**Options for a disk-backed root (needed for loginwindow, not started).** The RAM root is near the 2 GiB window of the
kernel's memory device, and loginwindow needs about 890 MB more libraries. Options: the UFS model with the APFS root
from the earlier stages (real path, also the tablet's; slower boot and needs the UFS driver in this kernel); a
virtio-block or similar QEMU-only disk (fast, but of no use on the tablet); or a trimmed second shared cache in the RAM root
(no new driver, but it only delays the limit). The first is the one that also serves the tablet.
