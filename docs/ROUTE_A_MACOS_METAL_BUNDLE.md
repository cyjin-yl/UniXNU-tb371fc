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
